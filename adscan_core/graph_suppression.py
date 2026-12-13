"""The suppression seam: a "what if these changes were made" input of the build.

Design: ``docs/superpowers/specs/2026-11-28-remediation-planning-by-graph-cut-design.md``
§ 5. This module is the FOUNDATION the per-action evaluation and the planner build
on; it does not rank, solve, model levers, or word anything a client reads.

A "what if" evaluation produces the attack graph and the canonical route listing
AS IF the client's directory had the changes, and a suppressed relationship must
NOT come back through any code path that creates relationships. Two primitives
(§ 5.1) express a change:

* :class:`FactOverride` — a DIRECTORY-level change applied to the inventory facts
  BEFORE the graph is projected: a removed membership, a cleared attribute, a set
  flag. Honoured by :class:`~adscan_core.graph_store.simulated.SimulatedStore`,
  which applies it on every read, so every derivation that reads that fact stops
  deriving.
* :class:`EdgeSelector` — a RELATIONSHIP-level suppression honoured wherever an
  edge is PRODUCED: the build's write path (``attack_graph_service.upsert_edge``,
  § 5.2 item 3), the overlay replay (an ``upsert_edge`` op on a suppressed
  identity is refused there and the overlay maps it to ``REFUSED``), and the
  compute-time synthesis (``attack_graph_core.build_expansion_view``, § 5.2
  item 6) as the backstop that makes the computation unable to resurrect anything
  the build suppressed — snapshot-expanded memberships, implicit follow-ups, the
  local-reuse virtual edges and the synthetic replication bridge included.

A lever prefers a :class:`FactOverride` (it is literally the directory change);
:class:`EdgeSelector` is for host-state levers with no inventory fact behind them
and as the universal backstop.

ONE :class:`SuppressionPlan` carries both, and NOTHING is written to the real
store or workspace. An EMPTY plan is byte-identical to no plan: the activation
context manager leaves the contextvar untouched, and every read short-circuits,
so a real build and the real path computation are unchanged.

Stdlib only: imported by ``adscan_core``, the engine and the web backend (the
data types), so it never imports ``adscan_internal``.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from adscan_core.graph_store.records import FactRecord


def _norm_relation(value: str) -> str:
    """Relation name reduced to its case/punctuation-free key.

    Mirrors ``attack_graph_service._normalize_relation_key`` so ``MemberOf``,
    ``memberof`` and ``member_of`` select the same relation.
    """
    return re.sub(r"[^a-z0-9]+", "", (value or "").strip().lower())


def _norm_id(value: str) -> str:
    """An id or label reduced to a case-insensitive comparison key."""
    return (value or "").strip().lower()


#: What a :class:`FactOverride` does to the inventory.
FactOverrideKind = Literal["remove_fact", "set_property", "clear_property"]


@dataclass(frozen=True)
class FactOverride:
    """A directory-level change applied to one domain's inventory before the build.

    Exactly one ``kind`` per instance:

    * ``remove_fact`` — drop every collected relationship matching the (optional)
      ``relation`` / ``subject_id`` / ``object_id``. A membership removed, an ACE
      revoked: the fact the collector observed is simply not there, so no pass
      derives from it. An empty field means "any", so a ``remove_fact`` carrying
      only a ``relation`` drops every fact of that relation.
    * ``set_property`` — set ``property_name`` to ``property_value`` in the
      ``properties`` of the object ``object_id`` (a template flag turned off, a
      "pre-authentication required" flag set).
    * ``clear_property`` — remove ``property_name`` from that object's
      ``properties`` (an account's ``servicePrincipalName`` cleared).

    Ids and relations match case-insensitively. Property overrides act on the
    object record's ``properties`` map; the top-level record fields
    (``enabled``, ``highvalue``, ``samaccountname``) are deliberately out of
    scope here — a lever that needs one is authored later and extends this.
    """

    kind: FactOverrideKind
    relation: str = ""
    subject_id: str = ""
    object_id: str = ""
    property_name: str = ""
    property_value: Any = None

    def matches_fact(self, fact: "FactRecord") -> bool:
        """Whether this ``remove_fact`` override drops ``fact``. ``False`` otherwise."""
        if self.kind != "remove_fact":
            return False
        if self.relation and _norm_relation(self.relation) != _norm_relation(fact.relation):
            return False
        if self.subject_id and _norm_id(self.subject_id) != _norm_id(fact.subject_id):
            return False
        if self.object_id and _norm_id(self.object_id) != _norm_id(fact.object_id):
            return False
        # An override with no field at all would drop every fact: refuse it, the
        # same footgun guard as EdgeSelector.matches.
        return bool(self.relation or self.subject_id or self.object_id)

    def applies_to_object(self, object_id: str) -> bool:
        """Whether this property override targets the object with ``object_id``."""
        if self.kind not in ("set_property", "clear_property"):
            return False
        return bool(self.property_name) and _norm_id(self.object_id) == _norm_id(object_id)


#: Edge notes that name, by its common name, the one certificate template a
#: recorded execution used (``template_used_for_run``) or an older graph's single
#: template field. ``vulnerable_resources`` is read separately (it carries id AND
#: name per template).
_TEMPLATE_NOTE_KEYS: tuple[str, ...] = ("template_used_for_run", "template", "template_name")


def normalize_template_reference(value: Any) -> str:
    """A certificate-template reference reduced to its comparison key.

    Accepts the template's object id, its common name, its distinguished name
    (``CN=ESC1,CN=Certificate Templates,...`` keeps ``ESC1``) or its graph label
    (``ESC1@CORP.EXAMPLE`` keeps ``ESC1``), so every place a template is named
    compares on one key. ``""`` for an empty reference.
    """
    text = str(value or "").strip()
    if text.upper().startswith("CN="):
        text = text[3:].split(",", 1)[0]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.strip().upper()


def edge_template_references(notes: Any) -> tuple[frozenset[str], ...]:
    """Each certificate template an edge's notes say the edge rests on.

    In an AD CS step the template is not an endpoint (the step reads what
    compromises what); where the issue lives is recorded in the notes. One entry
    per template, as the set of keys that identify it: a ``vulnerable_resources``
    entry of kind ``CertTemplate`` yields its object id, common name and
    distinguished name; a recorded execution's ``template_used_for_run`` (and an
    older graph's ``template``) yields its common name. The derived AD CS edge
    names the template both ways; an overlay op an executed step recorded names it
    only by common name, which is why both count. Empty when the notes name no
    template: such an edge is never suppressed by a template-scoped selector,
    because nothing ties it to the template being fixed. References that share a
    key name the same template and are coalesced, so the result counts templates,
    not mentions.
    """
    if not isinstance(notes, Mapping):
        return ()
    return coalesce_template_references(_raw_template_references(notes))


def coalesce_template_references(refs: Sequence[frozenset[str]]) -> tuple[frozenset[str], ...]:
    """Merge the references that share a key, preserving first-seen order."""
    groups: list[set[str]] = []
    for ref in refs:
        merged = set(ref)
        rest: list[set[str]] = []
        for group in groups:
            if group & merged:
                merged |= group
            else:
                rest.append(group)
        groups = rest + [merged]
    return tuple(frozenset(group) for group in groups)


def _raw_template_references(notes: Mapping[str, Any]) -> list[frozenset[str]]:
    """Every template mention in ``notes``, one key set per mention."""
    refs: list[frozenset[str]] = []
    for resource in notes.get("vulnerable_resources") or ():
        if not isinstance(resource, Mapping):
            continue
        kind = str(resource.get("kind") or "").strip().lower()
        if kind and kind != "certtemplate":
            continue
        keys = {
            key
            for key in (
                normalize_template_reference(resource.get("object_id")),
                normalize_template_reference(resource.get("name")),
                normalize_template_reference(resource.get("distinguished_name")),
            )
            if key
        }
        if keys:
            refs.append(frozenset(keys))
    for note_key in _TEMPLATE_NOTE_KEYS:
        value = notes.get(note_key)
        if isinstance(value, str) and normalize_template_reference(value):
            refs.append(frozenset({normalize_template_reference(value)}))
    return refs


def template_references_all_fixed(
    refs: Sequence[frozenset[str]], fixed: frozenset[str] | set[str]
) -> bool:
    """Whether EVERY referenced template is in ``fixed`` (and there is at least one).

    An edge can aggregate several templates (one AD CS edge per source and target,
    listing each vulnerable template), so fixing one of them removes the edge only
    when it was the last: otherwise the edge, the route and the step remain. The
    one rule both the edge-producing seams and the remediation cover apply.
    """
    return bool(fixed) and bool(refs) and all(ref & fixed for ref in refs)


#: Template resource notes of an ESC6 step: the certification authorities whose
#: request-supplied-SAN setting the step rests on for that template, and whether
#: the list is complete. Mirrors ``adscan_core.reporting.adcs_ca_settings`` (this
#: module imports nothing, so the two keys are repeated and locked by a test).
_SAN_SETTING_CAS_KEY = "san_setting_cas"
_SAN_SETTING_CAS_COMPLETE_KEY = "san_setting_cas_complete"


def edge_authority_references(notes: Any) -> tuple[frozenset[str], ...] | None:
    """Each certification authority (CA) whose OWN SETTING an edge's notes say it rests on.

    For the AD CS steps a CA setting produces, the CA is not an endpoint (the step
    reads who compromises what); where the issue lives is in the notes:

    * a ``vulnerable_resources`` entry of kind ``EnterpriseCA`` (the web
      enrollment relay and the unencrypted RPC enrollment steps name the CA they
      were observed on): its object id, common name and distinguished name;
    * a ``CertTemplate`` entry of a step that exists because a publishing CA
      accepts a requested subject alternative name: the CAs named under
      ``san_setting_cas`` when the build recorded them from the stored CA
      readings. An older graph records none; the step then rests on the template's
      ONE publishing CA when exactly one publishes it (the step exists, so that CA
      has the setting), and is otherwise unknown.

    Returns one key set per CA (coalesced), ``()`` when the notes name no
    resource at all, and ``None`` when the notes name a resource but the CAs
    behind it cannot be established (an incomplete list, several publishing CAs
    with no record): such an edge is NEVER suppressed by an authority-scoped
    selector, because fixing the CAs that are known cannot be shown to remove it.

    Judged only for a selector that carries an authority, and such a selector
    always names the relation it fixes, so a template entry of another AD CS step
    (which rests on the template, not on a CA setting) is never read through here.
    """
    if not isinstance(notes, Mapping):
        return ()
    refs: list[frozenset[str]] = []
    for resource in notes.get("vulnerable_resources") or ():
        if not isinstance(resource, Mapping):
            continue
        kind = str(resource.get("kind") or "").strip().lower()
        if kind == "enterpriseca":
            keys = {
                key
                for key in (
                    normalize_template_reference(resource.get("object_id")),
                    normalize_template_reference(resource.get("name")),
                    normalize_template_reference(resource.get("distinguished_name")),
                )
                if key
            }
            if not keys:
                return None
            refs.append(frozenset(keys))
            continue
        if kind != "certtemplate":
            continue
        named = resource.get(_SAN_SETTING_CAS_KEY)
        if isinstance(named, (list, tuple)):
            if not resource.get(_SAN_SETTING_CAS_COMPLETE_KEY):
                return None
            names = [normalize_template_reference(name) for name in named]
        else:
            publishing = [
                entry
                for entry in resource.get("publishing_cas") or ()
                if isinstance(entry, Mapping) and str(entry.get("reach") or "") != "orphaned"
            ]
            if len(publishing) != 1:
                return None
            names = [normalize_template_reference(publishing[0].get("name"))]
        names = [name for name in names if name]
        if not names:
            return None
        refs.extend(frozenset({name}) for name in names)
    return coalesce_template_references(refs)


def authority_references_all_fixed(
    refs: Sequence[frozenset[str]] | None, fixed: frozenset[str] | set[str]
) -> bool:
    """Whether EVERY certification authority an edge rests on is in ``fixed``.

    ``False`` for an edge whose authorities are unknown (``None``) or that names
    none: the same rule as :func:`template_references_all_fixed`, for the CA
    settings. A step two CAs carry stays until both are corrected.
    """
    return bool(fixed) and bool(refs) and all(ref & fixed for ref in refs or ())


@dataclass(frozen=True)
class EdgeSelector:
    """Suppresses the graph relationships it matches, wherever an edge is produced.

    A field left empty means "any", matched case-insensitively:

    * ``relation`` — the relation name (punctuation-insensitive).
    * ``from_id`` / ``to_id`` — a graph node id OR a node label, so a caller
      holding either names the instance.
    * ``host`` — a node id or label that EITHER endpoint must equal (a host-state
      lever that removes a step on one host). A host also counts toward an edge
      that DEPENDS on hosts it does not touch (:data:`HOST_DEPENDENCY_NOTE_KEY`),
      but only through :func:`selectors_suppress_edge`, which needs the whole
      active set: such an edge goes once EVERY host it depends on is selected.
    * ``template_id`` / ``template_name`` — a certificate template (its object id
      and its common name) whose fix removes the AD CS edges that rest on it. Also
      judged only by :func:`selectors_suppress_edge` over the whole active set: an
      edge goes once EVERY template its notes name (:func:`edge_template_references`)
      is fixed, so an edge another unfixed template carries stays.

    * ``authority_id`` / ``authority_name`` — a certification authority (its
      object id and its common name) whose own setting, once corrected, removes
      the AD CS edges that rest on it. Judged like a template, over the whole
      active set: an edge goes once EVERY authority its notes name
      (:func:`edge_authority_references`) is corrected, and an edge whose
      authorities cannot be established stays.

    * ``demote_to`` — a DEMOTION, not a suppression: the matched edge is still
      written, under the relation ``demote_to`` (a SQL Server login that loses the
      sysadmin role still connects: ``SQLAdmin`` becomes ``SQLAccess``). A
      demoting selector never suppresses anything (:func:`selectors_suppress_edge`
      skips it); the pass that writes the edge asks :func:`demoted_relation`.
      It must name the relation and both endpoints, so it changes one edge.

    A selector with EVERY field empty matches NOTHING, never everything: that is
    the footgun guard, so an accidentally-blank selector cannot erase the graph.
    """

    relation: str = ""
    from_id: str = ""
    to_id: str = ""
    host: str = ""
    template_id: str = ""
    template_name: str = ""
    authority_id: str = ""
    authority_name: str = ""
    demote_to: str = ""

    def authority_aliases(self) -> frozenset[str]:
        """The keys this selector's authority is known by; empty when not authority-scoped."""
        return frozenset(
            key
            for key in (
                normalize_template_reference(self.authority_id),
                normalize_template_reference(self.authority_name),
            )
            if key
        )

    def template_aliases(self) -> frozenset[str]:
        """The keys this selector's template is known by; empty when not template-scoped."""
        return frozenset(
            key
            for key in (
                normalize_template_reference(self.template_id),
                normalize_template_reference(self.template_name),
            )
            if key
        )

    def matches(
        self,
        *,
        from_id: str,
        to_id: str,
        relation: str,
        from_label: str = "",
        to_label: str = "",
        notes: Any = None,
    ) -> bool:
        """Whether this selector, ON ITS OWN, suppresses the edge with these endpoints.

        The set-level rules (host dependency, several templates) need the whole
        active set: :func:`selectors_suppress_edge` is the decision every seam uses.
        """
        return selectors_suppress_edge(
            (self,),
            from_id=from_id,
            to_id=to_id,
            relation=relation,
            from_label=from_label,
            to_label=to_label,
            notes=notes,
        )

    def is_blank(self) -> bool:
        """``True`` when every field is empty (the footgun guard: matches nothing)."""
        return not (
            self.relation
            or self.from_id
            or self.to_id
            or self.host
            or self.template_id
            or self.template_name
            or self.authority_id
            or self.authority_name
        )

    def fields_admit(
        self,
        *,
        from_id: str,
        to_id: str,
        relation: str,
        from_label: str = "",
        to_label: str = "",
        check_host: bool = True,
    ) -> bool:
        """Whether the relation and endpoint fields (and, with ``check_host``, the
        host-is-an-endpoint field) admit this edge. Template fields are not judged
        here; they need the edge's notes and the whole set."""
        if self.is_blank():
            return False
        if self.relation and _norm_relation(self.relation) != _norm_relation(relation):
            return False
        if self.from_id and _norm_id(self.from_id) not in {
            _norm_id(from_id),
            _norm_id(from_label),
        }:
            return False
        if self.to_id and _norm_id(self.to_id) not in {_norm_id(to_id), _norm_id(to_label)}:
            return False
        if check_host and self.host:
            host = _norm_id(self.host)
            endpoints = {
                _norm_id(from_id),
                _norm_id(from_label),
                _norm_id(to_id),
                _norm_id(to_label),
            }
            if host not in endpoints:
                return False
        return True


#: Edge note: the graph node ids of the hosts an edge DEPENDS on, any one of
#: which is enough for the edge to hold. The case it was built for is a
#: name-resolution capture: ``Unauthenticated (network segment) -> <account>``
#: exists while ANY host the account's authentication was captured from still
#: broadcasts the lookups, and neither endpoint is that host. Written by the
#: edge's single writer (``poisoning_crack_routes``) from directory identity
#: (the asset index), never from a name.
HOST_DEPENDENCY_NOTE_KEY = "dependent_host_ids"

#: Edge note: ``True`` when :data:`HOST_DEPENDENCY_NOTE_KEY` lists EVERY host the
#: edge depends on. ``False`` when at least one dependency is unknown (a capture
#: from an address no collected computer carries, a record the bounded register
#: did not keep): then no set of host changes can be shown to remove the edge,
#: and only a change that removes it outright (an edge or relation selector) does.
HOST_DEPENDENCY_COMPLETE_NOTE_KEY = "dependent_hosts_complete"


def edge_host_dependencies(notes: Any) -> tuple[tuple[str, ...], bool] | None:
    """The hosts an edge depends on and whether that list is complete.

    ``None`` when the edge records no host dependency (every edge but the
    host-dependent families, and an edge written before the note existed).
    """
    if not isinstance(notes, dict):
        return None
    raw = notes.get(HOST_DEPENDENCY_NOTE_KEY)
    if not isinstance(raw, (list, tuple)):
        return None
    hosts = tuple(str(h) for h in raw if str(h or "").strip())
    return hosts, bool(notes.get(HOST_DEPENDENCY_COMPLETE_NOTE_KEY)) and bool(hosts)


def selectors_suppress_edge(
    selectors: Iterable[EdgeSelector],
    *,
    from_id: str,
    to_id: str,
    relation: str,
    from_label: str = "",
    to_label: str = "",
    notes: Any = None,
) -> bool:
    """Whether ``selectors``, TAKEN TOGETHER, suppress this edge: THE one decision.

    Every edge-producing seam (the build write, the legacy branch, the overlay
    replay, the compute-time backstops), :meth:`SuppressionPlan.matches_edge` and
    :meth:`EdgeSelector.matches` decide through this function. Four ways, all
    exact:

    * a plain selector (no template) whose fields admit the edge on its own;
    * the edge rests on certificate templates (:func:`edge_template_references`)
      and EVERY one of them is fixed by a template-scoped selector whose relation
      and endpoint fields also fit the edge: an AD CS edge another unfixed
      template carries stays;
    * the edge rests on a certification authority's own setting
      (:func:`edge_authority_references`) and EVERY such authority is corrected
      by an authority-scoped selector whose relation and endpoint fields also fit
      the edge; an edge whose authorities cannot be established stays;
    * the edge depends on hosts (:func:`edge_host_dependencies`), its list is
      complete, and EVERY host on it is named by a ``host`` selector whose other
      fields (relation, endpoints) also fit the edge. Disabling a capture on one
      of two hosts an account broadcast from leaves the account captured from
      the other, so the edge stays until both are selected.

    The two pooled rules read the edge's ``notes``; without them only the first
    applies.
    """
    # A demoting selector rewrites an edge's relation; it never removes one.
    chosen = tuple(s for s in selectors if not s.demote_to)
    if not chosen:
        return False
    edge = {
        "from_id": from_id,
        "to_id": to_id,
        "relation": relation,
        "from_label": from_label,
        "to_label": to_label,
    }
    fixed_templates: set[str] = set()
    fixed_authorities: set[str] = set()
    for selector in chosen:
        aliases = selector.template_aliases()
        authorities = selector.authority_aliases()
        if not selector.fields_admit(**edge):
            continue
        if not aliases and not authorities:
            return True
        # A selector scoped to a template AND an authority names no single
        # change; it is credited with neither rather than with both.
        if aliases and authorities:
            continue
        fixed_templates |= aliases
        fixed_authorities |= authorities
    if notes is None:
        return False
    if fixed_templates and template_references_all_fixed(
        edge_template_references(notes), fixed_templates
    ):
        return True
    if fixed_authorities and authority_references_all_fixed(
        edge_authority_references(notes), fixed_authorities
    ):
        return True
    dependencies = edge_host_dependencies(notes)
    if dependencies is None:
        return False
    hosts, complete = dependencies
    if not complete:
        return False
    named = {
        _norm_id(selector.host)
        for selector in chosen
        if selector.host
        and not selector.template_aliases()
        and not selector.authority_aliases()
        and selector.fields_admit(**edge, check_host=False)
    }
    return all(_norm_id(host) in named for host in hosts)


@dataclass(frozen=True)
class SuppressionPlan:
    """The simulated changes of ONE "what if" evaluation.

    Both primitive lists default empty, so :func:`SuppressionPlan` with no
    arguments is the real build's input: :meth:`is_empty` is ``True`` and
    :meth:`digest` is ``""``, which contributes nothing to the build fingerprint.
    """

    fact_overrides: tuple[FactOverride, ...] = ()
    edge_selectors: tuple[EdgeSelector, ...] = ()

    def is_empty(self) -> bool:
        """``True`` when the plan simulates no change (byte-identical to no plan)."""
        return not self.fact_overrides and not self.edge_selectors

    def fact_removals(self) -> tuple[FactOverride, ...]:
        """The ``remove_fact`` overrides."""
        return tuple(o for o in self.fact_overrides if o.kind == "remove_fact")

    def property_overrides(self) -> tuple[FactOverride, ...]:
        """The ``set_property`` / ``clear_property`` overrides."""
        return tuple(
            o for o in self.fact_overrides if o.kind in ("set_property", "clear_property")
        )

    def fact_is_removed(self, fact: "FactRecord") -> bool:
        """Whether any ``remove_fact`` override drops ``fact``."""
        return any(o.matches_fact(fact) for o in self.fact_overrides)

    def matches_edge(
        self,
        *,
        from_id: str,
        to_id: str,
        relation: str,
        from_label: str = "",
        to_label: str = "",
        notes: Any = None,
    ) -> bool:
        """Whether the plan's :class:`EdgeSelector` set suppresses this edge."""
        return selectors_suppress_edge(
            self.edge_selectors,
            from_id=from_id,
            to_id=to_id,
            relation=relation,
            from_label=from_label,
            to_label=to_label,
            notes=notes,
        )

    def digest(self) -> str:
        """A stable digest of the plan for the build fingerprint.

        ``""`` for an empty plan, so a real build's fingerprint is unchanged; a
        non-empty plan yields a hex digest distinct from every other plan, so a
        simulated graph can never be served for the real one by a memo keyed on
        ``(generation, fingerprint)``.
        """
        if self.is_empty():
            return ""
        document = {
            "fact_overrides": [
                [o.kind, o.relation, o.subject_id, o.object_id, o.property_name, o.property_value]
                for o in self.fact_overrides
            ],
            "edge_selectors": [
                # A template-scoped selector appends its template; a plain one keeps
                # the four-field shape, so every existing digest is unchanged.
                [s.relation, s.from_id, s.to_id, s.host]
                + ([s.template_id, s.template_name] if (s.template_id or s.template_name) else [])
                # An authority-scoped selector appends a tagged pair, so it can
                # never collide with a template-scoped one of the same strings.
                + (
                    ["authority", s.authority_id, s.authority_name]
                    if (s.authority_id or s.authority_name)
                    else []
                )
                # A demotion appends a tagged value, so it never collides with
                # a removal of the same edge.
                + (["demote", s.demote_to] if s.demote_to else [])
                for s in self.edge_selectors
            ],
        }
        return hashlib.sha256(
            json.dumps(document, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        ).hexdigest()


#: The empty plan: the real build's input. A shared singleton so the default of
#: every :class:`~adscan_internal.services.graph_build.api.GraphBuildContext` is
#: the same object (and its digest "").
EMPTY_SUPPRESSION_PLAN = SuppressionPlan()


# --------------------------------------------------------------------------- #
# Activation of the EdgeSelectors (the contextvar read by the edge-producing
# seams: upsert_edge at build time, build_expansion_view at compute time).
# --------------------------------------------------------------------------- #

_ACTIVE_EDGE_SUPPRESSIONS: ContextVar[tuple[EdgeSelector, ...] | None] = ContextVar(
    "adscan_graph_edge_suppressions", default=None
)


@contextmanager
def activate_edge_suppressions(
    selectors: Sequence[EdgeSelector] | None,
) -> Iterator[tuple[EdgeSelector, ...] | None]:
    """Make ``selectors`` visible to every edge-producing seam inside the block.

    Same pattern as ``graph_build.inputs.activate_build_inputs``. An EMPTY (or
    ``None``) selector set leaves the contextvar UNTOUCHED and yields ``None``, so
    a real build and the real computation are byte-identical: nothing reads a set
    that was never activated.
    """
    sels = tuple(selectors or ())
    if not sels:
        yield None
        return
    token = _ACTIVE_EDGE_SUPPRESSIONS.set(sels)
    try:
        yield sels
    finally:
        _ACTIVE_EDGE_SUPPRESSIONS.reset(token)


def demoted_relation(
    relation: str,
    *,
    from_id: str,
    to_id: str,
    from_label: str = "",
    to_label: str = "",
) -> str:
    """The relation an edge is written under in the active simulation.

    ``relation`` unchanged outside a simulation, or when no active demoting
    selector names this exact edge (relation and both endpoints). Otherwise the
    selector's ``demote_to``: the change keeps the edge but lowers what it grants.
    """
    active = _ACTIVE_EDGE_SUPPRESSIONS.get()
    if not active:
        return relation
    for selector in active:
        if not selector.demote_to or not (selector.relation and selector.from_id and selector.to_id):
            continue
        if selector.fields_admit(
            from_id=from_id,
            to_id=to_id,
            relation=relation,
            from_label=from_label,
            to_label=to_label,
            check_host=False,
        ):
            return selector.demote_to
    return relation


def active_edge_suppressions() -> tuple[EdgeSelector, ...] | None:
    """The EdgeSelectors active in this context, or ``None`` outside a simulation.

    Hot-path callers (``build_expansion_view``'s per-edge loop) read this ONCE at
    entry and branch on ``is None`` per edge, so the real path pays one identity
    check and nothing else.
    """
    return _ACTIVE_EDGE_SUPPRESSIONS.get()


def edge_is_suppressed(
    from_id: str,
    to_id: str,
    relation: str,
    *,
    from_label: str = "",
    to_label: str = "",
    notes: Any = None,
) -> bool:
    """Whether the active :class:`EdgeSelector` set suppresses this edge.

    ``False`` immediately when no simulation is active (the real build's path), so
    this is the one call the edge-writing SSOT adds. Byte-identical to no check
    outside a simulation. ``notes`` carries the edge's host dependency when it
    has one (:func:`selectors_suppress_edge`).
    """
    active = _ACTIVE_EDGE_SUPPRESSIONS.get()
    if not active:
        return False
    return selectors_suppress_edge(
        active,
        from_id=from_id,
        to_id=to_id,
        relation=relation,
        from_label=from_label,
        to_label=to_label,
        notes=notes,
    )


def suppress_edge_list(
    edges: Iterable[dict[str, Any]],
    selectors: tuple[EdgeSelector, ...],
    *,
    nodes_map: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """The edges of ``edges`` that NO selector in ``selectors`` suppresses.

    The compute-time backstop helper (``build_expansion_view``): a synthetic edge
    list (an implicit follow-up overlay, the local-reuse virtual edges) is passed
    through it so a suppressed relation cannot re-enter the DFS frontier even when
    the build never wrote it to the graph. Labels are resolved from ``nodes_map``
    when given, so a selector naming an endpoint by label still matches. With no
    selectors the input is returned as a list unchanged (the real path).
    """
    if not selectors:
        return list(edges)
    nodes = nodes_map or {}

    def _label(node_id: str) -> str:
        node = nodes.get(node_id) if isinstance(nodes, dict) else None
        if isinstance(node, dict):
            return str(node.get("label") or node.get("name") or node_id)
        return node_id

    kept: list[dict[str, Any]] = []
    for edge in edges:
        if not isinstance(edge, dict):
            kept.append(edge)
            continue
        from_id = str(edge.get("from") or "")
        to_id = str(edge.get("to") or "")
        relation = str(edge.get("relation") or "")
        suppressed = selectors_suppress_edge(
            selectors,
            from_id=from_id,
            to_id=to_id,
            relation=relation,
            from_label=_label(from_id),
            to_label=_label(to_id),
            notes=edge.get("notes"),
        )
        if not suppressed:
            kept.append(edge)
    return kept


__all__ = (
    "EMPTY_SUPPRESSION_PLAN",
    "HOST_DEPENDENCY_COMPLETE_NOTE_KEY",
    "HOST_DEPENDENCY_NOTE_KEY",
    "EdgeSelector",
    "FactOverride",
    "FactOverrideKind",
    "SuppressionPlan",
    "activate_edge_suppressions",
    "active_edge_suppressions",
    "authority_references_all_fixed",
    "coalesce_template_references",
    "edge_authority_references",
    "edge_host_dependencies",
    "edge_is_suppressed",
    "edge_template_references",
    "normalize_template_reference",
    "selectors_suppress_edge",
    "suppress_edge_list",
    "template_references_all_fixed",
)
