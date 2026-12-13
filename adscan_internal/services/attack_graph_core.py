"""Attack graph core utilities (pure functions).

This module contains the core logic for computing attack paths from an
`attack_graph.json` structure. It is intentionally written without any
dependency on the interactive CLI "shell" object, so it can be reused by both
the CLI and the web backend.

Notes:
    - The core functions operate on the in-memory attack graph dict structure
      (schema_version 1.1). Callers are responsible for loading/saving files.
    - Callers may optionally "enrich" the graph (e.g., inject runtime MemberOf
      edges) before calling these functions. The core treats the graph as the
      source of truth and performs no network calls.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from adscan_core import graph_secret_refs
from adscan_core.directory_object_state import is_tombstoned
from adscan_core.graph_suppression import (
    active_edge_suppressions,
    edge_is_suppressed,
    selectors_suppress_edge,
    suppress_edge_list,
)
from adscan_core.attack_graph_edge_identity import (
    SHARE_ACCESS_RELATION_KEYS,
    share_access_name_from_notes,
)
# Provenance of a persisted engine follow-up (``edge.notes["origin"]``): one SSOT
# shared with the report and the web backend.
from adscan_core.reporting.engine_followup import (
    ENGINE_FOLLOWUP_ORIGIN,
    ENGINE_FOLLOWUP_ORIGIN_KEY,
    ENGINE_FOLLOWUP_PARENT_KEY,
    notes_are_engine_followup,
)
from adscan_core.reporting.attack_path_memory_gate import (
    DfsMemoryBudget,
    _AttackPathMemoryBudgetExceeded,
)
from adscan_core.reporting.route_step_actor import (
    downgrade_route_status_for_foreign_material,
    name_proven_elsewhere_origins,
    stamp_route_step_actors,
)
from adscan_core.reporting.session_held_arrivals import (
    SESSION_HELD_DETAILS_KEY,
    SESSION_HELD_VALUE,
)
from adscan_core.reporting.well_known_principals import (
    group_members_were_read,
    sid_population_contains,
)
from adscan_internal.services.attack_path_kept_set import KeptSetLedger, Recheck
from adscan_core.reporting.unauthenticated_reach import (
    UNAUTHENTICATED_ENTRY_KIND,
    entry_label_for_reached_via,
    is_unauthenticated_entry_label,  # noqa: F401  (re-exported for existing importers)
    notes_are_unauthenticated_reachable,
    reached_via_from_entry_label,
    reached_via_from_notes,
    reached_via_is_share_read,
)
from adscan_internal.services import attack_path_progress, step_actor_resolution
from adscan_internal.services.domain_controller_classifier import (
    RID_DOMAIN_CONTROLLERS,
    RODC_TARGET_PRIORITY_RANK,
    _node_properties,
    classify_computer_node_role,
    node_is_rodc_computer,
)
from adscan_internal.models.domain import resolve_domain_controllers
from adscan_internal.services.adcs_target_filter import is_adcs_tier_zero_group
from adscan_internal.services.privileged_group_classifier import (
    is_dependency_only_tier_zero_group,
    is_future_followup_tier_zero_group,
    is_followup_terminal_group,
    is_graph_extension_group,
)

from adscan_internal.services.attack_step_support_registry import (
    CONTEXT_ONLY_RELATIONS,
)
from adscan_internal.services.well_known_principals import is_non_compromisable_source
from adscan_internal.services.graph_queries.inventories import is_account_population_member
from adscan_internal.services.builtin_principal_identity import find_builtin_administrators_node_id
from adscan_internal.services.path_state import COVERAGE_SAMPLE_STATUS
from adscan_internal.services.technique_priority import path_technique_keys
from adscan_internal.services.step_identity import (
    node_identity_from_node,
    stamp_gpo_guid,
    stamp_step_identity,
)
from adscan_internal.services.attack_step_catalog import (
    context_requirement_satisfied,
    derive_step_display_status,
    is_probabilistic_step,
    provides_context_for_relation,
    required_context_for_relation,
)
from adscan_core.reporting.collapsed_route_members import (
    ROUTE_MEMBERS_FIELD,
    build_route_members,
    stash_member_paths,
)
from adscan_internal.services.smb_exclusion_policy import is_globally_excluded_smb_share
from adscan_core.graph_compact import load_graph_file
from adscan_internal.workspaces import read_json_file
from adscan_internal.workspaces.state import migrate_legacy_attack_graph
from adscan_internal.services.tier_lattice import (
    AttackCore,
    attack_core_is_prefix,
    attack_core_is_subsequence,
    attack_core_signature,
    domain_compromise_tier_from_record,
    edge_grants_local_admin_session as _edge_grants_local_admin_session,
    stamp_records_domain_compromise_tier,
    stamp_records_target_tier,
)
# Already loaded at import time through ``tier_lattice`` (no new import cycle);
# imported here at module level because the arrival walk runs once per admitted
# edge in every DFS engine.
from adscan_internal.services.post_exploitation.access_followups import (
    ARRIVAL_CLASS_RELATIONS,
    ENGINE_MANUFACTURED_FOLLOWUP_PROVENANCES,
    PRINCIPAL_COMPROMISE_FOLLOWUP_RELATIONS,
    AccessLane,
    gate_relation_key,
    get_access_lane,
    grants_host_system_session,
    stamp_arrival_classes,
)


def _gate_key(step: Any) -> str:
    """The key the arrival gates read ``step``'s relation as.

    A target-dependent step (a delegation, GPOImmediateTask) that arrives on a
    member computer reads as the AdminTo lane; every other step reads as its own
    relation (``access_followups.gate_relation_key``).
    """
    return gate_relation_key(step.relation, step.notes)


# Steps after which the route holds a principal outright, so an earlier access
# arrival no longer limits what follows: the principal-compromise follow-ups
# (DumpLSA becomes the host machine account; DumpLSASS / ScheduledTask become a
# session user) and the dumps that recover another principal's secret
# (``host -> DumpSAM|DumpDPAPI -> principal``). The MSSQL SYSTEM escalations are
# the other transition (``grants_host_system_session``).
_OWNERSHIP_TRANSITION_KEYS: frozenset[str] = PRINCIPAL_COMPROMISE_FOLLOWUP_RELATIONS | {
    "dumpsam",
    "dumpdpapi",
}

_LOCAL_REUSE_RELATION_KEY = "localadminpassreuse"
_SHARE_ACCESS_RELATION_KEYS = SHARE_ACCESS_RELATION_KEYS

# ── Target-mode normalization ─────────────────────────────────────────────────
# Canonical target modes for path computation.  Any value outside this set
# is normalised to the ``"domain"`` fallback so callers never see an unknown
# mode reach the DFS.  Adding a new mode is a one-line change here; every
# consumer that calls ``normalize_target_mode`` picks it up automatically.
_VALID_TARGET_MODES: frozenset[str] = frozenset({"tier0", "impact", "object", "domain"})


def normalize_target_mode(value: str | None) -> str:
    """Return a canonical, lower-cased target_mode string.

    Recognises four modes:

    ``"tier0"``
        DFS terminates at any Tier-0 / ``direct_compromise`` node (Domain
        Admins, Domain Controllers, BUILTIN\\\\Administrators, …).

    ``"impact"``
        DFS terminates at high-impact nodes (superset of tier0).

    ``"object"``
        DFS terminates **only** at Domain-kind nodes (e.g. ``ESSOS.LOCAL``).
        This allows paths to extend past Tier-0 groups through kill-chain edges
        like DCSync, producing complete kill chains to the domain object.
        Use this for explicit object-targeted queries and for the default
        authenticated-scan display (``target_mode="object"`` in the CLI).

    ``"domain"``
        Legacy alias. DFS behaves identically to ``"tier0"`` but post-
        processing uses ``keep_longest`` path collapse (holistic domain view).

    Any other value normalises to ``"domain"``.
    """
    mode = str(value or "domain").strip().lower()
    return mode if mode in _VALID_TARGET_MODES else "domain"


# ── Credential-context DFS guard ──────────────────────────────────────────────
# Credential-context resolution is delegated to the catalog SSOT
# (provides_context_for_relation / required_context_for_relation). Both are
# punctuation-insensitive, so the underscored MSSQL catalog keys resolve from the
# PascalCase relation the graph emits (XpCmdshell, MssqlTokenTheftEscalation);
# both fall back to the safe defaults ("none" provides / "user_credentials"
# requires) for a relation missing from the catalog.
_MEMBEROF_KEY = "memberof"
_LOCAL_REUSE_KEY = "localadminpassreuse"
# Access-capability edges that do NOT change which OS credentials the attacker
# holds and do NOT grant OS local admin on their own:
#   * CanRDP / CanPSRemote — user-level RDP/WinRM session: execution on a new
#     host as the SAME user, no admin guarantee.
#   * SQLAdmin / SQLAccess — MSSQL sysadmin/access: a *service* capability.
# The catalog annotates all of them ``access_capability_only`` (→ provides
# ``local_admin_session``) so they sort alongside AdminTo for ranking, but for
# the credential-context DFS guard they must be transparent — exactly like
# MemberOf / LocalAdminPassReuse: a pivot that does not change held credentials.
# Without this, a dump-type edge (DumpLSA / DumpLSASS / DumpSAM, which requires
# ``local_admin_session``) chains directly after them — e.g. the false paths
# ``User -> CanRDP -> Computer -> DumpLSA`` or ``User -> SQLAdmin -> Computer ->
# DumpLSA`` — even though RDP/WinRM/SQL access does NOT grant the registry /
# LSA-secrets read DumpLSA needs. Transparency forces the guard to evaluate the
# dump against the context held BEFORE the capability, so a dump only chains
# when a genuine local-admin edge (AdminTo / ReadLAPSPassword) preceded it.
#
# SQLAdmin reaches a dump only THROUGH the SYSTEM escalation, never directly. On
# a member the route is ``SQLAdmin -> host -> XpCmdshell -> host -> <SYSTEM
# escalation> -> host -> DumpLSA -> host -> <the host's own edges>``:
# :func:`_build_implicit_xpcmdshell_overlay` mints the RCE channel,
# :func:`_build_implicit_mssql_system_escalation_overlay` mints ONE escalation off
# it, and the escalation is a target-dependent arrival (``arrival_class``): with
# SYSTEM the executor mints a temporary local administrator, so on a member the
# step reads as the AdminTo lane (``local_admin_session``, which satisfies DumpLSA)
# and the host's machine credential comes from that DumpLSA; on a writable DC the
# account goes into BUILTIN\Administrators and the route continues through that
# group. The direct ``SQLAdmin -> DumpLSA`` stays suppressed by the transparency
# below: the escalation must be VISIBLE in the route, because it is a step the
# client can break.
_CANRDP_KEY = "canrdp"
_CANPSREMOTE_KEY = "canpsremote"
_SQLADMIN_KEY = "sqladmin"
_SQLACCESS_KEY = "sqlaccess"
# MssqlLinkedServerLateral (TrustedLink): a SQL-session pivot to a second
# instance. Transparent to the OS credential-context guard — it does not change
# which OS credentials the attacker holds (the identity switch is at the SQL
# layer). Being transparent lets the xp_cmdshell derived self-loop after it
# evaluate against the start-of-path user_credentials and chain. Its restriction
# to MSSQL arrivals is enforced separately by the positive MSSQL-lane gate below,
# not by credential-context.
_MSSQL_LINKED_KEY = "mssqllinkedserverlateral"
# Relations that are transparent to credential context — they change the
# principal identity (or lateral-pivot the attacker to a new host) but do NOT
# change which credentials the attacker holds.  Any edge that follows one of
# these is evaluated against the context of the *previous* non-transparent edge
# (or the implicit start-of-path user_credentials when the path is empty).
_CONTEXT_TRANSPARENT_KEYS: frozenset[str] = frozenset(
    {
        _MEMBEROF_KEY,
        _LOCAL_REUSE_KEY,
        _CANRDP_KEY,
        _CANPSREMOTE_KEY,
        _SQLADMIN_KEY,
        _SQLACCESS_KEY,
        _MSSQL_LINKED_KEY,
    }
)


#: Relations the catalog registers as pure graph-expansion CONTEXT rather than a
#: technique ADscan executes (MemberOf, Contains, HasSession, …), lower-cased.
#:
#: Derived from the ONE registry SSOT
#: (``attack_step_support_registry.CONTEXT_ONLY_RELATIONS``, itself
#: ``get_relation_notes_by_support_kind("context")``), never re-declared as a
#: literal: a relation added to the catalog as ``context`` must reach every
#: consumer, and a hand-written set is how one consumer silently keeps counting
#: a contextual hop as a real technique. The sibling derivations live in
#: ``attack_paths_core``, ``attack_graph_service``, ``tier_lattice`` and
#: ``lite_html_report``; all of them read this same registry key.
_CONTEXT_RELATIONS_LOWER: frozenset[str] = frozenset(
    str(rel).strip().lower() for rel in CONTEXT_ONLY_RELATIONS
)


# ── MSSQL-session edge gate — MSSQL lateral/execution chains only off an MSSQL
# access arrival.  ``MssqlLinkedServerLateral`` (and, when later un-gated, the
# in-SQL escalations) extend the SQL SESSION — they are a property of the SQL
# session, not of OS local admin.  So they must chain only after an MSSQL access
# lane (SQLAccess / SQLAdmin / a prior linked-server hop), NEVER after an OS
# access edge (AdminTo / CanRDP / CanPSRemote).  This is the positive mirror of
# ``_host_control_withheld_after_access``: instead of withholding host-control
# edges after a *user-level* arrival, it withholds MSSQL-session edges after a
# *non-MSSQL* arrival.
_MSSQL_SESSION_EDGE_KEYS: frozenset[str] = frozenset({_MSSQL_LINKED_KEY})

# Edges that extend an access SESSION rather than the identity of the host it
# landed on. When a route reaches ANY host through a session that does not own
# it, these (plus in-session self-loop follow-ups) are the only ways onward: the
# host's own memberships, ACL rights and machine-account access (AdminTo /
# CanRDP / HasSession / ... sourced at the host) are not the actor's. Today that
# is the SQL session's linked-server hop; a future session-scoped pivot is added
# here, never special-cased in an engine.
_SESSION_SCOPED_EDGE_KEYS: frozenset[str] = _MSSQL_SESSION_EDGE_KEYS

# What a LOCAL-ADMIN session (AdminTo / ReadLAPSPassword / the RBCD relay) can
# do on the host without first holding its machine account: read the other
# logon sessions there (HasSession, then the DumpLSASS / ScheduledTask become
# step on that user) and dump credential material that names ANOTHER principal
# (``host -> DumpLSA|DumpLSASS|DumpSAM|DumpDPAPI -> principal``). Whether a
# given step runs is still decided by the credential-context gate.
_LOCAL_ADMIN_SESSION_EDGE_KEYS: frozenset[str] = frozenset(
    {"hassession", "dumplsa", "dumplsass", "dumpsam", "dumpdpapi"}
)


def _edge_continues_session(
    candidate_relation: str,
    *,
    is_self_loop: bool,
    notes: Mapping[str, Any] | None = None,
    arrival_lane: AccessLane | None = None,
) -> bool:
    """True when an edge out of a session-reached host is session-granted.

    * A self-loop: a follow-up run inside the session on that host (xp_cmdshell,
      the SYSTEM escalations, DumpLSA). Whether the session can run it is still
      decided by the normal gates (a user-level session cannot run a dump that
      needs local admin). DumpLSA makes the route own the host, and from then on
      the host's own edges are the actor's. An MSSQL SYSTEM escalation on a
      member only mints a local administrator, so it is not that transition.
    * A session-scoped hop (``_SESSION_SCOPED_EDGE_KEYS``).
    * The engine-manufactured direct-replication bridge on a writable DC
      (``implicit_dc_dcsync_bridge``): the capability a SYSTEM context on the DC
      already holds. The arrival gate still withholds it until an in-session
      follow-up has reached SYSTEM, so it is only ever taken after one.

    * With a LOCAL-ADMIN ``arrival_lane`` (one that unlocks the self-credential
      DumpLSA bridge), the session's own reach on the host
      (``_LOCAL_ADMIN_SESSION_EDGE_KEYS``): the other logon sessions there and
      credential material naming another principal. A user-level session holds
      neither.

    Everything else sourced at the host (its MemberOf, its ACL rights, its
    machine account's AdminTo / CanRDP / delegation elsewhere) belongs to the
    machine account, which the route holds only after the host's DumpLSA
    self-loop (or an in-session SYSTEM escalation): ``_route_access_arrival``.
    """
    if is_self_loop:
        return True
    rel = str(candidate_relation or "").strip().lower()
    if rel in _SESSION_SCOPED_EDGE_KEYS:
        return True
    # An in-session SYSTEM escalation is the session's own follow-up wherever it
    # is drawn. On a writable domain controller it targets the domain's
    # BUILTIN\Administrators (the account it creates is a domain account
    # placed there), so it is not a self-loop on the host.
    if grants_host_system_session(rel):
        return True
    if isinstance(notes, Mapping) and (
        notes.get("synthesized_from") == "implicit_dc_dcsync_bridge"
    ):
        return True
    return (
        arrival_lane is not None
        and arrival_lane.unlocks_self_credential
        and rel in _LOCAL_ADMIN_SESSION_EDGE_KEYS
    )


def _mssql_session_edge_withheld_off_non_mssql_arrival(
    path_relations: list[str],
    candidate_relation: str,
) -> bool:
    """Return True when an MSSQL-session edge is reached off a non-MSSQL arrival.

    Walks back to the most recent access lane in ``path_relations``.  If that
    lane is an MSSQL lane (SQLAccess / SQLAdmin / a prior linked-server hop) the
    candidate is allowed; if it is an OS lane (AdminTo / CanRDP / …) the
    MSSQL-session candidate is withheld.  A candidate with no access lane at all
    in the path (e.g. a linked-server edge sourced directly, not off a SQL
    foothold) is withheld — a linked server is reachable only through a SQL
    session on the source instance.
    """
    if str(candidate_relation or "").strip().lower() not in _MSSQL_SESSION_EDGE_KEYS:
        return False

    from adscan_internal.services.post_exploitation.access_followups import (  # noqa: PLC0415
        get_access_lane,
    )

    for rel in reversed(path_relations):
        lane = get_access_lane(rel)
        if lane is None:
            continue
        return not lane.is_mssql_lane
    return True


# The MSSQL OS-command-execution follow-up and the SYSTEM escalation after it.
# Whether a route may cross them is a fact of the PRINCIPAL on the instance (its
# ``xp_cmdshell`` verdict, ``adscan_core.reporting.mssql_rce_reach``), carried on
# the route's ARRIVAL edge. The overlay keeps ONE generic self-loop per host, so
# the admission has to be per arrival: two principals reach the same host with
# different verdicts (a sysadmin through the service account, a proxy-lane login
# through the proxy, a login that cannot reach it at all), and one arrival's notes
# must never decide for another. :func:`_admit_mssql_rce_followup` runs inside
# :func:`admit_frontier_edge`, the one per-frontier seam every engine calls, which
# is where the path's steps (and so the arrival's notes) are visible.
_MSSQL_RCE_EDGE_KEYS: frozenset[str] = frozenset({"xpcmdshell"})


def _mssql_rce_arrival(
    acc_steps: list["AttackPathStep"], current: str
) -> tuple["AttackPathStep | None", Any]:
    """The route's arrival on ``current`` and that arrival's xp_cmdshell verdict.

    The arrival is the path's last step that is not a self-loop on ``current``
    (the in-session follow-ups the route already ran there are skipped). ``None``
    when the route starts on ``current`` or arrived by something that is not an
    MSSQL arrival: a principal standing on its own host, or an OS session
    (CanRDP / AdminTo / CanPSRemote), says nothing about the route's SQL rights.
    """
    from adscan_core.reporting.mssql_rce_reach import reach_for_arrival  # noqa: PLC0415

    for step in reversed(acc_steps):
        if step.from_id == current and step.to_id == current:
            continue
        if step.to_id != current:
            return None, None
        return step, reach_for_arrival(step.relation, step.notes)
    return None, None


def _admit_mssql_rce_followup(
    acc_steps: list["AttackPathStep"],
    current: str,
    candidate_relation: str,
    candidate_edge: Mapping[str, Any] | None,
) -> tuple[bool, dict[str, Any]]:
    """``(admit, per_path_notes)`` for the xp_cmdshell and SYSTEM-escalation steps.

    Admitted only when the route's arrival on the host is an MSSQL arrival whose
    verdict is ``reachable``: an ``observed_unreachable`` arrival is a verified
    control and an ``unknown`` one is a declared coverage gap, and neither is a
    route. The escalation is further admitted only for the OS identity this
    arrival yields (the service account for a sysadmin, the proxy otherwise),
    because which technique applies is a fact of that identity on that host.

    ``per_path_notes`` carry the arrival's facts onto THIS path's step (who the
    command runs as, whether the option must be enabled first), so the generic
    per-host loop never carries one arrival's facts into another's route.
    Any other relation: ``(True, {})``.
    """
    from adscan_core.reporting.mssql_rce_reach import (  # noqa: PLC0415
        OS_ACCOUNT_NOTE_KEY,
        OS_IDENTITY_NOTE_KEY,
        REACH_NOTE_KEY,
    )

    rel = str(candidate_relation or "").strip().lower()
    is_escalation = grants_host_system_session(rel)
    if rel not in _MSSQL_RCE_EDGE_KEYS and not is_escalation:
        return True, {}
    arrival, reach = _mssql_rce_arrival(acc_steps, current)
    if arrival is None or reach is None or not reach.admits_rce:
        return False, {}
    if is_escalation:
        notes = candidate_edge.get("notes") if isinstance(candidate_edge, Mapping) else None
        edge_identity = (
            str(notes.get(OS_IDENTITY_NOTE_KEY) or "").strip()
            if isinstance(notes, Mapping)
            else ""
        )
        if edge_identity and edge_identity != reach.os_identity:
            return False, {}
    per_path: dict[str, Any] = {
        REACH_NOTE_KEY: reach.state,
        OS_IDENTITY_NOTE_KEY: reach.os_identity,
    }
    if reach.os_account:
        per_path[OS_ACCOUNT_NOTE_KEY] = reach.os_account
    arrival_notes = arrival.notes if isinstance(arrival.notes, Mapping) else {}
    identity = str(
        arrival_notes.get("remote_login") or reach.os_account or ""
    ).strip()
    if identity:
        per_path["execution_identity"] = identity
    if reach.enabled is True:
        per_path["xp_cmdshell_already_enabled"] = True
    elif reach.enabled is False:
        per_path["requires_enable"] = True
    return True, per_path


# ── Access-edge gating — arrival != ownership ──────────────────────────────
# Spec: docs/superpowers/specs/2026-06-01-access-edge-gating-followups-design.md
#
# An access edge (EdgeKind.AUTH: CanPSRemote, CanRDP, ExecuteDCOM, AdminTo,
# SQLAdmin, SQLAccess) terminates in a *session on a host*.  It does NOT confer
# the host principal's outbound graph privileges.  After an access-edge arrival
# the host's raw outbound *control / escalation / membership* edges are withheld;
# the path may continue only via a follow-up the access type unlocks.
#
# The ONLY follow-up that re-enables the host's own outbound control edges is the
# self-credential DumpLSA bridge (reads the host machine account secret →
# "becomes" the host Computer principal).  It is unlocked ONLY by LOCAL-ADMIN
# access (AdminTo / ReadLAPSPassword), never by a user-level WinRM / RDP session.
#
# The local-admin lanes are held to the same rule: local admin on a host is not
# its machine account, so ``AdminTo -> DC01 -> MemberOf -> ...`` is withheld and
# the route reads ``AdminTo -> DC01 -> DumpLSA -> DC01 -> MemberOf -> ...``
# (``_route_access_arrival``). The user-level access edges (CanPSRemote / CanRDP
# / ExecuteDCOM / SQLAccess) are context-transparent, so without this gate a
# credential recovered BEFORE the access edge leaked the host's control edges
# straight through the pivot.  This is the HTB Pirate false-positive factory:
#   ReadGMSAPassword → CanPSRemote → DC01$ → ADCSESC7 → DOMAIN ADMINS.
# Edges a session grants WITHOUT the machine account (in-session follow-ups,
# the SQL linked-server hop, and for a local-admin session the other logon
# sessions and credential dumps) are ``_edge_continues_session``.
#
# EdgeKinds that represent traversing the HOST's own outbound privileges (and so
# must be withheld after a non-self-credential access arrival).  AUTH and TRUST
# edges are not host-control traversals; DERIVED edges are follow-ups (handled by
# the self-credential bridge logic), so they are not gated here.
_HOST_CONTROL_GATED_EDGE_KINDS: frozenset[str] = frozenset(
    {"control", "escalation", "membership"}
)


def _candidate_is_host_control_edge(candidate_relation: str) -> bool:
    """Return True when the candidate edge traverses a host's outbound privilege.

    These are the edges that must be withheld after a non-self-credential access
    arrival (control / escalation / membership EdgeKinds).  Imported lazily to
    respect the documented ``edge_kind`` import-cycle avoidance in this module.
    """
    from adscan_internal.services.edge_kind import classify_edge_kind  # noqa: PLC0415

    return (
        classify_edge_kind(candidate_relation).value in _HOST_CONTROL_GATED_EDGE_KINDS
    )


def _route_access_arrival(
    path_relations: list[str],
) -> tuple[bool, AccessLane | None]:
    """Return ``(owns, lane)`` for the host the route last reached by an access edge.

    Walks back from the end of ``path_relations``. The first ownership
    transition seen means the route holds what it stands on:

    * the self-credential DumpLSA self-loop (reads the machine account secret);
    * an MSSQL SYSTEM escalation that lands as a COMPROMISE (on a writable DC,
      onto BUILTIN\\Administrators). On a member it mints a local administrator
      and reads as the AdminTo lane (``gate_relation_key``), so it never reaches
      this walk as an ownership transition;
    * a step that recovers or becomes ANOTHER principal (DumpLSASS /
      ScheduledTask on a session user, DumpSAM / DumpDPAPI, a lateral DumpLSA):
      the route now acts as that principal, whose own edges are its own
      (``_OWNERSHIP_TRANSITION_KEYS``).

    Otherwise the first access edge seen decides, and NO access edge owns the
    host by itself: a user-level session (CanRDP / CanPSRemote / ExecuteDCOM /
    SQLAccess / SQLAdmin / a linked-server hop) never does, and a LOCAL-ADMIN
    lane (AdminTo / ReadLAPSPassword / the RBCD relay) holds the host, not its
    machine account, until its DumpLSA self-loop runs (the overlay adds one after
    every such arrival). That lane is returned so the caller can grant what a
    local-admin session reaches on its own (``_edge_continues_session``). No
    access edge at all: ``(True, None)``, the principal holds its own rights.

    Single source of the arrival != ownership walk: the per-edge gates, the
    Tier-0 frontier closure check (``_closure_respects_arrival_ownership``) and
    the frontier stop (``_close_route_at_frontier``) all read it, so they cannot
    disagree.
    """
    for rel in reversed(path_relations):
        if rel in _OWNERSHIP_TRANSITION_KEYS or grants_host_system_session(rel):
            return True, None
        lane = get_access_lane(rel)
        if lane is None:
            continue
        return False, lane
    return True, None


def _route_owns_access_target(path_relations: list[str]) -> bool:
    """Return True when the route holds the machine account of the host it last
    reached by an access edge (``_route_access_arrival``)."""
    return _route_access_arrival(path_relations)[0]


def display_record_gate_relations(record: Mapping[str, Any]) -> list[str]:
    """The gate-keyed relation chain of a display record, one key per step.

    Each step is read the way the engines read it (``gate_relation_key`` over the
    step's action and details, so a target-dependent arrival on a member reads as
    the AdminTo lane). A record that carries no steps falls back to its
    ``relations`` list, lower-cased.
    """
    steps = record.get("steps") if isinstance(record, Mapping) else None
    if isinstance(steps, list) and steps:
        return [
            gate_relation_key(
                s.get("action") if isinstance(s, dict) else "",
                s.get("details") if isinstance(s, dict) else None,
            )
            for s in steps
        ]
    relations = record.get("relations") if isinstance(record, Mapping) else None
    if not isinstance(relations, list):
        return []
    return [gate_relation_key(str(rel or ""), None) for rel in relations]


def route_acts_as_reached_principal(path_relations: list[str]) -> bool:
    """True when the route, after ``path_relations``, acts AS the principal it stands on.

    The one answer to "does this route control the object it just reached, so
    that the object's own rights (its group memberships first) are the route's?".
    It is the decision the engines already take before they let a route leave
    through the object's own ``MemberOf`` edge, read from the same functions:

    * arrival != ownership (``_route_access_arrival``): a host reached through an
      access edge (AdminTo, ReadLAPSPassword, CanRDP, CanPSRemote, ExecuteDCOM,
      the SQL sessions, a linked-server hop) is a SESSION there until an
      ownership transition runs (the host's DumpLSA self-loop, an in-session
      SYSTEM escalation that lands as a compromise);
    * a session user (``HasSession``) is not owned before its become-step
      (``_session_user_edge_withheld_before_become``: DumpLSASS / ScheduledTask);
    * otherwise the arriving edge must confer control over its target
      (``edge_kind.confers_control_over_target``): a roast, a password reset,
      shadow credentials, a credential read do; a containment or link edge and
      an unclassified relation do not.

    ``path_relations`` are gate keys (``_gate_key`` /
    ``display_record_gate_relations``), ending with the edge that reached the
    object or with a self-loop run on it. An empty chain is the route's origin,
    which the route holds by definition.

    Consumed by the redundant-``MemberOf`` minimisation
    (``attack_paths_core``), so that rule and the engines cannot disagree about
    when a principal's groups are the route's.
    """
    if not path_relations:
        return True
    if _host_control_withheld_after_access(path_relations, "memberof"):
        return False
    if _session_user_edge_withheld_before_become(path_relations, "memberof"):
        return False
    last = path_relations[-1]
    if last in _OWNERSHIP_TRANSITION_KEYS or grants_host_system_session(last):
        return True
    from adscan_internal.services.edge_kind import (  # noqa: PLC0415
        confers_control_over_target,
    )

    return confers_control_over_target(last)


@dataclass(frozen=True)
class RedundantMemberOfHop:
    """One redundant ``MemberOf`` hop of a route (``redundant_memberof_hops``).

    ``index`` is the position of the hop's relation (the hop goes from node
    ``index`` to node ``index + 1``). ``group`` is the key of the group it
    joins and ``holders`` the controlled principals that already brought that
    group to the route before the hop.
    """

    index: int
    group: str
    holders: frozenset[str]
    #: How the route was shown to already hold the group: ``membership`` (the
    #: directory's membership data), ``sid_containment`` (the SIDs prove it) or
    #: ``windows_default`` (the default members of a built-in group whose real
    #: members were not read).
    basis: str = "membership"


#: ``RedundantMemberOfHop.basis`` values, strongest first.
HOP_BASIS_MEMBERSHIP = "membership"
HOP_BASIS_SID_CONTAINMENT = "sid_containment"
HOP_BASIS_WINDOWS_DEFAULT = "windows_default"


#: Everyone and Authenticated Users (the broad populations a group origin can be
#: proven to sit inside from its SID alone, ``sid_population_contains``).
_EVERYONE_SID = "S-1-1-0"
_AUTHENTICATED_USERS_SID = "S-1-5-11"
_BROAD_ORIGIN_CONTAINERS: tuple[str, ...] = (_EVERYONE_SID, _AUTHENTICATED_USERS_SID)


def group_origin_hold_basis(
    origin_sid: str,
    group_sid: str,
    *,
    entry_proven_credential_less: bool,
    group_members_read: bool = False,
) -> str:
    """How a route that STARTS at the group ``origin_sid`` already holds ``group_sid``.

    A route whose origin is a group stands for any member of that group, so it
    holds the origin itself and every broad population the origin provably sits
    inside, decided from the SIDs by the well-known SSOT
    (``sid_population_contains``): Domain Users and Authenticated Users are inside
    Everyone, Domain Users is inside Authenticated Users. Nothing is guessed: a
    containment the SIDs do not prove is not held.

    BUILTIN\\Users holds Authenticated Users and Interactive by Windows default.
    That default is used only when the group's real ``member`` attribute was not
    read (``group_members_read``); when it was read, the collector recorded the
    foreign security principals it holds as ``MemberOf`` edges and the caller's
    directory membership decides instead.

    Everyone is the one origin whose meaning depends on how the route started.
    Everyone includes guest and anonymous access, so a route whose entry step was
    PROVEN to run with no credential (``unauthenticated_reachable`` on the entry
    edge, a guest or null-session read) genuinely starts without an account and
    does not hold Authenticated Users. Any other Everyone entry (an ACE, or a
    share file the scan read with an authenticated session) was exercised by a
    signed-in principal, so the route holds Authenticated Users too.

    Returns ``HOP_BASIS_SID_CONTAINMENT``, ``HOP_BASIS_WINDOWS_DEFAULT`` or ``""``
    (not held). The origin's own nested groups (from directory data) are added by
    the caller's ``groups_of`` in ``redundant_memberof_hops``, not here.
    """
    origin = str(origin_sid or "").strip().upper()
    group = str(group_sid or "").strip().upper()
    if not origin.startswith("S-1-") or not group.startswith("S-1-"):
        return ""
    inners = [origin]
    if origin == _EVERYONE_SID and not entry_proven_credential_less:
        inners.append(_AUTHENTICATED_USERS_SID)
    if any(sid_population_contains(group, inner) for inner in inners):
        return HOP_BASIS_SID_CONTAINMENT
    if not group_members_read and any(
        sid_population_contains(group, inner, assume_default_builtin_memberships=True)
        for inner in inners
    ):
        return HOP_BASIS_WINDOWS_DEFAULT
    return ""


def group_origin_holds_sid(
    origin_sid: str,
    group_sid: str,
    *,
    entry_proven_credential_less: bool,
    group_members_read: bool = False,
) -> bool:
    """Whether a group origin holds ``group_sid`` (``group_origin_hold_basis``)."""
    return bool(
        group_origin_hold_basis(
            origin_sid,
            group_sid,
            entry_proven_credential_less=entry_proven_credential_less,
            group_members_read=group_members_read,
        )
    )


def redundant_memberof_hops(
    relations: Sequence[str],
    gate_relations: Sequence[str],
    *,
    node_count: int,
    is_principal: Callable[[int], bool],
    principal_key: Callable[[int], str],
    group_key: Callable[[int], str],
    groups_of: Callable[[int], Iterable[str]],
    is_group: Callable[[int], bool] | None = None,
    sid_of: Callable[[int], str] | None = None,
    entry_proven_credential_less: bool = False,
    members_read: Callable[[int], bool] | None = None,
) -> list[RedundantMemberOfHop]:
    """The ``MemberOf`` hops of a route that bring it nothing new.

    A ``X -MemberOf-> G`` hop is redundant when the route already holds G through
    ANOTHER principal it controls. A principal's groups count from the step at
    which the route controls that principal (``route_acts_as_reached_principal``),
    never from the step at which it merely appears; the origin is controlled.
    The hop is checked BEFORE the groups of its own node are added, and against
    other principals only, so a principal never makes its own hop redundant.
    Only a hop that leaves a membership principal (a user or a computer) is
    judged: group-to-group nesting is topology, never redundant. The hop is
    judged against the whole run of memberships it starts (``USER -MemberOf->
    Domain Users -MemberOf-> Users``): when the route already holds any group of
    the run, the run is a detour and the hop that enters it is the one reported.

    A GROUP origin is held too (``is_group``): the route holds the origin group,
    its own nested groups (``groups_of`` of the origin) and the broad populations
    it sits inside (``group_origin_holds_sid`` over ``sid_of``, with
    ``entry_proven_credential_less`` deciding an Everyone origin, and
    ``members_read`` saying which groups had their real members read, so a
    built-in group's Windows default is used only when they were not). So
    ``Authenticated Users -Kerberoasting-> USER -MemberOf-> Everyone`` is a
    detour: the origin is already inside Everyone. Each hop carries the
    ``basis`` it was decided on.

    The ONE implementation of the rule. The display minimisation
    (``attack_paths_core``) reads it over a record's labels and the membership
    snapshot, and the Tier-0 closure admission (``closure_admission_failure``)
    reads it over node ids and the graph's membership edges, so a route the
    engines assemble and a route the listing keeps are judged alike.

    Every accessor takes a NODE index (``0 .. node_count - 1``); ``relations[i]``
    leaves node ``i``. ``gate_relations`` is the chain as the path gates read it,
    one key per relation.
    """
    held_by: dict[str, set[str]] = {}
    controlled: set[str] = set()
    hops: list[RedundantMemberOfHop] = []

    # A group origin: the route stands for any member of it.
    origin_key = ""
    origin_sid = ""
    if (
        node_count > 0
        and is_group is not None
        and not is_principal(0)
        and is_group(0)
    ):
        origin_key = group_key(0)
        if origin_key:
            controlled.add(origin_key)
            held_by.setdefault(origin_key, set()).add(origin_key)
            for group in groups_of(0):
                held_by.setdefault(group, set()).add(origin_key)
            origin_sid = str(sid_of(0) or "") if sid_of is not None else ""

    def _origin_hold_basis(node_index: int) -> str:
        if not origin_sid or sid_of is None:
            return ""
        return group_origin_hold_basis(
            origin_sid,
            str(sid_of(node_index) or ""),
            entry_proven_credential_less=entry_proven_credential_less,
            group_members_read=bool(members_read(node_index)) if members_read else False,
        )

    basis_rank = {
        HOP_BASIS_MEMBERSHIP: 0,
        HOP_BASIS_SID_CONTAINMENT: 1,
        HOP_BASIS_WINDOWS_DEFAULT: 2,
    }

    for index, relation in enumerate(relations):
        if index >= node_count:
            break
        if not is_principal(index):
            continue
        key = principal_key(index)
        if (
            str(relation or "").strip().lower() == "memberof"
            and index + 1 < node_count
        ):
            group = group_key(index + 1)
            # The hop starts a run of memberships: the group it joins and every
            # group that group is nested into along the route. Holding ANY group
            # of the run already brings the rest of it, so the hop is a detour.
            holders: set[str] = set()
            bases: set[str] = set()
            run_index = index + 1
            while run_index < node_count and not is_principal(run_index):
                run_group = group_key(run_index)
                if run_group:
                    directory_holders = (held_by.get(run_group) or set()) - {key}
                    if directory_holders:
                        holders.update(directory_holders)
                        bases.add(HOP_BASIS_MEMBERSHIP)
                    if origin_key and origin_key != key:
                        origin_basis = _origin_hold_basis(run_index)
                        if origin_basis:
                            holders.add(origin_key)
                            bases.add(origin_basis)
                if (
                    run_index >= len(relations)
                    or str(relations[run_index] or "").strip().lower() != "memberof"
                ):
                    break
                run_index += 1
            if not group:
                holders = set()
            if holders and (holders - {key}):
                hops.append(
                    RedundantMemberOfHop(
                        index=index,
                        group=group,
                        holders=frozenset(holders - {key}),
                        basis=min(bases, key=basis_rank.__getitem__),
                    )
                )
        if (
            key
            and key not in controlled
            and route_acts_as_reached_principal(list(gate_relations[:index]))
        ):
            controlled.add(key)
            for group in groups_of(index):
                held_by.setdefault(group, set()).add(key)
    return hops


def stamp_session_held_targets(record: dict[str, Any]) -> None:
    """Mark the steps whose target the route holds only as an access session.

    A route that reaches a host through an access edge (CanRDP, CanPSRemote,
    ExecuteDCOM, SQLAccess, SQLAdmin, a linked-server hop, AdminTo,
    ReadLAPSPassword, the RBCD relay) stands on a SESSION there, not on the host's
    machine account (``_route_access_arrival``). The engines already refuse to
    continue such a route along the host's own edges. A view that merges several
    routes into one graph has no such rule: it draws one node per object, so
    ``group -CanRDP-> DC01$`` from one route and ``DC01$ -MemberOf-> Domain
    Controllers -DCSync-> domain`` from another meet on the same node and read
    as one route to the domain that no route contains.

    This stamps, from the record's own relation chain, which arrivals are held
    as a session, so a merging view can draw those as presence on the host
    (``adscan_core.reporting.route_overlay``). A run of self-loops on the reached
    node (xp_cmdshell, a SYSTEM escalation) belongs to the arrival; when the run
    ends owning the host (the DumpLSA self-credential, an in-session SYSTEM
    escalation) the whole run is control of the host and nothing is stamped,
    because from there on its own edges are the route's. Only an access-lane arrival is stamped: a principal
    reached any other way (a recovered secret, a HasSession pivot, a delegation)
    is unchanged.

    Recomputed from the record it is given (idempotent; a sliced record is
    corrected), never raises.
    """
    steps = record.get("steps") if isinstance(record, dict) else None
    nodes = record.get("nodes") if isinstance(record, dict) else None
    if not isinstance(steps, list) or not isinstance(nodes, list):
        return
    relations = display_record_gate_relations(record) if steps else []
    count = min(len(relations), max(len(nodes) - 1, 0))
    held_as_session = [False] * count
    position = 1
    while position <= count:
        # The run of positions standing on the same node through self-loops.
        run_end = position
        while run_end < count and nodes[run_end + 1] == nodes[run_end]:
            run_end += 1
        arrival = relations[position - 1]
        if get_access_lane(arrival) is not None:
            owns_at_end, _lane = _route_access_arrival(relations[:run_end])
            if not owns_at_end:
                for pos in range(position, run_end + 1):
                    held_as_session[pos - 1] = True
        position = run_end + 1

    # Copy-on-write: minimisation slices and copies records, so a step dict (and
    # its ``details``) can be shared with another record whose chain decides the
    # mark differently (a prefix that stops at the session vs. the full route that
    # goes on through DumpLSA). Writing in place would let the last record
    # stamped decide for both.
    new_steps: list[Any] | None = None
    for index, step in enumerate(steps):
        details = step.get("details") if isinstance(step, dict) else None
        if not isinstance(details, dict):
            continue
        want = index < count and held_as_session[index]
        has = details.get(SESSION_HELD_DETAILS_KEY) == SESSION_HELD_VALUE
        if want == has and (want or SESSION_HELD_DETAILS_KEY not in details):
            continue
        new_details = dict(details)
        if want:
            new_details[SESSION_HELD_DETAILS_KEY] = SESSION_HELD_VALUE
        else:
            new_details.pop(SESSION_HELD_DETAILS_KEY, None)
        if new_steps is None:
            new_steps = list(steps)
        new_steps[index] = {**step, "details": new_details}
    if new_steps is not None:
        record["steps"] = new_steps


def _host_control_withheld_after_access(
    path_relations: list[str],
    candidate_relation: str,
) -> bool:
    """Return True when ``candidate_relation`` must be withheld as a host-control
    edge traversed off a host reached via an access edge that has not "become"
    the host (``_route_owns_access_target``).
    """
    if not _candidate_is_host_control_edge(candidate_relation):
        return False
    return not _route_owns_access_target(path_relations)


def _session_edge_withheld_after_access(
    path_relations: list[str],
    candidate_relation: str,
    *,
    is_self_loop: bool,
    notes: Mapping[str, Any] | None = None,
) -> bool:
    """Return True when an edge must be withheld because the route only holds a
    SESSION on the host it last reached, and the edge is not one that session
    grants (``_edge_continues_session``).

    The session-scope rule, applied at every non-owning arrival on any host
    (Tier 0 or not). Where ``_host_control_withheld_after_access`` withholds the
    host's control / escalation / membership edges, this also withholds its
    ACCESS edges: ``user -CanRDP-> WS01 -AdminTo-> SRV02`` would treat WS01's
    machine-account admin right as the RDP user's. It needs the edge's geometry
    (a self-loop is an in-session follow-up), so it runs where the engines see
    the edge (``admit_frontier_edge``) and in the closure replay
    (``_closure_respects_arrival_ownership``), never on relation names alone.

    Only an ownership transition (the host's DumpLSA self-loop, or an
    in-session follow-up that reached SYSTEM) gives the route the host's own
    edges: ``user -AdminTo-> DC01 -DumpLSA-> DC01 -MemberOf-> ...``, never
    ``user -AdminTo-> DC01 -MemberOf-> ...`` (``_route_access_arrival``).
    """
    owns, lane = _route_access_arrival(path_relations)
    if owns:
        return False
    return not _edge_continues_session(
        candidate_relation, is_self_loop=is_self_loop, notes=notes, arrival_lane=lane
    )


# Session-become follow-ups: the two techniques that turn a ``HasSession``
# ARRIVAL on the session user into OWNERSHIP of that user (run code / dump creds
# as them). They are the ONLY edges admissible directly off a ``HasSession`` edge;
# every other outbound edge of the session user is withheld until one has run.
# Kept distinct from ``PRINCIPAL_COMPROMISE_FOLLOWUP_RELATIONS`` (which also lists
# ``DumpLSA``, the MACHINE become-step for a Computer arrival) — a machine
# self-credential dump does NOT "become" the session user.
_SESSION_BECOME_RELATION_KEYS: frozenset[str] = frozenset(
    {"dumplsass", "scheduledtask"}
)

def is_implicit_followup_self_loop(from_id: str, to_id: str, relation: str) -> bool:
    """True when the edge is an engine-manufactured follow-up self-loop.

    Such a step acts ON the node it starts from: it is how the path takes
    control of that node (runs as the session user, reads the host's own
    secrets, escalates the SQL session to SYSTEM), so it never extends reach past
    a principal the path already owns. The relation set is the follow-up SSOT
    (``access_followups.ENGINE_MANUFACTURED_FOLLOWUP_RELATIONS``).
    """
    from adscan_internal.services.post_exploitation.access_followups import (  # noqa: PLC0415
        ENGINE_MANUFACTURED_FOLLOWUP_RELATIONS,
    )

    src = str(from_id or "").strip()
    return bool(src) and src == str(to_id or "").strip() and (
        str(relation or "").strip().lower() in ENGINE_MANUFACTURED_FOLLOWUP_RELATIONS
    )


# ── Engine follow-ups persisted in the stored graph ─────────────────────────
#
# The follow-up self-loops the engine adds after an access (DumpLSA after a
# local-admin arrival on a host, ScheduledTask / DumpLSASS after a HasSession on
# a user, XpCmdshell after a sysadmin arrival on a SQL host) are written into
# ``attack_graph.json`` as ordinary edges by the one graph writer
# (``save_attack_graph`` -> :func:`materialize_engine_followup_edges`), so a
# status, a note or a reason recorded for one always has its edge, and every
# reader (the engine, the report, the web ingestion and edge detail) sees one
# representation. Each carries ``notes.origin = engine_followup`` and the
# ``parent_edge`` it was derived from, so it is never read as collected
# directory data.
#
# Path set: the DFS still derives these steps from their parent through the
# overlay (that is what decides WHERE they may be traversed, and the overlay is
# built on the in-memory graph the DFS runs on, merged and enriched). A
# persisted copy is folded INTO its overlay twin by key (status and notes carried
# over) and never enters the adjacency itself, so a follow-up is traversed once,
# in the same slot as before. A persisted follow-up the overlay does not
# regenerate is traversable only when it records an outcome, exactly like the
# runtime edges the status writer created before this change.

#: ``edge_type`` of an engine follow-up the writer materialized.
ENGINE_FOLLOWUP_EDGE_TYPE = "engine_followup"

#: Synthetic follow-up provenances the writer does NOT persist (derived from the
#: SSOT ``access_followups.ENGINE_MANUFACTURED_FOLLOWUP_PROVENANCES``):
#:
#: * the ``Computer -> DCSync -> Domain`` bridge (``implicit_dc_dcsync_bridge``):
#:   an unexecuted copy would read as a replication right to every consumer that
#:   inventories DCSync holders (findings, compliance, exposure), and its outcome
#:   already lands when it runs (both endpoints are collected nodes and a Domain
#:   target is exempt from the Tier-0-source filter);
#: * the MSSQL SYSTEM escalations (``implicit_mssql_system_escalation_bridge``):
#:   they parent on another overlay (the XpCmdshell channel), and an unexecuted
#:   copy would read to every edge consumer as a capability the host holds.
#:
#: Persisted or not is a separate question from synthetic or not: every overlay
#: in the SSOT carries the engine follow-up mark when it is built
#: (:func:`engine_followup_overlay_notes`).
_UNPERSISTED_FOLLOWUP_PROVENANCES: frozenset[str] = frozenset(
    {
        "implicit_dc_dcsync_bridge",
        "implicit_mssql_system_escalation_bridge",
    }
)

#: Overlay provenances the writer persists eagerly: the SSOT minus the above.
_PERSISTED_FOLLOWUP_PROVENANCES: frozenset[str] = (
    ENGINE_MANUFACTURED_FOLLOWUP_PROVENANCES - _UNPERSISTED_FOLLOWUP_PROVENANCES
)


def engine_followup_overlay_notes(
    provenance: str, parent_edge: Mapping[str, Any], **extra: Any
) -> dict[str, Any]:
    """Notes of an overlay edge a follow-up builder synthesizes, mark included.

    Every follow-up overlay is built through here, so it carries the same mark a
    persisted follow-up does (``origin = engine_followup``) from the moment it
    exists. ``virtual`` says it is the in-memory copy, which is what keeps it out
    of :func:`is_unrecorded_engine_followup` (a STORED follow-up no run touched).
    """
    if provenance not in ENGINE_MANUFACTURED_FOLLOWUP_PROVENANCES:
        raise ValueError(f"not an engine follow-up provenance: {provenance}")
    return {
        "virtual": True,
        "theoretical": True,
        "synthesized_from": provenance,
        "parent_edge": edge_ref(parent_edge),
        ENGINE_FOLLOWUP_ORIGIN_KEY: ENGINE_FOLLOWUP_ORIGIN,
        **extra,
    }


#: Statuses that mean no outcome has been recorded on a follow-up yet.
_UNRECORDED_FOLLOWUP_STATUSES: frozenset[str] = frozenset({"", "discovered"})


def edge_ref(edge: Mapping[str, Any]) -> str:
    """Stable reference to a graph edge: its ``id``, else ``from|relation|to``."""
    edge_id = str(edge.get("id") or "").strip()
    if edge_id:
        return edge_id
    return "|".join(
        str(edge.get(key) or "").strip() for key in ("from", "relation", "to")
    )


def _followup_key(edge: Mapping[str, Any]) -> tuple[str, str, str]:
    return (
        str(edge.get("from") or "").strip(),
        str(edge.get("relation") or "").strip().lower(),
        str(edge.get("to") or "").strip(),
    )


def edge_is_engine_followup(edge: Mapping[str, Any] | None) -> bool:
    """True when ``edge`` is a follow-up the engine added (provenance marker)."""
    if not isinstance(edge, Mapping):
        return False
    return notes_are_engine_followup(edge.get("notes"))


def step_is_engine_followup(
    from_id: str, to_id: str, notes: Mapping[str, Any] | None
) -> bool:
    """True when a route step is an engine follow-up: free in the depth budget.

    Read from ONE mark, never from a relation name: ``notes.origin =
    engine_followup`` (:func:`notes_are_engine_followup`), which every follow-up
    overlay carries from the moment it is built (:func:`engine_followup_overlay_notes`)
    and every persisted follow-up keeps. Only a self-loop qualifies: the
    once-per-node guard (``_self_loop_relation_already_used``) is what bounds free
    steps, so a marked step that moves to another node (the DCSync bridge, the
    SYSTEM escalation on a DC that lands on its Administrators group) still counts.
    """
    if str(from_id) != str(to_id):
        return False
    return notes_are_engine_followup(notes)


def engine_followup_outcome_recorded(edge: Mapping[str, Any]) -> bool:
    """True when a run recorded something on the step: a status or a not-run reason."""
    status = str(edge.get("status") or "").strip().lower()
    if status not in _UNRECORDED_FOLLOWUP_STATUSES:
        return True
    notes = edge.get("notes")
    return isinstance(notes, Mapping) and bool(notes.get("not_executed_reason"))


def is_unrecorded_engine_followup(edge: Mapping[str, Any] | None) -> bool:
    """An engine follow-up no run has touched: derived data, not an observation.

    Raw-edge consumers (traversal adjacency, reachability floods, the finding
    derivation) skip it, because before the writer persisted it no such edge
    existed for them; the DFS reaches it through its overlay twin.
    """
    if not edge_is_engine_followup(edge):
        return False
    notes = edge.get("notes")  # type: ignore[union-attr]
    if isinstance(notes, Mapping) and notes.get("virtual"):
        # The in-memory overlay copy, not a stored edge: it is what the DFS walks.
        return False
    return not engine_followup_outcome_recorded(edge)  # type: ignore[arg-type]


def _graph_without_unrecorded_followups(graph: dict[str, Any]) -> dict[str, Any]:
    """Shallow view of ``graph`` whose edges exclude unrecorded engine follow-ups.

    The overlay builders read their PARENT edges from this view, so a persisted
    follow-up never parents another derivation it did not parent before.
    """
    edges = graph.get("edges")
    if not isinstance(edges, list) or not any(
        is_unrecorded_engine_followup(edge) for edge in edges if isinstance(edge, dict)
    ):
        return graph
    view = dict(graph)
    view["edges"] = [
        edge
        for edge in edges
        if not (isinstance(edge, dict) and is_unrecorded_engine_followup(edge))
    ]
    return view


def materialize_engine_followup_edges(graph: dict[str, Any]) -> tuple[int, int]:
    """Write the engine's self-loop follow-ups into ``graph`` as ordinary edges.

    Idempotent, keyed by ``(from, relation, to)`` with the engine origin:
    re-running adds nothing. Reconciles three cases against the follow-ups the
    overlay derives from the CURRENT graph:

    * derived and absent -> appended, ``status = discovered``, with the overlay's
      notes (minus ``virtual``), ``origin = engine_followup`` and ``parent_edge``;
    * derived and present -> provenance (re)stamped, status and notes kept. A
      runtime edge the status writer created for the same step before this
      existed is adopted the same way; a collected edge is never touched;
    * persisted but no longer derived (its parent left the graph) -> removed
      when no run recorded anything on it, kept as history when one did.

    Returns:
        ``(added, removed)``.
    """
    edges = graph.get("edges")
    if not isinstance(edges, list):
        return 0, 0
    view = _graph_without_unrecorded_followups(graph)
    derived: dict[tuple[str, str, str], dict[str, Any]] = {}
    # Deliberately NOT the staged build ``_build_implicit_path_overlays`` runs:
    # only the provenances in ``_PERSISTED_FOLLOWUP_PROVENANCES`` are written to
    # disk, so an overlay that parents on another overlay (the MSSQL SYSTEM
    # escalations, and a DumpLSA derived off one) has nothing to materialize and
    # must not pull a speculative chain into the stored graph. An executed
    # escalation still reaches the graph as the runtime edge the execution layer
    # records, which the ``is_runtime_record`` branch below adopts.
    for builder in (
        _build_implicit_dumplsa_overlay,
        _build_implicit_session_followup_overlay,
        _build_implicit_xpcmdshell_overlay,
    ):
        for overlay_edges in builder(view).values():
            for overlay_edge in overlay_edges:
                notes = overlay_edge.get("notes") or {}
                if notes.get("synthesized_from") not in _PERSISTED_FOLLOWUP_PROVENANCES:
                    continue
                derived.setdefault(_followup_key(overlay_edge), overlay_edge)

    kept: list[Any] = []
    present: set[tuple[str, str, str]] = set()
    removed = 0
    for edge in edges:
        if not isinstance(edge, dict):
            kept.append(edge)
            continue
        key = _followup_key(edge)
        twin = derived.get(key)
        if twin is not None:
            is_runtime_record = str(edge.get("edge_type") or "") == "runtime"
            if edge_is_engine_followup(edge) or is_runtime_record:
                notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
                twin_notes = twin.get("notes") or {}
                notes = dict(notes)
                notes[ENGINE_FOLLOWUP_ORIGIN_KEY] = ENGINE_FOLLOWUP_ORIGIN
                notes[ENGINE_FOLLOWUP_PARENT_KEY] = twin_notes.get(
                    ENGINE_FOLLOWUP_PARENT_KEY
                )
                notes.setdefault("synthesized_from", twin_notes.get("synthesized_from"))
                edge["notes"] = notes
            present.add(key)
            kept.append(edge)
            continue
        if edge_is_engine_followup(edge) and not engine_followup_outcome_recorded(edge):
            removed += 1
            continue
        kept.append(edge)

    # Suppression seam (spec § 5.2 item 5): this post-overlay materialiser appends
    # engine follow-up edges (DumpLSA/DumpLSASS/ScheduledTask/xp_cmdshell self-loops)
    # DIRECTLY, not through ``upsert_edge``, so the active EdgeSelectors are applied
    # here too — otherwise a suppressed follow-up relation would be resurrected into
    # the built graph. No-op outside a simulation.
    followup_suppressions = active_edge_suppressions()
    followup_nodes = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    added = 0
    for key, twin in derived.items():
        if key in present:
            continue
        twin_notes = {
            k: v for k, v in (twin.get("notes") or {}).items() if k != "virtual"
        }
        twin_notes[ENGINE_FOLLOWUP_ORIGIN_KEY] = ENGINE_FOLLOWUP_ORIGIN
        relation = str(twin.get("relation") or "")
        if followup_suppressions is not None and _suppressed_view_edge(
            followup_suppressions, followup_nodes, key[0], key[2], relation, twin_notes
        ):
            continue
        kept.append(
            {
                "id": hashlib.md5(  # noqa: S324 - an identity, not a security hash
                    f"{key[0]}|{relation}|{key[2]}|{ENGINE_FOLLOWUP_EDGE_TYPE}".encode()
                ).hexdigest(),
                "from": key[0],
                "to": key[2],
                "relation": relation,
                "kind": str(twin.get("kind") or "derived"),
                "edge_type": ENGINE_FOLLOWUP_EDGE_TYPE,
                "status": "discovered",
                "notes": twin_notes,
            }
        )
        added += 1

    if added or removed:
        graph["edges"] = kept
    return added, removed


def _session_user_edge_withheld_before_become(
    path_relations: list[str],
    candidate_relation: str,
) -> bool:
    """Return True when a session-user edge is reached before the become-step.

    ``HasSession`` (``Computer -> HasSession -> User``) is an ACCESS edge: it means
    a logon session of the user exists on the host, NOT that the path owns the
    user. To traverse the session user's OWN outbound edges the path must first
    "become" them with a principal-compromise follow-up — ``DumpLSASS`` (dump their
    credentials from the host LSASS) or ``ScheduledTask`` (run code under their
    interactive token) — both of which need LOCAL ADMIN on the host the session
    lives on. :func:`_build_implicit_session_followup_overlay` injects those two
    as self-loops on the session-user node so the DFS can traverse them.

    Without this gate the become-step was OPTIONAL: ``HasSession`` carries the
    coarse ``access_capability_only`` semantics → provides ``local_admin_session``,
    which satisfied Gate 2 for the session user's transparent outbound pivots
    (``CanRDP`` / ``MemberOf``), so the path chained the session user's own edges
    DIRECTLY off ``HasSession`` (``AdminTo → HasSession → CanRDP …``,
    ``… → HasSession → MemberOf → …``) without ever proving the become. That both
    skips a real prerequisite AND leaks the host-specific ``local_admin_session``
    across the pivot onto a NEW host (the downstream false ``CanRDP → DumpLSA``
    machine-account bridge, which Gate 2 then blocks once the become-step replaces
    the context with ``credential_recovered``).

    Walk back from the candidate: a become-step already run since the session →
    allowed (the path owns the user); the most recent ``HasSession`` with no
    intervening become-step → withheld. The become-steps themselves are always
    admissible (they ARE the unlock).
    """
    cand = str(candidate_relation or "").strip().lower()
    if cand in _SESSION_BECOME_RELATION_KEYS:
        return False
    for rel in reversed(path_relations):
        if rel in _SESSION_BECOME_RELATION_KEYS:
            return False
        if rel == "hassession":
            return True
    return False


def _candidate_is_dc_dcsync_bridge(candidate_edge: dict[str, Any] | None) -> bool:
    """Return True for the synthetic direct-DCSync overlay edge (F6).

    Identifies the ``Computer -> DCSync -> Domain`` edge minted by
    :func:`_build_implicit_dc_dcsync_overlay`.  This edge models the DIRECT
    replication capability an admin/SYSTEM context already has on a writable DC,
    so it must bypass the arrival-!=-ownership gates that (correctly) withhold a
    REAL DCSync edge until the DumpLSA self-loop has "become" the machine
    account.  Only the synthetic edge — recognised by its ``synthesized_from``
    marker — is exempted; real DCSync edges remain fully gated.
    """
    if not isinstance(candidate_edge, dict):
        return False
    notes = candidate_edge.get("notes")
    return (
        isinstance(notes, dict)
        and notes.get("synthesized_from") == "implicit_dc_dcsync_bridge"
    )


def _edges_chain_ok(
    path_relations: list[str],
    candidate_relation: str,
    *,
    candidate_edge: dict[str, Any] | None = None,
) -> bool:
    """Return True when ``candidate_relation`` may extend the current path.

    Two independent gates:

    1. **Access-edge host-control gate** (arrival != ownership) — a host-control
       edge (control / escalation / membership EdgeKind) traversed off a host
       reached via a user-level access edge is withheld unless a self-credential
       DumpLSA follow-up has "become" the host.  Evaluated FIRST and for ALL
       candidate kinds, including the otherwise context-transparent ``MemberOf``.

    2. **Credential-context gate** — walks back through ``path_relations``
       skipping transparent-context edges (MemberOf, LocalAdminPassReuse,
       CanPSRemote, CanRDP, SQLAdmin, SQLAccess) which change principal identity
       (or lateral-pivot the host) but not what credentials the attacker holds.
       Returns True for an empty path (start of traversal) because the initial
       principal always has their own ``user_credentials``.

    The synthetic direct-DCSync overlay edge (F6, see
    :func:`_candidate_is_dc_dcsync_bridge`) bypasses Gate 2 (credential-context)
    only; Gate 1 (host-control withholding) stays active — so the synthetic edge
    is reachable only off a LOCAL-ADMIN arrival on the DC and is withheld after a
    user-level session.  It models the direct replication capability an admin
    session already holds on a writable DC.  Real DCSync edges
    (``candidate_edge=None`` or no synthesized marker) stay fully gated.
    """
    cand_rel = str(candidate_relation or "").strip().lower()

    # Gate 1 — access-edge host-control withholding (runs before the transparent
    # early-return so a host's own MemberOf is also gated after an access
    # arrival, local-admin included, until the host's DumpLSA self-loop).
    # The synthetic DCSync bridge is the ADMIN SESSION's replication capability
    # on a writable DC, not the machine account's: it is admitted after a
    # LOCAL-ADMIN arrival on the DC (AdminTo / NTLMv1RelayRBCD, and the
    # non-lane AllowedToDelegate+T2A4D / SPNJack arrivals) or once the route
    # owns the host, and withheld after a user-level CanRDP / CanPSRemote
    # session, which has no replication capability.
    if _candidate_is_dc_dcsync_bridge(candidate_edge):
        owns, lane = _route_access_arrival(path_relations)
        if not owns and not (lane is not None and lane.unlocks_self_credential):
            return False
    elif _host_control_withheld_after_access(path_relations, cand_rel):
        return False

    # Gate 1.5 — MSSQL-session edges (linked-server lateral) chain ONLY off an
    # MSSQL access arrival, never off an OS access edge (AdminTo/CanRDP/…) nor
    # sourced with no SQL foothold in the path.  The linked-server login mapping
    # is a property of the SQL session, so the lateral hop belongs to the MSSQL
    # lane, not the OS lane.
    if _mssql_session_edge_withheld_off_non_mssql_arrival(path_relations, cand_rel):
        return False

    # Gate 1.6 — session-user edges are withheld until the become-step runs.
    # A HasSession arrival lands ON the session user but does NOT own it: to
    # traverse the session user's OWN outbound edges the path must first "become"
    # them via a principal-compromise follow-up (DumpLSASS / ScheduledTask), which
    # needs local admin on the host the session lives on. Without this gate, the
    # session user's own CanRDP / MemberOf chained DIRECTLY off HasSession (its
    # coarse access_capability_only → local_admin_session provision satisfied the
    # transparent pivots in Gate 2), making the become-step OPTIONAL where the
    # model requires it MANDATORY — the false `AdminTo → HasSession → CanRDP …`
    # and `… HasSession → MemberOf → …` chains.
    if _session_user_edge_withheld_before_become(path_relations, cand_rel):
        return False

    # F6 — the synthetic direct-DCSync bridge IS the modeled direct replication
    # capability an admin session already holds on a writable DC.  It passes Gate
    # 1 above (so it is reachable only off a local-admin arrival), but Gate 2
    # below would block it because a bare local_admin_session does not satisfy
    # DCSync's user_credentials requirement.  The whole point of this edge is
    # that on a DC you DO NOT need to first dump the machine credential — running
    # as SYSTEM / impersonating a DA replicates immediately — so bypass Gate 2
    # for this synthetic edge ONLY.  Real DCSync edges remain fully gated.
    #
    # But ONLY take the shortcut when no DumpLSA self-credential follow-up has
    # already run on this path: the direct edge models the "skip DumpLSA" route.
    # Once DumpLSA has "become" the machine account, the canonical continuation
    # is the host's own MemberOf -> Domain Controllers -> DCSync (the existing
    # DumpLSA path).  Suppressing the synthetic edge in that case avoids a
    # redundant ``...,DumpLSA,DCSync`` variant alongside the real DumpLSA path.
    if _candidate_is_dc_dcsync_bridge(candidate_edge):
        from adscan_internal.services.post_exploitation.access_followups import (  # noqa: PLC0415
            is_self_credential_followup,
        )

        if any(is_self_credential_followup(rel) for rel in path_relations):
            return False
        return True

    if cand_rel in _CONTEXT_TRANSPARENT_KEYS:
        return True  # transparent edges are never blocked

    requires = required_context_for_relation(cand_rel)

    # Find most recent non-transparent edge in path and read the context it
    # PRODUCES (override-aware — so XpCmdshell contributes mssql_rce_session, which
    # gates the MSSQL SYSTEM-escalation follow-ups behind it). An unknown relation
    # defaults to "none" (matching the old "other" semantics → provides "none").
    prev_provides: str | None = None
    for rel in reversed(path_relations):
        if rel not in _CONTEXT_TRANSPARENT_KEYS:
            # A target-dependent step whose key reaches here un-aliased arrived
            # as a COMPROMISE (an access arrival reads as the AdminTo lane): the
            # route holds the target principal itself (the DC's machine account
            # through its own ticket, the account placed in Administrators), so
            # what it provides is a credential, not a session on a host.
            if rel in ARRIVAL_CLASS_RELATIONS:
                prev_provides = "credential_recovered"
            else:
                prev_provides = provides_context_for_relation(rel) or "none"
            break
    # prev_provides=None means empty path → implicit user_credentials at start.

    return context_requirement_satisfied(prev_provides, requires)


@dataclass(frozen=True)
class AttackPathStep:
    from_id: str
    relation: str
    to_id: str
    status: str
    notes: dict[str, Any]


def _self_loop_relation_already_used(
    acc_steps: list[AttackPathStep],
    current: str,
    candidate_relation: str,
) -> bool:
    """Return True when this self-loop technique already ran on ``current``.

    Self-loop derived edges (XpCmdshell, DumpLSA, the MSSQL SYSTEM-escalations …)
    do not advance the DFS to a new node, so the node-visited guard cannot stop a
    same-node cycle.  Two self-loops that chain into each other and back — e.g.
    ``XpCmdshell → MssqlTokenTheftEscalation → XpCmdshell → …`` on one SQL host —
    otherwise oscillate until the depth cap, emitting a path with a doubled tail.
    A self-loop technique is a one-time capability gain on that host; repeating the
    SAME relation on the SAME node adds nothing, so it is pruned here.
    """
    for step in acc_steps:
        if (
            step.from_id == current
            and step.to_id == current
            and str(step.relation or "").strip().lower() == candidate_relation
        ):
            return True
    return False


def _closure_respects_arrival_ownership(
    prefix_steps: list[AttackPathStep],
    closure_steps: list[AttackPathStep],
) -> bool:
    """Return True when a precomputed closure may be appended after ``prefix_steps``.

    A Tier-0 frontier stop appends the node's shortest closure to a Domain object
    (``_frontier_closure_branches``). That closure is built ONCE per node by a
    reverse BFS with no prefix, so the per-frontier admission gates the DFS runs
    (``admit_frontier_edge`` -> ``_edges_chain_ok``) never saw it. Every engine
    then emitted, for a Tier-0 host reached by a user-level session, the host's
    OWN edges as if the actor had become the machine account::

        user -CanRDP-> DC01$ -MemberOf-> Domain Controllers -DCSync-> domain

    This replays, step by step over ``prefix + closure``, the gates that
    encode arrival != ownership as LANE facts:

    * Gate 1, ``_host_control_withheld_after_access``: a host's own control /
      escalation / membership edge after a user-level access arrival.
    * Gate 1.5, ``_mssql_session_edge_withheld_off_non_mssql_arrival``: a SQL
      linked-server hop off a non-SQL arrival.
    * The session-scope rule, ``_session_edge_withheld_after_access``: any edge
      of the host the session does not grant (its machine account's access
      edges included), the same check ``admit_frontier_edge`` runs per edge.
    * Gate 1.6, ``_session_user_edge_withheld_before_become``: the session
      USER's own edges before the become-step. The session-scope rule above
      cannot cover this one, because it asks whether the route owns the HOST and
      a ``HasSession`` arrival lands on a DIFFERENT principal — so once any
      ownership transition precedes the ``HasSession`` (the host's DumpLSA, or
      an MSSQL SYSTEM escalation) it returns "owns" and admits the session
      user's ``MemberOf`` with no become-step, the exact
      ``… -HasSession-> USER -MemberOf-> Domain Admins -DCSync-> domain`` claim
      that asserts control of a user the route never proved. Replaying it here
      rejects nothing a closure legitimately carries: it withholds only an edge
      whose nearest preceding relation is a ``HasSession`` with no intervening
      ``DumpLSASS`` / ``ScheduledTask``, and the DFS still emits those two
      variants from the session-follow-up overlay.

    It deliberately does NOT replay the credential-context gate (Gate 2). A
    closure elides the implicit become self-loops by construction (the DumpLSA a
    LOCAL-ADMIN arrival unlocks, the synthetic direct-DCSync bridge), so that
    gate would reject legitimate local-admin routes the frontier stop has always
    closed. Gate 1 already lets a local-admin lane through for that same reason.

    Relations are compared lower-cased, matching the DFS's ``path_rels``.
    """
    path_rels = [_gate_key(s) for s in prefix_steps]
    for step in closure_steps:
        cand_rel = str(step.relation or "").strip().lower()
        if _host_control_withheld_after_access(path_rels, cand_rel):
            return False
        if _mssql_session_edge_withheld_off_non_mssql_arrival(path_rels, cand_rel):
            return False
        if _session_user_edge_withheld_before_become(path_rels, cand_rel):
            return False
        if _session_edge_withheld_after_access(
            path_rels,
            cand_rel,
            is_self_loop=step.from_id == step.to_id,
            notes=step.notes,
        ):
            return False
        path_rels.append(_gate_key(step))
    return True


@dataclass(frozen=True)
class AttackPath:
    steps: list[AttackPathStep]
    source_id: str
    target_id: str
    #: ``(domain_node_id, closure_length)`` for every OTHER Domain object the
    #: route's Tier-0 frontier node also reaches (``annotate_also_reaches_domains``).
    #: Empty for a route with no frontier, or whose frontier reaches one domain.
    also_reaches_domains: tuple[tuple[str, int], ...] = ()

    @property
    def length(self) -> int:
        return len(self.steps)


#: The ``notes["coverage"]`` value stamped on the synthetic single-step record the
#: bounded fallback engine emits to DECLARE a reachable high-value terminal whose
#: individual route it could not materialise within the sample cap (see
#: :func:`compute_perterminal_attack_paths`'s coverage floor). A record carrying it
#: is a pure COVERAGE DECLARATION, never a real attack step.
COVERAGE_MARKER_NOTE = "reached_not_materialized"


def is_coverage_marker_step(step: Any) -> bool:
    """Return True when a STEP is a fallback coverage-declaration marker.

    The coverage floor emits a synthetic single-step record stamped
    ``notes={"coverage": "reached_not_materialized"}`` for a reachable high-value
    terminal it could not materialise a route to in the capped sample. Every
    counter / renderer that buckets steps or paths by status MUST branch on this
    FIRST and treat the record as a coverage declaration (rolled into the
    sampled-coverage block), NOT as an ``attempted`` step — else it inflates the
    attempted totals in the report, the web CTEM, and the KPIs.

    Accepts either an :class:`AttackPathStep` (``.notes``) or a display-step dict
    (``notes`` / ``details``), since the marker's ``notes`` are folded into the
    display step's ``details`` by ``path_to_display_record``.
    """
    if step is None:
        return False
    containers: list[Any] = []
    notes_attr = getattr(step, "notes", None)
    if isinstance(notes_attr, dict):
        containers.append(notes_attr)
    if isinstance(step, dict):
        for key in ("notes", "details"):
            container = step.get(key)
            if isinstance(container, dict):
                containers.append(container)
    for container in containers:
        if str(container.get("coverage") or "").strip() == COVERAGE_MARKER_NOTE:
            return True
    return False


def is_coverage_marker_path(steps: Any) -> bool:
    """Return True when a PATH is a pure fallback coverage-declaration record.

    A coverage-declaration path is the synthetic single-step record the fallback
    floor emits (see :func:`is_coverage_marker_step`). Any renderer/counter that
    buckets paths by status must exclude these from the real status buckets — they
    are declared through the sampled-coverage block, never counted as
    ``attempted``/``theoretical`` paths.

    ``steps`` is the path's step list (dicts or :class:`AttackPathStep`).
    """
    if not isinstance(steps, (list, tuple)) or not steps:
        return False
    return any(is_coverage_marker_step(step) for step in steps)


def display_record_signature(
    record: dict[str, Any],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return a case-insensitive deduplication signature for one display record.

    Attack-path records can occasionally differ only by label casing when
    multiple data sources persist semantically identical nodes (for example a
    BloodHound-backed `ESSOS.LOCAL` domain node and a synthetic `essos.local`
    node). The UI should treat those paths as the same path.

    Args:
        record: Display record produced by ``path_to_display_record``.

    Returns:
        Tuple ``(nodes, relations)`` normalized for case-insensitive matching.
    """
    nodes = tuple(
        str(node or "").strip().lower() for node in (record.get("nodes") or [])
    )
    relations = tuple(_display_relation_identity_values(record, normalize=True))
    return nodes, relations


def _extract_share_access_name_from_notes(notes: dict[str, Any] | None) -> str:
    """Return the SMB share name persisted on a share-access edge."""
    return share_access_name_from_notes(notes)


def share_access_step_signature_component(
    relation: str,
    notes: dict[str, Any] | None,
) -> str:
    """Return the share-specific identity component for path deduplication."""
    relation_key = str(relation or "").strip().lower()
    if relation_key not in _SHARE_ACCESS_RELATION_KEYS:
        return ""
    return _extract_share_access_name_from_notes(notes).casefold()


def attack_path_step_signature(step: AttackPathStep) -> tuple[str, str, str, str]:
    """Return a path-step identity that keeps distinct SMB shares separate."""
    return (
        step.from_id,
        step.relation,
        step.to_id,
        share_access_step_signature_component(step.relation, step.notes),
    )


def _display_relation_identity_values(
    record: dict[str, Any],
    *,
    normalize: bool,
) -> tuple[str, ...]:
    relations = record.get("relations") or []
    details = record.get("steps") or []
    values: list[str] = []
    for index, relation in enumerate(relations):
        rel_text = str(relation or "").strip()
        rel_key = rel_text.lower()
        identity = rel_key if normalize else rel_text
        if rel_key in _SHARE_ACCESS_RELATION_KEYS:
            step_details = details[index] if index < len(details) else {}
            step_notes = (
                step_details.get("details")
                if isinstance(step_details, dict)
                and isinstance(step_details.get("details"), dict)
                else {}
            )
            share_name = _extract_share_access_name_from_notes(step_notes)
            if share_name:
                share_identity = share_name.casefold() if normalize else share_name
                identity = f"{identity}:{share_identity}"
        values.append(identity)
    return tuple(values)


def _is_excluded_share_access_edge(edge: dict[str, Any]) -> bool:
    """Return True for share-access edges that should not enter the DFS adjacency.

    All ReadShare / WriteShare / FullControlShare edges are excluded from
    attack-path computation. Share access is an exposure finding (resource
    inventory) — not a host-compromise edge — and is enumerated separately
    via :func:`collect_share_exposures_from_graph`.

    Excluding these edges at adjacency-building time avoids wasting DFS
    cycles on paths that would be filtered out at render time anyway, and
    keeps the attack-paths cost bounded by the count of true compromise
    edges (control / auth / derived / escalation) rather than by the
    cardinality of share principals × shares.
    """
    relation_key = str(edge.get("relation") or "").strip().lower()
    return relation_key in _SHARE_ACCESS_RELATION_KEYS


def _is_nontraversable_attack_edge(
    edge: dict[str, Any],
    nodes_map: dict[str, Any] | None,
) -> bool:
    """Return True for edges that exist in the graph but must not enter DFS adjacency.

    Single source of truth for "edge is persisted in ``attack_graph.json`` but is
    not a traversable compromise transition". Two classes:

    * **Share-access edges** (ReadShare / WriteShare / FullControlShare) — see
      :func:`_is_excluded_share_access_edge`; an exposure finding, not a
      host-compromise edge.
    * **``WriteSPN`` on a Computer target** — write access to a machine account's
      ``servicePrincipalName`` grants only a kerberoastable ticket, and a machine
      account password (120 random bytes) is uncrackable, so the kerberoast has no
      compromise value. The *real* escalation a computer-targeted SPN write enables
      is SPN-jacking + KCD, modelled as the derived ``SPNJack`` edge
      (:func:`adscan_internal.services.collector.persistence.derive_spnjack_edges`).
      The raw ``WriteSPN → Computer$`` edge is kept in the graph (reporting +
      SPNJack derivation read it) but is non-traversable here. ``WriteSPN → User``
      stays traversable as targeted Kerberoast; only the Computer class is gated.

    * **``HasShadowCredentials``** (an object that ALREADY carries an
      ``msDS-KeyCredentialLink`` entry, emitted as a self-loop) — a persistence
      INDICATOR, not a traversable compromise transition. Authenticating as the
      object through that credential requires the PRE-EXISTING private key, which
      the operator does not hold — whoever planted the key does (Windows Hello for
      Business, or an attacker who left a backdoor). So reaching the object does not
      let ADscan use the existing shadow credential, and modelling it as a
      ``direct_target_compromise`` self-loop was both an overclaim and the source of
      the redundant-MemberOf truncation bug. It is surfaced instead as the
      ``shadow_credentials_present`` finding (compliance-mapped across every
      framework), never walked. The distinct ``AddKeyCredentialLink`` control edge
      (write access → plant OUR OWN key → PKINIT) is a real attack and stays
      traversable.

    * **``MssqlOpenRowsetBulkRead``** (``OPENROWSET(BULK ...)`` arbitrary-file-read,
      previously emitted as a Computer self-loop) — a FILE READ as the SQL service
      account, NOT operating-system code execution or host takeover. Like an
      existing shadow credential it self-loops without advancing compromise, so it
      is not a traversable attack step. A non-sysadmin principal holding ADMINISTER
      BULK OPERATIONS / the ``bulkadmin`` role is surfaced instead as the
      ``mssql_bulk_operations_overprivilege`` VULNERABILITY finding (suppressed for
      sysadmin, where the capability is inherent to the role).

    Args:
        edge: One graph edge dict.
        nodes_map: The graph ``nodes`` dict (id → node). When ``None`` the
            class-aware ``WriteSPN`` check is skipped (share-access + shadow-creds
            still apply), so callers without node context degrade safely.
    """
    if _is_excluded_share_access_edge(edge):
        return True
    if is_unrecorded_engine_followup(edge):
        # A follow-up the graph writer persisted and no run has touched: the DFS
        # reaches it through its overlay twin, and no flood or count saw it
        # before it was persisted. See ``materialize_engine_followup_edges``.
        return True
    if str(edge.get("relation") or "").strip().lower() == "gplink":
        # A GPO's link to an OU/domain/site is context DATA for the report
        # ("linked at OU=X"), not a compromise transition. Reach from a writable
        # GPO is the derived ``GPOImmediateTask`` GPO->Computer edge; walking GPLink
        # to the domain object would overclaim (a domain-root link reaches the
        # DCs' computers, not the domain object directly) and duplicate the
        # GPOImmediateTask->DC->DCSync route. The edge stays in the graph for notes.
        return True
    if str(edge.get("relation") or "").strip().lower() == "hasshadowcredentials":
        # Existing shadow credential = persistence IoC finding, not an attack edge
        # (the operator lacks the pre-existing private key). See the class note above.
        return True
    if str(edge.get("relation") or "").strip().lower() == "mssqlopenrowsetbulkread":
        # OPENROWSET(BULK ...) arbitrary-file-read = a FILE READ as the SQL service
        # account, not code execution or host takeover, and it self-loops without
        # advancing compromise. A non-sysadmin principal holding ADMINISTER BULK
        # OPERATIONS is surfaced as the ``mssql_bulk_operations_overprivilege``
        # VULNERABILITY finding, never walked (same class as HasShadowCredentials).
        return True
    if isinstance(nodes_map, dict):
        # The synthetic "Collectable Computers" scope node collectors before
        # 15.1.1 wrote: a device of the graph, never a host. The build retires
        # it (``passes.builtin_remote_access``); an export written by an older
        # version may still carry it, and no route may end on it.
        if is_legacy_collectable_computers_scope_node(
            nodes_map.get(str(edge.get("to") or "").strip())
        ):
            return True
    if str(edge.get("relation") or "").strip().lower() == "writespn":
        if isinstance(nodes_map, dict):
            target_node = nodes_map.get(str(edge.get("to") or "").strip())
            if (
                isinstance(target_node, dict)
                and str(target_node.get("kind") or "").strip().lower() == "computer"
            ):
                return True
    # Machine / control-plane NT-AUTHORITY SOURCE (System / LocalService /
    # NetworkService) — not a compromisable attack source. Its ACE over an AD
    # object is a by-design grant, never an escalation a foothold can walk (you
    # cannot "become SYSTEM" as a reachable principal). The edge is KEPT in the
    # graph for ACL/inventory completeness (same class as WriteSPN / shadow-creds)
    # but is non-traversable, so DFS + reachability + choke-point all inherit it.
    if isinstance(nodes_map, dict):
        source_node = nodes_map.get(str(edge.get("from") or "").strip())
        if isinstance(source_node, dict) and is_non_compromisable_source(
            _node_object_sid(source_node)
        ):
            return True
    return False


def is_legacy_collectable_computers_scope_node(node: Any) -> bool:
    """The synthetic host-scope node collectors before 15.1.1 wrote.

    Collection used to compress "every computer" behind one synthetic Group node
    (``Collectable Computers@<DOMAIN>``) as the target of the access it inferred
    from the domain's CN=Builtin groups. That inference was wrong (those groups
    are the domain controllers' local groups, see
    ``graph_build.passes.builtin_remote_access``); the node survives only in
    stores and exports written by an older version.
    """
    if not isinstance(node, dict):
        return False
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    return (
        bool(props.get("synthetic"))
        and str(props.get("scope_kind") or "").strip().lower() == "collectable_computers"
        and str(props.get("target_selector") or "").strip().lower()
        == "all_collectable_computers"
    )


def _node_object_sid(node: dict[str, Any]) -> str:
    """Return a graph node's invariant SID, or an empty string.

    Reads every shape the SID is carried in across the graph: top-level
    ``objectId`` / ``objectid`` (native nodes), and ``properties.objectid`` /
    ``properties.objectsid`` (synthetic well-known nodes stamp it under
    ``properties``). Mirrors the resolution the findings gate uses so the
    traversal and finding surfaces read the same identifier.
    """
    if not isinstance(node, dict):
        return ""
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    return str(
        node.get("objectId")
        or node.get("objectid")
        or props.get("objectid")
        or props.get("objectsid")
        or ""
    ).strip()


def is_traversable_attack_edge(
    edge: dict[str, Any],
    nodes_map: dict[str, Any] | None,
) -> bool:
    """Return True when *edge* may enter ANY attack traversal or reachability flood.

    The ONE public edge-admission gate for every path/reachability computation in
    ADscan. It is the exact inverse of :func:`_is_nontraversable_attack_edge`, so
    the DFS (through :func:`build_expansion_view`) and the k-independent
    reachability / choke-point floods
    (:mod:`adscan_internal.services.attack_reachability`,
    :mod:`adscan_internal.services.chokepoint_cardinality`) all decide
    "is this edge traversable" through the SAME predicate — consistency BY
    CONSTRUCTION, not by duplicated per-consumer filters.

    This matters because a share-access edge (``ReadShare`` / ``WriteShare`` /
    ``FullControlShare``) is persisted in ``attack_graph.json`` as an EXPOSURE
    finding but is NOT a host-compromise transition. The DFS already excludes it;
    a reachability flood that walks the raw edge set instead would cross a
    ``Everyone --FullControlShare--> DC$`` edge and falsely report every standard
    user as reaching full domain compromise. Routing every flood through this gate
    is the fix for that class.

    Note the MemberOf-priority suppression (:func:`_build_priority_memberof_suppression`)
    is deliberately NOT part of this gate: it is a DFS-only path-collapse heuristic
    (keep one redundant ``MemberOf`` when a principal belongs to several
    direct-compromise groups), not a traversability decision. Applying it to a pure
    reachability flood would UNDERCOUNT distinct reachable terminals.
    :func:`build_expansion_view` layers it on top of this gate for the DFS only.

    Args:
        edge: One graph edge dict.
        nodes_map: The graph ``nodes`` dict (id -> node). When ``None`` the
            class-aware ``WriteSPN`` check is skipped (the relation-only exclusions
            — share-access / shadow-creds / bulk-read — still apply), so callers
            without node context degrade safely.

    Returns:
        ``True`` when the edge is a traversable compromise transition.
    """
    return not _is_nontraversable_attack_edge(edge, nodes_map)


def build_admissible_adjacency(
    nodes_map: dict[str, Any] | None,
    edges: list[dict[str, Any]],
    *,
    reverse: bool = False,
) -> dict[str, set[str]]:
    """Return the admissible reachability adjacency both flood directions share.

    Builds ``{from_id: {to_id, ...}}`` (or the transposed ``{to_id: {from_id,
    ...}}`` when ``reverse=True``) over ONLY the edges that pass the shared
    edge-admission gate :func:`is_traversable_attack_edge`. This is the SSOT the
    reachability / choke-point floods build their adjacency from, so they walk the
    SAME traversable edge set the DFS walks — never the raw edge set (which carries
    the non-compromise share-access edges that inflate exposure to a false 100%).

    It is the simple neighbour-set form the floods need (reachability is monotone,
    so a plain forward/reverse flood over this adjacency is correct); the DFS keeps
    its richer per-edge adjacency in :func:`build_expansion_view`, but both consume
    the one admission predicate.

    Args:
        nodes_map: The graph ``nodes`` dict (id -> node), for the class-aware
            ``WriteSPN`` exclusion. ``None`` degrades safely (relation-only
            exclusions still apply).
        edges: The graph ``edges`` list.
        reverse: When ``True`` build the reverse adjacency ``to -> {from}`` (for a
            backward flood from the value terminals). Default forward.

    Returns:
        A mapping from a node id to the set of admissible neighbour node ids.
    """
    adjacency: dict[str, set[str]] = {}
    if not isinstance(edges, list):
        return adjacency
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if not is_traversable_attack_edge(edge, nodes_map):
            continue
        from_id = str(edge.get("from") or "").strip()
        to_id = str(edge.get("to") or "").strip()
        if not from_id or not to_id:
            continue
        if reverse:
            adjacency.setdefault(to_id, set()).add(from_id)
        else:
            adjacency.setdefault(from_id, set()).add(to_id)
    return adjacency


# ── Well-known SIDs that expand to the low-priv authenticated population ─────

_WELL_KNOWN_LABELS: dict[str, str] = {
    "S-1-1-0": "Everyone",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-32-545": "Users",
    "S-1-5-32-544": "Administrators",
}
_SHARE_ACCESS_RANK: dict[str, int] = {
    "readshare": 1,
    "writeshare": 2,
    "fullcontrolshare": 3,
}
_SHARE_ACCESS_LABEL: dict[str, str] = {
    "readshare": "Read",
    "writeshare": "Write",
    "fullcontrolshare": "Full Control",
}
# Map the effective-mask relation kinds (from
# ``share_ntfs_verification.effective_mask_relations``) to the same access
# labels used above. Used to downgrade a raw share grant to the access the
# scanning identity *effectively* has when an NTFS/MxAc measurement exists.
_EFFECTIVE_RELATION_TO_LABEL: dict[str, str] = {
    "ReadShare": "Read",
    "WriteShare": "Write",
    "FullControlShare": "Full Control",
}


def _share_principal_is_tier0(node: dict[str, Any] | None) -> bool:
    """Whether a share PRINCIPAL is Tier 0, from the stamped privilege tier only."""
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        node_is_tier0_by_stamped_label,
    )

    return node_is_tier0_by_stamped_label(node)


def _share_node_is_tier0(node: dict[str, Any]) -> bool:
    """Lightweight Tier-0 check suitable for graph-level share enumeration."""
    # Tier-label SSOT: prefer the stamped, membership-aware label; the legacy
    # signals below remain the fallback for a node that carries no stamp (an older
    # graph). The stamped-label read is unconditional — validated in lab and made
    # permanent (the ADSCAN_TIER_LABEL_SSOT reader switch was removed 2026-09-09).
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        node_is_tier0_by_stamped_label,
    )

    if node_is_tier0_by_stamped_label(node):
        return True
    if bool(node.get("isTierZero")):
        return True
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    if bool(props.get("isTierZero")):
        return True
    tags = node.get("system_tags") or props.get("system_tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    return any(str(t).lower() == "admin_tier_0" for t in tags)


def collect_share_exposures_from_graph(
    graph: dict[str, Any],
    *,
    domain_sid: str | None = None,
    limit: int | None = 20,
) -> list[dict[str, Any]]:
    """Build a share exposure inventory directly from the attack graph.

    Unlike ``_collect_share_exposure_rows`` (which derives data from path search
    results and inherits attack-path DFS rules like max_depth, target_mode, and
    max_paths cap), this function reads share-access edges directly from the raw
    graph. It applies no depth limit, no target filter, and no path cap — the
    result is an exhaustive inventory of every ReadShare / WriteShare /
    FullControlShare edge that exists in the graph at the time of the call.

    Args:
        graph: Raw attack graph dict (``nodes`` + ``edges``).
        domain_sid: Optional domain SID (``S-1-5-21-...``). When supplied,
            ``<domain_sid>-513`` is recognised as ``Domain Users``.
        limit: Maximum number of rows to return (ranked by risk). ``None`` means unbounded (return every share-access row).

    Returns:
        List of share exposure dicts compatible with
        ``_render_share_resources_panel``.  Each dict contains: ``host``,
        ``share``, ``access`` (set), ``principals`` (set), ``share_access``
        (dict), ``choke`` (bool), ``impact_rank`` (int 0-3),
        ``admin_share`` (bool).

        ``share_access`` is the per-principal read/write map (source A —
        DACL-derived, no new network I/O). It is keyed by ACE-holder principal
        node id (the SID for native-collector nodes) and each value is a plain
        dict of JSON-serialisable primitives::

            {"<PRINCIPAL_SID>": {
                "read": bool, "write": bool,
                "source": "acl" | "mxac",   # how the verdict was confirmed
                "ntfs_verified": bool,       # share ∩ NTFS both present
                "via_group_sid": str | None, # None for source A (direct ACE)
                "principal_label": str,
            }}

        The row-level ``access``/``principals`` collapse stays for backward
        compatibility (it is scanning-identity-centric); ``share_access`` keeps
        the split the collapse discards so the report, the web share-exposure
        view, and the write-share bait can render/consume "share X:
        WRITE={principals}, READ={principals}, confirmed via {method}". A
        non-admin scan often cannot read the NTFS folder DACL, so most source-A
        verdicts are ``ntfs_verified=False`` share-level leads — kept (recall
        over precision) and flagged. A later live-token (MxAc, source B) pass
        may add/overwrite a single principal's entry with ``source="mxac"``.
    """
    # Deferred import: ``collector`` package ``__init__`` pulls in
    # ``persistence`` → ``attack_graph_service`` → this module, so a top-level
    # import would create a cycle. ``share_ntfs_verification`` itself is a leaf.
    from adscan_core.reporting.share_credential_verification import (
        VERIFICATION_FOLDER_ACL_ONLY,
        normalize_share_verification,
    )
    from adscan_internal.services.collector.share_ntfs_verification import (
        VERIFICATION_NTFS_COMPUTED,
        VERIFICATION_SELF_MXAC,
        VERIFICATION_SHARE_ACL_ONLY,
        effective_mask_relations,
    )

    nodes_map: dict[str, Any] = graph.get("nodes") or {}
    edges: list[Any] = graph.get("edges") or []

    # Domain Users SID: S-1-5-21-<domain>-513
    domain_users_sid = f"{domain_sid.rstrip('-')}-513".upper() if domain_sid else None
    well_known = dict(_WELL_KNOWN_LABELS)
    if domain_users_sid:
        well_known[domain_users_sid] = "Domain Users"

    def _principal_label(node_id: str) -> str:
        sid_upper = str(node_id or "").strip().upper()
        if sid_upper in well_known:
            return well_known[sid_upper]
        node = nodes_map.get(node_id) or {}
        label = str(node.get("label") or node.get("name") or node_id).strip()
        return label

    exposures: dict[tuple[str, str], dict[str, Any]] = {}

    for edge in edges:
        if not isinstance(edge, dict):
            continue
        rel_key = str(edge.get("relation") or "").strip().lower()
        if rel_key not in _SHARE_ACCESS_RELATION_KEYS:
            continue

        notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
        share_name = _extract_share_access_name_from_notes(notes)
        if not share_name:
            continue
        if is_globally_excluded_smb_share(share_name):
            continue

        from_id = str(edge.get("from") or "").strip()
        to_id = str(edge.get("to") or "").strip()
        if not from_id or not to_id:
            continue
        if _share_principal_is_tier0(nodes_map.get(from_id)):
            # A Tier 0 principal holding a share is expected, not an exposure:
            # every reader surface withholds it (stamped privilege tier SSOT).
            continue

        target_node = nodes_map.get(to_id) or {}
        host_label = str(
            target_node.get("label") or target_node.get("name") or to_id
        ).strip()
        # A CONNECTABLE host for the SMB drop/enum, distinct from the display
        # ``host`` label (a computer node's label is the account principal
        # ``HOST$@REALM``, which does NOT SMB-connect). Prefer the node's IP, then
        # its DNS hostname. Empty when the node carries neither — callers fall back
        # to ``host``, which is correct for LIVE-enumerated rows whose ``host`` is
        # already an IP. (Fixes bait/enum drops failing LOGON_FAILURE against the
        # principal string on the graph-derived audit path.)
        _tn_props = target_node.get("properties") or {}
        host_ip = str(
            _tn_props.get("ip_address")
            or target_node.get("ip_address")
            or _tn_props.get("dnshostname")
            or target_node.get("dnshostname")
            or ""
        ).strip()

        key = (host_label.lower(), share_name.lower())
        row = exposures.setdefault(
            key,
            {
                "host": host_label,
                "host_ip": host_ip,
                "share": share_name,
                "access": set(),
                "principals": set(),
                # Per-principal read/write split (source A — DACL-derived).
                # Keyed by ACE-holder principal node id (SID). Plain dict of
                # primitives only, so the row serialises clean into
                # attack_graph.json / technical_report.json / domains_data.
                "share_access": {},
                "impact_rank": 0,
                "admin_share": False,
                # Internal accumulators (resolved into ``access`` after the
                # edge loop). ``_verified_access`` holds the scanning
                # identity's effective access proven by an NTFS/MxAc
                # measurement; ``_raw_access`` holds the unverified
                # share-grant lead. When any verified edge exists, the
                # effective access is authoritative — a raw "Full Control"
                # share grant that NTFS restricts to Read must NOT mark the
                # share writable (the NETLOGON/SYSVOL false positive).
                "_verified_access": set(),
                "_raw_access": set(),
                "_raw_tiers": set(),
                "_has_verified": False,
            },
        )

        # ``sd_source`` corrects an older collection's tag for a lead built from
        # the root folder's DACL (``normalize_share_verification``).
        verification = normalize_share_verification(
            notes.get("verification"), notes.get("sd_source")
        )
        eff_mask = notes.get("effective_mask")
        if (
            verification in (VERIFICATION_NTFS_COMPUTED, VERIFICATION_SELF_MXAC)
            and eff_mask is not None
        ):
            row["_has_verified"] = True  # type: ignore[index]
            for rel in effective_mask_relations(int(eff_mask)):
                label = _EFFECTIVE_RELATION_TO_LABEL.get(rel)
                if label:
                    row["_verified_access"].add(label)  # type: ignore[union-attr]
        else:
            row["_raw_access"].add(_SHARE_ACCESS_LABEL[rel_key])  # type: ignore[union-attr]
            row["_raw_tiers"].add(  # type: ignore[union-attr]
                VERIFICATION_FOLDER_ACL_ONLY
                if verification == VERIFICATION_FOLDER_ACL_ONLY
                else VERIFICATION_SHARE_ACL_ONLY
            )
        row["principals"].add(_principal_label(from_id))  # type: ignore[union-attr]

        # Per-principal read/write split (source A). Mirrors the row-level
        # verified-vs-raw resolution exactly: a NTFS/MxAc-verified edge derives
        # read/write from the effective (share ∩ NTFS) mask — authoritative and
        # independent of how many relation edges the collector emitted for that
        # mask; an unverified edge falls back to the raw share-grant relation as
        # a preserved lead (recall over precision). ``source`` + ``ntfs_verified``
        # carry the confirmation method and confidence per principal.
        # Cross-domain / unknown-group ACEs arrive as ``share_acl_only`` →
        # ntfs_verified stays False (we never assert no-access, matching the
        # collector's is_closure_confident=False path).
        share_access: dict[str, Any] = row["share_access"]  # type: ignore[assignment]
        entry = share_access.get(from_id)
        if entry is None:
            entry = {
                "read": False,
                "write": False,
                "source": "acl",
                "ntfs_verified": False,
                "via_group_sid": None,
                "principal_label": _principal_label(from_id),
            }
            share_access[from_id] = entry
        if (
            verification in (VERIFICATION_NTFS_COMPUTED, VERIFICATION_SELF_MXAC)
            and eff_mask is not None
        ):
            for rel in effective_mask_relations(int(eff_mask)):
                if rel == "ReadShare":
                    entry["read"] = True
                elif rel == "WriteShare":
                    entry["write"] = True
                elif rel == "FullControlShare":
                    entry["read"] = True
                    entry["write"] = True
            if verification == VERIFICATION_NTFS_COMPUTED:
                # Effective access proven by intersecting share ∩ NTFS DACL.
                entry["ntfs_verified"] = True
            else:
                # Confirmed against the scanning identity's own live token
                # (MxAc), not the NTFS DACL read — a distinct method. NTFS DACL
                # was NOT read, so ntfs_verified stays False.
                #
                # Fresh collections no longer tag a broad-group ACCESS edge
                # `self_mxac`: the collector now grades a broad SID (Authenticated
                # Users / Everyone / …) from its LITERAL DACL ACE instead of
                # projecting the scanning token's whole-token MxAc mask onto the
                # group (the privileged-refresh false positive fixed in
                # host_collector._resolve_share_verification; CLAUDE.md "Who can
                # ACCESS a share"). This branch is retained only to read a
                # pre-fix workspace's attack_graph.json back-compatibly — and the
                # credential-provenance side's own `self_mxac` tier (a file read
                # over ADscan's OWN token) is a separate, still-valid concept.
                entry["source"] = "mxac"
        else:
            # Unverified single-layer lead (NTFS SD unreadable / not evaluable
            # for this principal, or only the root folder's DACL was read).
            # Kept, flagged ntfs_verified=False; the row names the layer.
            if rel_key == "readshare":
                entry["read"] = True
            elif rel_key == "writeshare":
                entry["write"] = True
            elif rel_key == "fullcontrolshare":
                entry["read"] = True
                entry["write"] = True

        # Share access confers no control over the host, so a share edge is
        # never a choke point (``choke_point_classifier``): the rank is the
        # host's stamped tier, then plain access.
        is_t0 = _share_node_is_tier0(target_node)
        if is_t0:
            row["impact_rank"] = max(int(row.get("impact_rank") or 0), 3)
        else:
            row["impact_rank"] = max(int(row.get("impact_rank") or 0), 1)

    # Resolve each row's authoritative access. When the share carries any
    # NTFS/MxAc-verified effective measurement for the scanning identity, that
    # effective access wins outright — raw share-grant leads from other
    # principals (e.g. a "Creator Owner: Full Control" ACE) describe a
    # different identity and must not re-inflate the row to "writable". Only
    # when NO verified measurement exists do we fall back to the raw grant as
    # an explicitly unverified lead. A verified-but-no-effective-access row is
    # not an exposure for the scanning identity — drop it.
    resolved: list[dict[str, Any]] = []
    for row in exposures.values():
        has_verified = bool(row.get("_has_verified"))
        if has_verified:
            row["access"] = set(row.get("_verified_access") or set())
        else:
            row["access"] = set(row.get("_raw_access") or set())
        # Verification rollup for the access breakdown. When ANY edge on this
        # (host, share) carried an NTFS/MxAc measurement the access shown is the
        # effective (share ∩ NTFS) value — real. When none did, the access is
        # the raw share-level grant only: NTFS was not verifiable, so the level
        # may overstate (the NETLOGON/SYSVOL Full-Control-but-Read case). The
        # unverified row names the single layer it was read from: folder-level
        # when every lead came from the root folder's DACL (share permissions
        # not read), share-level otherwise; the view words it from that tier.
        row["ntfs_verified"] = has_verified
        raw_tiers = row.get("_raw_tiers") or set()
        if has_verified:
            row["verification"] = VERIFICATION_NTFS_COMPUTED
        elif raw_tiers == {VERIFICATION_FOLDER_ACL_ONLY}:
            row["verification"] = VERIFICATION_FOLDER_ACL_ONLY
        else:
            row["verification"] = VERIFICATION_SHARE_ACL_ONLY
        for internal in ("_verified_access", "_raw_access", "_raw_tiers", "_has_verified"):
            row.pop(internal, None)
        if not row["access"]:
            continue
        resolved.append(row)

    ranked = sorted(
        resolved,
        key=lambda r: (
            int(r.get("impact_rank") or 0),
            _SHARE_ACCESS_RANK.get(
                max(
                    (a.lower().replace(" ", "") for a in (r.get("access") or set())),
                    key=lambda k: _SHARE_ACCESS_RANK.get(k, 0),
                    default="readshare",
                ),
                0,
            ),
            str(r.get("host") or "").lower(),
            str(r.get("share") or "").lower(),
        ),
        reverse=True,
    )
    if limit is None:
        return ranked
    return ranked[: max(0, limit)]


def _display_record_exact_signature(
    record: dict[str, Any],
) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """Return an exact dedupe signature for a display record.

    Display records in this pipeline already carry string labels/relations, so
    ``tuple(...)`` is enough and avoids repeated coercion on very large lists.
    """
    cached = record.get("_exact_signature")
    if (
        isinstance(cached, tuple)
        and len(cached) == 2
        and isinstance(cached[0], tuple)
        and isinstance(cached[1], tuple)
    ):
        return cached  # type: ignore[return-value]
    nodes = record.get("nodes")
    rels = record.get("relations")
    if not isinstance(nodes, list) or not isinstance(rels, list):
        return None
    nodes_sig = tuple(nodes)
    rels_sig = _display_relation_identity_values(record, normalize=False)
    return nodes_sig, rels_sig


def drop_format1_edge_knowledge(graph: dict[str, Any]) -> int:
    """Drop the per-edge ``knowledge`` a format-1 graph carries, in memory.

    Format 2 renders an edge's technique text when it is read
    (``edge_knowledge.render_edge_knowledge``), so a stored block is never
    consulted, and keeping it would hold about 10 KB per technique edge in
    memory for nothing. Returns how many edges carried one.
    """
    edges = graph.get("edges") if isinstance(graph, dict) else None
    if not isinstance(edges, list):
        return 0
    dropped = 0
    for edge in edges:
        if isinstance(edge, dict) and edge.pop("knowledge", None) is not None:
            dropped += 1
    return dropped


def load_attack_graph(
    path: Path, *, domain_data: Any = None, persist_migration: bool = True
) -> dict[str, Any] | None:
    """Load an attack graph from an `attack_graph.json` file path.

    Phase 2 (schema 1.2): every edge carries a top-level ``kind`` field
    set from :class:`adscan_internal.services.edge_kind.EdgeKind`. Older
    workspaces (schema 1.1) load transparently — this function backfills
    ``kind`` in memory from the edge ``relation`` so downstream
    classifiers always see a populated value. The JSON on disk is never
    rewritten by this function.

    Formats 1.x and 2.x both load. A format-1 edge's stored ``knowledge`` is
    dropped in memory (:func:`drop_format1_edge_knowledge`); readers render it.

    Args:
        path: Path to `attack_graph.json`.
        domain_data: The ``domains_data[<domain>]`` entry, when the caller holds
            one. Only the privileged-group escalation backfill consumes it (to
            pin a DC-targeted escalation to the domain's recorded primary
            controller); omitting it degrades that one resolution and changes
            nothing else.
        persist_migration: Accepted for compatibility and ignored. This loader
            never writes the file: a reader (the web's live path compute, a
            recheck, the report) must never rewrite a scan's graph, and the
            graph is persisted only through the store (``graph_runtime``).

    Returns:
        The parsed graph dict when readable/valid, otherwise None.
    """
    try:
        if not path.exists():
            return None
    except OSError:
        return None

    try:
        # Compact residency, streamed for the format-2 layout (graph_compact).
        data = load_graph_file(path)
    except (json.JSONDecodeError, UnicodeDecodeError):
        # A corrupt file goes through the reader that keeps a backup of it.
        data = read_json_file(str(path))
    if not isinstance(data, dict):
        return None
    nodes_map = data.get("nodes")
    edges = data.get("edges")
    if not isinstance(nodes_map, dict) or not isinstance(edges, list):
        return None
    data, _migrated = migrate_legacy_attack_graph(data)
    # Never hand a recovered secret to a consumer: replace inline values with
    # references in memory (the web's live compute and the report read this
    # loader). The key is only read, never created, here.
    graph_secret_refs.redact_graph_secrets(
        data,
        key=graph_secret_refs.read_fingerprint_key(
            graph_secret_refs.workspace_root_for_graph_path(path)
        ),
    )
    drop_format1_edge_knowledge(data)
    _backfill_edge_kinds(data)
    _backfill_privilege_tier(data)
    _backfill_privileged_group_escalations(data, domain_data)
    return data


def _backfill_privileged_group_escalations(
    graph: dict[str, Any], domain_data: Any = None
) -> None:
    """In-memory backfill of the privileged-group escalation edges.

    A fresh scan derives these in the graph build
    (``graph_build/passes/privileged_groups.py``). A workspace
    collected before that derivation existed carries the ``MemberOf`` edge INTO
    Backup Operators / DnsAdmins / Print Operators but no edge OUT of the group,
    so the group reads as a dead end and a direct member's membership never
    materialises a path to domain compromise. The web CTEM reopens saved
    workspaces, so skipping this would reintroduce the collector-only divergence
    class that already cost us once (the sync-account Tier-0 promotion).

    Calls the SAME emitter as the collector, which is additive and idempotent,
    so a graph that already carries the edges is left unchanged.

    Args:
        graph: The attack-graph dict, mutated in place.
        domain_data: The ``domains_data[<domain>]`` entry when the caller has one.
            A shell-bearing caller passes it so a DC-targeted escalation can pin
            the domain's recorded primary controller; a path-only caller passes
            nothing and the emitter degrades rather than guessing.
    """
    from adscan_internal.services.privileged_group_escalation import (  # noqa: PLC0415
        derive_privileged_group_escalation_edges,
    )

    derive_privileged_group_escalation_edges(graph, domain_data=domain_data)


def _backfill_privilege_tier(graph: dict[str, Any]) -> None:
    """In-memory backfill of the per-node ``privilege_tier`` stamp (Phase 1c/2/3).

    A fresh scan stamps ``properties["privilege_tier"]`` at collection
    (``collector/persistence._stamp_privilege_tier_on_payloads``). Graphs
    collected before that stamp existed carry no label, so the tier-label SSOT
    readers would silently fall back to the legacy signals on every persisted
    workspace; this backfill closes that gap by authoring the stamp at load.

    Phase 3 (GAP-B): the backfill is now MEMBERSHIP-AWARE. It delegates to the
    tier-SSOT ``stamp_membership_aware_privilege_tier``, which resolves each
    User/Computer's transitive group closure from the graph's OWN ``MemberOf``
    edges (the same source the collector-side stamp uses) and grades it through
    the SSOT classifiers — so a Domain Admins MEMBER grades ``tier0_direct`` and
    a Backup Operators member grades ``tier0_escalation_capable``, instead of the
    bare per-node read's membership-blind ``tier2``/degraded-escalation verdict.
    Additive and idempotent: it only WRITES the field, never removes one, and
    skips an already-stamped node — so re-running it is a no-op and it never
    changes a graph that already carries stamps.
    """
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        stamp_membership_aware_privilege_tier,
    )

    stamp_membership_aware_privilege_tier(graph)


def _backfill_edge_kinds(graph: dict[str, Any]) -> None:
    """In-memory backfill of EdgeKind for legacy schema 1.1 graphs.

    No-op for edges that already carry a ``kind`` field. Imported lazily
    to avoid a hard import cycle with services that ultimately import
    this module.
    """
    edges = graph.get("edges")
    if not isinstance(edges, list):
        return
    from adscan_internal.services.edge_kind import classify_edge_kind

    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if edge.get("kind"):
            continue
        relation = str(edge.get("relation") or "")
        edge["kind"] = classify_edge_kind(relation).value


def get_owned_node_ids(
    variables: dict[str, Any],
    graph: dict[str, Any],
    *,
    domain: str,
) -> list[str]:
    """Resolve "owned" usernames from variables.json into attack-graph node ids.

    The core algorithm only understands node ids. The web backend typically
    reads owned credentials from variables.json and then needs to map them into
    the graph nodes.

    Args:
        variables: Parsed `variables.json`.
        graph: Parsed attack graph.
        domain: Domain key (e.g. "htb.local").

    Returns:
        A list of node ids that exist in the graph and represent owned users.
    """
    domains_data = (
        variables.get("domains_data") if isinstance(variables, dict) else None
    )
    domain_data = (
        domains_data.get(domain)
        if isinstance(domains_data, dict) and isinstance(domain, str)
        else None
    )
    if not isinstance(domain_data, dict):
        return []

    credentials = domain_data.get("credentials")
    owned_usernames: set[str] = set()
    if isinstance(credentials, dict):
        owned_usernames.update(
            str(u).strip() for u in credentials.keys() if str(u).strip()
        )

    if not owned_usernames:
        return []

    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict):
        return []

    domain_upper = str(domain).strip().upper()
    resolved: list[str] = []
    for username in sorted(owned_usernames):
        canonical_label = f"{username.upper()}@{domain_upper}"
        node_id = _find_user_node_id(
            nodes_map, username=username, canonical_label=canonical_label
        )
        if node_id:
            resolved.append(node_id)
    return resolved


def _build_light_display_records(
    graph: dict[str, Any],
    computed: list[AttackPath],
    *,
    target: str,
    mode: str,
    key_fn: Callable[[dict[str, Any]], Any],
) -> list[dict[str, Any]]:
    """Shape raw DFS paths into light display records (shared by both entry points).

    The DFS emits thousands of candidates (42k+ on Forest owned/all); this loop
    turns each into a light record and stamps its target-criticality classes.
    ``_node_target_priority_class`` / ``_node_target_priority_rank`` /
    ``_node_target_terminal_class`` are PURE functions of the target node and
    internally re-call the costly ``_node_is_tier0`` 8+ times each, yet those
    thousands of paths resolve to only a few hundred distinct target nodes — so
    the triple is memoised per ``target_id`` (byte-identical, computed once per
    node instead of once per path). ``key_fn`` is the caller's own dedup key.
    """
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        apply_path_based_classification as _apply_pbc,
    )

    target_class_cache: dict[str, tuple[str, int, str]] = {}

    def _classify_target(target_id: str) -> tuple[str, int, str]:
        cached = target_class_cache.get(target_id)
        if cached is not None:
            return cached
        node = nodes_map.get(target_id) if isinstance(nodes_map, dict) else None
        if isinstance(node, dict):
            verdict = (
                _node_target_priority_class(node),
                _node_target_priority_rank(node),
                _node_target_terminal_class(node),
            )
        else:
            verdict = ("pivot", 100, "pivot")
        target_class_cache[target_id] = verdict
        return verdict

    results: list[dict[str, Any]] = []
    seen: set[Any] = set()
    # Built once for every path of this call (the graph does not change while
    # the paths are shaped), not once per path.
    memberof_index = (
        memberof_targets_by_source(graph) if target == "highvalue" else None
    )

    for path in computed:
        candidate = path
        if target == "highvalue":
            target_is_hv = _path_target_is_high_value(graph, path.target_id, mode=mode)
            if not target_is_hv:
                promoted = _try_promote_target_via_membership_edges(
                    graph,
                    path,
                    required_rank=1 if mode == "impact" else 3,
                    mode=mode,
                    memberof_index=memberof_index,
                )
                if promoted:
                    candidate = promoted
                    target_is_hv = True
            if not target_is_hv:
                continue
        elif target == "lowpriv":
            if _path_target_is_high_value(graph, path.target_id, mode=mode):
                continue

        # Build the LIGHT record here — the DFS emits thousands of candidates and
        # minimisation keeps ~2%; the expensive per-step decoration is deferred to
        # the survivors via ``decorate_display_records`` at the end of the
        # post-processing pipeline. See ``path_to_display_record``.
        record = path_to_display_record(graph, candidate, decorate=False)
        target_id = str(candidate.target_id or "")
        target_node = nodes_map.get(target_id) if isinstance(nodes_map, dict) else None
        priority_class, priority_rank, terminal_class = _classify_target(target_id)
        record["target_priority_class"] = priority_class
        record["target_priority_rank"] = priority_rank
        record["target_terminal_class"] = terminal_class
        record["is_tier_zero"] = priority_class == "tierzero"
        record["target_is_high_value"] = priority_class in {"tierzero", "highvalue"}
        # Phase 3 — path-based compromise-class classifier (overrides terminal_class).
        _apply_pbc(
            record,
            target_node if isinstance(target_node, dict) else None,
            target_mode=mode,
        )
        nodes = record.get("nodes")
        rels = record.get("relations")
        if not isinstance(nodes, list) or not isinstance(rels, list):
            continue
        key = key_fn(record)
        if key in seen:
            continue
        seen.add(key)
        results.append(record)

    return results


def compute_display_paths_for_domain_unfiltered(
    graph: dict[str, Any],
    *,
    max_depth: int,
    max_paths: int | None = None,
    target: str = "highvalue",
    target_mode: str = "object",
    start_node_ids: set[str] | None = None,
    chokepoint_group_ids: set[str] | None = None,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    """Compute maximal attack paths for a domain (graph-only, unfiltered).

    This is the graph-only equivalent of the CLI `attack_paths <domain>` logic.
    Callers can optionally post-process with `filter_contained_paths_for_domain_listing`.
    """
    mode = normalize_target_mode(target_mode)

    high_value_reachable_node_ids: set[str] | None = None
    effective_start_node_ids = (
        {str(node_id) for node_id in start_node_ids if str(node_id).strip()}
        if start_node_ids
        else None
    )
    if target == "highvalue":
        high_value_reachable_node_ids = _build_high_value_reachable_node_ids(
            graph,
            mode=mode,
        )
        if not high_value_reachable_node_ids:
            return []
        if effective_start_node_ids is None:
            effective_start_node_ids = set(high_value_reachable_node_ids)
        else:
            effective_start_node_ids &= high_value_reachable_node_ids
            if not effective_start_node_ids:
                return []

    computed = compute_maximal_attack_paths(
        graph,
        max_depth=max_depth,
        max_paths=max_paths,
        # Always compute all paths and apply filtering/promotion after.
        target="all",
        terminal_mode=mode,
        start_node_ids=effective_start_node_ids,
        reachable_node_ids=high_value_reachable_node_ids,
        chokepoint_group_ids=chokepoint_group_ids,
        force_perterminal=force_perterminal,
    )

    return _build_light_display_records(
        graph,
        computed,
        target=target,
        mode=mode,
        key_fn=display_record_signature,
    )


#: ``meta`` flag stamped by ``attack_paths_core.apply_affected_user_metadata`` on a
#: route whose source stands for the domain's whole account population (Everyone,
#: Authenticated Users, BUILTIN Users, Domain Users).
WHOLE_POPULATION_META_KEY = "affected_whole_population"


def _record_is_whole_population(record: Mapping[str, Any]) -> bool:
    """Whether a record's source stands for the whole account population."""
    meta = record.get("meta")
    return isinstance(meta, Mapping) and meta.get(WHOLE_POPULATION_META_KEY) is True


def _record_affected_principal_count(record: dict[str, Any]) -> int:
    """Read a display record's affected-principal count (blast radius).

    Stamped by ``apply_affected_user_metadata`` under ``meta`` before the
    containment filter runs. Returns 0 when absent so the affected-widening
    carve-out never triggers on an un-annotated record.

    A whole-population source (:func:`_record_is_whole_population`) is measured
    in ACCOUNTS of the population, without the computers some of those
    identities also hold, so Everyone, Authenticated Users, BUILTIN Users and
    Domain Users compare as equals and a collector's partial computer membership
    never decides which of them represents a route.
    """
    meta = record.get("meta")
    if isinstance(meta, dict) and _record_is_whole_population(record):
        accounts = meta.get("affected_user_count")
        if isinstance(accounts, int):
            return accounts
    if isinstance(meta, dict):
        val = meta.get("affected_principal_count")
        if isinstance(val, int):
            return val
    val = record.get("affected_principal_count")
    return val if isinstance(val, int) else 0


def _record_is_unauthenticated_reachable(record: dict[str, Any]) -> bool:
    """Return True when any of a display record's steps is a proven no-cred read.

    Belt-and-suspenders guard for the containment filter: a path whose entry was
    PROVEN executable with no credential (the synthetic Unauthenticated foothold)
    is never redundant to an authenticated subpath, so it must never be dropped in
    favour of a twin that LACKS the flag. Reads each step's ``details`` (where the
    SSOT spreads the edge notes) for ``unauthenticated_reachable``. Best-effort:
    an odd-shaped record yields ``False`` (byte-identical to the un-guarded path).
    """
    steps = record.get("steps")
    if not isinstance(steps, list):
        return False
    for step in steps:
        if not isinstance(step, dict):
            continue
        if notes_are_unauthenticated_reachable(step.get("details")):
            return True
    return False


def _authenticated_collapse_key(record: Mapping[str, Any]) -> tuple[str, str, frozenset[str]]:
    """The LOSS-ORACLE collapse key: (source class, terminal asset, remediable-fix SET).

    Two display records may collapse ONLY when this key is equal. The fix SET
    comes from the SAME ``path_technique_keys`` the remediation ranking uses, so
    collapse and "Start Here" can never disagree on what "the fix" is. Status is
    deliberately NOT in the key (handled by the executed-preferring representative
    selected downstream by ``collapse_equivalent_authenticated_routes``).
    """
    source = str(record.get("source") or "")
    terminal = str(record.get("terminal_target_label") or record.get("target") or "")
    fixes = frozenset(path_technique_keys(record))
    return (source, terminal, fixes)


# DELIBERATELY includes "partial" and is scoped to collapse REPRESENTATIVE-PREFERENCE
# only (which twin wins). It is NOT the canonical proven-status SSOT
# `path_state._PROVEN_STATUSES` — do not "fix" this by importing that set, which
# omits "partial": a partially-proven twin must still out-rank a purely theoretical
# one when picking the surviving representative.
_PROVEN_PATH_STATUSES = {"exploited", "domain_compromised", "success", "partial"}

# Statuses that mean the route was walked END TO END — the full chain, not just
# its entry step. DELIBERATELY excludes "partial": a partial route only proves
# the entry step (see `attack_paths_core._derive_display_status_from_steps`), so
# counting it as "executed" here is what let `executed_route_count` claim an
# end-to-end walk that never happened (the false "executed 767 of 767 end to
# end" overclaim on an all-`partial` domain-scope listing). Consumed ONLY for
# the `executed_route_count` COUNT semantics — representative selection still
# uses `_PROVEN_PATH_STATUSES` above (a partial twin must still out-rank a
# purely theoretical one when picking which member survives the fold).
_FULLY_EXECUTED_PATH_STATUSES = {"exploited", "domain_compromised", "success"}


def _path_proof_rank(record: dict[str, Any]) -> int:
    """Proof rank of a display record: 0 fully-executed, 1 partial, 2 else.

    THREE levels, not a binary "proven vs not": a FULLY-EXECUTED status
    (``_FULLY_EXECUTED_PATH_STATUSES`` — exploited / domain_compromised / success)
    out-ranks ``partial`` which out-ranks anything theoretical. Lower rank == more
    proof. This is the ONE proof-rank definition, consumed by BOTH the
    executed-preferring representative pick in
    :func:`collapse_equivalent_authenticated_routes` AND the proof-aware tiebreak
    in :func:`filter_contained_paths_for_domain_listing` — so the fold and the
    containment filter can never disagree on which twin carries more proof.
    """
    token = str(record.get("status") or "").strip().lower()
    if token in _FULLY_EXECUTED_PATH_STATUSES:
        return 0
    if token == "partial":
        return 1
    return 2


def _route_counts(record: Mapping[str, Any]) -> tuple[int, int, int]:
    """``(routes, walked end to end, partly proven)`` one record stands for.

    A record an earlier fold already stamped stands for every route it merged, so
    its stamped counts are read as they are; a plain route counts once, by its own
    status. Summing these over a fold's members is what keeps a re-fold from
    under- or over-stating how many routes were walked.
    """
    raw = record.get("equivalent_route_count")
    if isinstance(raw, int) and raw > 0 and record.get("executed_route_count") is not None:
        try:
            executed = max(0, int(record.get("executed_route_count") or 0))
            partial = max(0, int(record.get("partial_route_count") or 0))
        except (TypeError, ValueError):
            executed, partial = 0, 0
        return raw, min(executed, raw), min(partial, raw)
    status = str(record.get("status") or "")
    return (
        1,
        1 if status in _FULLY_EXECUTED_PATH_STATUSES else 0,
        1 if status == "partial" else 0,
    )


def node_kind_resolver(
    label_to_node: Mapping[str, Mapping[str, Any]] | None,
) -> Callable[[str], str] | None:
    """A ``label -> directory object class`` lookup over a graph's nodes, or ``None``.

    The collapse rules need a node's class (account, computer, group) before the
    route is decorated, so they take it from the graph node itself, never from
    the label's shape.
    """
    if not label_to_node:
        return None

    def _kind(label: str) -> str:
        node = label_to_node.get(str(label))
        return node_identity_from_node(node)["kind"] if isinstance(node, Mapping) else ""

    return _kind


def stamp_collapsed_route_fields(
    rep: dict[str, Any],
    members: list[Mapping[str, Any]],
    *,
    representative: Mapping[str, Any],
    node_kind: Callable[[str], str] | None = None,
) -> None:
    """Stamp the route counts and the member model every collapse rule shares.

    Called by the sibling-pivot fold (``attack_paths_core.collapse_sibling_pivot_paths``)
    and the equivalent-fix fold (:func:`collapse_equivalent_authenticated_routes`)
    so both leave the SAME fields on the surviving record:
    ``equivalent_route_count`` / ``executed_route_count`` / ``partial_route_count``
    (summed over members, an earlier fold's stamps included) and
    ``route_members`` (:mod:`adscan_core.reporting.collapsed_route_members`), the
    per-member outcome every client surface words through one sentence.
    """
    # The same chain can reach a fold twice (an engagement-scope split hands back
    # the in-scope segment of a route that was already listed on its own): count
    # it once, keeping the copy that stands for the most routes and the most proof.
    def _strength(rec: Mapping[str, Any]) -> tuple[int, int, int]:
        routes_, walked_, _ = _route_counts(rec)
        return (-routes_, -walked_, _path_proof_rank(dict(rec)))

    by_chain: dict[tuple[tuple[str, ...], tuple[str, ...]], Mapping[str, Any]] = {}
    unique: list[Mapping[str, Any]] = []
    for member in members:
        chain = (
            tuple(str(n) for n in (member.get("nodes") or [])),
            tuple(str(r) for r in (member.get("relations") or [])),
        )
        if not chain[0]:
            unique.append(member)
            continue
        prior = by_chain.get(chain)
        if prior is None:
            by_chain[chain] = member
            continue
        if _strength(member) < _strength(prior):
            by_chain[chain] = member
    unique.extend(by_chain.values())
    # Two earlier folds that stand for the SAME members (the in-scope segment of
    # a cross-domain fold beside the in-domain fold of the same accounts) are the
    # same routes seen twice: keep one.
    by_member_set: dict[frozenset[str], Mapping[str, Any]] = {}
    deduped: list[Mapping[str, Any]] = []
    for member in unique:
        block = member.get(ROUTE_MEMBERS_FIELD)
        sample = block.get("members") if isinstance(block, Mapping) else None
        labels = (
            frozenset(str(m.get("label") or "") for m in sample if isinstance(m, Mapping))
            if isinstance(sample, list)
            else frozenset()
        )
        if not labels or len(labels) != int(block.get("total") or 0):
            deduped.append(member)
            continue
        prior = by_member_set.get(labels)
        if prior is None or _strength(member) < _strength(prior):
            by_member_set[labels] = member
    deduped.extend(by_member_set.values())
    members = deduped
    routes = walked = partial = 0
    for member in members:
        r, w, p = _route_counts(member)
        routes += r
        walked += w
        partial += p
    block = build_route_members(
        members,
        representative=representative,
        is_probabilistic=is_probabilistic_step,
        node_kind=node_kind,
    )
    if block is None:
        rep.pop(ROUTE_MEMBERS_FIELD, None)
    else:
        rep[ROUTE_MEMBERS_FIELD] = block
    # Each member's own route, so a reader that must cut the row (the
    # remediation planner) knows every route it stands for.
    stash_member_paths(rep, members, node_kind=node_kind)
    rep["equivalent_route_count"] = routes
    rep["executed_route_count"] = min(walked, routes)
    rep["partial_route_count"] = min(partial, routes)


def _derive_via_alternatives(
    members: list[dict[str, Any]], rep_src: dict[str, Any]
) -> list[dict[str, Any]]:
    """Structured fold sub-structure for the attack-graph diagrams (SSOT).

    The flat ``via_interchangeable`` set loses two things a status-colored branch
    render needs: (a) which STEP each alternative pivot branches at, and (b) each
    alternative's own status. This derives, for every distinct interior pivot
    node across the fold members, a structured entry relative to the chosen
    representative chain:

    ``node`` (label), ``branch_index`` / ``rejoin_index`` (the representative
    node indices the pivot's detour branches from / rejoins into),
    ``prev_node`` / ``next_node`` (the mainline neighbours), ``relation_in`` /
    ``relation_out`` (the pivot's own in/out edge relations, for edge labels),
    ``status`` (the strongest-proof route the pivot lies on — so a pivot proven
    on ANY member draws proven), and ``in_representative`` (True when the pivot
    is already a node in the representative chain — the renderer draws the
    mainline ONCE and only ADDS the non-representative pivots as branch nodes).

    Handles BOTH fold shapes uniformly (spec §4.3): parallel-alternatives
    (Admin1/Admin2 at one step) and nesting-sequence (interchangeable interior
    substitutes). Both reduce to "a set of (node, branch step, rejoin step,
    status) tuples relative to the representative chain".
    """
    rep_nodes = [str(n) for n in (rep_src.get("nodes") or [])]
    rep_node_set = set(rep_nodes)
    rep_index: dict[str, int] = {}
    for i, node in enumerate(rep_nodes):
        rep_index.setdefault(node, i)  # first index wins on a repeated label

    # Every distinct interior pivot across the fold, first-seen order.
    distinct: list[str] = []
    seen: set[str] = set()
    for m in members:
        for n in (m.get("nodes") or [])[1:-1]:
            label = str(n)
            if label not in seen:
                seen.add(label)
                distinct.append(label)

    def _branch_context(member: dict[str, Any], node: str) -> dict[str, Any]:
        m_nodes = [str(n) for n in (member.get("nodes") or [])]
        m_relations = [str(r) for r in (member.get("relations") or [])]
        try:
            j = m_nodes.index(node)
        except ValueError:
            return {}
        prev_node: str | None = None
        for k in range(j - 1, -1, -1):
            if m_nodes[k] in rep_node_set:
                prev_node = m_nodes[k]
                break
        next_node: str | None = None
        for k in range(j + 1, len(m_nodes)):
            if m_nodes[k] in rep_node_set:
                next_node = m_nodes[k]
                break
        relation_in = m_relations[j - 1] if 0 <= j - 1 < len(m_relations) else None
        relation_out = m_relations[j] if 0 <= j < len(m_relations) else None
        return {
            "prev_node": prev_node,
            "next_node": next_node,
            "branch_index": rep_index.get(prev_node) if prev_node is not None else None,
            "rejoin_index": rep_index.get(next_node) if next_node is not None else None,
            "relation_in": relation_in,
            "relation_out": relation_out,
        }

    alternatives: list[dict[str, Any]] = []
    for node in distinct:
        containing = [m for m in members if node in {str(n) for n in (m.get("nodes") or [])}]
        if not containing:
            continue
        # Strongest-proof route the pivot lies on drives its status + branch context,
        # so a pivot proven on ANY equivalent route draws proven (honest coloring).
        chosen = min(containing, key=lambda m: (_path_proof_rank(m), members.index(m)))
        ctx = _branch_context(chosen, node)
        if not ctx:
            continue
        alternatives.append(
            {
                "node": node,
                "status": str(chosen.get("status") or ""),
                "in_representative": node in rep_node_set,
                **ctx,
            }
        )

    alternatives.sort(
        key=lambda a: (
            a["branch_index"] if a["branch_index"] is not None else -1,
            a["rejoin_index"] if a["rejoin_index"] is not None else -1,
            a["node"],
        )
    )
    return alternatives


def collapse_equivalent_authenticated_routes(
    records: list[dict[str, Any]],
    *,
    node_kind: Callable[[str], str] | None = None,
    folded_into: list[tuple[dict[str, Any], dict[str, Any]]] | None = None,
) -> list[dict[str, Any]]:
    """Collapse near-duplicate authenticated routes to one representative per key.

    Two display records that share an ``_authenticated_collapse_key`` differ only
    in an interchangeable intermediate pivot (e.g. which group carried the
    membership hop) and represent the SAME client-remediable exposure. This
    folds each such group into ONE surviving record, lossless of distinct
    exposures by construction: one key == one surviving record.

    The representative is executed-preferring — among the group, the member
    with the strongest proof (a proven status over a theoretical one, then the
    shortest relation chain, then original order as a stable tie-break) is
    promoted and annotated with ``equivalent_route_count`` (group size),
    ``executed_route_count`` (how many members were walked FULLY end to end
    — ``_FULLY_EXECUTED_PATH_STATUSES``, excludes ``partial``),
    ``partial_route_count`` (how many members proved only the entry step,
    ``status == "partial"``, without walking the rest of the chain),
    ``affected`` (the UNION of every member's affected-principal list, with
    the representative's own affected set as a floor), and
    ``via_interchangeable`` (the sorted set of interior pivot node ids any
    member routed through).

    Records with an empty fix set (``path_technique_keys == []``, no
    client-remediable exposure) are never collapsed — they carry no
    remediation ranking signal to reconcile across duplicates, so each is
    returned unchanged. A key with a single record is likewise returned
    unchanged beyond stamping ``equivalent_route_count=1`` (no metadata
    bloat for the common non-duplicated case).

    ORDER-PRESERVING: the output keeps the input order — each group's
    representative is emitted at the position of its FIRST member and
    passthrough records stay in place. This matters because this collapse is
    wired into the domain-listing filter AHEAD of the order-sensitive
    contextual/prefix dedup stages (6c/6b); reordering the survivors would make
    a downstream dedup keep a different (equivalent) rendering of the SAME core,
    surfacing as a spurious add/drop that is not a true fold.

    ``folded_into``, when given, receives ``(member, representative source)`` for
    every input record folded into another one, so a caller judging drops against
    the kept set (``KeptSetLedger``) knows what each folded twin was dropped for.
    """
    groups: dict[tuple[str, str, frozenset[str]], list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        _, _, fixes = _authenticated_collapse_key(r)
        if not fixes:
            continue  # no client-remediable exposure -> never collapse (emitted in place below)
        groups[_authenticated_collapse_key(r)].append(r)

    def _build_representative(members: list[dict[str, Any]]) -> dict[str, Any]:
        if len(members) == 1:
            rep = dict(members[0])
            # Idempotency: this collapse is wired into BOTH the core DFS
            # domain-listing filter (attack_paths_core) AND the display
            # post-pipeline's domain branch (attack_graph_service), so on the
            # report / display_friendly path it runs TWICE. The first pass folds
            # N interchangeable twins into one representative (stamped
            # equivalent_route_count=N; the twins dropped), so the second pass
            # sees that representative ALONE in its key group. A naive reset to 1
            # here wiped the fold annotation the client report renders (the
            # PRO SAR / LITE report showed "1 equivalent route" for a real fold).
            # Preserve a prior multi-route fold verbatim instead of overwriting
            # its equivalent_route_count / executed_route_count /
            # partial_route_count / via_interchangeable.
            prior_count = rep.get("equivalent_route_count")
            if isinstance(prior_count, int) and prior_count > 1:
                return rep
            status = str(rep.get("status"))
            rep["equivalent_route_count"] = 1
            rep["executed_route_count"] = 1 if status in _FULLY_EXECUTED_PATH_STATUSES else 0
            rep["partial_route_count"] = 1 if status == "partial" else 0
            # A genuine singleton fold has no alternatives to draw.
            rep["via_alternatives"] = []
            return rep
        # Representative rank — THREE levels, not two. A binary
        # "proven vs not" (``_PROVEN_PATH_STATUSES``, which lumps ``partial`` in
        # with ``exploited``) let the length tie-break decide between a
        # fully-walked EXPLOITED twin and a merely-``partial`` one, so a SHORTER
        # partial route buried the proven end-to-end compromise (the exact
        # honesty inversion the ``--trace`` surfaced: 3 exploited routes to the
        # domain folded to 0, the listing read "none walked" while krbtgt was
        # extracted via DCSync). Rank FULLY-EXECUTED (exploited/domain_compromised/
        # success) above ``partial`` above theoretical BEFORE length, so a proven
        # compromise always wins its fold and surfaces as the representative.
        def _representative_proof_rank(record: dict[str, Any]) -> int:
            # Delegate to the module-level SSOT so the fold and the containment
            # filter share ONE proof-rank definition (behaviour unchanged).
            return _path_proof_rank(record)

        rep_src = min(
            members,
            key=lambda r: (
                _representative_proof_rank(r),
                len(r.get("relations") or []),
                records.index(r),
            ),
        )
        if folded_into is not None:
            folded_into.extend(
                (member, rep_src) for member in members if member is not rep_src
            )
        rep = dict(rep_src)
        # Counts summed over members (an earlier fold's stamps included) and the
        # shared member model, the same fields the sibling-pivot fold stamps.
        stamp_collapsed_route_fields(rep, members, representative=rep_src, node_kind=node_kind)
        affected: set[str] = set()
        interchange: set[str] = set()
        for r in members:
            affected.update(r.get("affected") or [])
            for n in (r.get("nodes") or [])[1:-1]:
                interchange.add(str(n))
        # Keep the representative's own affected set as a floor, then widen with the union.
        rep["affected"] = sorted(affected.union(rep_src.get("affected") or []))
        rep["via_interchangeable"] = sorted(interchange)
        # Structured fold sub-structure for the status-colored diagram branches
        # (the flat via_interchangeable above is kept as-is for the prose path).
        rep["via_alternatives"] = _derive_via_alternatives(members, rep_src)
        return rep

    representatives = {key: _build_representative(members) for key, members in groups.items()}

    result: list[dict[str, Any]] = []
    emitted: set[tuple[str, str, frozenset[str]]] = set()
    for r in records:
        key = _authenticated_collapse_key(r)
        if not key[2]:
            result.append(r)  # passthrough, in place
            continue
        if key in emitted:
            continue  # folded twin — its representative already emitted at first occurrence
        emitted.add(key)
        result.append(representatives[key])
    return result


def _story_fold_key(record: Mapping[str, Any]) -> tuple[str, tuple[str, ...]]:
    """The ORIGIN-AGNOSTIC display-fold key: (terminal asset, edge sequence).

    Two display records fold into ONE ``story`` row ONLY when this key is equal
    — the SAME terminal target reached by the SAME ordered edge sequence
    (relations), regardless of which ORIGIN principal (``nodes[0]``) started the
    chain. This is deliberately blind to the origin (and, since two footholds may
    reach the same continuation through different intermediate pivots, blind to
    the interior nodes) so the ``~N routes, one per foothold`` fan-out of a single
    finding collapses to one row that carries the N origins in
    ``origin_alternatives``.

    It is a STRICT superset of the same-story requirement (guardrail #3): a
    distinct technique yields a distinct relation sequence and a distinct terminal
    yields a distinct target, so neither can ever fold together. The terminal is
    read from ``terminal_target_label`` first (the pre-``MemberOf``-trim asset the
    fold must key on) with ``target`` as the fallback — mirroring
    :func:`_authenticated_collapse_key`.
    """
    terminal = str(record.get("terminal_target_label") or record.get("target") or "")
    relations = tuple(str(r) for r in (record.get("relations") or []))
    return (terminal, relations)


def origin_identity(record: dict[str, Any]) -> dict[str, str]:
    """``{"samaccountname", "kind"}`` of a route's origin, from directory data.

    Read from the first step's stamped ``details`` (``source_samaccountname`` /
    ``source_kind``), or from an ``origin_identity`` a renderer carried when it
    rebuilt the steps without their details. Empty strings when neither is
    present: the label is then humanized on its own.
    """
    carried = record.get("origin_identity") if isinstance(record, dict) else None
    if isinstance(carried, dict) and (carried.get("samaccountname") or carried.get("kind")):
        return {
            "samaccountname": str(carried.get("samaccountname") or ""),
            "kind": str(carried.get("kind") or ""),
        }
    steps = record.get("steps") if isinstance(record, dict) else None
    first = steps[0] if isinstance(steps, list) and steps and isinstance(steps[0], dict) else {}
    details = first.get("details") if isinstance(first.get("details"), dict) else {}
    return {
        "samaccountname": str(details.get("source_samaccountname") or ""),
        "kind": str(details.get("source_kind") or ""),
    }


def _derive_origin_alternatives(
    members: list[dict[str, Any]], rep_src: dict[str, Any]
) -> list[dict[str, Any]]:
    """Structured origin-axis fold sub-structure (SSOT) — the ``via`` analog for STARTS.

    :func:`_derive_via_alternatives` captures the interior-pivot alternatives (the
    branches BETWEEN start and terminal); this is its counterpart on the ORIGIN
    axis — the distinct start principals (``nodes[0]``) a single story is reachable
    from. Guardrail #2 (preserve every tuple): each entry carries enough to BOTH
    execute the chain from that origin (its own ``nodes`` / ``relations`` route)
    AND remediate that origin (its ``source`` principal). One entry per distinct
    origin label, strongest-proof member chosen when several members share it, in
    stable label order, with ``in_representative`` set for the origin the surviving
    representative row itself starts from.
    """
    rep_nodes = [str(n) for n in (rep_src.get("nodes") or [])]
    rep_origin = rep_nodes[0] if rep_nodes else ""

    # Every distinct origin across the fold, in first-seen order, mapped to the
    # strongest-proof (then first-seen) member that starts there.
    best_by_origin: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for m in members:
        m_nodes = m.get("nodes") or []
        if not m_nodes:
            continue
        origin = str(m_nodes[0])
        prior = best_by_origin.get(origin)
        if prior is None:
            best_by_origin[origin] = m
            order.append(origin)
        elif _path_proof_rank(m) < _path_proof_rank(prior):
            best_by_origin[origin] = m

    alternatives: list[dict[str, Any]] = []
    for origin in order:
        member = best_by_origin[origin]
        # The origin's directory identity, so a label is rendered by what the
        # object IS (a group keeps its directory casing) and never re-cased from
        # the shape of its name.
        identity = origin_identity(member)
        alternatives.append(
            {
                "source": str(member.get("source") or origin),
                "source_samaccountname": identity["samaccountname"],
                "source_kind": identity["kind"],
                "origin_node": origin,
                "status": str(member.get("status") or ""),
                "in_representative": origin == rep_origin,
                # The full route from this origin — preserves the tuple so the
                # follow-up render can offer "execute from THIS foothold" and the
                # remediation can name THIS origin's principal.
                "nodes": [str(n) for n in (member.get("nodes") or [])],
                "relations": [str(r) for r in (member.get("relations") or [])],
                "affected": sorted({str(a) for a in (member.get("affected") or [])}),
            }
        )
    alternatives.sort(key=lambda a: (not a["in_representative"], a["source"]))
    return alternatives


def _record_affected_account_count(record: dict[str, Any]) -> int:
    """Accounts of the population a route affects, as its annotation recorded them.

    Read from the affected-account annotation (``meta.affected_user_count``, or the
    length of ``meta.affected_users``), which ``apply_affected_user_metadata`` draws
    from the account population. A record without the annotation counts 0.
    """
    meta = record.get("meta") if isinstance(record.get("meta"), dict) else {}
    count = meta.get("affected_user_count")
    if isinstance(count, int) and not isinstance(count, bool):
        return max(count, 0)
    users = meta.get("affected_users")
    return len(users) if isinstance(users, list) else 0


def fold_origin_stories(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Fold same-story different-ORIGIN routes into one display row (Axis-D).

    A DISPLAY-LAYER transform for the domain listing: many routes that reach the
    SAME terminal via the SAME edge sequence but start from DIFFERENT origin
    principals (``<userA> -> AdminTo -> <host>$ -> ... -> domain`` vs the same chain
    from ``<userB>``) are ONE finding rendered as N near-identical rows — the #1
    noise source of the domain listing on a fan-out-heavy domain. This collapses
    each such ``story`` (:func:`_story_fold_key` — terminal + edge sequence,
    origin-agnostic) into one representative row carrying every origin in
    ``origin_alternatives`` (guardrail #2: no tuple is lost; each origin keeps its
    own route + source), so nothing is deleted, only re-projected.

    Guardrails honoured:

    * **#1 KPI stays origin-sensitive.** This runs STRICTLY DOWNSTREAM of the
      finding set the exposure KPIs / score count (``compute_report_attack_paths``
      is never routed through here) — it is applied only to the display listing
      (``get_attack_path_summaries`` domain scope). So the "N standard users with a
      path to Tier 0" headline and the exposure score still count N, never the
      folded-row count.
    * **#2 every tuple preserved** in ``origin_alternatives`` (per-origin route +
      source + affected) and the ``affected`` union.
    * **#3 same story only** — the key is (terminal, edge sequence); a distinct
      technique or terminal never folds.

    Only a group with >=2 members AND >=2 DISTINCT origins folds — a single-origin
    key (already the norm after the same-source
    :func:`collapse_equivalent_authenticated_routes`) passes through byte-identical
    (no annotation bloat). ORDER-PRESERVING: each surviving representative is
    emitted at the position of its FIRST member; passthrough rows stay in place.
    IDEMPOTENT: re-running over folded output is a no-op (each story is then a
    single-member group whose prior ``origin_route_count`` annotation is kept).
    """
    if len(records) <= 1:
        return records

    groups: dict[tuple[str, tuple[str, ...]], list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        groups[_story_fold_key(r)].append(r)

    def _distinct_origins(members: list[dict[str, Any]]) -> list[str]:
        seen: list[str] = []
        seen_set: set[str] = set()
        for m in members:
            nodes = m.get("nodes") or []
            origin = str(nodes[0]) if nodes else ""
            if origin and origin not in seen_set:
                seen_set.add(origin)
                seen.append(origin)
        return seen

    def _build_representative(members: list[dict[str, Any]]) -> dict[str, Any]:
        origins = _distinct_origins(members)
        if len(members) == 1 or len(origins) <= 1:
            # A single-origin story: nothing to fold on the origin axis. Preserve a
            # prior fold's annotation (idempotency) but otherwise pass through.
            rep = dict(members[0])
            prior = rep.get("origin_route_count")
            if not (isinstance(prior, int) and prior > 1):
                rep.setdefault("origin_route_count", 1)
            return rep
        # Executed-preferring representative — the SAME three-level proof rank the
        # same-source fold uses (fully-executed > partial > theoretical), then the
        # origin that affects the MOST accounts of the population (so a row whose
        # origin no account can act as is never the one shown when another origin
        # affects real accounts), then the shortest chain, then stable order.
        rep_src = min(
            members,
            key=lambda r: (
                _path_proof_rank(r),
                -_record_affected_account_count(r),
                len(r.get("relations") or []),
                records.index(r),
            ),
        )
        rep = dict(rep_src)
        rep["origin_route_count"] = len(origins)
        affected: set[str] = set(rep_src.get("affected") or [])
        interchange: set[str] = set(rep.get("via_interchangeable") or [])
        for m in members:
            affected.update(m.get("affected") or [])
            for n in (m.get("nodes") or [])[1:-1]:
                interchange.add(str(n))
        rep["affected"] = sorted(affected)
        rep["via_interchangeable"] = sorted(interchange)
        rep["via_alternatives"] = _derive_via_alternatives(members, rep_src)
        rep["origin_alternatives"] = _derive_origin_alternatives(members, rep_src)
        return rep

    def _passthrough(record: dict[str, Any]) -> dict[str, Any]:
        """Return a non-folded row unchanged but carrying ``origin_route_count=1``.

        Mirrors the single-origin branch of :func:`_build_representative` so a row
        that is NOT an origin fold reads the same whether it was a lone record or a
        member of a group that turned out not to fold. Idempotent: a prior fold's
        ``origin_route_count`` annotation is preserved.
        """
        rep = dict(record)
        prior = rep.get("origin_route_count")
        if not (isinstance(prior, int) and prior > 1):
            rep.setdefault("origin_route_count", 1)
        return rep

    # A group is a REAL origin fold ONLY when it has >=2 members AND >=2 DISTINCT
    # origins; only such a group collapses to one representative carrying every
    # origin. Every other key passes THROUGH in place — a lone record, or (only
    # with degenerate records that lack ``nodes`` or repeat an origin, which the
    # upstream same-source collapse removes before this runs) a multi-member
    # single-origin group. This honours the docstring's "single-origin key passes
    # through / passthrough rows stay in place" promise and guardrail #2 (never
    # DROP a route that was not genuinely folded into ``origin_alternatives``):
    # the previous loop emitted only the FIRST member of any same-key group, which
    # silently dropped the rest of a non-folding group. On real data every
    # story-group member carries a distinct origin, so this is byte-identical
    # there (proven by the engine snapshot + the domain-listing baselines).
    folded_keys = {
        key
        for key, members in groups.items()
        if len(members) >= 2 and len(_distinct_origins(members)) >= 2
    }
    representatives = {key: _build_representative(groups[key]) for key in folded_keys}

    result: list[dict[str, Any]] = []
    emitted: set[tuple[str, tuple[str, ...]]] = set()
    for r in records:
        key = _story_fold_key(r)
        if key not in folded_keys:
            result.append(_passthrough(r))
            continue
        if key in emitted:
            continue  # folded twin — its representative already emitted in place
        emitted.add(key)
        result.append(representatives[key])
    return result


def _first_trust_step_index(core_steps: tuple[tuple[str, str], ...]) -> int | None:
    """Index of the first cross-domain trust step in an attack core, if any."""
    for idx, step in enumerate(core_steps):
        relation = str(step[0] if step else "").strip().lower()
        if relation in _CROSS_DOMAIN_ESCALATION_RELATIONS:
            return idx
    return None


def _trust_relation_indices(relations: tuple[str, ...] | list[str]) -> tuple[int, ...]:
    """Indices of the cross-domain trust-escalation steps in a relation list."""
    return tuple(
        idx
        for idx, rel in enumerate(relations)
        if str(rel or "").strip().lower() in _CROSS_DOMAIN_ESCALATION_RELATIONS
    )


def _route_passes_through_terminal(
    route: Mapping[str, Any], other: Mapping[str, Any]
) -> bool:
    """Whether ``route`` reaches ``other``'s terminal (ends there or passes it).

    The containment filters compare context-insensitive attack cores, which strip
    context hops. A route whose terminal is reached by such a hop (a linked-server
    pivot, a password-reuse group) shares its core with routes that never get
    there; only a route that actually visits that terminal makes it redundant.
    Read from the records' current ``nodes``.
    """
    other_nodes = other.get("nodes")
    route_nodes = route.get("nodes")
    if not isinstance(other_nodes, list) or not other_nodes:
        return True
    if not isinstance(route_nodes, list):
        return True
    terminal = str(other_nodes[-1])
    return any(str(node) == terminal for node in route_nodes)


def _attack_core_contained_in_route(
    inner_core: AttackCore | None,
    outer_core: AttackCore | None,
) -> bool:
    """``inner`` appears whole, contiguous and literal inside ``outer``.

    The containment test of the domain-listing collapse: a strict prefix or a
    strict contiguous sub-sequence of the literal step sequence
    (``attack_core_is_prefix`` / ``attack_core_is_subsequence``).
    """
    return attack_core_is_prefix(inner_core, outer_core) or attack_core_is_subsequence(
        inner_core, outer_core
    )


def filter_contained_paths_for_domain_listing(
    records: list[dict[str, Any]],
    *,
    keep_shortest: bool = False,
    is_hv_terminal: Callable[[dict[str, Any]], bool] | None = None,
    preserve_prefix_paths: bool = False,
    affected_widening_carveout: bool = False,
    node_kind: Callable[[str], str] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Remove paths that are fully contained within another path.

    Args:
        records: Display path records to filter.
        keep_shortest: When False (default / domain scope), keep the longest
            path and remove shorter ones that are strict contiguous sub-paths of
            it — giving the most holistic attack chain view.  When True
            (owned / principals multi-user scope), keep the shortest path and
            remove longer paths that contain it — giving the most direct route
            to exploitation from already-compromised principals.
        is_hv_terminal: Optional callable returning True when a record's
            terminal node is high-value / tier-0.  Only used with
            ``keep_shortest=True``.  In that mode (F5) matching is
            CONTEXT-INSENSITIVE (records are compared on their non-contextual
            attack core — MemberOf/structural relations stripped, ``X→DumpLSA→X``
            self-loops collapsed) and dominance follows the 4-tier
            domain-compromise total order (T4 Domain object > T3 direct-breaker
            group > T2 enabler > T1 host) via ``domain_compromise_tier_from_record``.
            The sort processes the highest domain-compromise tier first, then
            ``is_hv_terminal``, then shorter length, so a truncated lower-tier
            subpath never shadows the longer higher-tier kill chain, and a
            Domain-object (T4) prefix is never trimmed against a lower-tier
            super-path.  An HV terminal is never dropped in Pass 2.
        preserve_prefix_paths: When True (non-domain scopes) in the ``keep_longest``
            branch, a longer path is only considered redundant if the matching
            sub-sequence ends at the **same terminal node** as the longer path.
            This prevents dropping ``A→B`` just because ``A→B→C`` exists — B and C
            are different exploitable targets.  When False (domain scope), all
            sub-sequences are marked as covered/shadowed regardless of their
            terminal, giving the most compact holistic view.  In the
            ``keep_shortest`` branch this flag no longer gates matching — the
            attack-core comparison already ignores context hops.
    """
    if len(records) <= 1:
        return records, 0

    def _settle_and_fold(
        ledger: KeptSetLedger, recheck: Recheck
    ) -> tuple[list[dict[str, Any]], int]:
        """Settle the containment drops, then fold authenticated twins (domain listing).

        Every drop is judged against the KEPT set (``KeptSetLedger``): a record
        that ends dropped never drops another. The fold of interchangeable
        authenticated twins (``collapse_equivalent_authenticated_routes``) is
        part of the same run, so a twin it folds away counts as dropped too: a
        record contained only in folded twins is judged again and reinstated
        when no kept record drops it. The fold runs over the kept records plus
        the twins it already folded, so its counts stay whole.

        The fold is status-aware: twins that share an ``_authenticated_collapse_key``
        (same source, terminal, and remediable fix-set) but differ only in an
        interchangeable middle pivot fold to ONE executed-preferring
        representative, which widens ``affected`` to their union. Gated to the
        domain-listing SSOT (``affected_widening_carveout=True``, set only by
        ``filter_domain_listing_paths`` for domain scope); the
        owned/user/principals callers never pass it.
        """
        order = ledger.records
        fold_members: dict[int, dict[str, Any]] = {}
        while True:
            kept = ledger.settle(recheck=recheck)
            if not affected_widening_carveout:
                return kept, len(order) - len(kept)
            kept_ids = {id(record) for record in kept}
            fold_input = [
                record
                for record in order
                if id(record) in kept_ids or id(record) in fold_members
            ]
            folds: list[tuple[dict[str, Any], dict[str, Any]]] = []
            collapsed = collapse_equivalent_authenticated_routes(
                fold_input, node_kind=node_kind, folded_into=folds
            )
            new_folds = [
                (member, representative)
                for member, representative in folds
                if id(member) not in fold_members
            ]
            if not new_folds:
                return collapsed, len(order) - len(collapsed)
            for member, representative in new_folds:
                fold_members[id(member)] = member
                ledger.drop(member, [representative])

    normalized: list[tuple[tuple[str, ...], tuple[str, ...], dict[str, Any]]] = []
    for record in records:
        sig = _display_record_exact_signature(record)
        if sig is None:
            continue
        nodes_t, rels_t = sig
        normalized.append((nodes_t, rels_t, record))

    if not keep_shortest:
        # Domain mode: process longest-first; mark strict sub-paths as covered.
        #
        # preserve_prefix_paths=True  (non-domain callers): only sub-sequences
        #   ending at the same terminal as the kept path are shadowed.  These are
        #   exactly the strict suffixes of the kept path — O(L) per path.
        #
        # preserve_prefix_paths=False (domain scope): all strict contiguous
        #   sub-sequences are shadowed — O(L²) per path but unavoidable for the
        #   holistic domain view.
        normalized.sort(key=lambda item: len(item[1]), reverse=True)
        # ``affected_widening_carveout``: track the MAX affected-principal count
        # among the KEPT super-paths that cover each signature. A shorter sub-path
        # that reaches strictly MORE principals than every super-path covering it
        # is a broader finding — it must be rescued, not collapsed into the longer,
        # narrower chain. This is the SAME "more affected wins" doctrine the
        # keep_shortest branch already applies; extending it here removes the
        # historical asymmetry where keep_longest silently buried a broad, often
        # PROVEN path (e.g. `DOMAIN USERS → ESC1 → DA`, 13 affected) inside a long
        # single-principal chain that merely PASSES THROUGH Domain Users (1
        # affected). Without the carve-out ``covered`` is a plain containment set
        # (legacy holistic behaviour, byte-identical).
        # Value is ``(max_affected, best_proof_rank_at_that_affected)``: the MAX
        # affected-principal count among the kept super-paths covering each
        # signature, and — at that max-affected level — the BEST (lowest, i.e. most
        # proven) proof rank among those covering supers. The proof rank feeds the
        # proof-aware tiebreak below.
        covered: dict[
            tuple[tuple[str, ...], tuple[str, ...]], tuple[int, int]
        ] = {}

        def _mark_covered(
            sub: tuple[tuple[str, ...], tuple[str, ...]], aff: int, rank: int
        ) -> None:
            prev = covered.get(sub)
            if prev is None or aff > prev[0]:
                covered[sub] = (aff, rank)
            elif aff == prev[0]:
                # Same max-affected level — keep the most-proven (lowest) rank.
                covered[sub] = (aff, min(prev[1], rank))

        # Sub-paths covered ONLY by super-paths that carry a cross-domain trust
        # step, and that carry that step themselves.
        covered_by_trust: dict[
            tuple[tuple[str, ...], tuple[str, ...]], tuple[int, int]
        ] = {}

        # Strict SUFFIXES of kept whole-population super-paths, with the widest
        # such super's account count. A whole-population route that one of them
        # merely passes through on its way to the same terminal is the broader
        # finding of the two (whole-population sources are equals, and the
        # shorter route needs no detour), so it is rescued on a TIE as well.
        covered_by_population_suffix: dict[
            tuple[tuple[str, ...], tuple[str, ...]], int
        ] = {}

        def _mark_covered_by_trust(
            sub: tuple[tuple[str, ...], tuple[str, ...]], aff: int, rank: int
        ) -> None:
            prev = covered_by_trust.get(sub)
            if prev is None or aff > prev[0]:
                covered_by_trust[sub] = (aff, rank)
            elif aff == prev[0]:
                covered_by_trust[sub] = (aff, min(prev[1], rank))

        # Pass 1 — longest-first: keep the longest path and drop its strict
        # sub-paths, rescuing a broader-origin / more-proven sub-path (the
        # affected-widening carve-out). ``kept_entries`` carries each survivor with
        # its literal signature so Pass 2 (below) can find, for a kept LONG path,
        # the kept SHORTER sub-paths that dominate it.
        # Every kept super-path that covers each sub-signature, with how it
        # covers it (``plain`` / ``trust``, and whether it is a whole-population
        # suffix), so a removal can be judged again against the KEPT set once
        # Pass 2 has dropped some of those supers.
        cover_sources: dict[
            tuple[tuple[str, ...], tuple[str, ...]],
            list[tuple[dict[str, Any], int, int, str, bool]],
        ] = {}

        def _pass1_removes(
            record: dict[str, Any],
            sig: tuple[tuple[str, ...], tuple[str, ...]],
            cover: tuple[int, int] | None,
            trust_cover: tuple[int, int] | None,
            population_suffix: bool,
        ) -> bool:
            """Whether the covering supers (``cover``) remove ``record`` (Pass 1)."""
            # A route with no cross-domain trust step is never covered by a
            # longer route that adds one (``covered_by_trust``): stopping at a
            # domain and crossing its trust are two root causes with two fixes.
            if _trust_relation_indices(sig[1]):
                if trust_cover is not None and (
                    cover is None or trust_cover[0] > cover[0]
                    or (trust_cover[0] == cover[0] and trust_cover[1] < cover[1])
                ):
                    cover = trust_cover
            if cover is None:
                return False
            cov_aff, cov_rank = cover
            sub_aff = _record_affected_principal_count(record)
            if affected_widening_carveout:
                if sub_aff > cov_aff:
                    # Broader-origin sub-path (strictly more affected than every
                    # kept super-path covering it) — strictly-more wins.
                    return False
                if (
                    sub_aff == cov_aff
                    and _path_proof_rank(record) == 0
                    and cov_rank != 0
                ):
                    # Proof-aware tiebreak on an affected TIE: this sub-path is
                    # FULLY-EXECUTED while the covering super at the max-affected
                    # level is NOT — rescue it so a proven route is never buried
                    # inside a longer non-executed chain. Fires ONLY on equality;
                    # strictly-more still wins above, owned/principals never reach
                    # here (flag off).
                    return False
                if (
                    _record_is_whole_population(record)
                    and population_suffix
                    and sub_aff >= cov_aff
                ):
                    # A whole-population route that a longer whole-population
                    # chain only passes through: the short route is the
                    # finding, the chain a detour to the same terminal.
                    return False
            return True

        kept_entries: list[
            tuple[tuple[str, ...], tuple[str, ...], dict[str, Any]]
        ] = []
        ledger = KeptSetLedger([entry[2] for entry in normalized])
        sig_by_id = {id(record): (nodes_t, rels_t) for nodes_t, rels_t, record in normalized}
        for nodes_t, rels_t, record in normalized:
            sig = (nodes_t, rels_t)
            if _pass1_removes(
                record,
                sig,
                covered.get(sig),
                covered_by_trust.get(sig),
                sig in covered_by_population_suffix,
            ):
                ledger.drop(
                    record, [source[0] for source in cover_sources.get(sig, ())]
                )
                continue
            kept_entries.append((nodes_t, rels_t, record))
            rel_len = len(rels_t)
            if rel_len <= 0:
                continue
            aff = _record_affected_principal_count(record)
            rank = _path_proof_rank(record)
            trust_idx = _trust_relation_indices(rels_t)
            is_population_super = affected_widening_carveout and _record_is_whole_population(record)

            def _mark(start: int, end: int) -> None:
                sub = (nodes_t[start : end + 1], rels_t[start:end])
                if trust_idx and any(start <= i < end for i in trust_idx):
                    _mark_covered_by_trust(sub, aff, rank)
                    cover_sources.setdefault(sub, []).append(
                        (record, aff, rank, "trust", False)
                    )
                elif trust_idx:
                    # The sub-path stops before (or starts after) the trust step:
                    # it is a different finding from this super-path, never
                    # covered by it.
                    return
                else:
                    _mark_covered(sub, aff, rank)
                    population_suffix = is_population_super and end == rel_len
                    if population_suffix:
                        prev = covered_by_population_suffix.get(sub)
                        if prev is None or aff > prev:
                            covered_by_population_suffix[sub] = aff
                    cover_sources.setdefault(sub, []).append(
                        (record, aff, rank, "plain", population_suffix)
                    )

            if preserve_prefix_paths:
                # O(L): only strict suffixes share the same terminal by definition.
                # s=0 would be the full path itself — start from 1.
                for s in range(1, rel_len):
                    _mark(s, rel_len)
            else:
                # O(L²): mark every strict contiguous sub-sequence as covered.
                for start in range(0, rel_len):
                    for end in range(start + 1, rel_len + 1):
                        if end - start >= rel_len:
                            continue
                        _mark(start, end)

        # Pass 2 (the MIRROR of the keep_shortest branch's Pass 2) — remove a
        # LONGER kept path A when a SHORTER kept path B (a strict sub-path of A on
        # the SAME literal-signature containment Pass 1 uses) DOMINATES it on the
        # ladder, so keep_longest is no longer structurally unable to drop a
        # redundant long path:
        #   1. B reaches a strictly HIGHER domain-compromise tier than A → drop A
        #      (a shorter route that already achieves more domain impact; a T4
        #      Domain-object A is never dropped — nothing out-ranks T4).
        #   2. same tier + same terminal (B is a suffix of A) + B affects strictly
        #      MORE principals → drop the narrow long twin; the broad short finding
        #      carries the blast-radius headline.
        #   3. same tier + same terminal + affected TIE + B fully-executed while A
        #      is not → drop the non-executed long twin so the proven route wins.
        # Invariant carried verbatim from Pass 1 / the keep_shortest branch: a
        # PROVEN unauthenticated-reachable foothold A is never dropped for an
        # authenticated B lacking the flag. HV-terminal protection is respected by
        # construction — A is only ever dropped by broader / higher-tier / proven
        # dominance, never by bare length. Domain-listing scope ONLY
        # (``affected_widening_carveout``); the non-domain keep_longest callers pass
        # the flag off and get Pass-1-only behaviour, byte-identical to before.
        def _merge_cover(current: tuple[int, int] | None, aff: int, rank: int) -> tuple[int, int]:
            """Widest affected cover first, then the best proof rank among equals."""
            if current is None:
                return (aff, rank)
            best_aff, best_rank = current
            if aff > best_aff:
                return (aff, rank)
            if aff == best_aff:
                return (aff, min(best_rank, rank))
            return current

        def _longest_pass1_reasons(
            record: dict[str, Any], is_kept: Callable[[dict[str, Any]], bool]
        ) -> list[dict[str, Any]]:
            """The kept supers that remove ``record`` under the Pass-1 rule."""
            sig = sig_by_id[id(record)]
            cover: tuple[int, int] | None = None
            trust_cover: tuple[int, int] | None = None
            population_suffix = False
            sources: list[dict[str, Any]] = []
            for source, aff, rank, kind, pop in cover_sources.get(sig, ()):
                if not is_kept(source):
                    continue
                sources.append(source)
                if kind == "trust":
                    trust_cover = _merge_cover(trust_cover, aff, rank)
                else:
                    cover = _merge_cover(cover, aff, rank)
                    population_suffix = population_suffix or pop
            if _pass1_removes(record, sig, cover, trust_cover, population_suffix):
                return sources
            return []

        if not affected_widening_carveout or len(kept_entries) <= 1:
            return _settle_and_fold(ledger, _longest_pass1_reasons)

        kept_sig_index: dict[
            tuple[tuple[str, ...], tuple[str, ...]],
            list[tuple[tuple[str, ...], tuple[str, ...], dict[str, Any]]],
        ] = {}
        for entry in kept_entries:
            kept_sig_index.setdefault((entry[0], entry[1]), []).append(entry)

        def _longest_dominators(
            a_nodes: tuple[str, ...],
            a_rels: tuple[str, ...],
            record: dict[str, Any],
            is_kept: Callable[[dict[str, Any]], bool],
        ) -> list[dict[str, Any]]:
            """The KEPT shorter sub-paths that dominate ``record`` (Pass 2)."""
            a_rel_len = len(a_rels)
            dominators: list[dict[str, Any]] = []
            if a_rel_len > 0:
                a_tier = domain_compromise_tier_from_record(record)
                a_terminal = a_nodes[-1] if a_nodes else None
                a_aff = _record_affected_principal_count(record)
                a_proof = _path_proof_rank(record)
                a_unauth = _record_is_unauthenticated_reachable(record)
                a_has_trust = bool(_trust_relation_indices(a_rels))
                a_population = _record_is_whole_population(record)
                probed: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
                for start in range(0, a_rel_len):
                    for end in range(start + 1, a_rel_len + 1):
                        if end - start >= a_rel_len:
                            continue  # strict sub-sequence only (never A itself)
                        sub_sig = (a_nodes[start : end + 1], a_rels[start:end])
                        if sub_sig in probed:
                            continue
                        probed.add(sub_sig)
                        bucket = kept_sig_index.get(sub_sig)
                        if not bucket:
                            continue
                        for b_nodes, b_rels, other in bucket:
                            if other is record or not is_kept(other):
                                continue
                            # A trust-escalation route is never collapsed into a
                            # shorter route without that trust step.
                            if a_has_trust and not _trust_relation_indices(b_rels):
                                continue
                            # Never drop a proven no-credential foothold for an
                            # authenticated twin that lacks the flag.
                            if a_unauth and not _record_is_unauthenticated_reachable(
                                other
                            ):
                                continue
                            b_tier = domain_compromise_tier_from_record(other)
                            if b_tier > a_tier:
                                dominators.append(other)
                                continue
                            if b_tier == a_tier and (
                                (b_nodes[-1] if b_nodes else None) == a_terminal
                            ):
                                b_aff = _record_affected_principal_count(other)
                                if b_aff > a_aff:
                                    dominators.append(other)
                                    continue
                                if (
                                    a_population
                                    and _record_is_whole_population(other)
                                    and b_aff >= a_aff
                                ):
                                    # Whole-population sources are equals: the
                                    # chain that passes through B's source to the
                                    # same terminal yields to B.
                                    dominators.append(other)
                                    continue
                                if (
                                    b_aff == a_aff
                                    and _path_proof_rank(other) == 0
                                    and a_proof != 0
                                ):
                                    dominators.append(other)
                                    continue
            return dominators

        # Pass 2, decided against the KEPT set: a dominating sub-path is strictly
        # shorter than what it dominates, so deciding the shortest records first
        # settles every possible dominator before it is read, and a record Pass 2
        # drops never drops another.
        pass2_order = sorted(
            range(len(kept_entries)),
            key=lambda index: (len(kept_entries[index][1]), index),
        )
        for index in pass2_order:
            a_nodes, a_rels, record = kept_entries[index]
            dominators = _longest_dominators(a_nodes, a_rels, record, ledger.is_kept)
            if dominators:
                ledger.drop(record, dominators)

        def _longest_reasons(
            record: dict[str, Any], is_kept: Callable[[dict[str, Any]], bool]
        ) -> list[dict[str, Any]]:
            """Both Pass rules, judged against the records ``is_kept`` accepts."""
            nodes_t, rels_t = sig_by_id[id(record)]
            return _longest_pass1_reasons(record, is_kept) + _longest_dominators(
                nodes_t, rels_t, record, is_kept
            )

        return _settle_and_fold(ledger, _longest_reasons)
    else:
        # keep_shortest ladder — the domain-listing keep_shortest mode AND the
        # owned/user/principals callers. Matching is CONTEXT-INSENSITIVE (F5 Fix #1):
        # two paths are compared on their non-contextual attack core
        # (``attack_core_signature`` — MemberOf/structural relations stripped,
        # ``X→DumpLSA→X`` self-loops collapsed), NOT the literal node/rel arrays.
        # Dominance uses the 4-tier domain-compromise total order (F5 Fix #2): T4
        # Domain object > T3 direct-breaker group > T2 enabler > T1 host, gated to an
        # attack-core containment relationship, and — under the domain-listing SSOT —
        # never dropping an INDEPENDENT distinct terminal (``independent_terminals``),
        # so a computer a bigger kill chain merely transits is preserved as its own
        # finding instead of being buried.
        #
        # Sort key (process the record that should be KEPT first):
        #   (-domain_compromise_tier, not is_hv, length)
        # Highest domain-compromise tier first (a T4 Domain-object path is kept
        # before any truncated T3/T1 subpath can shadow it), then the legacy
        # ``is_hv_terminal`` flag, then shorter length wins the tie.
        def _entry_core(record: dict[str, Any]) -> AttackCore | None:
            nodes = record.get("nodes")
            rels = record.get("relations")
            if not isinstance(nodes, list) or not isinstance(rels, list):
                return None
            return attack_core_signature(nodes, rels)

        cores_by_id: dict[int, AttackCore | None] = {}
        tiers_by_id: dict[int, int] = {}
        # A route that crosses a domain trust (CrossOrgTgtDelegation, RaiseChild)
        # and a route that does not are two root causes with two fixes: neither is
        # ever collapsed into the other, in either pass.
        has_trust_by_id: dict[int, bool] = {}
        for _nt, _rt, record in normalized:
            cores_by_id[id(record)] = _entry_core(record)
            tiers_by_id[id(record)] = domain_compromise_tier_from_record(record)
            has_trust_by_id[id(record)] = bool(_trust_relation_indices(_rt))

        # DISTINCT-TERMINAL preservation set (domain listing only). A terminal is an
        # INDEPENDENT finding — a separately compromisable target, not a mere waypoint
        # a bigger kill chain pivots through — iff it has at least ONE route whose
        # attack core is NOT contained (prefix/sub-sequence) in any strictly-HIGHER
        # domain-compromise-tier path's core. A terminal ALL of whose routes are
        # subsumed by a higher-tier chain (e.g. a computer the domain kill-chain merely
        # transits) is a pure waypoint and stays folded into that chain. This set is
        # what makes the two modes agree on WHICH terminals survive: without it,
        # keep_shortest silently buried an independent terminal (its short route is a
        # sub-sequence of the transiting chain) that keep_longest keeps via that
        # terminal's own longer independent route — a real coverage loss on a fan-out
        # domain. Only the cross-terminal tier dominance in Pass 2 consults it, and
        # only under the domain-listing SSOT (``affected_widening_carveout``); the
        # owned/user/principals callers never build it (they keep the legacy
        # most-direct cross-terminal collapse, byte-identical). Indexed sub-quadratically
        # by the endpoint pair, mirroring the Pass-2 ``super_by_endpoints`` pattern.
        independent_terminals: set[str] = set()
        # Per-record: is this route's attack core SUBSUMED (prefix/sub-sequence) by a
        # strictly-HIGHER domain-compromise-tier path's core? A subsumed route is a mere
        # segment of a bigger kill chain; a NON-subsumed route reaches its terminal by a
        # path no bigger chain contains. Consumed by (a) the ``independent_terminals`` set
        # below and (b) the representative-selection sort tiebreak — see ``_sort_key``.
        subsumed_by_id: dict[int, bool] = {}
        if affected_widening_carveout:
            higher_by_endpoints: dict[
                tuple[tuple[str, ...], tuple[str, ...]],
                list[tuple[AttackCore, int, dict[str, Any]]],
            ] = {}
            for _nt, _rt, record in normalized:
                b_core = cores_by_id[id(record)]
                if b_core is None or not b_core[1]:
                    continue
                b_tier = tiers_by_id[id(record)]
                b_steps = b_core[1]
                n_b = len(b_steps)
                seen_pairs: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
                for i in range(n_b):
                    for j in range(i, n_b):
                        endpoints = (b_steps[i], b_steps[j])
                        if endpoints in seen_pairs:
                            continue
                        seen_pairs.add(endpoints)
                        higher_by_endpoints.setdefault(endpoints, []).append(
                            (b_core, b_tier, record)
                        )
            for _nt, _rt, record in normalized:
                a_core = cores_by_id[id(record)]
                if a_core is None or not a_core[1]:
                    subsumed_by_id[id(record)] = False
                    continue
                a_tier = tiers_by_id[id(record)]
                a_endpoints = (a_core[1][0], a_core[1][-1])
                subsumed = False
                for b_core, b_tier, b_record in higher_by_endpoints.get(
                    a_endpoints, ()
                ):
                    if b_tier <= a_tier or b_core is a_core:
                        continue
                    if _attack_core_contained_in_route(a_core, b_core):
                        subsumed = True
                        break
                subsumed_by_id[id(record)] = subsumed
            for nodes_t, _rt, record in normalized:
                terminal = nodes_t[-1] if nodes_t else None
                if terminal is None:
                    continue
                if not subsumed_by_id.get(id(record), False):
                    independent_terminals.add(terminal)

        def _sort_key(
            item: tuple[tuple[str, ...], tuple[str, ...], dict[str, Any]],
        ) -> tuple[int, bool, bool, int]:
            record = item[2]
            dct = tiers_by_id[id(record)]
            not_hv = (
                (not is_hv_terminal(record)) if is_hv_terminal is not None else True
            )
            # Representative selection: among the routes to a terminal, PREFER a route
            # whose core is NOT subsumed by a bigger kill chain — so an INDEPENDENT
            # terminal is represented by its OWN independent route, not by a segment of
            # the chain that transits it. Without this, keep_shortest keeps the terminal's
            # shortest route, which for such a terminal is often a leading prefix of the
            # transiting chain; every downstream stage that recomputes independence (the
            # second, service-layer collapse; the prefix filter 6b) then sees only that
            # prefix, judges the terminal a mere waypoint, and re-buries it — so the fix
            # would hold at this stage but be lost in the full pipeline. Making the
            # representative self-evidently independent survives every later stage. Domain
            # listing only (``subsumed_by_id`` is populated iff the carve-out is on); with
            # the carve-out off the map is empty → ``False`` for all → byte-identical.
            subsumed = subsumed_by_id.get(id(record), False)
            return (-dct, not_hv, subsumed, len(item[1]))

        normalized.sort(key=_sort_key)
        # Pass 1 — drop a candidate B when an already-kept A's attack core is a
        # contiguous sub-sequence (or prefix) of B's, UNLESS B reaches a strictly
        # higher domain-compromise tier than the kept A (then B carries genuinely
        # more domain impact and is preserved — the kept A becomes a redundant
        # prefix removed in Pass 2 instead).  ``preserve_prefix_paths`` only
        # influences the legacy literal mode; on the attack core a prefix and a
        # same-terminal suffix coincide because context hops are already stripped.
        kept_entries: list[tuple[AttackCore | None, dict[str, Any]]] = []
        # Sub-quadratic scheduling index (byte-identical to the naive all-pairs
        # scan).  A kept sub-path is CONTAINED (prefix OR contiguous sub-sequence)
        # in the candidate only when its step tuple is a contiguous block of the
        # candidate's — which forces BOTH its first AND its last actionable step to
        # appear (at the block's two ends) among the candidate's steps.  Indexing
        # kept cores by the ``(first_step, last_step)`` ENDPOINT pair (not the
        # first step alone) is what tames the sibling-pivot explosion: thousands of
        # near-duplicate paths that share the same first step (e.g. one source
        # roasting every service account — ``… → Kerberoast → SVC_i``) land in the
        # SAME first-step bucket, so a first-step index still tests every sibling
        # against every other (O(N²)); their DISTINCT terminals give distinct
        # endpoint pairs, so the endpoint index buckets them apart and each
        # candidate only tests the few kept cores that could actually contain-match.
        # A contained kept core with endpoints ``(k0, km)`` sits at some contiguous
        # offset in the candidate, so ``(k0, km)`` is one of the candidate's own
        # ``(steps[i], steps[j]), i <= j`` endpoint pairs — the candidate probes
        # exactly those, so no true containment is skipped.  The predicate and the
        # tier/terminal guards below are unchanged; only the set of pairs they run
        # on is pruned, and ``is_super_path`` is an existence (OR) over the
        # qualifying kept paths, so the pruned iteration order does not change it.
        kept_by_endpoints: dict[
            tuple[tuple[str, ...], tuple[str, ...]],
            list[tuple[AttackCore, dict[str, Any]]],
        ] = {}
        ledger = KeptSetLedger([entry[2] for entry in normalized])
        terminal_of_id: dict[int, str | None] = {
            id(record): (nodes_t[-1] if nodes_t else None)
            for nodes_t, _rt, record in normalized
        }

        def _shortest_pass1_reasons(
            record: dict[str, Any], is_kept: Callable[[dict[str, Any]], bool]
        ) -> list[dict[str, Any]]:
            """The kept sub-paths that remove ``record`` under the Pass-1 rule."""
            cand_core = cores_by_id[id(record)]
            cand_tier = tiers_by_id[id(record)]
            cand_terminal = terminal_of_id.get(id(record))
            killers: list[dict[str, Any]] = []
            if cand_core is not None and cand_core[1]:
                cand_steps = cand_core[1]
                n_cand_steps = len(cand_steps)
                probed_endpoints: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
                for i in range(n_cand_steps):
                    for j in range(i, n_cand_steps):
                        endpoints = (cand_steps[i], cand_steps[j])
                        if endpoints in probed_endpoints:
                            continue
                        probed_endpoints.add(endpoints)
                        bucket = kept_by_endpoints.get(endpoints)
                        if not bucket:
                            continue
                        for kept_core, kept_rec in bucket:
                            if not is_kept(kept_rec):
                                continue
                            if has_trust_by_id[id(record)] != has_trust_by_id[
                                id(kept_rec)
                            ]:
                                continue
                            if not _attack_core_contained_in_route(
                                kept_core, cand_core
                            ):
                                continue
                            # The candidate is a longer route THROUGH the kept one
                            # only if it passes through the kept route's terminal
                            # (the core strips the context hop that can reach it).
                            if not _route_passes_through_terminal(record, kept_rec):
                                continue
                            kept_tier = tiers_by_id[id(kept_rec)]
                            # Keep the longer candidate when it reaches a strictly higher
                            # domain-compromise tier than the kept sub-path.
                            if cand_tier > kept_tier:
                                continue
                            # Keep the longer candidate when it reaches a DISTINCT terminal
                            # of EQUAL domain-compromise tier: it is a separately
                            # compromisable target, not merely a longer route to the same
                            # place.  (Vintage: ``FS01$→…→GMSA01$`` is a prefix of three
                            # distinct equal-tier service-account terminals SVC_ARK /
                            # SVC_LDAP / SVC_SQL — all three must survive, not collapse into
                            # the bare GMSA01$ prefix.)  The redundant bare prefix is
                            # dropped in Pass 2 instead.  Same-terminal longer routes still
                            # collapse here, and a lower-tier wander past the kept terminal
                            # (cand_tier < kept_tier) still collapses as noise.
                            if (
                                cand_tier == kept_tier
                                and cand_terminal is not None
                                and cand_terminal
                                != terminal_of_id.get(id(kept_rec))
                            ):
                                continue
                            # Keep the longer candidate when it reaches the SAME terminal
                            # at EQUAL tier but from a strictly BROADER origin — a larger
                            # affected-principal population.  The extra leading prefix
                            # (e.g. DOMAIN USERS -> Kerberoast -> ... -> domain, 14
                            # affected) widens "who can walk this" vs the single-principal
                            # suffix (1 affected); that is headline blast-radius value, not
                            # redundant length.  Domain-listing scope only
                            # (``affected_widening_carveout``); the redundant narrow twin is
                            # dropped in Pass 2.  Owned/principals keep the direct route.
                            if (
                                affected_widening_carveout
                                and cand_tier == kept_tier
                                and _record_affected_principal_count(record)
                                > _record_affected_principal_count(kept_rec)
                            ):
                                continue
                            # Proof-aware tiebreak on an affected TIE (mirrors the
                            # broader-origin carve-out above, on EQUALITY): keep the
                            # longer candidate when it is FULLY-EXECUTED while the
                            # kept sub-path it would collapse into is NOT — so a
                            # proven route is never buried by a shorter non-executed
                            # twin of equal blast radius. The redundant non-executed
                            # sub is dropped in Pass 2. Domain-listing scope only.
                            if (
                                affected_widening_carveout
                                and cand_tier == kept_tier
                                and _record_affected_principal_count(record)
                                == _record_affected_principal_count(kept_rec)
                                and _path_proof_rank(record) == 0
                                and _path_proof_rank(kept_rec) != 0
                            ):
                                continue
                            # Belt-and-suspenders: never collapse a PROVEN
                            # no-credential foothold (the Unauthenticated entry)
                            # into an authenticated subpath that lacks the flag. A
                            # no-cred path is never redundant to a credentialed twin
                            # — the MAXIMUM-EXPOSURE affected count already wins the
                            # carveout above; this is the safety net for any
                            # topology where the count did not dominate.
                            if _record_is_unauthenticated_reachable(
                                record
                            ) and not _record_is_unauthenticated_reachable(kept_rec):
                                continue
                            killers.append(kept_rec)
            return killers

        for nodes_t, rels_t, record in normalized:
            cand_core = cores_by_id[id(record)]
            killers = _shortest_pass1_reasons(record, ledger.is_kept)
            if killers:
                ledger.drop(record, killers)
            else:
                kept_entries.append((cand_core, record))
                # Index this kept path by its ``(first_step, last_step)`` endpoint
                # pair so later candidates can find it as a possible contained
                # sub-path via one bucket lookup.  Empty-step cores never
                # contain-match (the predicates guard ``n == 0``), so skip them.
                if cand_core is not None and cand_core[1]:
                    endpoint_key = (cand_core[1][0], cand_core[1][-1])
                    kept_by_endpoints.setdefault(endpoint_key, []).append(
                        (cand_core, record)
                    )

        # Pass 2 — remove a kept path A when a kept super-path B strictly contains
        # A's attack core as a prefix/sub-sequence AND B's domain-compromise tier is
        # >= A's (the 4-tier total order, F5 Fix #2 — replaces the lane-based
        # ``tier_dominates`` guard).  Carve-out: an HV terminal is never dropped
        # (legacy ``is_hv_terminal``).  Effects:
        #   • a T3 ``…→Domain Controllers`` prefix is dropped by the T4
        #     ``…→DCSync→Domain`` super-path it prefixes (4 >= 3);
        #   • a T4 Domain-object prefix is NEVER dropped by a longer T1-host
        #     super-path (1 >= 4 is False) — preserves the F2 anti-regression.
        # Sub-quadratic scheduling index (byte-identical to the naive all-pairs
        # scan).  Path A is dominated only by a super-path B that CONTAINS A's core
        # (prefix OR contiguous sub-sequence) — which forces A's FIRST and LAST
        # steps to sit at the two ends of a contiguous block of B's steps, i.e.
        # ``(a_first, a_last)`` is one of B's own ``(steps[i], steps[j]), i <= j``
        # endpoint pairs.  Indexing every kept super-path B under ALL its endpoint
        # pairs lets a given A find its dominators with ONE bucket lookup instead of
        # scanning every B that merely shares A's first step — the same
        # sibling-pivot fan-out (all siblings share a first step) that the by-step
        # index degraded to O(N²).  ``dominated`` is an existence (OR) over
        # qualifying B's, so the pruned iteration order does not change it.
        super_by_endpoints: dict[
            tuple[tuple[str, ...], tuple[str, ...]],
            list[tuple[AttackCore, dict[str, Any]]],
        ] = {}
        for b_core, other in kept_entries:
            if b_core is None or not b_core[1]:
                continue
            b_steps = b_core[1]
            n_b_steps = len(b_steps)
            seen_b_endpoints: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
            for i in range(n_b_steps):
                for j in range(i, n_b_steps):
                    endpoints = (b_steps[i], b_steps[j])
                    if endpoints in seen_b_endpoints:
                        continue
                    seen_b_endpoints.add(endpoints)
                    super_by_endpoints.setdefault(endpoints, []).append((b_core, other))
        # Every node each kept route visits, and where it ends, read from the
        # record's CURRENT ``nodes`` (the cached exact signature can predate a
        # stage that rewrote the record): a route that ends at a DIFFERENT
        # terminal can only be a waypoint of B when B actually passes through it.
        def _record_nodes(record: dict[str, Any]) -> list[str]:
            nodes = record.get("nodes")
            return [str(n) for n in nodes] if isinstance(nodes, list) else []

        visited_by_id: dict[int, frozenset[str]] = {
            id(record): frozenset(_record_nodes(record)) for _nt, _rt, record in normalized
        }
        end_by_id: dict[int, str | None] = {
            id(record): (_record_nodes(record) or [None])[-1]
            for _nt, _rt, record in normalized
        }
        def _shortest_dominators(
            record: dict[str, Any], is_kept: Callable[[dict[str, Any]], bool]
        ) -> list[dict[str, Any]]:
            """The KEPT super-paths that dominate ``record`` (the Pass-2 rule)."""
            a_core = cores_by_id[id(record)]
            dominators: list[dict[str, Any]] = []
            if a_core is None or not a_core[1]:
                return dominators
            a_tier = tiers_by_id[id(record)]
            a_terminal = terminal_of_id.get(id(record))
            rec_is_hv = is_hv_terminal(record) if is_hv_terminal is not None else False
            a_aff = _record_affected_principal_count(record)
            a_endpoints = (a_core[1][0], a_core[1][-1])
            for b_core, other in super_by_endpoints.get(a_endpoints, ()):
                if other is record or not is_kept(other):
                    continue
                if has_trust_by_id[id(other)] != has_trust_by_id[id(record)]:
                    continue
                if not _attack_core_contained_in_route(a_core, b_core):
                    continue
                # Belt-and-suspenders: a PROVEN no-credential foothold is never
                # dominated by an authenticated super-path that lacks the flag.
                if _record_is_unauthenticated_reachable(
                    record
                ) and not _record_is_unauthenticated_reachable(other):
                    continue
                # A different-terminal route is redundant only as a WAYPOINT of
                # B, which requires B to pass through A's terminal. The attack
                # core strips context hops, so A's core can be contained in B's
                # even when A's terminal is reached by a context hop B never
                # takes (a password-reuse group behind a roasted account): then
                # A's terminal is a separate finding, and dropping it loses it.
                a_end = end_by_id.get(id(record))
                if (
                    a_end is not None
                    and end_by_id.get(id(other)) != a_end
                    and a_end not in visited_by_id.get(id(other), frozenset())
                ):
                    continue
                b_tier = tiers_by_id[id(other)]
                if rec_is_hv:
                    # HV terminal stays protected (legacy) EXCEPT from a
                    # broader-origin twin of the SAME compromise: same terminal,
                    # same tier, strictly more affected principals.  Then the
                    # narrow twin is redundant and the broad path carries the
                    # blast-radius headline.  Domain-listing scope only — with the
                    # carve-out off this branch never fires, so an HV terminal is
                    # never dominated (byte-identical to the legacy guard).
                    if (
                        affected_widening_carveout
                        and b_tier == a_tier
                        and terminal_of_id.get(id(other)) == a_terminal
                        and _record_affected_principal_count(other) > a_aff
                    ):
                        dominators.append(other)
                        continue
                    # Proof-aware tiebreak on an affected TIE (mirrors the
                    # broader-origin carve-out above, on EQUALITY): drop this
                    # non-executed HV twin in favour of a FULLY-EXECUTED super
                    # of the same terminal/tier and equal blast radius, so the
                    # proven route is the one that survives. Domain-listing
                    # scope only — off, this branch never fires (byte-identical
                    # to the legacy HV protection).
                    if (
                        affected_widening_carveout
                        and b_tier == a_tier
                        and terminal_of_id.get(id(other)) == a_terminal
                        and _record_affected_principal_count(other) == a_aff
                        and _path_proof_rank(record) != 0
                        and _path_proof_rank(other) == 0
                    ):
                        dominators.append(other)
                        continue
                    continue
                # DISTINCT-TERMINAL HARD GATE (domain listing only). A shorter path
                # A whose core is contained in the higher/equal-tier super-path B is
                # normally a redundant route and is dropped here. But when A ends at a
                # DIFFERENT terminal that is an INDEPENDENT finding (reachable by a
                # route no bigger chain subsumes — ``independent_terminals``), B merely
                # PIVOTS THROUGH A's terminal on the way to its own; A is a separately
                # compromisable target, not redundant, so it is preserved. This is the
                # coverage fix of the single-ladder spec: keep_shortest previously
                # buried such a distinct terminal because its short route is a
                # sub-sequence of the transiting chain, while keep_longest kept it via
                # that terminal's own longer independent route. A pure WAYPOINT
                # terminal (every route subsumed) is NOT independent and still
                # collapses. Owned/user/principals (carve-out OFF) never populate
                # ``independent_terminals`` and keep the legacy cross-terminal
                # most-direct collapse, byte-identical.
                if b_tier >= a_tier and not (
                    affected_widening_carveout
                    and terminal_of_id.get(id(other)) != a_terminal
                    and a_terminal in independent_terminals
                ):
                    dominators.append(other)
            return dominators

        # Pass 2, decided against the KEPT set: a dominating super-path is
        # strictly longer than what it dominates, so deciding the longest cores
        # first settles every possible dominator before it is read, and a record
        # Pass 2 drops never drops another.
        pass2_order = sorted(
            range(len(kept_entries)),
            key=lambda index: (
                -len((kept_entries[index][0] or ("", ()))[1]),
                index,
            ),
        )
        for index in pass2_order:
            _a_core, record = kept_entries[index]
            dominators = _shortest_dominators(record, ledger.is_kept)
            if dominators:
                ledger.drop(record, dominators)

        def _shortest_reasons(
            record: dict[str, Any], is_kept: Callable[[dict[str, Any]], bool]
        ) -> list[dict[str, Any]]:
            """Both Pass rules, judged against the records ``is_kept`` accepts."""
            return _shortest_pass1_reasons(record, is_kept) + _shortest_dominators(
                record, is_kept
            )

        return _settle_and_fold(ledger, _shortest_reasons)


#: Where a listed route to a non-high-value host names the bigger routes that keep
#: it listed: the HV-scope filter of :func:`filter_domain_listing_paths` keeps such a
#: route only while a route of a higher domain-compromise tier passes through it
#: (:func:`_domain_listing_waypoint_terminals`). The value is a list of route
#: shapes (``{"steps": [...]}``), one per route that passes through the host (a
#: collapsed row contributes each member it keeps a path for); their steps are
#: decorated with the record's own (:func:`decorate_display_record`). Many of them are collapsed away before the listing,
#: so the listing itself cannot show what kept the route; the remediation planner
#: reads this to say when a change leaves the host a dead end.
WAYPOINT_CONTAINERS_META_KEY = "waypoint_containers"
#: The routes stated in full; set when there were more (nothing can then be
#: concluded from the list).
WAYPOINT_CONTAINERS_TRUNCATED_META_KEY = "waypoint_containers_truncated"
#: At most this many routes are stated per host.
WAYPOINT_CONTAINERS_CAP = 32


@dataclass(frozen=True)
class _WaypointIndex:
    cores: list[AttackCore | None]
    tiers: list[int]
    higher_by_endpoints: dict[tuple[tuple[str, ...], tuple[str, ...]], list[int]]


def _domain_listing_waypoint_index(records: list[dict[str, Any]]) -> _WaypointIndex:
    """Each record's attack core and domain-compromise tier, indexed by endpoint pair."""
    cores: list[AttackCore | None] = []
    tiers: list[int] = []
    for record in records:
        nodes = record.get("nodes")
        rels = record.get("relations")
        core = (
            attack_core_signature(nodes, rels)
            if isinstance(nodes, list) and isinstance(rels, list)
            else None
        )
        cores.append(core)
        tiers.append(domain_compromise_tier_from_record(record))
    higher_by_endpoints: dict[tuple[tuple[str, ...], tuple[str, ...]], list[int]] = {}
    for idx, b_core in enumerate(cores):
        if b_core is None or not b_core[1]:
            continue
        b_steps = b_core[1]
        seen: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
        for i in range(len(b_steps)):
            for j in range(i, len(b_steps)):
                endpoints = (b_steps[i], b_steps[j])
                if endpoints in seen:
                    continue
                seen.add(endpoints)
                higher_by_endpoints.setdefault(endpoints, []).append(idx)
    return _WaypointIndex(cores=cores, tiers=tiers, higher_by_endpoints=higher_by_endpoints)


def _waypoint_containers_of(index: _WaypointIndex, a_idx: int) -> Iterable[int]:
    """The records of a strictly higher tier whose attack core contains record ``a_idx``'s."""
    a_core = index.cores[a_idx]
    if a_core is None or not a_core[1]:
        return
    a_tier = index.tiers[a_idx]
    for b_idx in index.higher_by_endpoints.get((a_core[1][0], a_core[1][-1]), ()):
        b_core = index.cores[b_idx]
        if b_idx == a_idx or b_core is None or index.tiers[b_idx] <= a_tier:
            continue
        if attack_core_is_prefix(a_core, b_core) or attack_core_is_subsequence(a_core, b_core):
            yield b_idx


def _record_terminal(record: Mapping[str, Any]) -> str | None:
    nodes = record.get("nodes")
    return str(nodes[-1]) if isinstance(nodes, list) and nodes else None


def _domain_listing_waypoint_terminals(records: list[dict[str, Any]]) -> set[str]:
    """Return the terminals that are WAYPOINTS on some higher-tier domain kill chain.

    A terminal is a waypoint iff it has at least ONE route whose attack core is
    contained (prefix / sub-sequence) in a strictly-HIGHER domain-compromise-tier
    path's core — i.e. a bigger chain PASSES THROUGH it on the way to a more valuable
    target. In a ``--target highvalue`` domain listing this is the scope test for a
    non-high-value terminal: a non-HV asset earns a place in the listing when
    compromising it ADVANCES an attacker toward a high-value target (it is a genuine
    stepping stone); a non-HV asset reachable only as a DEAD END (no route on any
    higher-tier chain) is out of scope for a domain-compromise listing and is dropped.
    HV / Tier-0 terminals are always in scope regardless (handled by the caller).

    Records must already carry the stamped ``domain_compromise_tier`` (the caller
    stamps it before invoking). Indexed sub-quadratically by the endpoint pair,
    mirroring the containment-filter's ``super_by_endpoints`` pattern.
    """
    index = _domain_listing_waypoint_index(records)
    waypoints: set[str] = set()
    for idx, record in enumerate(records):
        terminal = _record_terminal(record)
        if terminal is None or terminal in waypoints:
            continue
        if next(iter(_waypoint_containers_of(index, idx)), None) is not None:
            waypoints.add(terminal)
    return waypoints


def _waypoint_container_paths(record: Mapping[str, Any]) -> list[dict[str, Any]] | None:
    """The route shapes a container stands for; ``None`` when a collapsed row keeps no path for some member."""
    from adscan_core.reporting.collapsed_route_members import (  # noqa: PLC0415
        collapsed_route_alternatives,
    )

    alternatives = collapsed_route_alternatives(record)
    if alternatives is None:
        steps = record.get("steps")
        return [{"steps": [dict(s) for s in steps if isinstance(s, Mapping)]}] if isinstance(steps, list) else None
    if not alternatives.complete:
        return None
    paths = [{"steps": [dict(s) for s in member.steps if isinstance(s, Mapping)]} for member in alternatives.with_paths()]
    return paths or None


def stamp_waypoint_containers(
    kept: list[dict[str, Any]], records: list[dict[str, Any]], terminals: set[str]
) -> None:
    """Name, on each kept route to one of ``terminals``, the bigger routes passing through it.

    ``records`` is the filter's input (the routes the waypoint test was judged
    on, before the containment collapse). Every route of ``records`` that ends at
    the terminal is matched against the strictly higher-tier routes containing
    it, as :func:`_domain_listing_waypoint_terminals` decides. The meta dict is
    replaced, never mutated, so a record sharing it keeps its own.
    """
    if not terminals:
        return
    index = _domain_listing_waypoint_index(records)
    by_terminal: dict[str, list[int]] = {}
    for idx, record in enumerate(records):
        terminal = _record_terminal(record)
        if terminal in terminals:
            by_terminal.setdefault(terminal, []).append(idx)
    stated: dict[str, tuple[list[dict[str, Any]], bool]] = {}
    for terminal, a_indices in by_terminal.items():
        paths: list[dict[str, Any]] = []
        seen: set[int] = set()
        shapes_seen: set[tuple[tuple[str, str, str], ...]] = set()
        truncated = False
        for a_idx in a_indices:
            for b_idx in _waypoint_containers_of(index, a_idx):
                if b_idx in seen:
                    continue
                seen.add(b_idx)
                container = _waypoint_container_paths(records[b_idx])
                if container is None:
                    truncated = True
                    break
                fresh = []
                for shape in container:
                    key = tuple(
                        (
                            str(st.get("action") or ""),
                            str((st.get("details") or {}).get("from") or st.get("from_label") or ""),
                            str((st.get("details") or {}).get("to") or st.get("to_label") or ""),
                        )
                        for st in shape["steps"]
                    )
                    if key not in shapes_seen:
                        shapes_seen.add(key)
                        fresh.append(shape)
                if len(paths) + len(fresh) > WAYPOINT_CONTAINERS_CAP:
                    truncated = True
                    break
                paths.extend(fresh)
            if truncated:
                break
        stated[terminal] = (paths, truncated)
    for record in kept:
        terminal = _record_terminal(record)
        if terminal not in stated:
            continue
        paths, truncated = stated[terminal]
        meta = dict(record.get("meta")) if isinstance(record.get("meta"), Mapping) else {}
        meta.pop(WAYPOINT_CONTAINERS_TRUNCATED_META_KEY, None)
        meta[WAYPOINT_CONTAINERS_META_KEY] = [] if truncated else paths
        if truncated:
            meta[WAYPOINT_CONTAINERS_TRUNCATED_META_KEY] = True
        record["meta"] = meta


# ── Domain-scope listing shortest/longest mode ─────────────────────────────────
# Product decision (2026-06): the ``domain`` scope listing returns the MOST DIRECT
# HV-aware route to domain compromise (``keep_shortest``) by default, instead of the
# legacy holistic longest kill chain. The old keep_longest behaviour buried the
# signal under many long ``theoretical`` paths. The behaviour is selected by the
# threaded ``keep_longest`` parameter (default shortest); callers opt into the
# holistic view via the ``--keep-longest`` flag wired through
# ``get_attack_path_summaries``.


def filter_domain_listing_paths(
    records: list[dict[str, Any]],
    *,
    label_to_node: Mapping[str, Mapping[str, Any]],
    keep_longest: bool = False,
    restrict_to_hv_scope: bool = False,
) -> tuple[list[dict[str, Any]], int]:
    """Apply the domain-scope listing filter, shortest HV-aware by default.

    Single source of truth shared by BOTH domain-scope pipelines (the active
    compute pipeline in ``attack_paths_core`` and the display/report pipeline in
    ``attack_graph_service``). Stamps the per-record target tier and the 4-tier
    domain-compromise rank on ``records`` in place (the ``keep_shortest`` branch
    of :func:`filter_contained_paths_for_domain_listing` reads both stamps), then
    runs the containment filter:

    * Default (``keep_longest=False``): ``keep_shortest=True`` with an
      ``is_hv_terminal`` predicate and ``preserve_prefix_paths=True`` — the most
      direct route to each distinct domain-compromise terminal. The terminal
      protection (an HV terminal is never dropped, a higher domain-compromise tier
      is never collapsed into a lower one) keeps the short ``…→DCSync→DOMAIN`` /
      ``…→Domain Admins`` kill chains alive while pruning the long theoretical
      wanders that previously dominated the listing.
    * ``keep_longest=True``: ``keep_shortest=False`` — the holistic longest kill
      chain, reproducing the pre-2026-06 behaviour for rollback / a whole-domain
      exposure view.

    Args:
        records: Display path records for the domain scope (modified in place by
            the tier stamping).
        label_to_node: Label-to-node index used to resolve each terminal's tier and
            high-value classification. Required so the Domain object is recognised
            as the top domain-compromise tier and HV terminals are protected.
        keep_longest: When True, select the legacy holistic longest kill chain
            instead of the default shortest HV-aware route.

    Returns:
        ``(kept_records, removed_count)`` from the containment filter, after the
        HV-scope filter (below) drops any non-high-value dead-end terminal.
    """
    stamp_records_target_tier(records, label_to_node=label_to_node)
    stamp_records_domain_compromise_tier(records, label_to_node=label_to_node)
    resolve = label_to_node or {}

    def _is_hv_terminal(record: dict[str, Any]) -> bool:
        """Return True when the record's terminal node is high-value / tier-0."""
        target_node = resolve.get(str(record.get("target") or "")) or {}
        return _node_target_priority_class(target_node) != "pivot"

    # HV-SCOPE filter (both modes, keeps the two identical) — applied ONLY for a
    # ``--target highvalue`` listing (``restrict_to_hv_scope``). There, every terminal
    # must be IN SCOPE: either high-value / Tier-0 itself, or a WAYPOINT a higher-tier
    # kill chain transits toward a high-value target (a genuine stepping stone). A non-HV
    # asset reachable only as a DEAD END — no route on any bigger chain, so compromising
    # it advances nothing toward domain compromise — is out of scope and is dropped.
    # keep_longest already omits such terminals (its collapse folds them), so this is
    # byte-identical for keep_longest; it makes keep_shortest — where the distinct-terminal
    # recovery would otherwise surface a dead-end computer — converge to the SAME terminal
    # set. Computed from the FULL input (pre-collapse), so a terminal's waypoint role is
    # judged on all its routes, not just the surviving one. NEVER for ``--target all`` /
    # ``lowpriv``: there a non-HV terminal is exactly what the caller asked to see.
    _waypoints = (
        _domain_listing_waypoint_terminals(records) if restrict_to_hv_scope else set()
    )

    def _hv_scope_filter(
        result: tuple[list[dict[str, Any]], int],
    ) -> tuple[list[dict[str, Any]], int]:
        if not restrict_to_hv_scope:
            return result
        kept_records, removed = result
        scoped: list[dict[str, Any]] = []
        for r in kept_records:
            terminal = str(r.get("target") or "")
            # Never drop on UNCERTAINTY: a terminal we cannot positively resolve in the
            # graph (data gap, or a stubbed/synthetic record) has UNKNOWN HV status, so
            # keep it — the filter only removes a terminal PROVEN to be a non-HV dead end.
            if resolve.get(terminal) is None:
                scoped.append(r)
                continue
            if _is_hv_terminal(r) or terminal in _waypoints:
                scoped.append(r)
        stamp_waypoint_containers(
            scoped,
            records,
            {
                terminal
                for r in scoped
                if resolve.get(str(r.get("target") or "")) is not None
                and not _is_hv_terminal(r)
                and (terminal := _record_terminal(r))
            },
        )
        return scoped, removed + (len(kept_records) - len(scoped))

    if keep_longest:
        # Holistic view: keep the longest kill chain, rescuing a broader-origin
        # sub-path (strictly more affected principals) and dropping a redundant LONG
        # path a shorter one dominates. NOTE: this branch keeps the literal-signature
        # containment collapse, which already preserves every INDEPENDENT terminal (a
        # distinct target's own longest route is not a literal sub-array of the chain
        # that transits it) and collapses same-terminal origin fan-out. The keep_shortest
        # branch reaches the SAME distinct-terminal set through the attack-core ladder's
        # ``independent_terminals`` gate + the shared HV-scope filter above. Fully routing
        # keep_longest through that ladder is deferred until the origin-fan-out fold
        # (Axis D) lands — attack-core matching there does NOT collapse the per-origin
        # fan-out that literal matching does, so it would triple the deliverable row count
        # before the fold exists to absorb it.
        return _hv_scope_filter(
            filter_contained_paths_for_domain_listing(
                records,
                keep_shortest=False,
                affected_widening_carveout=True,
                node_kind=node_kind_resolver(label_to_node),
            )
        )
    # Shortest HV-aware: keep the most direct route while protecting HV / domain-object /
    # independent-distinct terminals, then apply the shared HV-scope filter.
    return _hv_scope_filter(
        filter_contained_paths_for_domain_listing(
            records,
            keep_shortest=True,
            is_hv_terminal=_is_hv_terminal,
            preserve_prefix_paths=True,
            # Domain-listing SSOT: prefer the broader-origin twin (more affected
            # principals) over its single-principal suffix at equal tier/terminal, and
            # preserve an INDEPENDENT distinct terminal a higher-tier chain merely pivots
            # through. Domain scope only — owned/principals never reach this wrapper.
            affected_widening_carveout=True,
            node_kind=node_kind_resolver(label_to_node),
        )
    )


# Outcome-class priority ranking — higher value = more severe / more complete.
# Paths with lower-rank classes are dropped when a higher-rank super-path covers them.
_OUTCOME_CLASS_RANK: dict[str, int] = {
    "direct_compromise": 100,
    "domain_breaker": 100,  # alias used in some callers
    # Same band as domain_breaker: the class split is display metadata only
    # (tier0_control records keep the ``direct_compromise`` outcome), so the
    # collapse must rank them identically or the path set would move.
    "tier0_control": 100,
    "tier0_foothold": 80,
    "privileged_escalator": 60,
    "compromise_enabler": 50,
    "graph_extension": 50,  # runtime alias for compromise_enabler
    "pivot": 20,
    "followup_terminal": 20,
}


def _outcome_class_rank(record: dict[str, Any]) -> int:
    cls = (
        str(record.get("outcome_class") or record.get("compromise_class") or "")
        .strip()
        .lower()
    )
    return _OUTCOME_CLASS_RANK.get(cls, 10)


def filter_prefix_paths_dominated_by_super_path(
    records: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    """Remove paths that are prefixes of a domain-tier-dominating super-path.

    Matching (F5 Fix #1 — context-insensitive): "A is a prefix of B" is decided on
    the **non-contextual attack core** (``attack_core_signature``) — MemberOf and
    the other structural relations are stripped and ``X→DumpLSA→X`` self-loops are
    collapsed — NOT on the literal node/rel arrays. This is what lets a path
    truncated at the Domain Controllers group be recognized as a prefix of the full
    ``…→DCSync→Domain`` kill chain even though the full path's rendered arrays carry
    an extra DumpLSA self-loop node and a different terminal. The DISPLAYED records
    are untouched; only the matching key is context-insensitive.

    Dominance (F5 Fix #2 — 4-tier total order): a prefix A is dropped by a
    containing super-path B iff A's core is a strict prefix of B's core AND
    ``domain_compromise_tier(B) >= domain_compromise_tier(A)`` on the operator-defined
    total order ``T4 Domain object > T3 direct-breaker group > T2 enabler > T1 host``.
    This:

    * collapses redundant domain-tier prefixes (a T3 ``…→Domain Controllers`` path is
      dropped in favour of the T4 ``…→DCSync→Domain`` super-path it prefixes);
    * preserves the F1 anti-regression — a T4 Domain-object prefix is NEVER dropped by
      a longer lower-tier super-path (``1 >= 4`` is False), so the headline
      domain-compromise path always survives a host-terminal extension.

    The legacy ``_outcome_class_rank`` guard is intentionally NOT re-applied here: the
    4-tier domain-compromise order is the finer, authoritative dominance for domain
    outcomes (e.g. it distinguishes the Domain object from a direct-breaker group,
    which both map to outcome rank 100 and would otherwise tie). This runs *after* the
    within-target contained-path filter, so it only deals with cross-target prefix
    relationships (different terminal nodes).
    """
    if len(records) <= 1:
        return records, 0

    # Pre-compute the context-insensitive attack core + 4-tier rank for each record.
    cores: list[tuple[AttackCore | None, int, dict[str, Any]]] = []
    for record in records:
        nodes = record.get("nodes")
        rels = record.get("relations")
        core = (
            attack_core_signature(nodes, rels)
            if isinstance(nodes, list) and isinstance(rels, list)
            else None
        )
        cores.append((core, domain_compromise_tier_from_record(record), record))

    # Sub-quadratic scheduling index (byte-identical to the naive all-pairs scan).
    # A is dropped only by a super-path B whose core strictly CONTAINS A's core as a
    # LEADING prefix (``attack_core_is_prefix`` — same start node, A's step tuple is
    # B's first ``len(A)`` steps, A strictly shorter) AND ``tier(B) >= tier(A)``.
    # So index, for every B, each of its PROPER-prefix keys ``(start, steps[:k])``
    # (k = 1..len(B)-1) → the MAX B-tier registered at that key.  A is then dominated
    # iff its own ``(start, steps)`` key is registered with a tier >= A's — an O(1)
    # lookup that replaces the inner all-pairs loop.  A never registers its own full
    # key (only strictly shorter prefixes), so it can never dominate itself and two
    # equal-core paths never dominate each other (matching the strict-prefix guard).
    #
    # A super-path whose extra steps cross a domain trust (CrossOrgTgtDelegation,
    # RaiseChild) never dominates a prefix that stops before the trust: stopping
    # at a domain and crossing its trust are two root causes with two fixes. A
    # trust step is a real technique, so it survives in the attack core.
    #
    # A different-terminal prefix is dominated only as a WAYPOINT of B, so B must
    # pass through A's terminal. When A's terminal is the target of its last core
    # step, every B carrying that prefix passes through it by construction, and the
    # O(1) max-tier lookup is exact. When A's terminal is reached by a trailing
    # CONTEXT hop the core strips (a linked-server pivot, a password-reuse group),
    # B can carry the prefix without ever reaching that terminal; then A is a
    # separate finding, so it is checked against the dominators' visited nodes.
    prefix_dominator_tier: dict[tuple[str, tuple[tuple[str, str], ...]], int] = {}
    prefix_dominators: dict[
        tuple[str, tuple[tuple[str, str], ...]], list[tuple[int, frozenset[str]]]
    ] = {}
    for b_core, b_tier, b_record in cores:
        if b_core is None:
            continue
        b_start, b_steps = b_core[0], b_core[1]
        b_trust_k = _first_trust_step_index(b_steps)
        b_nodes = b_record.get("nodes")
        b_visited = (
            frozenset(str(n) for n in b_nodes) if isinstance(b_nodes, list) else frozenset()
        )
        for k in range(1, len(b_steps)):
            if b_trust_k is not None and k <= b_trust_k:
                continue
            key = (b_start, b_steps[:k])
            cur = prefix_dominator_tier.get(key)
            if cur is None or b_tier > cur:
                prefix_dominator_tier[key] = b_tier
            prefix_dominators.setdefault(key, []).append((b_tier, b_visited))

    kept: list[dict[str, Any]] = []
    removed = 0
    for a_core, a_tier, record in cores:
        if a_core is None:
            kept.append(record)
            continue
        dominated = False
        if a_core[1]:
            key = (a_core[0], a_core[1])
            best = prefix_dominator_tier.get(key)
            dominated = best is not None and best >= a_tier
            a_nodes = record.get("nodes")
            a_end = str(a_nodes[-1]) if isinstance(a_nodes, list) and a_nodes else None
            if dominated and a_end is not None and a_end != a_core[1][-1][1]:
                dominated = any(
                    b_tier >= a_tier and a_end in b_visited
                    for b_tier, b_visited in prefix_dominators.get(key, ())
                )
        if dominated:
            removed += 1
        else:
            kept.append(record)

    return kept, removed


def _attack_core_signature(
    nodes_t: tuple[str, ...],
    rels_t: tuple[str, ...],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return (nodes, rels) with trailing contextual edges stripped.

    Contextual relations (MemberOf, Contains, etc.) at the end of a path are
    structural annotations — they do not represent an attack action.  Two paths
    whose only difference is which contextual group they terminate in represent
    the same attack and should be deduplicated.

    Example:
      Kerberoasting → ADMINISTRATOR → MemberOf → Domain Admins
      Kerberoasting → ADMINISTRATOR → MemberOf → GPCO
    Both reduce to core: Kerberoasting → ADMINISTRATOR
    """
    if not rels_t:
        return nodes_t, rels_t
    # Strip trailing contextual relations from the right.
    end = len(rels_t)
    while end > 0 and rels_t[end - 1].lower() in _STRUCTURAL_RELATIONS_LOWER:
        end -= 1
    return nodes_t[: end + 1], rels_t[:end]


def deduplicate_trailing_contextual_suffix_paths(
    records: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    """Deduplicate paths that share the same attack core but differ only in trailing contextual edges.

    Paths like:
        A → GenericAll → B → MemberOf → Group1   [graph_extension]
        A → GenericAll → B → MemberOf → Group2   [graph_extension]
    share attack core ``A → GenericAll → B``.  Within each core group, keep
    only the **best representative**:

    Priority (descending):
        1. Highest outcome-class rank  (direct_compromise > graph_extension…)
        2. Highest target_priority_rank  (already set by Stage 7; tierzero wins)
        3. Longest path  (more context is better when all else is equal)

    This runs BEFORE Stage 7 so target_priority_rank may not yet be set; fall
    back to 0 when the field is missing.  Stage 7 will re-tag the survivors.
    """
    if len(records) <= 1:
        return records, 0

    # Group records by their attack core.
    # Key: (core_nodes, core_rels)
    groups: dict[
        tuple[tuple[str, ...], tuple[str, ...]],
        list[dict[str, Any]],
    ] = {}
    ungroupable: list[dict[str, Any]] = []

    for record in records:
        sig = _display_record_exact_signature(record)
        if sig is None:
            ungroupable.append(record)
            continue
        nodes_t, rels_t = sig
        core = _attack_core_signature(nodes_t, rels_t)
        groups.setdefault(core, []).append(record)

    kept: list[dict[str, Any]] = []
    removed = 0

    for core, group in groups.items():
        if len(group) == 1:
            kept.append(group[0])
            continue

        # Check whether any member of the group actually has trailing contextual
        # edges.  If all members share the same full signature (no difference),
        # they're exact duplicates — keep one (first, already handled by
        # dedupe_exact_display_paths).  If they have different full signatures
        # but the same core, the difference IS the trailing contextual suffix.
        full_sigs = {_display_record_exact_signature(r) for r in group}
        if len(full_sigs) == 1:
            # All identical — just keep one; exact-dupe filter handles this.
            kept.extend(group)
            continue

        # Multiple paths with the same attack core but different trailing context:
        # pick the single best representative.
        def _sort_key(rec: dict[str, Any]) -> tuple[int, int, int]:
            sig = _display_record_exact_signature(rec)
            length = len(sig[1]) if sig else 0
            return (
                -_outcome_class_rank(rec),  # higher class first
                -(rec.get("target_priority_rank") or 0),  # higher priority first
                -length,  # longer path first
            )

        group_sorted = sorted(group, key=_sort_key)
        kept.append(group_sorted[0])
        removed += len(group) - 1

    kept.extend(ungroupable)
    return kept, removed


def compute_display_paths_for_start_node(
    graph: dict[str, Any],
    *,
    start_node_id: str,
    max_depth: int,
    max_paths: int | None = None,
    target: str = "highvalue",
    target_mode: str = "object",
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    """Compute maximal attack paths starting from a specific node id."""
    mode = normalize_target_mode(target_mode)

    high_value_reachable_node_ids: set[str] | None = None
    if target == "highvalue":
        high_value_reachable_node_ids = _build_high_value_reachable_node_ids(
            graph,
            mode=mode,
        )
        if start_node_id not in high_value_reachable_node_ids:
            return []

    computed = compute_maximal_attack_paths_from_start(
        graph,
        start_node_id=start_node_id,
        max_depth=max_depth,
        max_paths=max_paths,
        target="all",
        terminal_mode=mode,
        reachable_node_ids=high_value_reachable_node_ids,
        force_perterminal=force_perterminal,
    )

    def _start_node_dedup_key(
        record: dict[str, Any],
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        nodes = record.get("nodes") or []
        rels = record.get("relations") or []
        return (tuple(str(n) for n in nodes), tuple(str(r) for r in rels))

    return _build_light_display_records(
        graph,
        computed,
        target=target,
        mode=mode,
        key_fn=_start_node_dedup_key,
    )


def _build_local_reuse_virtual_state(
    nodes_map: dict[str, Any],
    edges: list[dict[str, Any]],
) -> tuple[dict[str, list[dict[str, Any]]], set[tuple[str, str]]]:
    """Build virtual-expansion state for compressed LocalAdminPassReuse groups.

    When LocalAdminPassReuse is persisted in compressed topology (star), this
    helper reconstructs group membership metadata so traversal can expand
    missing host-to-host relations virtually (without materializing N^2 edges).
    """
    existing_pairs: set[tuple[str, str]] = set()
    clusters: dict[tuple[str, str], dict[str, Any]] = {}

    for edge in edges:
        if not isinstance(edge, dict):
            continue
        relation_key = str(edge.get("relation") or "").strip().lower()
        if relation_key != _LOCAL_REUSE_RELATION_KEY:
            continue

        from_id = str(edge.get("from") or "").strip()
        to_id = str(edge.get("to") or "").strip()
        if from_id and to_id:
            existing_pairs.add((from_id, to_id))

        notes = edge.get("notes")
        if not isinstance(notes, dict):
            continue
        topology = str(notes.get("topology") or "").strip().lower()
        if topology != "star":
            # Mesh already has all relations materialized.
            continue

        local_user = str(notes.get("local_admin_username") or "").strip().lower()
        cluster_id = str(notes.get("reuse_cluster_id") or "").strip()
        if not cluster_id:
            # Backward-compatible fallback for legacy edges without cluster id.
            cluster_id = f"legacy:{local_user or 'unknown'}"

        cluster_key = (cluster_id, local_user)
        if cluster_key not in clusters:
            clusters[cluster_key] = {
                "cluster_id": cluster_id,
                "local_admin_username": notes.get("local_admin_username"),
                "node_ids": set(),
            }
        cluster = clusters[cluster_key]
        node_ids_set = cluster.get("node_ids")
        if isinstance(node_ids_set, set):
            if from_id in nodes_map:
                node_ids_set.add(from_id)
            if to_id in nodes_map:
                node_ids_set.add(to_id)
            raw_node_ids = notes.get("confirmed_node_ids")
            if isinstance(raw_node_ids, list):
                node_ids_set.update(
                    {
                        str(node_id).strip()
                        for node_id in raw_node_ids
                        if isinstance(node_id, str)
                        and str(node_id).strip()
                        and str(node_id).strip() in nodes_map
                    }
                )

    by_node: dict[str, list[dict[str, Any]]] = {}
    for cluster in clusters.values():
        node_ids_set = cluster.get("node_ids")
        if not isinstance(node_ids_set, set):
            continue
        node_ids = tuple(
            # ``(lower, exact)`` is a TOTAL key: ``str.lower`` alone ties two ids
            # that differ only in case and leaves them in set (hash-seed) order.
            sorted(
                {str(node_id) for node_id in node_ids_set},
                key=lambda value: (value.lower(), value),
            )
        )
        if len(node_ids) < 2:
            continue
        cluster["node_ids"] = node_ids
        for node_id in node_ids:
            by_node.setdefault(node_id, []).append(cluster)

    return by_node, existing_pairs


def _build_local_reuse_useful_node_ids(
    nodes_map: dict[str, Any],
    edges: list[dict[str, Any]],
) -> set[str]:
    """Return nodes worth targeting via LocalAdminPassReuse hops.

    We keep local-reuse transitions only when the destination node can produce
    non-context progress (e.g. AdminTo/HasSession/ExecuteDCOM) or is already a
    high-value node.
    """
    useful: set[str] = set()
    context_relations = _CONTEXT_RELATIONS_LOWER

    for edge in edges:
        if not isinstance(edge, dict):
            continue
        relation_key = str(edge.get("relation") or "").strip().lower()
        if (
            not relation_key
            or relation_key == _LOCAL_REUSE_RELATION_KEY
            or relation_key in context_relations
        ):
            continue
        from_id = str(edge.get("from") or "").strip()
        if from_id:
            useful.add(from_id)

    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        if _node_is_effectively_high_value(node):
            useful.add(str(node_id))

    return useful


def _build_implicit_dumplsa_overlay(
    graph: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Build virtual DumpLSA self-loop edges for local-admin Computer targets.

    For every Computer node reachable via a deterministic local-admin access
    edge (see :func:`_edge_grants_local_admin_session` — AdminTo,
    ReadLAPSPassword, Ntlmv1RelayRBCD, SPNJack, and AllowedToDelegate with
    protocol transition), injects a synthetic self-loop ``DumpLSA`` edge that
    bridges local_admin_session to credential_recovered (machine account hash
    via T1003.004 — LSA secrets).

    DumpLSA is deterministic: HKLM\\SECURITY\\Policy\\Secrets\\$MACHINE.ACC
    always contains the machine account hash when the caller has local admin.

    Edges excluded from the bridge:
    - CanPSRemote — WinRM session as the source *user*, not as local admin.
    - CanRDP      — RDP session as the source *user*, not as local admin.
    Either can escalate inside the session, but that escalation is not
    guaranteed and is out of scope for a speculative bridge injection.

    The overlay is computed once per DFS call and never persisted to disk.
    """
    nodes_map: dict[str, Any] = graph.get("nodes") or {}
    overlay: dict[str, list[dict[str, Any]]] = {}
    seen_computer_targets: set[str] = set()

    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        if not _edge_grants_local_admin_session(edge, nodes_map):
            continue
        to_id = str(edge.get("to") or "").strip()
        if not to_id or to_id in seen_computer_targets:
            continue
        target_node = nodes_map.get(to_id)
        if not isinstance(target_node, dict):
            continue
        if str(target_node.get("kind") or "").strip().lower() != "computer":
            continue
        seen_computer_targets.add(to_id)
        overlay.setdefault(to_id, []).append(
            {
                "from": to_id,
                "to": to_id,
                "relation": "DumpLSA",
                "kind": "derived",
                "notes": engine_followup_overlay_notes("implicit_dumplsa_bridge", edge),
            }
        )

    return overlay


def _node_host_identifiers(node: dict[str, Any]) -> list[str]:
    """Return every host identifier a Computer node carries (for DC matching).

    Collects the node label, ``name``, ``samaccountname``, ``dnshostname`` and
    (best-effort) any IP field the collector may have populated. Used to test a
    Computer node against a known DC inventory record with the alias-aware
    :func:`resolve_domain_controllers` matcher.
    """
    props = _node_properties(node)
    candidates = [
        node.get("label"),
        node.get("name"),
        props.get("name"),
        props.get("samaccountname"),
        props.get("dnshostname"),
        props.get("ip"),
        props.get("ipaddress"),
    ]
    seen: set[str] = set()
    idents: list[str] = []
    for raw in candidates:
        token = str(raw or "").strip()
        if token and token.lower() not in seen:
            seen.add(token.lower())
            idents.append(token)
    return idents


def _synthetic_trusted_domain_node_id(domain_name: str) -> str:
    """Return the node id for a synthesized trusted-domain Domain object.

    Keyed on the uppercase domain FQDN (no real SID is available for a
    trust-partner domain discovered only through a pivot), matching the graph's
    ``name:<KEY>`` node-id convention.
    """
    return f"name:{str(domain_name or '').strip().upper()}"


def enrich_foreign_dc_nodes_from_inventory(
    graph: dict[str, Any],
    domains_data: Mapping[str, Any] | None,
) -> bool:
    """Back-fill the writable-DC role marker on foreign DC nodes from inventory.

    A Computer node discovered only through a pivot (e.g. a cross-forest MSSQL
    linked-server target such as ``dc02.darkzero.ext``) never went through the
    trusted domain's own LDAP enumeration, so it carries no ``primaryGroupID`` /
    ``userAccountControl`` — :func:`classify_computer_node_role` returns ``None``
    and every DC-role consumer (notably the F6 direct-DCSync overlay) skips it.

    Trust enumeration DID persist that DC into ``domains_data[<trusted>]`` (its
    ``dc_ip`` / ``pdc`` / ``pdc_hostname_fqdn`` / ``dcs``). This function reads
    that inventory across ALL ``domains_data`` entries — including trusts — via
    the alias-aware SSOT :func:`resolve_domain_controllers`, and when a Computer
    node matches a known DC (by IP / short / FQDN), stamps ``primaryGroupID=516``
    (``RID_DOMAIN_CONTROLLERS``) on the node's properties. That makes the node
    classify as ``writable_dc`` naturally, so every consumer inherits the verdict
    — node PROPERTIES stay the source of truth; the marker is only the value the
    collector could not read.

    For a matched foreign DC whose trusted domain has no Domain-object node in
    this (source-domain) graph, a synthetic Domain node is added from the
    trust-enum name so the DCSync overlay has a real terminal to point at. The
    synthetic node carries the domain SID when one is known, else name-only (no
    SID is available for a pivot-only trust partner). A DC whose domain cannot be
    resolved to a real or synthesizable Domain node is left untouched — the F6
    overlay then SKIPS it rather than mis-pointing the edge at the source domain
    (a false cross-domain DCSync edge is worse than a missing one).

    In-memory only — never persisted to disk. Idempotent (re-stamping an already
    marked node is a no-op). Returns True when it changed the graph.
    """
    if not isinstance(domains_data, Mapping) or not domains_data:
        return False
    nodes_map = graph.get("nodes")
    if not isinstance(nodes_map, dict) or not nodes_map:
        return False

    # Build the DC inventory once per domain: domain-key -> (DomainControllers,
    # domain_sid). ``resolve_domain_controllers`` is the alias-aware SSOT that
    # folds ``dc_ip`` / ``pdc`` / ``pdc_hostname_fqdn`` / ``dcs`` into deduped
    # records — never re-derive a DC walk here.
    inventory: list[tuple[str, Any, str | None]] = []
    for domain_key, domain_entry in domains_data.items():
        if not isinstance(domain_entry, Mapping):
            continue
        controllers = resolve_domain_controllers(domain_entry)
        if controllers.count == 0:
            continue
        domain_sid = str(domain_entry.get("domain_sid") or "").strip() or None
        inventory.append((str(domain_key or "").strip(), controllers, domain_sid))
    if not inventory:
        return False

    changed = False
    # Collect the domains whose Domain node must be ensured AFTER the node walk —
    # synthesizing inside the loop would mutate ``nodes_map`` mid-iteration.
    domains_to_ensure: list[tuple[str, str | None]] = []
    for node in list(nodes_map.values()):
        if not isinstance(node, dict):
            continue
        if str(node.get("kind") or "").strip().lower() != "computer":
            continue
        # Skip nodes the collector already classified from real props — node
        # properties remain the source of truth; we only back-fill absences.
        if classify_computer_node_role(node) is not None:
            continue
        identifiers = _node_host_identifiers(node)
        if not identifiers:
            continue

        matched_domain_key: str | None = None
        matched_domain_sid: str | None = None
        for domain_key, controllers, domain_sid in inventory:
            if any(
                controllers._record_for_host(ident) is not None  # noqa: SLF001
                for ident in identifiers
            ):
                matched_domain_key = domain_key
                matched_domain_sid = domain_sid
                break
        if matched_domain_key is None:
            continue

        # Back-fill the writable-DC marker so classify_computer_node_role -> "writable_dc".
        props = _node_properties(node)
        if node.get("properties") is not props:
            node["properties"] = props
        props["primaryGroupID"] = RID_DOMAIN_CONTROLLERS
        changed = True

        # Queue the matched DC's own domain so its Domain-object node is ensured
        # after the walk. Prefer the domain carried on the node itself
        # (``properties.domain``), falling back to the domains_data key. Never
        # point at the source domain when it does not match.
        node_domain = str(props.get("domain") or matched_domain_key or "").strip()
        if node_domain:
            domains_to_ensure.append((node_domain, matched_domain_sid))

    for node_domain, domain_sid in domains_to_ensure:
        if _ensure_trusted_domain_node(nodes_map, node_domain, domain_sid):
            changed = True

    return changed


#: Relation name of the derived cross-forest TGT-delegation escalation edge.
#: Classified as ``EdgeKind.ESCALATION`` in ``edge_kind.py`` and catalogued in
#: ``attack_step_catalog.py`` (``crossorgtgtdelegation``).
_CROSS_ORG_TGT_DELEGATION_RELATION = "CrossOrgTgtDelegation"

#: Relation for the child->parent forest-root escalation (RaiseChild): from a
#: compromised child Domain object to its parent/forest-root Domain object, via the
#: trust key + krbtgt SID-history forgery. Classified ``EdgeKind.ESCALATION``.
_RAISE_CHILD_RELATION = "RaiseChild"

#: Relations that escalate FROM one compromised Domain object INTO another domain
#: (the cross-domain / cross-forest escalation category). A Domain node is normally
#: a hard DFS terminal (``is_terminal`` in object mode), but when it carries one of
#: these OUTBOUND edges the kill chain genuinely continues across the trust boundary
#: — e.g. ``… → DCSync → DARKZERO.EXT → CrossOrgTgtDelegation → DARKZERO.HTB`` or a
#: child domain -> RaiseChild -> forest root. Only these modeled escalation relations
#: lift the terminal stop; every other outbound edge from a Domain node (structural
#: TrustedBy, etc.) leaves it terminal, so the existing single-domain paths are
#: unaffected. Extend this set as new cross-domain escalation steps land (SID-history
#: abuse, unconstrained-delegation-across-trust, foreign-group-membership).
_CROSS_DOMAIN_ESCALATION_RELATIONS: frozenset[str] = frozenset(
    {
        _CROSS_ORG_TGT_DELEGATION_RELATION.lower(),
        _RAISE_CHILD_RELATION.lower(),
    }
)


def _domain_has_cross_domain_escalation_out(
    node_id: str,
    adjacency: Mapping[str, list[dict[str, Any]]],
    visited: set[str],
) -> bool:
    """True when a Domain node can still escalate INTO another domain.

    A compromised Domain object is normally the end of a kill chain (a hard DFS
    terminal in object mode), but a forest trust that forwards Kerberos TGTs
    (``CrossOrgTgtDelegation`` and its cross-domain-escalation siblings) lets the
    chain continue into the trusting forest. So a Domain node stays terminal
    EXCEPT when it carries such an outbound escalation edge to an as-yet-unvisited
    node — then the DFS must keep going so
    ``… → DCSync → EXT → CrossOrgTgtDelegation → HTB`` materializes as one path.

    Reuses the caller's pre-built ``adjacency`` (already excludes non-traversable
    edges) — no rescan. The ``visited`` guard prevents a trust cycle (A→B→A) from
    looping the DFS.
    """
    for edge in adjacency.get(node_id, ()):
        if (
            str(edge.get("relation") or "").strip().lower()
            not in _CROSS_DOMAIN_ESCALATION_RELATIONS
        ):
            continue
        to_id = str(edge.get("to") or "")
        if to_id and to_id != node_id and to_id not in visited:
            return True
    return False


def _find_domain_node_id(
    nodes_map: Mapping[str, Any],
    *,
    label: str | None = None,
    domain_sid: str | None = None,
) -> str | None:
    """Return the id of the Domain-kind node matching ``label`` or ``domain_sid``.

    SID match is authoritative; the label match (uppercase FQDN) is the only way
    to resolve a trust-partner domain whose node was synthesized name-only (no
    SID available for a pivot-discovered domain). Returns ``None`` when no Domain
    node matches — the coupling then conservatively skips (a missing edge is
    safer than a mis-pointed one).
    """
    want_sid = str(domain_sid or "").strip().upper() or None
    want_label = str(label or "").strip().upper() or None
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict) or not _node_is_domain(node):
            continue
        if want_sid is not None and _node_domain_sid(node) == want_sid:
            return str(node_id)
        node_label = str(node.get("label") or node.get("name") or "").strip().upper()
        if want_label is not None and node_label == want_label:
            return str(node_id)
    return None


def _iter_cross_org_tgt_delegation_trusts(
    graph: dict[str, Any] | None,
    domains_data: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    """Collect trusts carrying CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION.

    Reads from BOTH robust sources and de-duplicates:

    * ``domains_data[<domain>]["trusts"]`` — the durable enum SSOT persisted by
      the trust enumerator (``_persist_trust_records_to_domains_data``), each
      record carrying ``source_domain`` / ``target_domain`` / ``trust_attributes``
      / ``attribute_flags`` / ``partner_sid``.
    * The graph's own ``TrustedBy`` edges — when the collector persisted one, its
      ``notes`` carry the same ``trustAttributes`` / ``attributeFlags``.

    Only a **forest-transitive** trust with the delegation attribute qualifies
    (mirrors the report finding's condition 1), so an external / intra-forest
    trust never couples. Each returned record is normalized to
    ``{"source_domain", "target_domain", "partner_sid"}`` where ``source_domain``
    is the TRUSTING domain (whose TDO carries the attribute) and
    ``target_domain`` is the TRUSTED (partner) domain that can escalate into it.
    """
    from adscan_internal.services.enumeration.trust_query import (  # noqa: PLC0415
        cross_org_tgt_delegation_enabled,
    )

    def _flags(record: Mapping[str, Any], *keys: str) -> set[str]:
        for key in keys:
            value = record.get(key)
            if isinstance(value, (list, tuple, set)):
                return {str(flag).strip().upper() for flag in value}
        return set()

    results: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _consider(
        *,
        source_domain: str,
        target_domain: str,
        trust_attributes: int | None,
        flags: set[str],
        partner_sid: str | None,
    ) -> None:
        src = str(source_domain or "").strip().upper()
        tgt = str(target_domain or "").strip().upper()
        if not src or not tgt:
            return
        has_delegation = "CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION" in flags or (
            cross_org_tgt_delegation_enabled(trust_attributes)
        )
        is_forest_transitive = "FOREST_TRANSITIVE" in flags
        if not (has_delegation and is_forest_transitive):
            return
        key = (src, tgt)
        if key in seen:
            return
        seen.add(key)
        results.append(
            {
                "source_domain": src,
                "target_domain": tgt,
                "partner_sid": str(partner_sid or "").strip().upper() or None,
            }
        )

    # Source 1 — durable enum SSOT in domains_data.
    if isinstance(domains_data, Mapping):
        for domain_entry in domains_data.values():
            if not isinstance(domain_entry, Mapping):
                continue
            trusts = domain_entry.get("trusts")
            if not isinstance(trusts, (list, tuple)):
                continue
            for record in trusts:
                if not isinstance(record, Mapping):
                    continue
                raw_attrs = record.get("trust_attributes")
                try:
                    attrs_int = int(raw_attrs) if raw_attrs is not None else None
                except (TypeError, ValueError):
                    attrs_int = None
                _consider(
                    source_domain=str(record.get("source_domain") or ""),
                    target_domain=str(record.get("target_domain") or ""),
                    trust_attributes=attrs_int,
                    flags=_flags(record, "attribute_flags", "attributeFlags"),
                    partner_sid=str(record.get("partner_sid") or ""),
                )

    # Source 2 — TrustedBy edges persisted in the graph itself.
    # ``graph`` is optional: a caller resolving trusts purely from
    # ``domains_data`` (e.g. the cross-domain-escalation drain in
    # ``cross_domain_escalation._cross_org_applies``) passes ``None``. Treat a
    # missing/non-dict graph as "no graph-persisted trust edges" so Source 1
    # (domains_data) still works and this function never raises on ``None``.
    graph_map = graph if isinstance(graph, dict) else {}
    nodes_map = graph_map.get("nodes")
    nodes_map = nodes_map if isinstance(nodes_map, dict) else {}

    def _node_label(node_id: str) -> str:
        node = nodes_map.get(str(node_id or "").strip())
        if isinstance(node, dict):
            return str(node.get("label") or node.get("name") or "").strip()
        return ""

    for edge in graph_map.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "").strip().lower() != "trustedby":
            continue
        notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
        raw_attrs = notes.get("trustAttributes")
        try:
            attrs_int = int(raw_attrs) if raw_attrs is not None else None
        except (TypeError, ValueError):
            attrs_int = None
        # A TrustedBy edge is source=trusting-domain -> target=partner (see
        # ldap_collector._collect_trusts), matching the domains_data convention.
        source_label = str(edge.get("source_name") or "").strip() or _node_label(
            str(edge.get("from") or edge.get("source") or "")
        )
        target_label = str(edge.get("target_name") or "").strip() or _node_label(
            str(edge.get("to") or edge.get("target") or "")
        )
        _consider(
            source_domain=source_label,
            target_domain=target_label,
            trust_attributes=attrs_int,
            flags=_flags(notes, "attributeFlags", "attribute_flags"),
            partner_sid=str(notes.get("partnerSid") or ""),
        )

    return results


def couple_cross_org_tgt_delegation_edges(
    graph: dict[str, Any],
    domains_data: Mapping[str, Any] | None,
) -> bool:
    """Couple a cross-forest TGT-delegation escalation edge onto the graph.

    For every forest trust that carries
    ``CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION``, add a derived escalation edge
    ``compromised (trusted) Domain -> trusting Domain`` when BOTH domain objects
    exist as nodes in the graph. This is the trust-attribute analogue of the F6
    direct-DCSync overlay: the trusted-forest DCSync anchor already terminates a
    kill chain at the compromised (trusted) domain node; this edge continues that
    chain across the trust boundary into the trusting forest, because the trust
    forwards Kerberos TGTs across the boundary.

    Conservative by construction:

    * Only fires when the attribute is ACTUALLY present on a forest-transitive
      trust — never speculatively.
    * Requires BOTH domain nodes to exist; a missing trusting-domain node means
      the graph has no terminal to point at, so no edge is minted.
    * The edge is marked ``theoretical`` — ADscan models the exposure from the
      trust attribute but does not (yet) execute the cross-forest ticket capture.

    Idempotent (re-adding an existing edge is a no-op). Returns True when it
    changed the graph. This mints the edge into the passed graph dict; the graph
    build runs it for every store-backed graph (``graph_build.passes.trusts``),
    so the edge is in every build and an executed escalation keeps its
    ``success`` status through the overlay. The query-time merge re-runs this
    as a no-op once the edge is already present.
    """
    nodes_map = graph.get("nodes")
    if not isinstance(nodes_map, dict) or not nodes_map:
        return False
    trusts = _iter_cross_org_tgt_delegation_trusts(graph, domains_data)
    if not trusts:
        return False

    edges = graph.get("edges")
    if not isinstance(edges, list):
        edges = []
        graph["edges"] = edges

    # Index existing CrossOrgTgtDelegation edges to keep the coupling idempotent.
    existing_pairs: set[tuple[str, str]] = set()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "") != _CROSS_ORG_TGT_DELEGATION_RELATION:
            continue
        frm = str(edge.get("from") or edge.get("source") or "").strip()
        to = str(edge.get("to") or edge.get("target") or "").strip()
        if frm and to:
            existing_pairs.add((frm, to))

    changed = False
    for trust in trusts:
        # trusting domain (whose TDO carries the attribute) = source_domain.
        trusting_node_id = _find_domain_node_id(nodes_map, label=trust["source_domain"])
        # compromised / trusted (partner) domain = target_domain.
        compromised_node_id = _find_domain_node_id(
            nodes_map,
            label=trust["target_domain"],
            domain_sid=trust.get("partner_sid"),
        )
        if not trusting_node_id or not compromised_node_id:
            continue
        if compromised_node_id == trusting_node_id:
            continue
        pair = (compromised_node_id, trusting_node_id)
        if pair in existing_pairs:
            continue
        # The trust-coupling passes append edges DIRECTLY (not through
        # ``upsert_edge``), so the suppression seam is applied here too (spec
        # § 5.2 item 3). No-op outside a simulation.
        if edge_is_suppressed(
            compromised_node_id, trusting_node_id, _CROSS_ORG_TGT_DELEGATION_RELATION
        ):
            continue
        existing_pairs.add(pair)
        edges.append(
            {
                "from": compromised_node_id,
                "to": trusting_node_id,
                "relation": _CROSS_ORG_TGT_DELEGATION_RELATION,
                "kind": "escalation",
                "status": "discovered",
                "notes": {
                    "theoretical": True,
                    "synthesized_from": "cross_org_tgt_delegation_trust",
                    "trusting_domain": trust["source_domain"],
                    "compromised_domain": trust["target_domain"],
                },
            }
        )
        changed = True

    return changed


def _iter_within_forest_child_parent(
    domains_data: Mapping[str, Any] | None,
) -> list[dict[str, str]]:
    """Collect (child, parent) pairs for same-forest child->parent escalation.

    A domain ``a.b.c`` is a CHILD of ``b.c`` when a ``WITHIN_FOREST`` trust to the
    parent exists AND the parent (``b.c``) is a known domain in ``domains_data``
    (so RaiseChild has a real forest root to escalate into). The parent is the DNS
    suffix — matching ``run_raise_child``'s own child/parent identification
    (``privileges.py`` ``domain.split(".", 1)[1]``). Only the FIRST DNS label is
    stripped, so ``child.parent.forest`` -> ``parent.forest`` (one hop up); deeper
    chains escalate one level per compromise, which is correct.

    Returns records ``{"child": <lower>, "parent": <lower>}``; de-duplicated.
    """
    if not isinstance(domains_data, Mapping):
        return []
    known = {str(name).strip().lower() for name in domains_data.keys()}
    results: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for name, entry in domains_data.items():
        child = str(name or "").strip().lower()
        parts = child.split(".", 1)
        if len(parts) < 2:
            continue
        parent = parts[1]
        if parent not in known or parent == child:
            continue
        if not isinstance(entry, Mapping):
            continue
        # Require a WITHIN_FOREST trust from the child to the parent to avoid
        # coupling a RaiseChild edge on a mere DNS-suffix coincidence between two
        # unrelated domains that happen to share a suffix.
        has_within_forest = False
        for trust in entry.get("trusts") or ():
            if not isinstance(trust, Mapping):
                continue
            tgt = str(trust.get("target_domain") or "").strip().lower()
            flags = {
                str(f).strip().upper() for f in (trust.get("attribute_flags") or ())
            }
            if tgt == parent and "WITHIN_FOREST" in flags:
                has_within_forest = True
                break
        if not has_within_forest:
            continue
        key = (child, parent)
        if key in seen:
            continue
        seen.add(key)
        results.append({"child": child, "parent": parent})
    return results


def couple_raise_child_edges(
    graph: dict[str, Any],
    domains_data: Mapping[str, Any] | None,
) -> bool:
    """Couple a child->parent RaiseChild escalation edge onto the graph.

    For every same-forest child domain whose parent/forest root is a known domain
    (see :func:`_iter_within_forest_child_parent`), add a derived escalation edge
    ``child Domain -> parent Domain`` when BOTH domain objects exist as nodes. This
    is the intra-forest analogue of :func:`couple_cross_org_tgt_delegation_edges`:
    a compromise of the child forest-lets the kill chain continue up to the forest
    root via the trust key + krbtgt SID-history forgery (``raise_child_native``).

    Conservative + idempotent, mirrors the cross-org coupling. Derived in every
    build of the origin (child) domain's graph (``graph_build.passes.trusts``),
    so its status, recorded through the overlay, survives reloads. Returns True
    when it changed the graph.
    """
    nodes_map = graph.get("nodes")
    if not isinstance(nodes_map, dict) or not nodes_map:
        return False
    pairs = _iter_within_forest_child_parent(domains_data)
    if not pairs:
        return False

    edges = graph.get("edges")
    if not isinstance(edges, list):
        edges = []
        graph["edges"] = edges

    existing_pairs: set[tuple[str, str]] = set()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "") != _RAISE_CHILD_RELATION:
            continue
        frm = str(edge.get("from") or edge.get("source") or "").strip()
        to = str(edge.get("to") or edge.get("target") or "").strip()
        if frm and to:
            existing_pairs.add((frm, to))

    changed = False
    for pair_rec in pairs:
        child_node_id = _find_domain_node_id(nodes_map, label=pair_rec["child"])
        parent_node_id = _find_domain_node_id(nodes_map, label=pair_rec["parent"])
        if not child_node_id or not parent_node_id:
            continue
        if child_node_id == parent_node_id:
            continue
        pair = (child_node_id, parent_node_id)
        if pair in existing_pairs:
            continue
        # Direct append (not through ``upsert_edge``): apply the suppression seam
        # here too (spec § 5.2 item 3). No-op outside a simulation.
        if edge_is_suppressed(child_node_id, parent_node_id, _RAISE_CHILD_RELATION):
            continue
        existing_pairs.add(pair)
        edges.append(
            {
                "from": child_node_id,
                "to": parent_node_id,
                "relation": _RAISE_CHILD_RELATION,
                "kind": "escalation",
                "status": "discovered",
                "notes": {
                    "theoretical": True,
                    "synthesized_from": "within_forest_child_parent_trust",
                    "child_domain": pair_rec["child"],
                    "parent_domain": pair_rec["parent"],
                },
            }
        )
        changed = True

    return changed


def _ensure_trusted_domain_node(
    nodes_map: dict[str, Any],
    domain_name: str,
    domain_sid: str | None,
) -> bool:
    """Add a synthetic Domain-object node for ``domain_name`` when absent.

    Returns True when a node was added. No-op when a Domain node whose label /
    SID already denotes this domain is present. When a real SID is available the
    synthetic node uses the SID-keyed id (matching the collector convention);
    otherwise it is name-keyed (a pivot-only trust partner has no SID).
    """
    domain_upper = str(domain_name or "").strip().upper()
    if not domain_upper:
        return False
    normalized_sid = str(domain_sid or "").strip().upper() or None

    # Already present? Match by SID (authoritative) or by label/name.
    for node in nodes_map.values():
        if not isinstance(node, dict) or not _node_is_domain(node):
            continue
        if normalized_sid is not None and _node_domain_sid(node) == normalized_sid:
            return False
        label = str(node.get("label") or node.get("name") or "").strip().upper()
        if label == domain_upper:
            return False

    node_id = (
        f"name:{normalized_sid}"
        if normalized_sid is not None
        else _synthetic_trusted_domain_node_id(domain_upper)
    )
    if node_id in nodes_map:
        return False

    synthetic: dict[str, Any] = {
        "id": node_id,
        "kind": "Domain",
        "label": domain_upper,
        "name": domain_upper,
        "objectId": normalized_sid,
        "isTierZero": True,
        "properties": {
            "name": domain_upper,
            "domain": domain_upper,
            "objectid": normalized_sid,
            "isTierZero": True,
            "synthesized_from": "trusted_domain_inventory",
        },
    }
    nodes_map[node_id] = synthetic
    return True


def _escalation_landed_on_the_dc(edge: Mapping[str, Any]) -> bool:
    """An MSSQL SYSTEM escalation drawn or recorded on the host itself.

    The F6 builder below confirms the host is a writable DC. On a member the
    same self-loop is already a local-admin arrival (the AdminTo lane), so only
    the DC case is new here.
    """
    from adscan_internal.services.post_exploitation.access_followups import (  # noqa: PLC0415
        grants_host_system_session,
    )

    src = str(edge.get("from") or "").strip()
    return bool(src) and src == str(edge.get("to") or "").strip() and grants_host_system_session(
        str(edge.get("relation") or "")
    )


def _build_implicit_dc_dcsync_overlay(
    graph: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Build virtual direct ``DCSync`` edges for admin-ticket arrivals on a DC.

    For every **writable Domain Controller** Computer node reached via a
    deterministic local-admin access edge (see
    :func:`_edge_grants_local_admin_session` — AdminTo, ReadLAPSPassword,
    Ntlmv1RelayRBCD, SPNJack, AllowedToDelegate with protocol transition),
    injects a synthetic ``Computer -> DCSync -> <Domain object>`` edge. The MSSQL
    SYSTEM escalation is NOT among them when it lands on BUILTIN\\Administrators
    (a compromise whose own replication right carries the route). When it lands
    on the DC ITSELF, because the domain's Administrators group is not in the
    graph (a foreign DC reached across a forest, whose groups were never
    collected), the minted account still joins that group, so the DC's
    replication is what carries the route: that self-loop is an arrival here
    (:func:`_escalation_landed_on_the_dc`).

    AD rationale: an admin/SYSTEM context on a writable DC can DCSync directly:
    SYSTEM on the DC holds the DC account's DS-Replication-Get-Changes / -All on
    the domain head, and impersonating Administrator (RID 500) yields a Domain
    Admin with replication rights. So the admin ticket replicates the domain credentials
    *immediately*, without first dumping the machine account from LSA secrets.

    This is injected IN ADDITION to (never replacing) the DumpLSA self-loop from
    :func:`_build_implicit_dumplsa_overlay`. The two are distinct techniques:
    the direct edge is the fastest domain compromise; the DumpLSA path also
    extracts the durable machine-account credential (persistence / offline /
    cross-host reuse). Their attack cores diverge (``...,DCSync`` vs
    ``...,DumpLSA,...,DCSync``) so both survive the display filters.

    Scoped to **writable** DCs only — an RODC machine account holds only partial
    secrets and no full GetChangesAll, so it keeps DumpLSA-only.

    The overlay is computed once per DFS call and never persisted to disk.
    """
    nodes_map: dict[str, Any] = graph.get("nodes") or {}

    # Map every Domain-object node by its domain SID (a domain object's objectid
    # IS the domain SID ``S-1-5-21-X-Y-Z``).  A writable DC only holds GetChanges
    # / GetChangesAll on ITS OWN domain head, so each DC's synthetic DCSync edge
    # must point at the matching domain node — NEVER a foreign domain.  In a
    # multi-domain / forest graph, pointing every DC at a single first-found
    # domain node would mint a false ``DC-A -> DCSync -> DOMAIN-B`` edge.
    domain_node_by_sid: dict[str, str] = {}
    domain_node_by_label: dict[str, str] = {}
    domain_node_ids: list[str] = []
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict) or not _node_is_domain(node):
            continue
        nid = str(node_id)
        domain_node_ids.append(nid)
        dom_sid = _node_domain_sid(node)
        if dom_sid and dom_sid not in domain_node_by_sid:
            domain_node_by_sid[dom_sid] = nid
        # Label index (uppercase FQDN) — the ONLY way to resolve a trust-partner
        # domain whose Domain node was synthesized name-only (no SID available
        # for a pivot-discovered DC; see enrich_foreign_dc_nodes_from_inventory).
        dom_label = str(node.get("label") or node.get("name") or "").strip().upper()
        if dom_label and dom_label not in domain_node_by_label:
            domain_node_by_label[dom_label] = nid
    if not domain_node_ids:
        return {}

    # Single-domain fallback target: when exactly one domain node exists, an
    # unresolved DC domain SID still maps unambiguously to it (the common,
    # currently-validated case — preserves today's single-domain behaviour).
    single_domain_node_id: str | None = (
        domain_node_ids[0] if len(domain_node_ids) == 1 else None
    )

    overlay: dict[str, list[dict[str, Any]]] = {}
    seen_dc_targets: set[str] = set()

    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        if not (
            _edge_grants_local_admin_session(edge, nodes_map)
            or _escalation_landed_on_the_dc(edge)
        ):
            continue
        to_id = str(edge.get("to") or "").strip()
        if not to_id or to_id in seen_dc_targets:
            continue
        target_node = nodes_map.get(to_id)
        if not isinstance(target_node, dict):
            continue
        if str(target_node.get("kind") or "").strip().lower() != "computer":
            continue
        # Writable DC only — RODCs hold partial secrets / no full replication.
        if classify_computer_node_role(target_node) != "writable_dc":
            continue
        seen_dc_targets.add(to_id)

        # Per-DC domain resolution (the canonical AD mapping):
        #   (a) the DC's own domain SID resolves to a domain node -> use it;
        #   (b) else the DC node's own domain LABEL (``properties.domain``)
        #       resolves to a domain node -> use it. This is the cross-forest
        #       trusted-domain case: a pivot-discovered DC carries no SID, so
        #       its inventory-back-filled writable_dc marker + a name-only
        #       (synthesized) Domain node are linked only by label — NEVER by
        #       the source domain's SID;
        #   (c) else exactly one domain node in the graph -> use it (single-
        #       domain workspace, preserves today's behaviour);
        #   (d) else (multiple domains, no SID/label match) -> SKIP this DC. A
        #       false cross-domain DCSync edge is worse than a missing one.
        dc_domain_sid = _node_domain_sid(target_node)
        domain_node_id: str | None = None
        if dc_domain_sid is not None:
            domain_node_id = domain_node_by_sid.get(dc_domain_sid)
        if domain_node_id is None:
            dc_domain_label = (
                str(_node_properties(target_node).get("domain") or "").strip().upper()
            )
            if dc_domain_label:
                domain_node_id = domain_node_by_label.get(dc_domain_label)
        if domain_node_id is None:
            domain_node_id = single_domain_node_id
        if domain_node_id is None:
            continue

        overlay.setdefault(to_id, []).append(
            {
                "from": to_id,
                "to": domain_node_id,
                "relation": "DCSync",
                "kind": "derived",
                "notes": engine_followup_overlay_notes("implicit_dc_dcsync_bridge", edge),
            }
        )

    return overlay


def _build_implicit_session_followup_overlay(
    graph: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Build virtual session-impersonation follow-up self-loops for HasSession.

    ``HasSession`` is an ACCESS edge (``EdgeKind.AUTH``): ``Computer ->
    HasSession -> User`` means a logon session of ``User`` exists on the host.
    Arriving at the user is NOT ownership — you must LEVERAGE the session to
    "become" the user. Two techniques do so, both modelled here as a derived
    self-loop on the session-user node (``User -> <technique> -> User``):

      * ``ScheduledTask`` — register a Task Scheduler task whose principal IS the
        session user (``InteractiveToken``), running code under their existing
        logon session (the implemented native path, ``hassession_native``).
      * ``DumpLSASS`` — dump the session user's credentials from the host LSASS.

    Both carry ``compromise_semantics=direct_target_compromise`` (provides
    ``credential_recovered``), so after the follow-up the path may traverse the
    session user's OWN outbound edges (``MemberOf -> Administrators -> DCSync ->
    Domain``, etc.).

    Self-gating — the credential-context guard only lets these chain when the
    immediately-preceding non-transparent edge produced ``local_admin_session``.
    Among edges that target a USER node that is uniquely ``HasSession``
    (``access_capability_only``); control edges that land on a user (GenericAll,
    ForceChangePassword, ...) produce ``credential_recovered``, which does NOT
    satisfy ``local_admin_session``, so the guard withholds the follow-ups there.
    The follow-ups also cannot self-chain (after one runs the context is
    ``credential_recovered``, not ``local_admin_session``), so exactly the two
    divergent variants are generated, never an explosion.

    CRITICAL — this is intentionally the ONLY follow-up set ``HasSession``
    unlocks. It does NOT receive the host self-credential follow-up ``DumpLSA``
    that a local-admin Computer arrival gets: that is minted by
    :func:`_build_implicit_dumplsa_overlay` on COMPUTER nodes only, never on the
    user nodes this overlay targets.

    ``DumpDPAPI`` and ``DumpSAM`` are deliberately absent from BOTH overlays and
    are NOT host self-credential follow-ups. Per the SSOT
    (``services/post_exploitation/access_followups.py``) they are LATERAL-
    credential follow-ups: the execution layer persists a DPAPI dump's secret
    under the recovered AD principal and a SAM dump's hashes under the host's
    LOCAL accounts, so each emits a DIFFERENT principal and the shape would be
    ``host -> dump -> other_principal``, not a self-loop. Neither has a
    graph-edge producer today; they reach the operator as interactive follow-up
    ACTIONS. Adding a producer is separate work and must model that lateral
    shape.

    The overlay is computed once per DFS call and never persisted to disk.
    """
    nodes_map: dict[str, Any] = graph.get("nodes") or {}
    overlay: dict[str, list[dict[str, Any]]] = {}
    seen_session_users: set[str] = set()

    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "").strip().lower() != "hassession":
            continue
        to_id = str(edge.get("to") or "").strip()
        if not to_id or to_id in seen_session_users:
            continue
        target_node = nodes_map.get(to_id)
        if not isinstance(target_node, dict):
            continue
        # HasSession targets a session principal (User). Skip anything else.
        if str(target_node.get("kind") or "").strip().lower() != "user":
            continue
        seen_session_users.add(to_id)
        for technique in ("ScheduledTask", "DumpLSASS"):
            overlay.setdefault(to_id, []).append(
                {
                    "from": to_id,
                    "to": to_id,
                    "relation": technique,
                    "kind": "derived",
                    "notes": engine_followup_overlay_notes("implicit_session_followup_bridge", edge),
                }
            )

    return overlay


def _build_implicit_xpcmdshell_overlay(
    graph: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Build the virtual ``XpCmdshell`` self-loop on every SQL host someone reaches.

    ``Computer -> XpCmdshell -> Computer`` is the MSSQL OS-command-execution step.
    It exists on a host when at least one MSSQL arrival onto it carries the
    ``reachable`` xp_cmdshell verdict (``adscan_core.reporting.mssql_rce_reach``):

      * ``SQLAdmin`` — a ``sysadmin`` member, structurally (the role bypasses
        every permission check), through the SQL Server service account;
      * ``MssqlLinkedServerLateral`` — when the mapped remote login was observed
        sysadmin on the far instance (``notes.remote_is_sysadmin``);
      * ``SQLAccess`` (or a ``CONTROL SERVER``-only ``SQLAdmin``) — a non-member
        of the role, only when the collector OBSERVED EXECUTE on ``xp_cmdshell``,
        the proxy account configured and the option usable; it runs as the PROXY.

    An ``observed_unreachable`` arrival mints nothing: the step does not exist
    for that principal, and the client reads it as a verified control. An
    ``unknown`` arrival mints nothing either: it is a declared coverage gap, never
    a route.

    The loop is GENERIC per host and carries no principal's facts: who the
    command runs as and whether the option must be enabled first are read from
    the ROUTE's own arrival at admission time (:func:`_admit_mssql_rce_followup`),
    because several principals with different verdicts reach the same host.

    Mirrors :func:`_build_implicit_dumplsa_overlay`: a host self-loop,
    ``kind="derived"``, theoretical, computed once per DFS call (and materialized
    by the writer as an engine follow-up, ``_PERSISTED_FOLLOWUP_PROVENANCES``).
    """
    from adscan_core.reporting.mssql_rce_reach import reach_for_arrival  # noqa: PLC0415

    nodes_map: dict[str, Any] = graph.get("nodes") or {}
    overlay: dict[str, list[dict[str, Any]]] = {}
    seen_computer_targets: set[str] = set()

    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        reach = reach_for_arrival(edge.get("relation"), edge.get("notes"))
        if reach is None or not reach.admits_rce:
            continue
        to_id = str(edge.get("to") or "").strip()
        if not to_id or to_id in seen_computer_targets:
            continue
        target_node = nodes_map.get(to_id)
        if not isinstance(target_node, dict):
            continue
        if str(target_node.get("kind") or "").strip().lower() != "computer":
            continue
        seen_computer_targets.add(to_id)
        overlay.setdefault(to_id, []).append(
            {
                "from": to_id,
                "to": to_id,
                "relation": "XpCmdshell",
                "kind": "derived",
                "notes": engine_followup_overlay_notes("implicit_xpcmdshell_bridge", edge),
            }
        )

    return overlay


#: The SYSTEM-escalation relation an offline route shows until execution reads
#: which technique the host's OS identity needs. ONE step per route: SeImpersonate
#: and token theft are the same exposure (token theft is the fallback when the
#: privilege was stripped, and escalates to SYSTEM on its own), so drawing both
#: would count one route twice.
_DEFAULT_SYSTEM_ESCALATION_RELATION = "MssqlSeImpersonateEscalation"


def _recorded_escalations_by_host(
    graph: Mapping[str, Any],
) -> dict[tuple[str, str], tuple[str, bool]]:
    """``(host_id, os_identity) -> (relation, is_self_loop)`` for every escalation
    the execution layer recorded with an outcome.

    A record made before the OS identity was stamped belongs to the service
    account: until the proxy lane existed only sysadmin routes executed it.
    """
    from adscan_core.reporting.mssql_rce_reach import (  # noqa: PLC0415
        OS_IDENTITY_NOTE_KEY,
        OS_IDENTITY_SERVICE_ACCOUNT,
    )

    recorded: dict[tuple[str, str], tuple[str, bool]] = {}
    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        relation = str(edge.get("relation") or "")
        if not grants_host_system_session(relation):
            continue
        if not engine_followup_outcome_recorded(edge):
            continue
        host = str(edge.get("from") or "").strip()
        if not host:
            continue
        notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
        identity = (
            str(notes.get(OS_IDENTITY_NOTE_KEY) or "").strip()
            or OS_IDENTITY_SERVICE_ACCOUNT
        )
        is_self_loop = host == str(edge.get("to") or "").strip()
        recorded.setdefault((host, identity), (relation, is_self_loop))
    return recorded


def _build_implicit_mssql_system_escalation_overlay(
    graph: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Build ONE virtual SYSTEM-escalation step per SQL host and OS identity.

    Off the ``XpCmdshell`` channel the executor reaches ``NT AUTHORITY\\SYSTEM`` and
    uses it to MINT A TEMPORARY ADMIN ACCOUNT, which it hands on and removes at
    route end (``run_xpcmdshell_system_escalation_followup``). It never acts as the
    host machine account. What that account is depends on the target, through the
    same DC-vs-member classifier as GPOImmediateTask (``arrival_class``):

    * on a MEMBER it is a local administrator: the step stays on the host, reads as
      the AdminTo lane (``gate_relation_key``), and the route goes on through the
      host's ``DumpLSA``, which is what recovers its machine credential;
    * on a writable DC it is a member of the domain's ``BUILTIN\\Administrators``:
      the step lands on that group (COMPROMISE) and the route goes on through the
      group's replication right. No LSA read is drawn on the DC.

    ONE step, not two: SeImpersonate cannot be observed read-only before execution,
    and token theft is not a further step after it but the fallback for a service
    account whose ``SeImpersonatePrivilege`` was stripped, run inside the same
    escalation session with the same outcome. So the route exists whichever applies;
    the step is ``MssqlSeImpersonateEscalation`` while nothing ran (its narrative
    names the fallback) and the technique execution actually used once it ran.
    Both relations share exactly the same continuation. Drawing both would count one
    exposure twice in every figure.

    Which technique applies is a fact of the OS IDENTITY the command runs as (the
    service account for a sysadmin, the proxy otherwise), never of the SQL login,
    so a step is emitted per ``(host, os_identity)`` among the host's reachable
    arrivals, tagged with that identity; the admission
    (:func:`_admit_mssql_rce_followup`) gives each route only its own identity's
    step, and a recorded outcome folds only onto the step of the identity it was
    recorded for (:func:`_stored_record_matches_os_identity`). A recorded escalation
    whose target is not this self-loop (the DC case) carries the route itself, so
    no virtual step is drawn for that identity.

    Parented on the RCE channel; ``kind="derived"``, theoretical, computed per DFS,
    NOT materialized (``_PERSISTED_FOLLOWUP_PROVENANCES``): an unexecuted copy would
    read to every edge consumer as a capability the host holds.
    """
    from adscan_core.reporting.mssql_rce_reach import (  # noqa: PLC0415
        OS_IDENTITY_NOTE_KEY,
        reach_for_arrival,
    )

    nodes_map: dict[str, Any] = graph.get("nodes") or {}
    edges = [e for e in graph.get("edges") or [] if isinstance(e, dict)]

    channels: dict[str, dict[str, Any]] = {}
    for edge in edges:
        if str(edge.get("relation") or "").strip().lower() != "xpcmdshell":
            continue
        host_id = str(edge.get("to") or "").strip()
        host_node = nodes_map.get(host_id)
        if not host_id or not isinstance(host_node, dict):
            continue
        if str(host_node.get("kind") or "").strip().lower() != "computer":
            continue
        channels.setdefault(host_id, edge)
    if not channels:
        return {}

    identities: dict[str, list[str]] = {}
    for edge in edges:
        host_id = str(edge.get("to") or "").strip()
        if host_id not in channels:
            continue
        reach = reach_for_arrival(edge.get("relation"), edge.get("notes"))
        if reach is None or not reach.admits_rce or not reach.os_identity:
            continue
        bucket = identities.setdefault(host_id, [])
        if reach.os_identity not in bucket:
            bucket.append(reach.os_identity)

    from adscan_internal.services.post_exploitation.access_followups import (  # noqa: PLC0415
        ARRIVAL_CLASS_NOTE_KEY,
        ARRIVAL_COMPROMISE,
        arrival_class_for_target,
    )

    recorded = _recorded_escalations_by_host(graph)
    overlay: dict[str, list[dict[str, Any]]] = {}
    for host_id, channel in channels.items():
        host_node = nodes_map.get(host_id)
        host_class = arrival_class_for_target(host_node)
        # What the minted account is: local administrator on a member (the step
        # stays on the host, ACCESS, and DumpLSA follows), a member of the
        # domain's BUILTIN\\Administrators on a writable DC (the step lands on
        # that group, COMPROMISE, and its replication right follows). Without the
        # group in the graph the step lands on the DC itself, as GPOImmediateTask.
        target_id = host_id
        if host_class == ARRIVAL_COMPROMISE:
            props = host_node.get("properties") if isinstance(host_node, dict) else None
            domain = str((props or {}).get("domain") or "").strip()
            target_id = (
                find_builtin_administrators_node_id(nodes_map, domain=domain) or host_id
            )
        target_class = arrival_class_for_target(nodes_map.get(target_id))
        for identity in identities.get(host_id, ()):
            record = recorded.get((host_id, identity))
            if record is not None and (not record[1] or target_id != host_id):
                # The execution layer recorded this escalation onto its real
                # target; that recorded edge carries the route.
                continue
            relation = record[0] if record is not None else _DEFAULT_SYSTEM_ESCALATION_RELATION
            overlay.setdefault(host_id, []).append(
                {
                    "from": host_id,
                    "to": target_id,
                    "relation": relation,
                    "kind": "derived",
                    "notes": engine_followup_overlay_notes(
                        "implicit_mssql_system_escalation_bridge",
                        channel,
                        **{
                            OS_IDENTITY_NOTE_KEY: identity,
                            ARRIVAL_CLASS_NOTE_KEY: target_class,
                        },
                    ),
                }
            )
    return overlay


def _overlay_augmented_graph_view(
    graph: dict[str, Any],
    overlay: Mapping[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    """Shallow view of ``graph`` whose edge list also carries ``overlay``'s edges.

    The overlay builders read their PARENT edges from an edge LIST, so a
    follow-up that parents another follow-up has to be visible there. This is the
    one mechanism that makes the overlays COMPOSABLE (the DumpLSA builder firing
    on a host whose local admin arrived through a SYSTEM escalation the MSSQL
    overlay derived, rather than only through a persisted edge) without any
    builder duplicating another's loop.

    A no-op returning ``graph`` itself when ``overlay`` is empty, so a domain
    with no MSSQL lane is byte-identical to the unstaged build.
    """
    extra = [edge for edges in overlay.values() for edge in edges]
    if not extra:
        return graph
    view = dict(graph)
    base = graph.get("edges")
    view["edges"] = [*(base if isinstance(base, list) else []), *extra]
    return view


def _build_implicit_path_overlays(
    graph: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Merge every synthetic per-node overlay the DFS traverses into one map.

    Single entry point for the DFS so new overlays can be added without
    threading another argument through three DFS sites and the worker globals.
    Currently merges:

    * the DumpLSA self-loop bridge (:func:`_build_implicit_dumplsa_overlay`) —
      ``Computer -> DumpLSA -> Computer`` for any deterministic local-admin
      arrival on a Computer;
    * the direct DCSync bridge (:func:`_build_implicit_dc_dcsync_overlay`) —
      ``Computer -> DCSync -> Domain`` for an admin-ticket arrival on a writable
      DC, in addition to (not replacing) the DumpLSA self-loop;
    * the session-impersonation follow-up
      (:func:`_build_implicit_session_followup_overlay`) —
      ``User -> ScheduledTask -> User`` and ``User -> DumpLSASS -> User`` for the
      session user a ``HasSession`` edge lands on, so the path can "become" the
      session user and traverse their outbound edges;
    * the MSSQL ``xp_cmdshell`` RCE channel
      (:func:`_build_implicit_xpcmdshell_overlay`) and, off it, the two SIBLING
      SYSTEM escalations
      (:func:`_build_implicit_mssql_system_escalation_overlay`).

    The build is STAGED, because one follow-up parents another: the SYSTEM
    escalations parent on the RCE channel, and the DumpLSA / direct-DCSync
    bridges parent on the local admin a SYSTEM escalation confers
    (``tier_lattice.edge_grants_local_admin_session`` already answers True for
    those relations). Each stage reads a view of the graph augmented with the
    edges the earlier stages derived (:func:`_overlay_augmented_graph_view`), so
    composability lives in ONE place and no builder re-implements another's loop.
    The MERGE order is unchanged and the new builder is appended LAST, so the
    per-node edge order every engine enumerates is identical for a graph with no
    MSSQL lane.

    Stage inputs are the unrecorded-follow-up-free view for the same reason as
    before: a PERSISTED follow-up must not parent a derivation it did not parent
    already. The derived RCE channel re-enters through the staged view instead,
    which is the copy the DFS traverses.

    ``OPENROWSET(BULK ...)`` arbitrary-file-read is deliberately NOT overlaid here:
    it is a FILE READ as the SQL service account, not code execution or host
    takeover, and it self-loops without advancing compromise (the same class as an
    existing shadow credential). A non-sysadmin principal holding ADMINISTER BULK
    OPERATIONS / the bulkadmin role is surfaced instead as the
    ``mssql_bulk_operations_overprivilege`` VULNERABILITY finding (the MSSQL
    collector emits it, suppressed for sysadmin where the capability is inherent).
    """
    base = _graph_without_unrecorded_followups(graph)

    # Stage 1 — follow-ups derived from a persisted access arrival.
    session_followups = _build_implicit_session_followup_overlay(base)
    xpcmdshell = _build_implicit_xpcmdshell_overlay(base)

    # Stage 2 — the SYSTEM escalations, which parent on the RCE channel above.
    escalations = _build_implicit_mssql_system_escalation_overlay(
        _overlay_augmented_graph_view(base, xpcmdshell)
    )

    # Stage 3 — the ownership follow-ups of a host the route now holds, which
    # include a host whose local admin came from a stage-2 SYSTEM escalation.
    with_escalations = _overlay_augmented_graph_view(base, escalations)
    dumplsa = _build_implicit_dumplsa_overlay(with_escalations)
    dc_dcsync = _build_implicit_dc_dcsync_overlay(with_escalations)

    merged: dict[str, list[dict[str, Any]]] = {}
    for built in (
        dumplsa,
        dc_dcsync,
        session_followups,
        xpcmdshell,
        escalations,
    ):
        for node_id, edges in built.items():
            merged.setdefault(node_id, []).extend(edges)
    return _fold_persisted_followup_twins(graph, merged)


def _stored_record_matches_os_identity(
    overlay_edge: Mapping[str, Any], stored: Mapping[str, Any]
) -> bool:
    """Whether a stored follow-up's outcome belongs on this overlay twin.

    Only the MSSQL SYSTEM escalation is emitted per OS identity (the service
    account, or the proxy), and its outcome is a fact of the identity it ran as:
    a technique recorded for the service account says nothing about the proxy on
    the same host. A record made before the identity was stamped is the service
    account's (until the proxy lane existed only sysadmin routes ran it). Every
    other follow-up carries no identity and always matches.
    """
    from adscan_core.reporting.mssql_rce_reach import (  # noqa: PLC0415
        OS_IDENTITY_NOTE_KEY,
        OS_IDENTITY_SERVICE_ACCOUNT,
    )

    notes = overlay_edge.get("notes")
    wanted = (
        str(notes.get(OS_IDENTITY_NOTE_KEY) or "").strip()
        if isinstance(notes, Mapping)
        else ""
    )
    if not wanted:
        return True
    stored_notes = stored.get("notes")
    have = (
        str(stored_notes.get(OS_IDENTITY_NOTE_KEY) or "").strip()
        if isinstance(stored_notes, Mapping)
        else ""
    ) or OS_IDENTITY_SERVICE_ACCOUNT
    return have == wanted


def _fold_persisted_followup_twins(
    graph: dict[str, Any],
    overlay: dict[str, list[dict[str, Any]]],
) -> dict[str, list[dict[str, Any]]]:
    """Carry a persisted follow-up's record onto its overlay twin.

    A follow-up the graph stores (materialized by the writer, or the runtime edge
    a status write created) and the same follow-up the overlay derives are one
    step. The overlay copy is the one the DFS traverses, so it takes the stored
    edge's notes and, when a run recorded an outcome, its status; the stored copy
    stays out of the adjacency (see :func:`followup_overlay_keys`).
    """
    keys = followup_overlay_keys(overlay)
    if not keys:
        return overlay
    persisted: dict[tuple[str, str, str], dict[str, Any]] = {}
    for edge in graph.get("edges") or []:
        if isinstance(edge, dict) and is_followup_step_record(edge):
            key = _followup_key(edge)
            if key in keys:
                persisted.setdefault(key, edge)
    if not persisted:
        return overlay
    folded: dict[str, list[dict[str, Any]]] = {}
    for node_id, edges in overlay.items():
        out: list[dict[str, Any]] = []
        for edge in edges:
            stored = persisted.get(_followup_key(edge))
            if stored is None or not _stored_record_matches_os_identity(edge, stored):
                out.append(edge)
                continue
            twin = dict(edge)
            stored_notes = stored.get("notes") if isinstance(stored.get("notes"), dict) else {}
            twin["notes"] = {**(edge.get("notes") or {}), **stored_notes}
            if engine_followup_outcome_recorded(stored):
                twin["status"] = stored.get("status")
            if stored.get("id"):
                twin["id"] = stored["id"]
            out.append(twin)
        folded[node_id] = out
    return folded


def is_followup_step_record(edge: Mapping[str, Any]) -> bool:
    """A stored edge that IS an engine follow-up step, not collected data.

    Either it carries the engine origin, or it is a follow-up self-loop (the
    runtime edge a status write created before the writer persisted these). A
    collected edge that happens to share a key with an overlay edge (a real
    ``DC$ -> DCSync -> domain`` grant) is neither, and keeps its own traversal.
    """
    return edge_is_engine_followup(edge) or is_implicit_followup_self_loop(
        str(edge.get("from") or ""),
        str(edge.get("to") or ""),
        str(edge.get("relation") or ""),
    )


def followup_overlay_keys(
    overlay: dict[str, list[dict[str, Any]]],
) -> set[tuple[str, str, str]]:
    """``(from, relation, to)`` of every follow-up the overlay derives.

    A stored edge with one of these keys is the SAME step as its overlay twin,
    so :func:`build_expansion_view` leaves it out of the adjacency and the DFS
    traverses the step once.
    """
    return {_followup_key(edge) for edges in overlay.values() for edge in edges}


def _iter_outgoing_edges_with_virtual_local_reuse(
    current: str,
    *,
    adjacency: dict[str, list[dict[str, Any]]],
    acc_steps: list[AttackPathStep],
    local_reuse_by_node: dict[str, list[dict[str, Any]]],
    local_reuse_existing_pairs: set[tuple[str, str]],
    local_reuse_useful_nodes: set[str],
    implicit_edge_overlay: dict[str, list[dict[str, Any]]] | None = None,
) -> list[dict[str, Any]]:
    """Return real + virtual outgoing edges for traversal.

    Virtual edges are only emitted for compressed (`topology=star`) local reuse
    clusters, and only for missing direct pairs not already materialized.
    """
    next_edges: list[dict[str, Any]] = []
    for edge in list(adjacency.get(current) or []):
        if not isinstance(edge, dict):
            continue
        relation_key = str(edge.get("relation") or "").strip().lower()
        if relation_key == _LOCAL_REUSE_RELATION_KEY:
            dst = str(edge.get("to") or "").strip()
            if not dst or dst not in local_reuse_useful_nodes:
                continue
        next_edges.append(edge)
    clusters = local_reuse_by_node.get(current) or []
    if not clusters:
        # Virtual implicit DumpLSA self-loops — append even when there are no
        # local-reuse clusters so the early-return path does not skip them.
        for edge in (implicit_edge_overlay or {}).get(current, []):
            next_edges.append(edge)
        return next_edges

    last_step = acc_steps[-1] if acc_steps else None
    last_relation = str(last_step.relation or "").strip().lower() if last_step else ""
    last_cluster_id = (
        str((last_step.notes or {}).get("reuse_cluster_id") or "").strip()
        if last_step
        else ""
    )

    emitted_virtual_pairs: set[tuple[str, str]] = set()
    for cluster in clusters:
        cluster_id = str(cluster.get("cluster_id") or "").strip()
        # Avoid chaining the same local-reuse cluster repeatedly, which only
        # adds redundant permutations and increases path-search pressure.
        if (
            last_relation == _LOCAL_REUSE_RELATION_KEY
            and cluster_id
            and cluster_id == last_cluster_id
        ):
            continue
        for dst_id in cluster.get("node_ids") or []:
            dst = str(dst_id).strip()
            if not dst or dst == current:
                continue
            if dst not in local_reuse_useful_nodes:
                continue
            pair = (current, dst)
            if pair in local_reuse_existing_pairs or pair in emitted_virtual_pairs:
                continue
            emitted_virtual_pairs.add(pair)
            next_edges.append(
                {
                    "from": current,
                    "to": dst,
                    "relation": "LocalAdminPassReuse",
                    "status": "discovered",
                    "notes": {
                        "source": "local_reuse_virtual_expansion",
                        "virtual_expansion": True,
                        "reuse_cluster_id": cluster_id,
                        "local_admin_username": cluster.get("local_admin_username"),
                    },
                }
            )

    # Virtual implicit DumpLSA self-loops — append last so they have lowest
    # traversal priority. The DFS context guard will only allow them to chain
    # when the previous edge produced local_admin_session.
    for edge in (implicit_edge_overlay or {}).get(current, []):
        next_edges.append(edge)

    return next_edges


def _build_high_value_terminal_candidate_ids(
    nodes_map: dict[str, Any],
    edges: list[dict[str, Any]],
    *,
    mode: str,
) -> set[str]:
    """Return nodes whose paths can survive high-value filtering/promotion.

    This includes:
    - direct high-value / tier-0 targets, and
    - User/Computer nodes that can be promoted by one MemberOf hop to a
      privileged group, matching ``_try_promote_target_via_membership_edges``.
    """
    required_rank = 1 if mode == "impact" else 3
    direct_high_value_ids: set[str] = set()
    promotable_terminal_ids: set[str] = set()

    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        is_high_value = (
            _node_is_impact_high_value(node)
            if mode == "impact"
            else _node_is_tier0_frontier(node)
        )
        if is_high_value:
            direct_high_value_ids.add(str(node_id))

    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "").strip().lower() != "memberof":
            continue
        from_id = str(edge.get("from") or "").strip()
        to_id = str(edge.get("to") or "").strip()
        if not from_id or not to_id:
            continue
        principal_node = nodes_map.get(from_id)
        group_node = nodes_map.get(to_id)
        if not isinstance(principal_node, dict) or not isinstance(group_node, dict):
            continue
        if str(principal_node.get("kind") or "") not in {"User", "Computer"}:
            continue
        if str(group_node.get("kind") or "") != "Group":
            continue
        if _node_high_value_rank(group_node) < required_rank:
            continue
        promotable_terminal_ids.add(from_id)

    return direct_high_value_ids | promotable_terminal_ids


def _build_reverse_reachable_node_ids(
    nodes_map: dict[str, Any],
    adjacency: dict[str, list[dict[str, Any]]],
    *,
    target_node_ids: set[str],
    local_reuse_by_node: dict[str, list[dict[str, Any]]],
    local_reuse_existing_pairs: set[tuple[str, str]],
    local_reuse_useful_nodes: set[str],
) -> set[str]:
    """Return nodes that can reach any target node via DFS-visible edges.

    Uses the same outgoing-edge expansion logic as DFS, including virtual local
    reuse edges. The expansion is computed with an empty path prefix, which
    slightly over-approximates actual DFS reachability but never undercuts it,
    making it safe for pruning.
    """
    if not target_node_ids:
        return set()

    reverse_adjacency: dict[str, set[str]] = {}
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        for edge in _iter_outgoing_edges_with_virtual_local_reuse(
            str(node_id),
            adjacency=adjacency,
            acc_steps=[],
            local_reuse_by_node=local_reuse_by_node,
            local_reuse_existing_pairs=local_reuse_existing_pairs,
            local_reuse_useful_nodes=local_reuse_useful_nodes,
        ):
            if not isinstance(edge, dict):
                continue
            to_id = str(edge.get("to") or "").strip()
            if not to_id:
                continue
            reverse_adjacency.setdefault(to_id, set()).add(str(node_id))

    reachable: set[str] = set(target_node_ids)
    pending = list(target_node_ids)
    while pending:
        current = pending.pop()
        for predecessor in reverse_adjacency.get(current, ()):
            if predecessor in reachable:
                continue
            reachable.add(predecessor)
            pending.append(predecessor)
    return reachable


# A closure step ADscan will not execute: a safety abstention (``blocked``), a
# data gap (``unsupported``/``unavailable``), an observed configuration close, or
# a proven-absent finding. Used only to break a LENGTH TIE when choosing the
# Tier-0 frontier closure, so an executable route is never buried under an
# equally short avenue ADscan declines to walk.
_CLOSURE_ABSTENTION_STATUSES: frozenset[str] = frozenset(
    {
        "blocked",
        "unsupported",
        "unavailable",
        "closed_by_configuration",
        "not_vulnerable",
    }
)


def _closure_step_abstention_rank(step: "AttackPathStep") -> int:
    """0 when a closure step is executable, 1 when it is an abstention.

    Reads the step's own status first, then falls back to the relation's
    execution-support verdict, so a relation registered as ``policy_blocked`` /
    ``unsupported`` ranks as an abstention even on a graph whose edge status was
    never refined.
    """
    status = str(getattr(step, "status", "") or "").strip().lower()
    if status in _CLOSURE_ABSTENTION_STATUSES:
        return 1
    relation = str(getattr(step, "relation", "") or "").strip().lower()
    if not relation:
        return 0
    # Deferred import, mirroring ``path_to_display_record``'s own use of the
    # support registry.
    from adscan_internal.services.attack_step_support_registry import (  # noqa: PLC0415
        classify_relation_support,
    )

    try:
        kind = classify_relation_support(relation).kind
    except Exception:  # pragma: no cover - a support verdict is never fatal
        return 0
    return 1 if kind in {"policy_blocked", "unsupported"} else 0


def _closure_abstention_rank(steps: list["AttackPathStep"]) -> int:
    """1 when ANY step of a closure is an abstention, else 0.

    The abstention can sit anywhere in the chain, not just at its head: the
    Forest case is ``Account Operators -GenericAll-> DnsAdmins -DnsAdminAbuse->
    domain``, whose first hop is an ordinary ACL edge and whose SECOND hop is the
    safety abstention. Ranking only the head would miss it.
    """
    for step in steps:
        if _closure_step_abstention_rank(step):
            return 1
    return 0


def _closure_real_technique_count(steps: list["AttackPathStep"]) -> int:
    """How many steps of a closure are REAL techniques, not contextual hops.

    The tie-break below compares closures by this count rather than by
    ``len(steps)``, because a raw length carries the contextual hops
    (``MemberOf``, ``Contains``, ``HasSession`` — whatever the catalog registers
    as ``context``) that are graph expansion rather than anything ADscan
    executes or the report narrates. Two closures reaching the domain through
    the SAME techniques but a different number of group-membership hops are the
    same avenue as far as executability goes, and comparing their raw lengths
    makes them look unequal, which is what defeated the tie-break.

    Contextual relations are read from the module-level registry derivation
    ``_CONTEXT_RELATIONS_LOWER``, never a local literal.
    """
    count = 0
    for step in steps:
        relation = str(getattr(step, "relation", "") or "").strip().lower()
        if relation and relation in _CONTEXT_RELATIONS_LOWER:
            continue
        count += 1
    return count


def _closures_tie(
    existing: list["AttackPathStep"], candidate: list["AttackPathStep"]
) -> bool:
    """True when two closures are equally good, so executability may decide.

    Equivalent by EITHER measure: the same number of real techniques (the
    executability-relevant one, which ignores contextual hops) or the same raw
    step count (the comparison this seam has always made). The union is
    deliberate: it strictly ADDS the ties the raw comparison missed without
    dropping any it already served, so the abstention tie-break can only ever
    protect more routes than before, never fewer.
    """
    return _closure_real_technique_count(existing) == _closure_real_technique_count(
        candidate
    ) or len(existing) == len(candidate)


def _domain_seed_order_key(
    node_id: str, nodes_map: Mapping[str, Any], home_domain: str | None
) -> tuple[int, str, str]:
    """Total, hash-seed independent order for Domain nodes (closure BFS seeds).

    Key: ``(0 if the node is the graph's home domain else 1, lower-cased label,
    node id)``. The home domain is matched against the node's label and its
    ``properties.domain``, case-insensitively.
    """
    node = nodes_map.get(node_id)
    node = node if isinstance(node, dict) else {}
    label = str(node.get("label") or node.get("name") or "").strip().lower()
    props = node.get("properties")
    prop_domain = (
        str(props.get("domain") or "").strip().lower() if isinstance(props, dict) else ""
    )
    home = str(home_domain or "").strip().lower()
    is_home = bool(home) and home in {label, prop_domain}
    return (0 if is_home else 1, label, str(node_id))


def _graph_home_domain(graph: Mapping[str, Any]) -> str | None:
    """The domain a graph is being listed for, or ``None`` when unknown.

    A single-domain graph carries it as ``domain`` (the on-disk field). A
    forest-merged graph (``load_merged_attack_graph``) has no ``domain`` and
    records ``_merged_domains`` in primary-first order, so the primary is the
    first entry.
    """
    direct = str(graph.get("domain") or "").strip()
    if direct:
        return direct
    merged = graph.get("_merged_domains")
    if isinstance(merged, (list, tuple)) and merged:
        first = str(merged[0] or "").strip()
        return first or None
    return None


#: How many times a route may ask for another closure after its node's shortest
#: one failed admission. Each retry adds exclusions and runs one shortest
#: search; a route that still has no admissible closure stays a Tier-0 foothold.
TIER0_CLOSURE_REPAIR_ATTEMPTS = 4

#: One exclusion of a closure search: ``("node", node_id, "")`` keeps the
#: closure off a node the route already stands on; ``("memberof", group_id,
#: holder_id)`` drops the ``MemberOf`` hops of membership principals into a
#: group the route already holds, except the hop of ``holder_id`` when that
#: principal is the only one that brings the group (``""`` otherwise).
ClosureExclusion = tuple[str, str, str]


@dataclass
class Tier0ClosureSearch:
    """What a route needs to find ANOTHER shortest closure for a Tier-0 node.

    ``_build_tier0_closures_by_domain`` computes one shortest closure per node,
    with no route in hand. A route whose prefix makes that closure inadmissible
    (``closure_admission_failure``) asks here for the shortest closure that
    avoids what failed: the same reverse search over the same edges, with nodes
    or membership hops masked. Results are cached per ``(node, exclusions)``, so
    the routes that fail the same way share one search.
    """

    reverse: dict[str, list[tuple[str, dict[str, Any]]]]
    domain_id_set: set[str]
    domain_order: tuple[str, ...]
    home_domain_id: str | None
    become_steps: dict[str, AttackPathStep]
    principal_ids: frozenset[str]
    direct_groups: dict[str, tuple[str, ...]]
    #: Group node ids and the SID of each node, so a route that starts at a
    #: group holds that group's broad populations (``redundant_memberof_hops``).
    group_ids: frozenset[str] = frozenset()
    node_sids: dict[str, str] = field(default_factory=dict)
    #: Groups whose real ``member`` attribute the collector read.
    members_read_ids: frozenset[str] = frozenset()
    closure_cache: dict[
        tuple[str, frozenset[ClosureExclusion]], list[AttackPathStep] | None
    ] = field(default_factory=dict)
    group_cache: dict[str, frozenset[str]] = field(default_factory=dict)
    stats: dict[str, int] = field(default_factory=dict)

    def count(self, key: str) -> None:
        """Count one occurrence of ``key`` (read by the debug summary)."""
        self.stats[key] = self.stats.get(key, 0) + 1

    def groups_of(self, node_id: str) -> frozenset[str]:
        """Every group ``node_id`` belongs to, nested membership included."""
        cached = self.group_cache.get(node_id)
        if cached is not None:
            return cached
        seen: set[str] = set()
        stack = list(self.direct_groups.get(node_id, ()))
        while stack:
            group = stack.pop()
            if group in seen:
                continue
            seen.add(group)
            stack.extend(self.direct_groups.get(group, ()))
        result = frozenset(seen)
        self.group_cache[node_id] = result
        return result

    def shortest_closure(
        self, node_id: str, exclusions: frozenset[ClosureExclusion]
    ) -> list[AttackPathStep] | None:
        """The node's shortest closure that respects ``exclusions``, or ``None``.

        The home domain wins whenever it is still reachable, then the nearest
        domain, exactly as the precomputed closure is chosen
        (``_select_preferred_closure``).
        """
        key = (node_id, exclusions)
        if key in self.closure_cache:
            return self.closure_cache[key]
        self.count("searches")
        blocked_nodes = frozenset(
            item[1] for item in exclusions if item[0] == "node"
        )
        blocked_memberof = {
            item[1]: item[2] for item in exclusions if item[0] == "memberof"
        }
        reach: dict[str, list[AttackPathStep]] = {}
        for domain_id in self.domain_order:
            found = _bfs_closure_to_domain(
                domain_id,
                self.reverse,
                self.domain_id_set,
                become_steps=self.become_steps,
                blocked_nodes=blocked_nodes,
                blocked_memberof=blocked_memberof,
                principal_ids=self.principal_ids,
                stop_at=node_id,
            ).get(node_id)
            if found:
                reach[domain_id] = found
                if domain_id == self.home_domain_id:
                    break
        chosen = _select_preferred_closure(
            reach, self.domain_order, self.home_domain_id
        )
        self.closure_cache[key] = chosen
        return chosen


@dataclass(frozen=True)
class Tier0DomainClosures:
    """Phase-2 closures from every node to EACH Domain object it can reach.

    ``by_domain[node][domain_id]`` is the shortest forward step-chain from
    ``node`` to that Domain object (``[]`` for the domain itself). It never
    passes THROUGH another Domain object: a domain-to-domain hop
    (``CrossOrgTgtDelegation``, ``RaiseChild``) is a phase-3 continuation with
    its own root cause and its own fix, so it must never become, displace, or be
    displaced by a node's direct closure to a domain.

    ``preferred[node]`` is the ONE closure the frontier stop appends: the
    closure to the home domain (the domain being listed) whenever the node can
    reach it, otherwise the nearest domain (the behaviour before per-domain
    closures, see :func:`_select_preferred_closure`). ``home_domain_id`` is the
    node id of the listed domain, ``None`` when the graph does not name one.
    ``domain_order`` is every Domain node id in seed order
    (``_domain_seed_order_key``), the order every consumer iterates in.

    ``search`` lets a route ask for another shortest closure when the node's
    own one is not admissible after that route's prefix
    (``select_frontier_closure``). ``None`` on a plan that carries only a
    preferred map (legacy callers and tests): the precomputed closure is then
    the only candidate.
    """

    preferred: dict[str, list[AttackPathStep]]
    by_domain: dict[str, dict[str, list[AttackPathStep]]]
    home_domain_id: str | None
    domain_order: tuple[str, ...]
    search: Tier0ClosureSearch | None = None

    def other_domains_reached(
        self, node_id: str, *, exclude: "set[str] | frozenset[str]" = frozenset()
    ) -> list[tuple[str, int]]:
        """Domain objects ``node_id`` reaches (seed order) with closure length."""
        reach = self.by_domain.get(node_id) or {}
        return [
            (dom_id, len(reach[dom_id]))
            for dom_id in self.domain_order
            if dom_id in reach and dom_id not in exclude and reach[dom_id]
        ]


def _empty_tier0_domain_closures(
    preferred: dict[str, list[AttackPathStep]] | None = None,
) -> Tier0DomainClosures:
    """A closure plan carrying only a preferred map (legacy callers / tests)."""
    return Tier0DomainClosures(
        preferred=preferred or {},
        by_domain={},
        home_domain_id=None,
        domain_order=(),
    )


def _select_preferred_closure(
    reach: Mapping[str, list[AttackPathStep]],
    domain_order: tuple[str, ...],
    home_domain_id: str | None,
) -> list[AttackPathStep] | None:
    """Choose the ONE closure the frontier stop appends for a node.

    The home domain wins whenever it is reachable, whatever its length: a
    domain's listing ends its routes in that domain, never in a foreign one it
    happens to reach sooner. The foreign domains are carried on the route as
    ``also_reaches_domains``, and each foreign domain's own listing ends the
    same route in itself.

    When the home domain is NOT reachable the rule is the one the shared
    multi-source BFS applied before per-domain closures existed: the shortest
    raw closure, the seed order (``_domain_seed_order_key``) deciding a length
    tie, and an EQUIVALENT executable closure (``_closures_tie``) displacing an
    abstention.
    """
    if not reach:
        return None
    if home_domain_id is not None and home_domain_id in reach:
        return reach[home_domain_id]
    rank = {dom_id: idx for idx, dom_id in enumerate(domain_order)}
    ordered = sorted(
        reach.items(), key=lambda item: (len(item[1]), rank.get(item[0], len(rank)))
    )
    incumbent = ordered[0][1]
    for _dom_id, candidate in ordered[1:]:
        if _closures_tie(incumbent, candidate) and _closure_abstention_rank(
            incumbent
        ) > _closure_abstention_rank(candidate):
            incumbent = candidate
    return incumbent


def _build_tier0_closures_by_domain(
    view: Any,
    nodes_map: dict[str, Any],
    *,
    local_reuse_by_node: dict[str, list[dict[str, Any]]],
    local_reuse_existing_pairs: set[tuple[str, str]],
    local_reuse_useful_nodes: set[str],
    home_domain: str | None = None,
    edges: list[dict[str, Any]] | None = None,
) -> Tier0DomainClosures:
    """Shortest forward step-chain from every node to EACH AD Domain object.

    One reverse-BFS per Domain object over the SAME DFS-visible adjacency the
    DFS walks (so it inherits share-edge / non-traversable exclusion). Each BFS
    treats every OTHER Domain object as a barrier, so a closure never routes
    through a domain-to-domain escalation (phase 3 owns those). Cost is
    ``O(D x (V+E))`` for ``D`` domains, computed once per DFS call. With one
    Domain object the result is byte-identical to the former shared BFS.

    Ties are broken toward EXECUTABILITY, per domain. When two EQUIVALENT
    closures to the same domain exist (see ``_closures_tie``: the same number of
    real techniques, or the same raw step count), one carrying a step ADscan
    will not execute (a safety abstention such as ``DnsAdminAbuse``, or an
    unsupported avenue such as ``PrintOperatorAbuse``) and one fully
    executable, the executable one wins. Without that, an equally good
    abstention avenue silently REPLACES a real route in the client deliverable,
    which would read as "not executed for safety" where a validated avenue
    exists. BFS still assigns the raw-shortest closure first, and the only
    thing that can displace it is an equivalent EXECUTABLE one.

    Every iteration order is a function of the graph alone (the seed order is
    the total key ``_domain_seed_order_key``: home domain first, then label,
    then id), so the output never depends on PYTHONHASHSEED.
    """
    domain_ids = sorted(
        (
            str(nid)
            for nid, node in nodes_map.items()
            if isinstance(node, dict) and _node_is_domain(node)
        ),
        key=lambda nid: _domain_seed_order_key(nid, nodes_map, home_domain),
    )
    if not domain_ids:
        return _empty_tier0_domain_closures()
    domain_id_set = set(domain_ids)
    home_domain_id = _resolve_home_domain_id(domain_ids, nodes_map, home_domain)
    # Reverse adjacency carrying the FORWARD edge (so a step can be reconstructed).
    reverse: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        for edge in _iter_outgoing_edges_with_virtual_local_reuse(
            str(node_id), adjacency=view.adjacency, acc_steps=[],
            local_reuse_by_node=local_reuse_by_node,
            local_reuse_existing_pairs=local_reuse_existing_pairs,
            local_reuse_useful_nodes=local_reuse_useful_nodes,
        ):
            if not isinstance(edge, dict):
                continue
            to_id = str(edge.get("to") or "").strip()
            if to_id:
                reverse.setdefault(to_id, []).append((str(node_id), edge))

    become_steps = _closure_become_steps(
        getattr(view, "implicit_edge_overlay", None), nodes_map
    )
    by_domain: dict[str, dict[str, list[AttackPathStep]]] = {}
    for domain_id in domain_ids:
        closure = _bfs_closure_to_domain(
            domain_id, reverse, domain_id_set, become_steps=become_steps
        )
        for node_id, steps in closure.items():
            by_domain.setdefault(node_id, {})[domain_id] = steps

    domain_order = tuple(domain_ids)
    preferred: dict[str, list[AttackPathStep]] = {d: [] for d in domain_ids}
    for node_id, reach in by_domain.items():
        if node_id in domain_id_set:
            continue
        chosen = _select_preferred_closure(reach, domain_order, home_domain_id)
        if chosen is not None:
            preferred[node_id] = chosen
    return Tier0DomainClosures(
        preferred=preferred,
        by_domain=by_domain,
        home_domain_id=home_domain_id,
        domain_order=domain_order,
        search=Tier0ClosureSearch(
            reverse=reverse,
            domain_id_set=domain_id_set,
            domain_order=domain_order,
            home_domain_id=home_domain_id,
            become_steps=dict(become_steps or {}),
            principal_ids=frozenset(
                str(nid)
                for nid, node in nodes_map.items()
                if isinstance(node, dict)
                and str(node.get("kind") or "").strip().lower() in {"user", "computer"}
            ),
            direct_groups=_direct_group_memberships(
                edges if edges is not None else None, view.adjacency
            ),
            group_ids=frozenset(
                str(nid)
                for nid, node in nodes_map.items()
                if isinstance(node, dict)
                and str(node.get("kind") or "").strip().lower() == "group"
            ),
            node_sids=_node_sids_by_id(nodes_map),
            members_read_ids=frozenset(
                str(nid)
                for nid, node in nodes_map.items()
                if group_members_were_read(node)
            ),
        ),
    )


def _node_sids_by_id(nodes_map: Mapping[str, Any]) -> dict[str, str]:
    """``node id -> SID`` for every node that carries one (object id or ``name:S-..`` id)."""
    sids: dict[str, str] = {}
    for nid, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        sid = node_identity_from_node(node).get("sid", "")
        if not sid:
            props = node.get("properties")
            if isinstance(props, dict):
                sid = str(props.get("objectid") or props.get("objectId") or "")
        if not str(sid).upper().startswith("S-1-"):
            text = str(nid)
            tail = text.split(":", 1)[1] if text.lower().startswith("name:") else text
            sid = tail if tail.upper().startswith("S-1-") else ""
        if sid:
            sids[str(nid)] = str(sid).strip().upper()
    return sids


def _direct_group_memberships(
    edges: list[dict[str, Any]] | None,
    adjacency: Mapping[str, list[dict[str, Any]]],
) -> dict[str, tuple[str, ...]]:
    """``node id -> the groups it is a direct member of``, from ``MemberOf`` edges.

    Read from the graph's full edge list when the caller has it: the traversal
    adjacency drops some membership edges on purpose (priority suppression), and
    a group the route holds is held whether or not the search walks that edge.
    """
    source: Iterable[Any]
    if edges is not None:
        source = edges
    else:
        source = (edge for out in adjacency.values() for edge in out)
    direct: dict[str, list[str]] = {}
    for edge in source:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "").strip().lower() != "memberof":
            continue
        from_id = str(edge.get("from") or "")
        to_id = str(edge.get("to") or "")
        if from_id and to_id and to_id not in direct.setdefault(from_id, []):
            direct[from_id].append(to_id)
    return {node_id: tuple(groups) for node_id, groups in direct.items()}


def _resolve_home_domain_id(
    domain_ids: list[str], nodes_map: Mapping[str, Any], home_domain: str | None
) -> str | None:
    """The Domain node id of the listed domain, or ``None``.

    A Domain object's label IS its FQDN, so a label match wins. ``properties.domain``
    is only a fallback: on a merged graph a foreign Domain node read from another
    domain's file can carry that file's domain there.
    """
    home = str(home_domain or "").strip().rstrip(".").lower()
    if not home:
        return None
    by_prop: str | None = None
    for dom_id in domain_ids:
        node = nodes_map.get(dom_id)
        node = node if isinstance(node, dict) else {}
        label = str(node.get("label") or node.get("name") or "").strip().rstrip(".").lower()
        if label == home:
            return dom_id
        props = node.get("properties")
        prop = (
            str(props.get("domain") or "").strip().rstrip(".").lower()
            if isinstance(props, dict)
            else ""
        )
        if by_prop is None and prop == home:
            by_prop = dom_id
    return by_prop


def _closure_become_steps(
    implicit_edge_overlay: Mapping[str, list[dict[str, Any]]] | None,
    nodes_map: Mapping[str, Any],
) -> dict[str, AttackPathStep]:
    """The DumpLSA self-loop a local-admin arrival on each Computer unlocks.

    Read from the SAME implicit overlay the DFS walks
    (``_build_implicit_dumplsa_overlay``, persisted twins already folded), so a
    closure step and a DFS step for the same follow-up carry the same status and
    notes. Keyed by the Computer node id.
    """
    become: dict[str, AttackPathStep] = {}
    for node_id, edges in (implicit_edge_overlay or {}).items():
        for edge in edges or ():
            if not isinstance(edge, dict):
                continue
            if str(edge.get("relation") or "").strip().lower() != "dumplsa":
                continue
            notes = edge.get("notes")
            notes = notes if isinstance(notes, dict) else {}
            if notes.get("synthesized_from") != "implicit_dumplsa_bridge":
                continue
            from_id = str(edge.get("from") or "").strip()
            if from_id != str(node_id) or str(edge.get("to") or "").strip() != from_id:
                continue
            node = nodes_map.get(from_id)
            if not isinstance(node, dict):
                continue
            become.setdefault(
                from_id,
                AttackPathStep(
                    from_id=from_id,
                    relation=str(edge.get("relation") or "DumpLSA"),
                    to_id=from_id,
                    status=str(edge.get("status") or "discovered"),
                    notes=notes,
                ),
            )
    return become


def _closure_with_become_step(
    step: AttackPathStep,
    tail: list[AttackPathStep],
    become_steps: Mapping[str, AttackPathStep] | None,
) -> list[AttackPathStep]:
    """``[step, *tail]``, with the elided become self-loop when the tail needs it.

    A closure is built by a reverse BFS over the stored adjacency, which does not
    carry the implicit follow-up self-loops (they are per-arrival overlays). So
    when the closure ITSELF arrives on a host through a local-admin access lane
    (``GPOImmediateTask``, ``AdminTo``, ``ReadLAPSPassword`` ...) and then leaves
    through one of that host's own edges (its ``MemberOf Domain Controllers``),
    the chain read ``GPO -GPOImmediateTask-> DC01$ -MemberOf-> ...``: the session
    acting as the machine account. ``_closure_respects_arrival_ownership``
    rightly refused it, so the frontier stop emitted the route BARE at the
    frontier and every continuation through the host was lost (a writable GPO
    linked over a domain controller ended at the GPO, never at the domain).

    The fix makes the closure say what the DFS says for the same arrival
    (``AdminTo -> DC01 -> DumpLSA -> DC01 -> MemberOf -> ...``): the host's DumpLSA
    self-loop, the ownership transition, is inserted after the arrival. It is
    inserted ONLY when the chain is inadmissible without it and admissible with
    it, so every closure that was already walkable is byte-identical.
    """
    candidate = [step, *tail]
    if not become_steps or not tail:
        return candidate
    host = step.to_id
    become = become_steps.get(host)
    if become is None or step.from_id == host:
        return candidate
    head = tail[0]
    if head.from_id == host and head.to_id == host:
        return candidate  # the tail already opens with a follow-up on the host
    # Only an arrival that unlocks the host's self-credential (a LOCAL-ADMIN
    # lane) may be followed by DumpLSA. The overlay is keyed by host, not by
    # arrival, so a user-level session (CanRDP / CanPSRemote / SQLAccess ...)
    # onto a host that some OTHER edge administers must not borrow it.
    lane = get_access_lane(_gate_key(step))
    if lane is None or not lane.unlocks_self_credential:
        return candidate
    if _closure_respects_arrival_ownership([], candidate):
        return candidate
    with_become = [step, become, *tail]
    if _closure_respects_arrival_ownership([], with_become):
        return with_become
    return candidate


def _bfs_closure_to_domain(
    domain_id: str,
    reverse: Mapping[str, list[tuple[str, dict[str, Any]]]],
    domain_id_set: set[str],
    *,
    become_steps: Mapping[str, AttackPathStep] | None = None,
    blocked_nodes: frozenset[str] = frozenset(),
    blocked_memberof: Mapping[str, str] | None = None,
    principal_ids: frozenset[str] = frozenset(),
    stop_at: str | None = None,
) -> dict[str, list[AttackPathStep]]:
    """Reverse BFS from ONE Domain object; every other Domain object is a barrier.

    A local-admin arrival inside a closure carries its host's DumpLSA self-loop
    when the rest of the closure needs the machine account
    (``_closure_with_become_step``).

    The exclusions are those of a route asking for another closure
    (``Tier0ClosureSearch.shortest_closure``): a node in ``blocked_nodes`` is
    never a hop, and a ``MemberOf`` edge of a membership principal
    (``principal_ids``) into a group of ``blocked_memberof`` is never taken,
    except by that group's recorded sole holder. ``stop_at`` ends the search
    once that node's closure is final. With none of them this is the search the
    per-node closures are built with.
    """
    closure: dict[str, list[AttackPathStep]] = {domain_id: []}
    queue: deque[str] = deque([domain_id])
    while queue:
        current = queue.popleft()
        # FIFO order: once a node is popped, every competing closure for it has
        # been seen, so its value is final.
        if stop_at is not None and current == stop_at:
            break
        blocked_holder = (
            blocked_memberof.get(current) if blocked_memberof else None
        )
        for predecessor, fwd_edge in reverse.get(current, ()):
            if predecessor in blocked_nodes:
                continue
            if (
                blocked_holder is not None
                and predecessor != blocked_holder
                and predecessor in principal_ids
                and str(fwd_edge.get("relation") or "").strip().lower() == "memberof"
            ):
                continue
            # A Domain object is never an intermediate hop of a closure: reaching
            # this domain THROUGH another one is a cross-domain escalation, which
            # phase 3 owns (a distinct technique with a distinct fix).
            if predecessor in domain_id_set:
                continue
            # The forward edge's OWN notes travel with the step, exactly as
            # ``admit_frontier_edge`` hands the DFS ``edge["notes"]``. A closure
            # step is a real graph edge the path walks, so dropping its notes
            # here silently stripped every notes-borne fact from the hop a
            # Tier-0 frontier stop appends: the safety marker
            # ``blocked_kind="dangerous_destructive"`` and its
            # ``client_safe_reason`` (so a hard-refused DnsAdminAbuse closure
            # reached the client as an ordinary un-run route rather than as
            # restraint), the ``exec_support`` verdict, the choke-point stamp,
            # and the ADCS template name the web edge panel interpolates.
            # ``path_to_display_record`` folds these into the step's
            # ``details``, which is where every reader looks.
            fwd_notes = fwd_edge.get("notes")
            step = AttackPathStep(
                from_id=predecessor,
                relation=str(fwd_edge.get("relation") or ""),
                to_id=current,
                status=str(fwd_edge.get("status") or "discovered"),
                notes=fwd_notes if isinstance(fwd_notes, dict) else {},
            )
            candidate = _closure_with_become_step(
                step, closure[current], become_steps
            )
            existing = closure.get(predecessor)
            if existing is not None:
                # Already closed at this or a shorter length. Upgrade ONLY on a
                # tie (``_closures_tie``) where the incumbent carries an
                # abstention and this one does not. FIFO level order means every
                # competing assignment for a node completes before that node is
                # popped, so its own predecessors read the final value.
                #
                # The tie is "equivalent by EITHER measure" (same real-technique
                # count OR same raw length), deliberately. BFS makes
                # ``len(candidate) >= len(existing)`` by construction, so a raw
                # comparison alone only fires when both closures also carry the
                # same number of contextual hops (MemberOf/Contains), which left
                # the tie-break dead for closures reaching the domain through
                # identical techniques. Real-count alone would in turn lose ties
                # the raw comparison serves (three steps with one technique
                # against three with two). The union only ever ADDS ties. A few
                # invisible membership hops cost nothing on any surface (every
                # renderer filters contextual relations out), whereas letting a
                # safety abstention stand in for an executable avenue costs the
                # client a validated finding and reads as "not executed for
                # safety" where a route exists.
                if _closures_tie(existing, candidate) and _closure_abstention_rank(
                    existing
                ) > _closure_abstention_rank(candidate):
                    closure[predecessor] = candidate
                continue
            closure[predecessor] = candidate
            queue.append(predecessor)
    return closure


def _build_tier0_to_domain_closure(
    view: Any,
    nodes_map: dict[str, Any],
    *,
    local_reuse_by_node: dict[str, list[dict[str, Any]]],
    local_reuse_existing_pairs: set[tuple[str, str]],
    local_reuse_useful_nodes: set[str],
    home_domain: str | None = None,
) -> dict[str, list[AttackPathStep]]:
    """The ONE closure per node the Tier-0 frontier stop appends.

    Thin view over :func:`_build_tier0_closures_by_domain` (its ``preferred``
    map): the home domain's closure whenever the node reaches it, otherwise the
    nearest domain. Each Domain object maps to ``[]``; a node that reaches no
    domain has no key.
    """
    return _build_tier0_closures_by_domain(
        view,
        nodes_map,
        local_reuse_by_node=local_reuse_by_node,
        local_reuse_existing_pairs=local_reuse_existing_pairs,
        local_reuse_useful_nodes=local_reuse_useful_nodes,
        home_domain=home_domain,
    ).preferred


#: Why a closure may not follow a route's prefix (``closure_admission_failure``).
CLOSURE_REVISITS_ROUTE = "revisits_route"
CLOSURE_ARRIVAL_NOT_OWNERSHIP = "arrival_not_ownership"
CLOSURE_REDUNDANT_MEMBEROF = "redundant_memberof"


def closure_admission_failure(
    prefix_steps: list[AttackPathStep],
    closure: list[AttackPathStep],
    *,
    frontier_id: str,
    search: Tier0ClosureSearch | None,
) -> tuple[str, frozenset[ClosureExclusion]] | None:
    """Why ``closure`` may not follow ``prefix_steps``, or ``None`` when it may.

    The ONE admission check of a Tier-0 closure. A closure is computed once per
    node with no route in hand, so the rules the search applies to every route
    are applied here to ``prefix + closure`` read as a single route:

    * a route never repeats a node (``CLOSURE_REVISITS_ROUTE``);
    * arrival is not ownership (``CLOSURE_ARRIVAL_NOT_OWNERSHIP``,
      ``_closure_respects_arrival_ownership``): a host held only as a session
      does not lend its own edges;
    * a ``MemberOf`` hop into a group the route already holds through another
      controlled principal brings nothing (``CLOSURE_REDUNDANT_MEMBEROF``,
      ``redundant_memberof_hops``, the rule the listing's minimisation reads).

    The second element says what a new search must avoid so that the SAME
    failure cannot recur: the revisited nodes, or the ``MemberOf`` hops into the
    held groups. It is empty for arrival-not-ownership, where every closure
    leaves through one of the host's own edges and none can be admitted.

    Without ``search`` (a plan that carries only a preferred map) the membership
    rule has no membership data to read and is not applied.

    Not replayed here: the same-cluster local-admin-reuse chain rule
    (``_is_same_local_reuse_cluster_chain``). Measured on 2026-12-01 over the
    baseline workspaces (Goad-example, two Essos scans, Forest, Scale-Exchange):
    none of their graphs carries a ``LocalAdminPassReuse`` edge, so the rule has
    nothing to act on there and no effect could be shown. Add it to this
    function, never beside it, when a workspace shows a closure that chains two
    reuse hops of one cluster.
    """
    span = {frontier_id}
    if prefix_steps:
        span.add(prefix_steps[0].from_id)
        span.update(step.to_id for step in prefix_steps)
    revisited = {step.to_id for step in closure if step.to_id in span}
    if revisited:
        return CLOSURE_REVISITS_ROUTE, frozenset(
            ("node", node_id, "") for node_id in revisited if node_id != frontier_id
        )
    if not _closure_respects_arrival_ownership(prefix_steps, closure):
        return CLOSURE_ARRIVAL_NOT_OWNERSHIP, frozenset()
    if search is None:
        return None
    steps = [*prefix_steps, *closure]
    node_ids = [steps[0].from_id, *(step.to_id for step in steps)]
    hops = [
        hop
        for hop in redundant_memberof_hops(
            [step.relation for step in steps],
            [_gate_key(step) for step in steps],
            node_count=len(node_ids),
            is_principal=lambda index: node_ids[index] in search.principal_ids,
            principal_key=lambda index: node_ids[index],
            group_key=lambda index: node_ids[index],
            groups_of=lambda index: search.groups_of(node_ids[index]),
            is_group=lambda index: node_ids[index] in search.group_ids,
            sid_of=lambda index: search.node_sids.get(node_ids[index], ""),
            entry_proven_credential_less=notes_are_unauthenticated_reachable(
                steps[0].notes
            ),
            members_read=lambda index: node_ids[index] in search.members_read_ids,
        )
        if hop.index >= len(prefix_steps)
    ]
    if not hops:
        return None
    return CLOSURE_REDUNDANT_MEMBEROF, frozenset(
        (
            "memberof",
            hop.group,
            next(iter(hop.holders)) if len(hop.holders) == 1 else "",
        )
        for hop in hops
    )


def _merge_closure_exclusions(
    current: frozenset[ClosureExclusion], added: frozenset[ClosureExclusion]
) -> frozenset[ClosureExclusion]:
    """``current`` plus ``added``, one ``memberof`` entry per group.

    Two entries for the same group that name different sole holders mean the
    group is held by more than one principal: no hop into it is exempt.
    """
    nodes = {item for item in (*current, *added) if item[0] != "memberof"}
    holder_by_group: dict[str, str] = {}
    for kind, group, holder in (*current, *added):
        if kind != "memberof":
            continue
        if group in holder_by_group and holder_by_group[group] != holder:
            holder_by_group[group] = ""
        else:
            holder_by_group.setdefault(group, holder)
    return frozenset(
        nodes | {("memberof", group, holder) for group, holder in holder_by_group.items()}
    )


def select_frontier_closure(
    plan: Tier0DomainClosures,
    frontier_id: str,
    *,
    acc_steps: list[AttackPathStep],
) -> list[AttackPathStep] | None:
    """The closure a route appends at a Tier-0 node, or ``None`` when it has none.

    The node's precomputed shortest closure when it is admissible after this
    route's prefix (``closure_admission_failure``). Otherwise the shortest
    closure that avoids what failed: one masked search per failure
    (``Tier0ClosureSearch.shortest_closure``, cached per node and exclusions),
    checked again, at most ``TIER0_CLOSURE_REPAIR_ATTEMPTS`` times. A route left
    without a closure stays a Tier-0 foothold, and the plan's search counts it
    (``log_tier0_closure_search``), so it never happens unseen.

    Shared by every engine and by the per-terminal parity check, so they agree
    on the closure of each route.
    """
    closure = plan.preferred.get(frontier_id)
    if not closure:
        return None
    search = plan.search
    exclusions: frozenset[ClosureExclusion] = frozenset()
    for attempt in range(TIER0_CLOSURE_REPAIR_ATTEMPTS + 1):
        failure = closure_admission_failure(
            acc_steps, closure, frontier_id=frontier_id, search=search
        )
        if failure is None:
            if search is not None and attempt:
                search.count("routes_repaired")
            return closure
        reason, avoid = failure
        if search is None:
            return None
        if attempt == 0:
            search.count(f"shortest_rejected:{reason}")
        merged = _merge_closure_exclusions(exclusions, avoid)
        if (
            reason == CLOSURE_ARRIVAL_NOT_OWNERSHIP
            or merged == exclusions
            or attempt == TIER0_CLOSURE_REPAIR_ATTEMPTS
        ):
            if attempt == TIER0_CLOSURE_REPAIR_ATTEMPTS:
                search.count("attempt_limit_reached")
            search.count(f"left_as_foothold:{reason}")
            return None
        exclusions = merged
        closure = search.shortest_closure(frontier_id, exclusions)
        if not closure:
            search.count(f"left_as_foothold:no_closure_after_{reason}")
            return None
    return None


def log_tier0_closure_search(plan: Tier0DomainClosures | None) -> None:
    """Write the closure-repair counters of one path computation to the debug log.

    How many routes found their node's shortest closure inadmissible and why,
    how many masked searches ran, how many routes got another closure and how
    many stayed a Tier-0 foothold. Silent when no route needed anything.
    """
    search = plan.search if plan is not None else None
    if search is None or not search.stats:
        return
    from adscan_internal.rich_output import print_info_debug  # noqa: PLC0415

    summary = ", ".join(f"{key}={value}" for key, value in sorted(search.stats.items()))
    print_info_debug(
        f"[attack-paths] tier0 closure admission: {summary} "
        f"(cached closures={len(search.closure_cache)})"
    )


def _frontier_closure_branches(
    plan: Tier0DomainClosures,
    frontier_id: str,
    *,
    acc_steps: list[AttackPathStep],
    visited: set[str],
    adjacency: Mapping[str, list[dict[str, Any]]],
) -> list[tuple[list[AttackPathStep], bool, str | None]]:
    """How a route that reached a Tier-0 frontier node is closed.

    Shared by every engine (sequential, parallel worker, single-start) so the
    frontier semantics cannot drift between them. Returns ``(closure_steps,
    continue_from_domain, required_terminal)`` branches:

    * The preferred closure (home domain when reachable). When its domain can
      escalate across a trust (``_domain_has_cross_domain_escalation_out``), the
      branch CONTINUES from that domain (phase 3): the walk records the
      domain's own compromise and then follows the trust onward.
    * Trust continuations INTO the home domain: for every OTHER domain this
      node reaches whose Domain object escalates across a trust, a branch that
      continues from it and keeps only routes ending in the home domain. That is
      a different root cause from the direct closure (the trust attribute), so
      it is reported alongside it, never instead of it.

    An empty list means "emit the prefix as is": the node has no closure, or no
    closure is admissible after THIS route's prefix (``select_frontier_closure``:
    the shortest one would repeat a node of the route, re-enter a group the
    route already holds, or leave through the own edges of a Tier-0 host the
    route holds only as a session, and no other closure avoids that).
    """
    closure = select_frontier_closure(plan, frontier_id, acc_steps=acc_steps)
    if not closure:
        return []
    branches: list[tuple[list[AttackPathStep], bool, str | None]] = []
    preferred_domain = closure[-1].to_id
    preferred_seen = visited | {s.to_id for s in closure}
    branches.append(
        (
            closure,
            _domain_has_cross_domain_escalation_out(
                preferred_domain, adjacency, preferred_seen
            ),
            None,
        )
    )
    home_id = plan.home_domain_id
    if home_id is None:
        return branches
    reach = plan.by_domain.get(frontier_id) or {}
    for dom_id in plan.domain_order:
        if dom_id in (preferred_domain, home_id) or dom_id not in reach:
            continue
        foreign = reach[dom_id]
        if not foreign or closure_admission_failure(
            acc_steps, foreign, frontier_id=frontier_id, search=plan.search
        ):
            continue
        if _domain_has_cross_domain_escalation_out(
            dom_id, adjacency, visited | {s.to_id for s in foreign}
        ):
            branches.append((foreign, True, home_id))
    return branches


def frontier_session_continues(
    plan: Tier0DomainClosures,
    frontier_id: str,
    *,
    acc_steps: list[AttackPathStep],
) -> bool:
    """True when a route at a Tier-0 node keeps going in session scope.

    Two cases, both decided from the route itself:

    * The route reached the node through a session that does not own it
      (``_route_owns_access_target`` is False): the node is a Tier-0 FOOTHOLD, and
      only what that session grants may follow (a SQL linked-server hop, an
      in-session follow-up), never the host's own edges.
    * An in-session follow-up just ran on the node (the last step is a self-loop
      on it), it gave the route ownership, and the node has no closure to a
      domain: the session may still take the host-owned direct capability (the
      writable-DC replication bridge) the closure, built without overlays,
      cannot see.

    Shared by every engine and by the per-terminal parity check.
    """
    if not acc_steps:
        return False
    rels = [_gate_key(s) for s in acc_steps]
    if not _route_owns_access_target(rels):
        return True
    last = acc_steps[-1]
    return (
        last.from_id == frontier_id
        and last.to_id == frontier_id
        and not plan.preferred.get(frontier_id)
    )


def _arrival_continues_to_ownership(
    acc_steps: list[AttackPathStep], *, has_closure: bool
) -> bool:
    """True when a Tier-0 arrival through a LOCAL-ADMIN lane is not a final stop.

    The DumpLSA self-loop the overlay adds after every local-admin arrival always
    passes the gates, so when the host has a closure to a domain the route goes
    on to own it and close (``AdminTo -> DC01 -> DumpLSA -> DC01 -> MemberOf ->
    ...``); a bare ``AdminTo -> DC01`` row would be a "control pending" foothold
    for a host the same route then controls. With NO closure the bare arrival is
    the route's finding, exactly as before this rule, and it is emitted (an
    executed relay onto a Tier-0 host must keep its own row). A user-level
    session has no such step, so its arrival always stays a Tier-0 foothold.
    Read by the frontier stop and by the per-terminal parity check.
    """
    if not acc_steps or not has_closure:
        return False
    owns, lane = _route_access_arrival(
        [_gate_key(s) for s in acc_steps]
    )
    return (not owns) and lane is not None and lane.unlocks_self_credential


def _close_route_at_frontier(
    plan: Tier0DomainClosures,
    stop_node: str,
    *,
    acc_steps: list[AttackPathStep],
    visited: set[str],
    adjacency: Mapping[str, list[dict[str, Any]]],
    emit: Callable[[list[AttackPathStep]], None],
    resume: Callable[[str, set[str], list[AttackPathStep]], None],
    required_terminal: list[str | None],
) -> bool:
    """Close a route at a Tier-0 frontier node, the SAME way in every DFS engine.

    A plain branch (``_frontier_closure_branches``) is emitted as ``prefix +
    closure``. A continuing branch walks the closure and resumes the engine's
    own DFS (``resume``) at the closure's Domain object, under the branch's
    required terminal (``required_terminal`` is the engine's one-slot cell, read
    by its ``emit``). No branch: the prefix is emitted as is.

    Returns True when the route is closed here. Returns False, after emitting the
    prefix as a Tier-0 foothold, when the route continues in session scope
    (``frontier_session_continues``): the engine then keeps expanding the node
    through ``admit_frontier_edge(session_scope_only=True)``, so a real
    continuation the SESSION grants (a SQL linked-server hop, an in-session
    follow-up that reaches SYSTEM and then closes) is still found. Re-entry
    through an in-session self-loop does not re-emit the foothold.
    """
    if frontier_session_continues(plan, stop_node, acc_steps=acc_steps):
        last = acc_steps[-1]
        if not (last.from_id == stop_node and last.to_id == stop_node):
            if not _arrival_continues_to_ownership(
                acc_steps, has_closure=bool(plan.preferred.get(stop_node))
            ):
                emit(acc_steps)
        elif _route_owns_access_target(
            [_gate_key(s) for s in acc_steps]
        ):
            # The in-session follow-up reached SYSTEM: that is a finding even
            # when nothing further is admissible.
            emit(acc_steps)
        return False
    branches = _frontier_closure_branches(
        plan, stop_node, acc_steps=acc_steps, visited=visited, adjacency=adjacency
    )
    if not branches:
        emit(acc_steps)
        return True
    for closure, continue_from_domain, required in branches:
        if not continue_from_domain:
            emit([*acc_steps, *closure])
            continue
        outer_required = required_terminal[0]
        required_terminal[0] = outer_required or required
        added = [s.to_id for s in closure if s.to_id not in visited]
        visited.update(added)
        acc_steps.extend(closure)
        try:
            resume(closure[-1].to_id, visited, acc_steps)
        finally:
            del acc_steps[-len(closure):]
            visited.difference_update(added)
            required_terminal[0] = outer_required
    return True


#: Display-record key carrying the other domains a route's frontier also reaches.
#: A list of ``{"domain": "<plain.dotted.name>", "closure_length": <steps>}``,
#: present only when non-empty. Every re-projection allow-list that rebuilds a
#: record (service display pipeline, report SSOT, PRO report, web CTEM) carries
#: it by this name.
ALSO_REACHES_DOMAINS_KEY = "also_reaches_domains"


def also_reaches_domains_payload(
    reached: tuple[tuple[str, int], ...] | list[Any],
    nodes_map: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Render ``AttackPath.also_reaches_domains`` as plain-domain records."""
    payload: list[dict[str, Any]] = []
    for item in reached or ():
        try:
            dom_id, length = item
        except (TypeError, ValueError):
            continue
        node = nodes_map.get(str(dom_id))
        name = ""
        if isinstance(node, dict):
            # A Domain object's label IS its FQDN. ``properties.domain`` is not
            # used: on a merged graph a foreign Domain node can carry the domain
            # of the file it was read from.
            name = str(node.get("label") or node.get("name") or "")
        name = (name or str(dom_id)).strip().rstrip(".").lower()
        if name:
            payload.append({"domain": name, "closure_length": int(length)})
    return payload


def annotate_also_reaches_domains(
    paths: list[AttackPath],
    plan: Tier0DomainClosures,
    nodes_map: Mapping[str, Any],
) -> list[AttackPath]:
    """Stamp each route with the OTHER domains its Tier-0 frontier node reaches.

    The frontier node is the FIRST Tier-0 object on the route (where phase 1
    stopped). A route only carries the note when it ends at a Domain object;
    the domains already on the route (its terminal, or one it crossed through a
    trust) are excluded, so the note only ever names a compromise the route's
    own listing does not show. Pure, engine-independent post-pass: every engine
    feeds it the same plan.
    """
    # Every engine ends here once, so this is where the closure-admission
    # counters of the computation are written to the debug log.
    log_tier0_closure_search(plan)
    # A graph with one Domain object has no OTHER domain to name.
    if len(plan.domain_order) <= 1 or not plan.by_domain or not paths:
        return paths
    tier0_cache: dict[str, bool] = {}

    def _is_frontier(node_id: str) -> bool:
        cached = tier0_cache.get(node_id)
        if cached is None:
            node = nodes_map.get(node_id)
            cached = bool(
                isinstance(node, dict)
                and not _node_is_domain(node)
                and _node_is_tier0_frontier(node)
            )
            tier0_cache[node_id] = cached
        return cached

    out: list[AttackPath] = []
    for path in paths:
        if not path.steps:
            out.append(path)
            continue
        terminal = nodes_map.get(path.target_id)
        if not (isinstance(terminal, dict) and _node_is_domain(terminal)):
            out.append(path)
            continue
        node_seq = [path.source_id, *(s.to_id for s in path.steps)]
        frontier = next((n for n in node_seq if _is_frontier(n)), None)
        if frontier is None:
            out.append(path)
            continue
        others = plan.other_domains_reached(frontier, exclude=set(node_seq))
        if not others:
            out.append(path)
            continue
        out.append(
            AttackPath(
                steps=path.steps,
                source_id=path.source_id,
                target_id=path.target_id,
                also_reaches_domains=tuple(others),
            )
        )
    return out


def _build_high_value_reachable_node_ids(
    graph: dict[str, Any],
    *,
    mode: str,
) -> set[str]:
    """Return nodes that can reach a high-value or promotable terminal."""
    nodes_map = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes_map, dict) or not isinstance(edges, list):
        return set()

    adjacency: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        from_id = str(edge.get("from") or "").strip()
        to_id = str(edge.get("to") or "").strip()
        relation = str(edge.get("relation") or "").strip()
        if not from_id or not to_id or not relation:
            continue
        adjacency.setdefault(from_id, []).append(edge)
    # The DFS also walks the implicit overlay, so the flood that seeds it must
    # see the overlay edges that create reachability: the non-self-loop ones (a
    # self-loop adds none). Without this a route that exists only through an
    # overlay step onto a NEW node (an MSSQL escalation on a writable DC, drawn
    # onto BUILTIN\Administrators) is never seeded, and silently never computed.
    for overlay_edges in _build_implicit_path_overlays(graph).values():
        for edge in overlay_edges:
            from_id = str(edge.get("from") or "").strip()
            to_id = str(edge.get("to") or "").strip()
            if from_id and to_id and from_id != to_id:
                adjacency.setdefault(from_id, []).append(edge)

    local_reuse_by_node, local_reuse_existing_pairs = _build_local_reuse_virtual_state(
        nodes_map, edges
    )
    local_reuse_useful_nodes = _build_local_reuse_useful_node_ids(nodes_map, edges)
    target_node_ids = _build_high_value_terminal_candidate_ids(
        nodes_map,
        edges,
        mode=mode,
    )
    return _build_reverse_reachable_node_ids(
        nodes_map,
        adjacency,
        target_node_ids=target_node_ids,
        local_reuse_by_node=local_reuse_by_node,
        local_reuse_existing_pairs=local_reuse_existing_pairs,
        local_reuse_useful_nodes=local_reuse_useful_nodes,
    )


def _is_same_local_reuse_cluster_chain(
    previous_step: AttackPathStep | None,
    next_edge: dict[str, Any],
) -> bool:
    """Return True when two consecutive LocalAdminPassReuse hops use same cluster."""
    if previous_step is None:
        return False
    prev_relation = str(previous_step.relation or "").strip().lower()
    if prev_relation != _LOCAL_REUSE_RELATION_KEY:
        return False
    next_relation = str(next_edge.get("relation") or "").strip().lower()
    if next_relation != _LOCAL_REUSE_RELATION_KEY:
        return False
    prev_notes = previous_step.notes if isinstance(previous_step.notes, dict) else {}
    next_notes = next_edge.get("notes")
    next_notes = next_notes if isinstance(next_notes, dict) else {}
    prev_cluster = str(prev_notes.get("reuse_cluster_id") or "").strip()
    next_cluster = str(next_notes.get("reuse_cluster_id") or "").strip()
    if not prev_cluster or not next_cluster:
        return False
    return prev_cluster == next_cluster


# ---------------------------------------------------------------------------
# Parallel DFS infrastructure
#
# Activated by the ADSCAN_ATTACK_PATH_WORKERS env var:
#   0   → sequential (default, safe)
#   -1  → auto (cpu_count workers)
#   N>0 → use N worker processes (capped at cpu_count and source count)
#
# Uses spawn context for PyInstaller compatibility.  The graph data structures
# are sent to each worker process ONCE via the pool initializer (not per task),
# so only the per-batch source list is pickled on every task dispatch.
# ---------------------------------------------------------------------------


def _read_attack_path_workers() -> int:
    try:
        return int(os.getenv("ADSCAN_ATTACK_PATH_WORKERS", "0").strip())
    except (TypeError, ValueError):
        return 0


_ATTACK_PATH_WORKERS: int = _read_attack_path_workers()

# Per-worker state — populated once per worker process by _dfs_worker_init.
_W_ADJACENCY: dict[str, list[dict[str, Any]]] = {}
_W_LOCAL_REUSE_BY_NODE: dict[str, list[dict[str, Any]]] = {}
_W_LOCAL_REUSE_EXISTING_PAIRS: set[tuple[str, str]] = set()
_W_LOCAL_REUSE_USEFUL_NODES: set[str] = set()
_W_TERMINAL_SET: set[str] = set()
_W_IMPLICIT_EDGE_OVERLAY: dict[str, list[dict[str, Any]]] = {}
# Reverse-reachable set (nodes that can reach a high-value/Tier-0 sink). Empty
# when the caller did not request reachability pruning (i.e. every target except
# `highvalue`), in which case the expansion guard is a no-op and no node is
# skipped — see _dfs_sources_batch_worker.
_W_REACHABLE_NODE_IDS: set[str] = set()
# Tier-0 frontier-terminal invariant (mirrors the sequential DFS — see
# ``_build_tier0_to_domain_closure`` and the frontier-stop in the sequential
# ``dfs`` closure inside ``compute_maximal_attack_paths``). Precomputed once in
# the main process and shipped to each worker via the pool initializer, exactly
# like ``_W_TERMINAL_SET``.
_W_TIER0_IDS: frozenset[str] = frozenset()
_W_TIER0_CLOSURE: dict[str, list[AttackPathStep]] = {}
_W_TIER0_PLAN: "Tier0DomainClosures | None" = None


def _dfs_worker_init(
    adjacency: dict[str, list[dict[str, Any]]],
    local_reuse_by_node: dict[str, list[dict[str, Any]]],
    local_reuse_existing_pairs: set[tuple[str, str]],
    local_reuse_useful_nodes: set[str],
    terminal_set: set[str],
    implicit_edge_overlay: dict[str, list[dict[str, Any]]],
    reachable_node_ids: set[str],
    tier0_ids: frozenset[str] | None = None,
    tier0_closure: dict[str, list[AttackPathStep]] | None = None,
    tier0_plan: "Tier0DomainClosures | None" = None,
) -> None:
    """Populate per-worker globals. Called once per worker process by the pool initializer.

    *tier0_ids* / *tier0_closure* default to empty when omitted (existing
    callers that pre-date the Tier-0 frontier invariant, e.g. direct
    in-process worker tests) — an empty ``tier0_ids`` means the frontier-stop
    never fires, which is byte-identical to the pre-Task-4 worker behaviour.
    *tier0_plan* carries the per-domain closures; when omitted the worker
    builds a plan from *tier0_closure* alone (no trust continuations).
    """
    global _W_ADJACENCY, _W_LOCAL_REUSE_BY_NODE  # noqa: PLW0603
    global _W_LOCAL_REUSE_EXISTING_PAIRS, _W_LOCAL_REUSE_USEFUL_NODES, _W_TERMINAL_SET  # noqa: PLW0603
    global _W_IMPLICIT_EDGE_OVERLAY, _W_REACHABLE_NODE_IDS  # noqa: PLW0603
    global _W_TIER0_IDS, _W_TIER0_CLOSURE, _W_TIER0_PLAN  # noqa: PLW0603
    _W_ADJACENCY = adjacency
    _W_LOCAL_REUSE_BY_NODE = local_reuse_by_node
    _W_LOCAL_REUSE_EXISTING_PAIRS = local_reuse_existing_pairs
    _W_LOCAL_REUSE_USEFUL_NODES = local_reuse_useful_nodes
    _W_TERMINAL_SET = terminal_set
    _W_IMPLICIT_EDGE_OVERLAY = implicit_edge_overlay
    _W_REACHABLE_NODE_IDS = reachable_node_ids
    _W_TIER0_IDS = tier0_ids if tier0_ids is not None else frozenset()
    _W_TIER0_CLOSURE = tier0_closure if tier0_closure is not None else {}
    _W_TIER0_PLAN = tier0_plan


def _dfs_sources_batch_worker(
    sources_batch: list[str],
    target: str,
    max_depth: int,
    max_paths_cap: int | None,
) -> list[AttackPath]:
    """Run the DFS for a batch of source nodes using per-worker state.

    This is a module-level function so it is picklable for multiprocessing.
    The heavy data structures (adjacency, local-reuse indexes, terminal set)
    are already loaded into the worker process via the pool initializer;
    only the cheap per-task arguments are serialized on each dispatch.
    """
    terminal_set = _W_TERMINAL_SET
    reachable_node_ids = _W_REACHABLE_NODE_IDS
    tier0_ids = _W_TIER0_IDS
    tier0_plan = (
        _W_TIER0_PLAN
        if _W_TIER0_PLAN is not None
        else _empty_tier0_domain_closures(_W_TIER0_CLOSURE)
    )
    # Rebuild the shared expansion view (concern 1) from the per-worker globals
    # the pool initializer populated. The worker path carries no gentime-collapse
    # state (it is not passed to workers), so those fields are empty — byte-
    # identical to the previous inline behaviour. Degree maps are unused here.
    view = AttackPathExpansionView(
        adjacency=_W_ADJACENCY,
        incoming={},
        outgoing={},
        local_reuse_by_node=_W_LOCAL_REUSE_BY_NODE,
        local_reuse_existing_pairs=_W_LOCAL_REUSE_EXISTING_PAIRS,
        local_reuse_useful_nodes=_W_LOCAL_REUSE_USEFUL_NODES,
        implicit_edge_overlay=_W_IMPLICIT_EDGE_OVERLAY,
        gentime_suppressed=set(),
        gentime_representatives={},
    )

    paths: list[AttackPath] = []
    seen_signatures: set[tuple[tuple[str, str, str, str], ...]] = set()
    # In-DFS runaway bound (shared with the sequential DFS entrypoints): converts a
    # mid-recursion OOM into the SAME declared coverage-bounded stop the outer gate
    # raises, instead of a kernel SIGKILL. Never fires on a graph that fits in RAM.
    _budget = DfsMemoryBudget()
    # Required terminal of a phase-3 trust continuation (mirrors the sequential
    # DFS; see ``_close_route_at_frontier``).
    required_terminal: list[str | None] = [None]

    followup_scope = tier0_ids.__contains__

    def emit(acc_steps: list[AttackPathStep]) -> None:
        if not acc_steps:
            return
        acc_steps = drop_followups_the_route_does_not_need(
            acc_steps, view=view, is_session_scope_node=followup_scope
        )
        if max_paths_cap is not None and len(paths) >= max_paths_cap:
            return
        if (
            required_terminal[0] is not None
            and acc_steps[-1].to_id != required_terminal[0]
        ):
            return
        # Tier-0 frontier carve (mirrors the sequential DFS's ``emit``): a Tier-0
        # node with no forward closure to the domain object is itself a valid
        # terminal, so accept it alongside the existing terminal-set gate.
        last_is_tier0_frontier = acc_steps[-1].to_id in tier0_ids
        if target == "highvalue" and acc_steps[-1].to_id not in terminal_set and not last_is_tier0_frontier:
            return
        if target == "lowpriv" and acc_steps[-1].to_id in terminal_set:
            return
        signature = tuple(attack_path_step_signature(s) for s in acc_steps)
        if signature in seen_signatures:
            return
        seen_signatures.add(signature)
        paths.append(
            AttackPath(
                steps=list(acc_steps),
                source_id=acc_steps[0].from_id,
                target_id=acc_steps[-1].to_id,
            )
        )

    def dfs(current: str, visited: set[str], acc_steps: list[AttackPathStep]) -> None:
        _budget.tick()
        if max_paths_cap is not None and len(paths) >= max_paths_cap:
            return
        if acc_steps and current == required_terminal[0]:
            emit(acc_steps)
            return
        actionable_depth, structural_depth = _depth_counts(acc_steps)
        # A Domain terminal normally stops the DFS, but a compromised domain
        # that can escalate cross-forest (CrossOrgTgtDelegation etc.) into an
        # unvisited domain is NOT the end — keep traversing (mirrors the
        # sequential DFS's ``terminal_here`` carve, including emitting the
        # domain's own compromise first).
        terminal_here = bool(acc_steps) and current in terminal_set
        if terminal_here and _domain_has_cross_domain_escalation_out(
            current, _W_ADJACENCY, visited
        ):
            emit(acc_steps)
            terminal_here = False
        # Tier-0 frontier-terminal (mirrors the sequential DFS): once the walk
        # reaches a Tier-0 node (not the domain itself — ``terminal_here``
        # handles that), stop expanding and close with the shortest path to
        # the domain instead of fanning out past it. Gated to non-lowpriv
        # targets, same as the sequential engine.
        # A Tier-0 host reached through a session that does not own it keeps
        # expanding, in session scope only (see ``_close_route_at_frontier``).
        session_scope_only = False
        if (
            target != "lowpriv"
            and acc_steps
            and not terminal_here
            and current in tier0_ids
            and not _domain_has_cross_domain_escalation_out(
                current, _W_ADJACENCY, visited
            )
        ):
            if _close_route_at_frontier(
                tier0_plan,
                current,
                acc_steps=acc_steps,
                visited=visited,
                adjacency=_W_ADJACENCY,
                emit=emit,
                resume=dfs,
                required_terminal=required_terminal,
            ):
                return
            session_scope_only = True
        if (
            actionable_depth >= max_depth
            or structural_depth >= _MAX_STRUCTURAL_HOPS
            or terminal_here
        ):
            if not session_scope_only:
                emit(acc_steps)
            return
        next_edges = iter_view_frontier(view, current, acc_steps)
        if not next_edges:
            if not session_scope_only:
                emit(acc_steps)
            return
        extended = False
        _path_rels = [_gate_key(s) for s in acc_steps]
        for edge in next_edges:
            verdict, is_self_loop, step_notes = admit_frontier_edge(
                edge,
                current=current,
                acc_steps=acc_steps,
                path_rels=_path_rels,
                visited=visited,
                view=view,
                reachable_node_ids=reachable_node_ids,
                terminal_set=terminal_set,
                chokepoint_root_set=set(),
                session_scope_only=session_scope_only,
            )
            if verdict != "admit":
                continue
            to_id = str(edge.get("to") or "")
            step = AttackPathStep(
                from_id=current,
                relation=str(edge.get("relation") or ""),
                to_id=to_id,
                status=str(edge.get("status") or "discovered"),
                notes=step_notes,
            )
            if not is_self_loop:
                visited.add(to_id)
            acc_steps.append(step)
            dfs(to_id, visited, acc_steps)
            acc_steps.pop()
            if not is_self_loop:
                visited.remove(to_id)
            extended = True
        if not extended and not session_scope_only:
            emit(acc_steps)

    for source in sources_batch:
        if max_paths_cap is not None and len(paths) >= max_paths_cap:
            break
        dfs(source, visited={source}, acc_steps=[])

    return paths


def _effective_domain_dfs_workers(n_sources: int) -> int:
    """Return the effective worker count for a domain DFS of *n_sources* sources.

    Returns 0 when parallelism is disabled or the source set is too small to
    amortise the spawn overhead (fewer than 2 sources per worker).
    """
    if _ATTACK_PATH_WORKERS == 0 or n_sources < 2:
        return 0
    cpu = os.cpu_count() or 1
    if _ATTACK_PATH_WORKERS < 0:
        candidates = min(cpu, n_sources)
    else:
        candidates = min(_ATTACK_PATH_WORKERS, cpu, n_sources)
    # Require at least 2 sources per worker to make parallelism worthwhile.
    while candidates > 1 and n_sources // candidates < 2:
        candidates -= 1
    return candidates if candidates >= 2 else 0


def _run_parallel_domain_dfs(
    sources: list[str],
    adjacency: dict[str, list[dict[str, Any]]],
    local_reuse_by_node: dict[str, list[dict[str, Any]]],
    local_reuse_existing_pairs: set[tuple[str, str]],
    local_reuse_useful_nodes: set[str],
    terminal_set: set[str],
    target: str,
    max_depth: int,
    max_paths_cap: int | None,
    n_workers: int,
    implicit_edge_overlay: dict[str, list[dict[str, Any]]] | None = None,
    reachable_node_ids: set[str] | None = None,
    tier0_ids: frozenset[str] | None = None,
    tier0_closure: dict[str, list[AttackPathStep]] | None = None,
    tier0_plan: "Tier0DomainClosures | None" = None,
) -> list[AttackPath]:
    """Distribute the DFS over *n_workers* spawn-context processes.

    Graph data is sent to each worker once via the pool initializer.
    Each task only carries a small source-batch list.
    Results are merged and globally deduplicated in the main process.
    Falls back to sequential on any error.

    *reachable_node_ids* is the reverse-reachable set (nodes that can reach a
    high-value/Tier-0 sink). When non-empty, each worker honours it as an
    expansion guard, mirroring the sequential DFS. Empty/None disables the
    guard (target=all/lowpriv), so no node is pruned.

    *tier0_ids* and *tier0_closure* carry the Tier-0 frontier-terminal
    invariant (see ``_build_tier0_to_domain_closure``) into each worker so the
    parallel engine emits the SAME finding set as the sequential engine.
    """
    import concurrent.futures
    import multiprocessing

    # Distribute sources across workers (round-robin keeps ordering predictable).
    batches: list[list[str]] = [[] for _ in range(n_workers)]
    for i, src in enumerate(sources):
        batches[i % n_workers].append(src)
    batches = [b for b in batches if b]

    ctx = multiprocessing.get_context("spawn")
    all_paths: list[AttackPath] = []
    seen_sigs: set[tuple[tuple[str, str, str], ...]] = set()

    try:
        with concurrent.futures.ProcessPoolExecutor(
            max_workers=n_workers,
            mp_context=ctx,
            initializer=_dfs_worker_init,
            initargs=(
                adjacency,
                local_reuse_by_node,
                local_reuse_existing_pairs,
                local_reuse_useful_nodes,
                terminal_set,
                implicit_edge_overlay or {},
                reachable_node_ids or set(),
                tier0_ids or frozenset(),
                tier0_closure or {},
                tier0_plan,
            ),
        ) as pool:
            futures = [
                pool.submit(
                    _dfs_sources_batch_worker, batch, target, max_depth, max_paths_cap
                )
                for batch in batches
            ]
            for future in concurrent.futures.as_completed(futures):
                for path in future.result():
                    sig = tuple((s.from_id, s.relation, s.to_id) for s in path.steps)
                    if sig not in seen_sigs:
                        seen_sigs.add(sig)
                        all_paths.append(path)
                        if (
                            max_paths_cap is not None
                            and len(all_paths) >= max_paths_cap
                        ):
                            # Cancel remaining futures (best-effort).
                            for f in futures:
                                f.cancel()
                            return all_paths
    except _AttackPathMemoryBudgetExceeded:
        # A worker hit the in-DFS runaway bound. This is a DELIBERATE clean stop,
        # not a worker crash — re-raise so it reaches the declared coverage-bounded
        # handler at the public entry point instead of being swallowed into a
        # silent full sequential re-run (which would only OOM the same way).
        raise
    except Exception:  # noqa: BLE001
        # Any failure (spawn unavailable, worker crash, etc.) → fall back to
        # sequential; the caller will redo the DFS serially.
        return []

    return all_paths


# ---------------------------------------------------------------------------
# Path-depth budget — count only actionable edges
# ---------------------------------------------------------------------------
# Operators specify ``--max-depth N`` expecting "N attack steps". The DFS used
# to count every edge including structural ones (MemberOf, Contains, GpLink,
# TrustedBy, HasSIDHistory), forcing operators to mentally pad the value by
# the depth of the AD group hierarchy. That made depth=4 work for one lab and
# fail for another despite both having 2 actionable steps.
#
# Structural relations only express AD topology — they grant no privilege,
# they're not executable attack steps. The displayed ``Len`` column already
# excludes them. The DFS budget should align with operator intuition: depth=4
# means up to 4 actionable transitions, structural edges flow freely.
#
# The set below MUST align with ``EdgeKind.MEMBERSHIP`` ∪ ``EdgeKind.TRUST``
# in :mod:`adscan_internal.services.edge_kind`. Sync when adding new edges.
_STRUCTURAL_RELATIONS_LOWER: frozenset[str] = frozenset(
    {
        "memberof",
        "contains",
        # A GPO's link to its OU/domain/site is structural context (the
        # edge-detail "linked at" fact), so it is excluded from the actionable
        # depth budget and stripped as a trailing suffix exactly like MemberOf.
        # This set is NOT a traversal gate (traversal is gated by
        # ``_is_nontraversable_attack_edge``, which also refuses GPLink): reach
        # from a writable GPO is carried by the derived ``GPOImmediateTask``
        # GPO->Computer edge, never by walking GPLink to the domain object. Both
        # facts hold at once: GPLink is structural for counting AND non-traversable.
        "gplink",
        "trustedby",
        "hassidhistory",
    }
)

# Defensive cap on structural-edge depth. AD group hierarchies are 3–7 levels
# deep in normal environments, ≤15 in the most pathological. Anything beyond
# that is either a cycle (already pruned by the visited set) or a graph
# anomaly. Cap protects against runaway expansion without affecting any real
# kill chain.
_MAX_STRUCTURAL_HOPS: int = 12


# ---------------------------------------------------------------------------
# Per-terminal reverse-flood engine — selector + env-tunable budgets
# ---------------------------------------------------------------------------
# Selected by ``ADSCAN_ATTACK_PATH_ENGINE=perterminal`` (any other value / unset
# => the current DFS engine, byte-unaffected). See
# ``compute_perterminal_attack_paths`` for the algorithm.
def _perterminal_engine_selected() -> bool:
    """Return ``True`` when the per-terminal engine is explicitly selected.

    Reads ``ADSCAN_ATTACK_PATH_ENGINE`` and matches the exact value
    ``"perterminal"`` (case/space-insensitive). Any other value — including
    unset — leaves the current DFS engine in force.
    """
    return (
        str(os.environ.get("ADSCAN_ATTACK_PATH_ENGINE", "")).strip().lower()
        == "perterminal"
    )


def _perterminal_source_budget() -> int:
    """Return the per-terminal SOURCE budget (top-N most-valuable sources kept).

    Env ``ADSCAN_ATTACK_PATHS_SOURCE_BUDGET`` (default ``8``); clamped to ``>= 1``.
    """
    try:
        return max(1, int(os.environ.get("ADSCAN_ATTACK_PATHS_SOURCE_BUDGET", "8")))
    except (TypeError, ValueError):
        return 8


def _perterminal_recon_slack() -> int:
    """Return the reconstruction distance SLACK (hops longer than shortest allowed).

    Env ``ADSCAN_ATTACK_PATHS_RECON_SLACK`` (default ``1`` — the measured sweet
    spot; ``0`` => shortest-path-only, larger => more coverage at more examined
    states). Clamped to ``>= 0``.
    """
    try:
        return max(0, int(os.environ.get("ADSCAN_ATTACK_PATHS_RECON_SLACK", "1")))
    except (TypeError, ValueError):
        return 1


def _step_depth_kind(step: AttackPathStep) -> str:
    """``structural``, ``followup`` or ``actionable`` for the depth budget."""
    if str(step.relation or "").strip().lower() in _STRUCTURAL_RELATIONS_LOWER:
        return "structural"
    if step_is_engine_followup(step.from_id, step.to_id, step.notes):
        return "followup"
    return "actionable"


def _depth_counts(acc_steps: list[AttackPathStep]) -> tuple[int, int]:
    """Return ``(actionable, structural)`` edge counts of the accumulated path.

    Structural relations (``MemberOf``, ``Contains``, ``GpLink``, ``TrustedBy``,
    ``HasSIDHistory``) count against ``_MAX_STRUCTURAL_HOPS`` only. Engine
    follow-ups (:func:`step_is_engine_followup`: the self-loop steps ADscan adds
    after an access) count against neither: like ``MemberOf`` they spend no
    depth, and the once-per-node self-loop guard bounds them.
    """
    actionable = 0
    structural = 0
    for step in acc_steps:
        kind = _step_depth_kind(step)
        if kind == "actionable":
            actionable += 1
        elif kind == "structural":
            structural += 1
    return actionable, structural


def _count_actionable_edges(acc_steps: list[AttackPathStep]) -> int:
    """Return the number of depth-spending edges in the accumulated path.

    Excludes structural relations and engine follow-ups (see :func:`_depth_counts`):
    neither consumes the depth budget specified by the operator.
    """
    return _depth_counts(acc_steps)[0]


# ---------------------------------------------------------------------------
# Direct-compromise group priority — collapse redundant membership expansion
# ---------------------------------------------------------------------------
# When a principal is member of >1 ``direct_compromise`` groups (the
# domain-takeover sinks: Domain Admins, Enterprise Admins, BUILTIN
# Administrators, etc.), the DFS expands ``MemberOf`` through every one,
# producing one near-identical path per group. The kill chain is the same
# story: ``... → Administrator → MemberOf → <DA|EA|Administrators> → ...``.
# Only the group label changes.
#
# Rule: when a principal has multiple ``MemberOf`` outgoing edges to
# direct-compromise groups, follow ONLY the highest-priority group. The
# membership info for other groups stays in the persisted graph (and in
# memberships.json) for choke-point analysis, reporting, and BloodHound
# parity — the suppression is purely path-traversal-time.
#
# Priority order (lower rank = higher priority, picked first):
#   1. Domain Admins (RID 512) — canonical "I'm DA" phrasing in every report
#   2. Enterprise Admins (RID 519) — forest-wide takeover
#   3. BUILTIN Administrators (RID 544 / S-1-5-32-544) — equivalent at scale
#   4. Schema Admins (RID 518)
#   5. Domain Controllers (RID 516)
#   6. Enterprise Read-Only Domain Controllers (RID 498)
#   7. Read-Only Domain Controllers (RID 521)
_DIRECT_COMPROMISE_GROUP_PRIORITY: dict[int, int] = {
    512: 0,
    519: 1,
    544: 2,
    518: 3,
    516: 4,
    498: 5,
    521: 6,
}


def _direct_compromise_group_priority_rank(node: dict[str, Any]) -> int | None:
    """Return priority rank for direct-compromise group nodes, else None."""
    if str(node.get("kind") or "") != "Group":
        return None
    _, rid = _extract_node_sid_and_rid(node)
    if rid is None:
        return None
    return _DIRECT_COMPROMISE_GROUP_PRIORITY.get(rid)


def _build_priority_memberof_suppression(
    edges: list[dict[str, Any]],
    nodes_map: dict[str, Any],
) -> set[tuple[str, str]]:
    """Return ``{(from_id, to_id)}`` MemberOf edges to suppress in the DFS.

    For each principal with MemberOf edges into >1 direct-compromise groups,
    keeps only the edge to the highest-priority one. All other actionable
    edges are untouched — only redundant ``MemberOf`` expansion is collapsed.
    """
    if not isinstance(edges, list) or not isinstance(nodes_map, dict):
        return set()

    source_to_candidates: dict[str, list[tuple[int, str]]] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "").strip().lower() != "memberof":
            continue
        from_id = str(edge.get("from") or "")
        to_id = str(edge.get("to") or "")
        if not from_id or not to_id:
            continue
        target_node = nodes_map.get(to_id)
        if not isinstance(target_node, dict):
            continue
        rank = _direct_compromise_group_priority_rank(target_node)
        if rank is None:
            continue
        source_to_candidates.setdefault(from_id, []).append((rank, to_id))

    suppressed: set[tuple[str, str]] = set()
    for from_id, candidates in source_to_candidates.items():
        if len(candidates) <= 1:
            continue
        candidates.sort(key=lambda pair: (pair[0], pair[1]))
        for _, to_id in candidates[1:]:
            suppressed.add((from_id, to_id))
    return suppressed


# ---------------------------------------------------------------------------
# Generation-time interchangeable-pivot collapse (PROTOTYPE)
# ---------------------------------------------------------------------------
# ADscan's DFS enumerates then RETAINS every maximal simple path; on a mass-ACL
# / mass-membership fan-out over INTERCHANGEABLE pivots (e.g. Account Operators
# --GenericAll--> {4000 accounts} --AdminTo--> {sinks}) the raw path count and
# peak RAM explode combinatorially. The existing post-materialization merge
# ``collapse_sibling_pivot_paths`` (attack_paths_core) already flattens exactly
# these sibling paths — but only AFTER the DFS built every branch and memory
# peaked, and AFTER the O(N^2) minimisation walked them all.
#
# This moves that PROVEN-SAFE merge earlier: a pre-DFS pass detects each set of
# interchangeable pivots reachable from one source, and the DFS walks ONLY the
# representative pivot's subtree. Because the siblings are structurally
# identical (same incoming relation, same node kind, byte-identical outgoing
# signature, none Tier-0/high-value), the representative's subtree is exactly
# what every sibling would have produced — so no downstream path shape is lost.
#
# The collapse is coverage-preserving by CONSTRUCTION, not by re-implementing
# the display merge: the suppressed siblings are re-expanded (shallow, one row
# per representative record, not per subtree) right before the untouched
# ``collapse_sibling_pivot_paths`` runs, so that proven function produces the
# byte-identical ``via_accounts``/``via_accounts_count`` metadata it always has.
# The DFS + minimisation — where the K x subtree blow-up and the O(N^2) cost
# live — operate on the collapsed set. The suppression MIRRORS the established
# ``_build_priority_memberof_suppression`` pattern: pre-compute a set, honour it
# at the traversal seam.
#
# Toggle: ADSCAN_ATTACK_PATH_GENTIME_COLLAPSE=1 enables it (default OFF while it
# is a prototype under review). The debug script's --gentime-collapse flag sets
# this env var.

#: Note key stamped on a representative pivot's INCOMING step so the shallow
#: re-expansion can recover the suppressed sibling node ids.
_GENTIME_COLLAPSE_MEMBERS_KEY = "gentime_collapsed_pivot_members"


def _read_gentime_collapse_enabled() -> bool:
    return str(
        os.getenv("ADSCAN_ATTACK_PATH_GENTIME_COLLAPSE", "0")
    ).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _node_outgoing_signature(
    node_id: str,
    adjacency: dict[str, list[dict[str, Any]]],
) -> tuple[tuple[str, str], ...]:
    """Return a node's canonical outgoing signature: sorted ``(relation, to_id)``.

    Two pivots with the SAME signature have byte-identical downstream reach — the
    DFS subtree they generate is identical (same edges to the same nodes) — so
    keeping one representative loses no path. A self-loop (``to_id == node_id``)
    is normalised out: it is a per-node capability, identical for every sibling.
    """
    sig: list[tuple[str, str]] = []
    for edge in adjacency.get(node_id) or []:
        if not isinstance(edge, dict):
            continue
        rel = str(edge.get("relation") or "").strip().lower()
        to_id = str(edge.get("to") or "").strip()
        if not rel or not to_id:
            continue
        if to_id == node_id:
            # Self-loop capability — identical across siblings, drop from the key.
            continue
        sig.append((rel, to_id))
    sig.sort()
    return tuple(sig)


def _read_gentime_collapse_interior() -> bool:
    """Whether to ALSO collapse interior (non-dead-end) interchangeable pivots.

    Default ON. The SINGLE-PARENT guard (a pivot collapsed only when it is reached
    from exactly the grouping source) is what makes the collapse byte-safe: it
    removes the DFS ``visited``-set interaction that would otherwise let two
    same-outgoing pivots reach different terminals under different prefixes. Under
    that guard, an interior single-parent pivot's subtree is identical across
    siblings and self-contained, so collapsing it is byte-identical (validated on
    Forest / Blackfield / the synthetic AO fan-out). Set the env var to ``0`` to
    restrict to dead-end leaves only (measurement / extra caution).
    """
    return str(
        os.getenv("ADSCAN_ATTACK_PATH_GENTIME_COLLAPSE_INTERIOR", "1")
    ).strip().lower() in {"1", "true", "yes", "on"}


def _build_interchangeable_pivot_suppression(
    adjacency: dict[str, list[dict[str, Any]]],
    nodes_map: dict[str, Any],
    *,
    floor: int = 2,
    interior: bool | None = None,
) -> tuple[set[tuple[str, str]], dict[tuple[str, str], list[str]]]:
    """Return the interchangeable-pivot suppression set + representative map.

    For every source ``S`` and incoming relation ``rel``, group ``S``'s outgoing
    targets that are structurally interchangeable pivots and pick ONE
    representative per group. The other edges are suppressed at the DFS seam.

    Interchangeability test (all must hold; a leaf failing ANY is excluded):

    * **Same source and same incoming relation** — grouped by ``(S, rel)``.
    * **Same node kind** — a User pivot and a Computer pivot are not
      interchangeable even with the same downstream.
    * **Byte-identical outgoing signature** — the sorted ``(relation, to_id)``
      multiset (:func:`_node_outgoing_signature`) is identical.
    * **Dead-end by default** — only pivots with an EMPTY outgoing signature are
      collapsed unless ``interior`` is set. A dead-end leaf has no subtree, so
      the collapse is context-free and provably byte-identical. An interior
      pivot's subtree depends on the DFS ``visited`` set (a cyclic group mesh can
      route two same-outgoing pivots to different terminals), so collapsing it is
      NOT guaranteed lossless — gated behind ``interior`` for measurement only.
    * **Not Tier-0 / high-value** — a pivot that is itself a domain-takeover
      target is an independent finding and is NEVER collapsed.
    * **Group size >= floor** (default 2).

    Returns:
        ``(suppressed, representatives)`` where ``suppressed`` is a set of
        ``(from_id, to_id)`` edges to skip in the DFS, and ``representatives``
        maps ``(from_id, rep_to_id) -> [all_member_ids...]`` (representative
        first) so the shallow re-expansion can rebuild the sibling rows.
    """
    if not isinstance(nodes_map, dict) or not adjacency:
        return set(), {}
    allow_interior = _read_gentime_collapse_interior() if interior is None else interior

    # In-degree over the TRAVERSABLE adjacency. A pivot reached from more than one
    # parent can be visited via a DIFFERENT in-path, and the DFS ``visited`` set
    # then makes its presence context-dependent — collapsing it is NOT byte-safe
    # (a shared WELLKNOWN sink such as ``Authenticated Users`` reached from dozens
    # of sources). Only SINGLE-PARENT pivots (reached exclusively from the grouping
    # source) are collapsed, so the representative is reached exactly as often as
    # the full sibling set would be.
    in_parents: dict[str, set[str]] = {}
    for src, edges in adjacency.items():
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            to_id = str(edge.get("to") or "").strip()
            if to_id and to_id != src:
                in_parents.setdefault(to_id, set()).add(src)

    suppressed: set[tuple[str, str]] = set()
    representatives: dict[tuple[str, str], list[str]] = {}

    for src, edges in adjacency.items():
        if not isinstance(edges, list) or len(edges) < floor:
            continue
        # (relation, kind, outgoing_signature) -> [to_id...] preserving edge order.
        groups: dict[tuple[str, str, tuple[tuple[str, str], ...]], list[str]] = {}
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            to_id = str(edge.get("to") or "").strip()
            if not to_id or to_id == src:
                continue
            rel = str(edge.get("relation") or "").strip().lower()
            if not rel:
                continue
            node = nodes_map.get(to_id)
            if not isinstance(node, dict):
                continue
            # Never collapse a pivot that is itself a takeover target — it is an
            # independent, high-value finding.
            if _node_is_effectively_high_value(node):
                continue
            # SINGLE-PARENT ONLY: a pivot reachable from >1 parent is unsafe (the
            # visited-set makes it context-dependent). Its own parent set is
            # exactly {src} here.
            parents = in_parents.get(to_id)
            if parents is not None and len(parents) > 1:
                continue
            out_sig = _node_outgoing_signature(to_id, adjacency)
            # DEAD-END-ONLY by default: an interior pivot (non-empty out_sig) is
            # only collapsed when interior mode is explicitly enabled.
            if out_sig and not allow_interior:
                continue
            kind = str(node.get("kind") or "").strip().lower()
            key = (rel, kind, out_sig)
            groups.setdefault(key, []).append(to_id)

        for members in groups.values():
            # Dedupe while preserving order (an edge could be listed twice).
            seen: set[str] = set()
            ordered: list[str] = []
            for mid in members:
                if mid in seen:
                    continue
                seen.add(mid)
                ordered.append(mid)
            if len(ordered) < floor:
                continue
            # Deterministic representative: lowest node id (stable across runs).
            ordered.sort()
            rep = ordered[0]
            representatives[(src, rep)] = ordered
            for mid in ordered[1:]:
                suppressed.add((src, mid))

    return suppressed, representatives


# ===========================================================================
# Attack-path engine — the shared rule layer (architecture C, Phase 1)
# ===========================================================================
# The DFS in this module entangled three concerns that a pluggable enumeration
# engine (Python DFS today, rustworkx later) must be able to share WITHOUT
# re-implementing. The July rustworkx engine drifted precisely because it
# hand-copied these rules and missed several of them (see the audit at
# ``docs/superpowers/specs/2026-08-23-attack-path-engine-rustworkx-gentime-collapse/03-rustworkx-engine-audit.md``).
# Phase 1 formalises the separation seam so ANY enumerator consumes ONE rule
# layer. The three concerns:
#
#   1. GRAPH-SHAPE guards (this section, ``AttackPathExpansionView`` /
#      ``build_expansion_view``) — they INVENT edges/roots that do not exist in
#      ``graph["edges"]`` (virtual local-reuse edges, the five implicit overlays,
#      the memberof-priority suppression, the gen-time interchangeable-pivot
#      collapse). Any enumerator that only reads base out-edges is structurally
#      blind to them, so they are PRE-MATERIALISED into an expansion view before
#      enumeration — never applied as a post-filter over "raw paths" (that is the
#      exact bug the audit found; a post-filter silently drops the injected-edge
#      families).
#   2. PREFIX-PREDICATE guards (``admit_frontier_edge``) — pure functions of the
#      accumulated path prefix (credential-context ``_edges_chain_ok``, the
#      same-cluster local-reuse chain, self-loop one-time gating, the
#      gen-time-suppressed sibling skip, the visited/self-loop rule, the
#      reverse-reachability gate). The enumeration loop CALLS them per frontier;
#      a different engine calls the IDENTICAL callback.
#   3. ENUMERATION — the thin "all maximal simple paths under the callbacks over
#      the expansion view" loop. The Python DFS below is the FIRST consumer.
#
# This is a pure refactor: the behaviour (and therefore the finding set) is
# byte-identical, frozen by
# ``tests/unit/services/test_attack_path_engine_snapshot.py``.


@dataclass
class AttackPathExpansionView:
    """Pre-materialised graph-shape layer that any enumerator walks (concern 1).

    Built once by :func:`build_expansion_view` from a base attack graph, this
    value object carries the traversable adjacency plus every SYNTHETIC piece
    the DFS injects that is not a plain out-edge of ``graph["edges"]``:

    * ``adjacency`` — real edges with non-traversable edges removed and the
      memberof-priority suppression applied.
    * ``incoming`` / ``outgoing`` — per-node edge degrees (source selection, the
      choke-point rooting gates) — populated only for the domain builder.
    * ``local_reuse_by_node`` / ``local_reuse_existing_pairs`` /
      ``local_reuse_useful_nodes`` — the star-topology local-reuse virtual-edge
      state consumed by :func:`_iter_outgoing_edges_with_virtual_local_reuse`.
    * ``implicit_edge_overlay`` — the five implicit overlay families (DumpLSA +
      DC-DCSync/session-followup/xpcmdshell/openrowset self-loops).
    * ``gentime_suppressed`` / ``gentime_representatives`` — the generation-time
      interchangeable-pivot collapse suppression set + representative map.

    The synthetic local-reuse + overlay edges are surfaced per-visit through
    :func:`iter_view_frontier` (a thin wrapper over the existing
    ``_iter_outgoing_edges_with_virtual_local_reuse``), so an enumerator never
    reaches into these fields directly — it asks the view for the frontier.
    """

    adjacency: dict[str, list[dict[str, Any]]]
    incoming: dict[str, int]
    outgoing: dict[str, int]
    local_reuse_by_node: dict[str, list[dict[str, Any]]]
    local_reuse_existing_pairs: set[tuple[str, str]]
    local_reuse_useful_nodes: set[str]
    implicit_edge_overlay: dict[str, list[dict[str, Any]]]
    gentime_suppressed: set[tuple[str, str]]
    gentime_representatives: dict[tuple[str, str], list[str]]


def _suppressed_view_edge(
    selectors: tuple[Any, ...],
    nodes_map: dict[str, Any],
    from_id: str,
    to_id: str,
    relation: str,
    notes: Any = None,
) -> bool:
    """Whether the active EdgeSelector set suppresses this edge of the expansion view.

    Resolves each endpoint's label from ``nodes_map`` so a selector naming an
    endpoint by label still matches (the build-write seam matches by id only).
    ``notes`` carry what the edge rests on beyond its endpoints: the hosts it
    depends on (a capture step goes once every one is selected) and the
    certificate templates it rests on (an AD CS step goes once every one is
    fixed), both judged by ``selectors_suppress_edge``, the one decision.
    Called only inside a simulation (``selectors`` is never ``None`` here).
    """
    def _label(node_id: str) -> str:
        node = nodes_map.get(node_id)
        if isinstance(node, dict):
            return str(node.get("label") or node.get("name") or node_id)
        return node_id

    return selectors_suppress_edge(
        selectors,
        from_id=from_id,
        to_id=to_id,
        relation=relation,
        from_label=_label(from_id),
        to_label=_label(to_id),
        notes=notes,
    )


def build_expansion_view(
    graph: dict[str, Any],
    *,
    nodes_map: dict[str, Any],
    edges: list[dict[str, Any]],
    track_degrees: bool,
    gentime_collapse_on: bool,
) -> AttackPathExpansionView:
    """Pre-materialise the graph-shape layer both engines consume (concern 1).

    Constructs the traversable adjacency (non-traversable edges removed,
    memberof-priority suppression applied) plus every synthetic-edge index the
    DFS injects. This is the SSOT for concern (1) of the separation seam — the
    exact construction the three DFS entry points previously inlined
    identically, so extracting it here is byte-identical by construction.

    Args:
        graph: The base attack graph (used for the implicit-overlay builder,
            which reads nodes + edges from it).
        nodes_map: ``graph["nodes"]`` (already validated as a dict by the caller).
        edges: ``graph["edges"]`` (already validated as a list by the caller).
        track_degrees: When ``True`` also compute the per-node ``incoming`` /
            ``outgoing`` degree maps (the domain builder needs them for source
            selection + choke-point rooting; the per-start builder does not).
        gentime_collapse_on: When ``True`` compute the interchangeable-pivot
            collapse suppression set + representative map (OFF by default).

    Returns:
        A populated :class:`AttackPathExpansionView`.
    """
    # Target-dependent arrivals (a delegation, GPOImmediateTask) carry their
    # class on the edge notes before any overlay or gate reads them.
    stamp_arrival_classes(graph)
    suppressed_memberof = _build_priority_memberof_suppression(edges, nodes_map)
    # Suppression seam (spec § 5.2 item 6): a simulated "what if" plan's
    # EdgeSelectors are the BACKSTOP that stops a suppressed relationship from
    # re-entering the DFS frontier even when the build never wrote it to the
    # graph — snapshot-expanded memberships (injected into ``graph["edges"]`` at
    # compute time, not through ``upsert_edge``), the implicit follow-up overlay,
    # the local-reuse virtual edges and the synthetic replication bridge. Read
    # ONCE here; ``None`` outside a simulation, so the per-edge cost is one
    # ``is None`` check and the real path is byte-identical.
    edge_suppressions = active_edge_suppressions()
    # The implicit follow-ups, with any stored record folded onto its overlay
    # twin; that stored record stays out of the adjacency so the step is
    # traversed once (see ``materialize_engine_followup_edges``).
    implicit_edge_overlay = _build_implicit_path_overlays(graph)
    if edge_suppressions is not None:
        implicit_edge_overlay = {
            node_id: kept
            for node_id, synthetic in implicit_edge_overlay.items()
            if (kept := suppress_edge_list(synthetic, edge_suppressions, nodes_map=nodes_map))
        }
    folded_followup_keys = followup_overlay_keys(implicit_edge_overlay)

    adjacency: dict[str, list[dict[str, Any]]] = {}
    incoming: dict[str, int] = {}
    outgoing: dict[str, int] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        # The DFS shares the ONE edge-admission gate with the reachability /
        # choke-point floods (``is_traversable_attack_edge``), then layers the
        # DFS-only MemberOf-priority suppression on top.
        if not is_traversable_attack_edge(edge, nodes_map):
            continue
        from_id = str(edge.get("from") or "")
        to_id = str(edge.get("to") or "")
        rel = str(edge.get("relation") or "")
        if not from_id or not to_id or not rel:
            continue
        if edge_suppressions is not None and _suppressed_view_edge(
            edge_suppressions, nodes_map, from_id, to_id, rel, edge.get("notes")
        ):
            continue
        if rel.lower() == "memberof" and (from_id, to_id) in suppressed_memberof:
            continue
        if not (
            folded_followup_keys
            and _followup_key(edge) in folded_followup_keys
            and is_followup_step_record(edge)
        ):
            adjacency.setdefault(from_id, []).append(edge)
        if track_degrees:
            outgoing[from_id] = outgoing.get(from_id, 0) + 1
            # MemberOf edges (persisted or runtime) should not change which nodes
            # are considered "sources" in domain-wide path listing.
            if rel != "MemberOf":
                incoming[to_id] = incoming.get(to_id, 0) + 1
            incoming.setdefault(from_id, incoming.get(from_id, 0))
            outgoing.setdefault(to_id, outgoing.get(to_id, 0))

    local_reuse_by_node, local_reuse_existing_pairs = _build_local_reuse_virtual_state(
        nodes_map, edges
    )
    if edge_suppressions is not None and local_reuse_by_node:
        local_reuse_by_node = {
            node_id: kept
            for node_id, virtual in local_reuse_by_node.items()
            if (kept := suppress_edge_list(virtual, edge_suppressions, nodes_map=nodes_map))
        }
    local_reuse_useful_nodes = _build_local_reuse_useful_node_ids(nodes_map, edges)

    gentime_suppressed: set[tuple[str, str]] = set()
    gentime_representatives: dict[tuple[str, str], list[str]] = {}
    if gentime_collapse_on:
        gentime_suppressed, gentime_representatives = (
            _build_interchangeable_pivot_suppression(adjacency, nodes_map)
        )

    return AttackPathExpansionView(
        adjacency=adjacency,
        incoming=incoming,
        outgoing=outgoing,
        local_reuse_by_node=local_reuse_by_node,
        local_reuse_existing_pairs=local_reuse_existing_pairs,
        local_reuse_useful_nodes=local_reuse_useful_nodes,
        implicit_edge_overlay=implicit_edge_overlay,
        gentime_suppressed=gentime_suppressed,
        gentime_representatives=gentime_representatives,
    )


def iter_view_frontier(
    view: AttackPathExpansionView,
    current: str,
    acc_steps: list[AttackPathStep],
) -> list[dict[str, Any]]:
    """Return the outgoing frontier (real + synthetic edges) for ``current``.

    Thin wrapper over :func:`_iter_outgoing_edges_with_virtual_local_reuse` so
    an enumerator asks the expansion view for the frontier instead of reaching
    into its synthetic-edge fields. Byte-identical to the previous inline call.
    """
    return _iter_outgoing_edges_with_virtual_local_reuse(
        current,
        adjacency=view.adjacency,
        acc_steps=acc_steps,
        local_reuse_by_node=view.local_reuse_by_node,
        local_reuse_existing_pairs=view.local_reuse_existing_pairs,
        local_reuse_useful_nodes=view.local_reuse_useful_nodes,
        implicit_edge_overlay=view.implicit_edge_overlay,
    )


def admit_frontier_edge(
    edge: dict[str, Any],
    *,
    current: str,
    acc_steps: list[AttackPathStep],
    path_rels: list[str],
    visited: set[str],
    view: AttackPathExpansionView,
    reachable_node_ids: set[str],
    terminal_set: set[str] | None,
    chokepoint_root_set: set[str],
    session_scope_only: bool = False,
) -> tuple[str, bool, dict[str, Any]]:
    """Apply the shared per-frontier prefix predicates to one candidate edge (concern 2).

    Pure function of the accumulated prefix + the expansion view. Both the
    Python DFS and any future engine call this IDENTICAL callback per frontier,
    so the prune rules cannot diverge between engines (the root cause of the
    rotted July rustworkx impl). It runs the exact in-loop admission sequence
    the three DFS bodies shared, in order:

    1. same-cluster local-reuse chain suppression (``_is_same_local_reuse_cluster_chain``);
    2. credential-context edge-chain guard (``_edges_chain_ok`` WITH the
       candidate edge — the arity the July engine got wrong);
    3. empty ``to_id`` skip;
    4. leading (depth-0) MemberOf-into-choke-point suppression (Layer 3);
    5. gen-time interchangeable-pivot sibling suppression;
    6. self-loop vs visited rule + self-loop one-time gating;
    7. reverse-reachability expansion gate.

    Args:
        reachable_node_ids: The reverse-reachable set; empty disables the gate.
        terminal_set: When provided (the worker path, which pre-computes the
            terminal set), the reachability gate also admits a node that IS a
            terminal sink — mirrors the worker's ``... or to_id in terminal_set``.
            When ``None`` (the sequential paths), the gate is the plain
            ``to_id in reachable_node_ids`` form.
        chokepoint_root_set: The rooted choke-point group ids; empty disables the
            leading-hop suppression (only the domain sequential path uses it).
        session_scope_only: Set by the engines when ``current`` is a Tier-0 node
            the route reached through a session that does not own it
            (``_close_route_at_frontier`` returned False). Only edges that
            session grants are admitted (``_edge_continues_session``).

    Returns:
        ``(verdict, is_self_loop, step_notes)`` where ``verdict`` is one of
        ``"skip"`` (reject this edge) or ``"admit"`` (append + recurse). The
        caller owns the recursion, visited mutation, and emit — only the
        admission predicates live here.
    """
    empty_notes: dict[str, Any] = {}

    last_step = acc_steps[-1] if acc_steps else None
    if _is_same_local_reuse_cluster_chain(last_step, edge):
        return "skip", False, empty_notes

    cand_rel = str(edge.get("relation") or "").strip().lower()
    if not _edges_chain_ok(path_rels, cand_rel, candidate_edge=edge):
        return "skip", False, empty_notes

    # The MSSQL RCE / SYSTEM follow-ups are admitted per ARRIVAL (the principal
    # the route reached the SQL host as), never per host.
    rce_admitted, rce_path_notes = _admit_mssql_rce_followup(
        acc_steps, current, cand_rel, edge
    )
    if not rce_admitted:
        return "skip", False, empty_notes

    to_id = str(edge.get("to") or "")
    if not to_id:
        return "skip", False, empty_notes

    # Session scope (arrival != ownership, every host): a route that holds only
    # a session on ``current`` continues through what that session grants,
    # never through the host's own edges. ``session_scope_only`` additionally
    # forces it for an OWNING route parked at a Tier-0 node with no closure
    # (``frontier_session_continues``).
    owns_host, arrival_lane = _route_access_arrival(path_rels)
    if (session_scope_only or not owns_host) and not _edge_continues_session(
        cand_rel,
        is_self_loop=to_id == current,
        notes=edge.get("notes"),
        arrival_lane=arrival_lane,
    ):
        return "skip", False, empty_notes

    # Layer 3: suppress the redundant LEADING (depth-0) MemberOf hop from a real
    # source into a rooted choke point (walked once from the choke-point root).
    if (
        not acc_steps
        and chokepoint_root_set
        and cand_rel == "memberof"
        and to_id in chokepoint_root_set
        and current not in chokepoint_root_set
    ):
        return "skip", False, empty_notes

    # Gen-time collapse: skip a suppressed interchangeable-pivot sibling edge —
    # only the representative pivot's subtree is walked.
    if view.gentime_suppressed and (current, to_id) in view.gentime_suppressed:
        return "skip", False, empty_notes

    # Self-loop edges (to_id == current) are context-upgrading derived steps
    # (e.g. DumpLSASS on the same node). They don't advance the DFS to a new
    # node, so the visited-set check does not apply.
    is_self_loop = to_id == current
    if not is_self_loop and to_id in visited:
        return "skip", False, empty_notes
    # A self-loop technique is a one-time capability gain on this host; do not
    # re-traverse the same self-loop relation.
    if is_self_loop and _self_loop_relation_already_used(acc_steps, current, cand_rel):
        return "skip", is_self_loop, empty_notes

    # Reverse-reachability expansion gate. Empty reachable set is a no-op
    # (target=all/lowpriv), so no coverage loss. The worker path (terminal_set
    # provided) also admits a node that is itself a terminal sink.
    if reachable_node_ids and to_id not in reachable_node_ids:
        if terminal_set is None or to_id not in terminal_set:
            return "skip", is_self_loop, empty_notes

    step_notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
    if rce_path_notes:
        step_notes = {**step_notes, **rce_path_notes}
    # Stamp the representative pivot's INCOMING step with its suppressed sibling
    # ids so the shallow re-expansion can rebuild the K sibling rows.
    if view.gentime_representatives:
        members = view.gentime_representatives.get((current, to_id))
        if members and len(members) > 1:
            step_notes = dict(step_notes)
            step_notes[_GENTIME_COLLAPSE_MEMBERS_KEY] = list(members)

    return "admit", is_self_loop, step_notes



def _replay_admits_steps(
    steps: list[AttackPathStep],
    start: int,
    *,
    view: AttackPathExpansionView,
    is_session_scope_node: Callable[[str], bool],
) -> bool:
    """Whether the engine admits ``steps[start:]`` after ``steps[:start]``.

    Replays each step through :func:`admit_frontier_edge`, the same per-frontier
    gate the route search applied, against the same expansion view, with the
    search's pruning optimizations off (no reverse-reachability gate, no
    choke-point suppression) and in session scope wherever the search could have
    been in it (a Tier-0 node, the stricter of the two). The candidate edge is read
    back from the view's frontier; a step the frontier no longer offers is not
    admitted.
    """
    prefix = list(steps[:start])
    visited = {steps[0].from_id} | {s.to_id for s in prefix if s.from_id != s.to_id}
    for step in steps[start:]:
        current = step.from_id
        candidates = [
            edge
            for edge in iter_view_frontier(view, current, prefix)
            if str(edge.get("to") or "") == step.to_id
            and str(edge.get("relation") or "") == step.relation
        ]
        if not candidates:
            return False
        admitted = False
        for edge in candidates:
            verdict, _is_self_loop, _notes = admit_frontier_edge(
                edge,
                current=current,
                acc_steps=prefix,
                path_rels=[_gate_key(s) for s in prefix],
                visited=visited,
                view=view,
                reachable_node_ids=set(),
                terminal_set=None,
                chokepoint_root_set=set(),
                session_scope_only=is_session_scope_node(current),
            )
            if verdict == "admit":
                admitted = True
                break
        if not admitted:
            return False
        if step.from_id != step.to_id:
            visited.add(step.to_id)
        prefix.append(step)
    return True


def session_scope_node_predicate(
    nodes_map: Mapping[str, Any] | None,
) -> Callable[[str], bool]:
    """The nodes where the search may expand in session scope only: a Tier-0 node
    that is not the domain object. The follow-up replay takes the stricter gate
    there, so it never removes a follow-up the search needed."""

    nodes = nodes_map if isinstance(nodes_map, Mapping) else {}

    def is_session_scope_node(node_id: str) -> bool:
        node = nodes.get(node_id)
        return isinstance(node, dict) and _node_is_tier0(node) and not _node_is_domain(node)

    return is_session_scope_node


def drop_followups_the_route_does_not_need(
    steps: list[AttackPathStep],
    *,
    view: AttackPathExpansionView,
    is_session_scope_node: Callable[[str], bool],
) -> list[AttackPathStep]:
    """Remove the middle engine follow-ups whose product the rest of the route never uses.

    A follow-up (a self-loop carrying the engine mark, :func:`step_is_engine_followup`)
    in the MIDDLE of a route is kept only when the engine would not admit what
    follows without it: replaying the rest of the route without the step through
    :func:`admit_frontier_edge` fails. That is the engine's own answer to "does the
    next step need what this follow-up produced" (the machine credential, SYSTEM,
    an OS execution session), read from its gates and never from a list of
    relations. A follow-up that ENDS the route is never removed: it is the step
    that says how the credential or the session was obtained.

    Returns ``steps`` itself when nothing is removed, else a new list.
    """
    if len(steps) < 3:
        return steps
    current = list(steps)
    index = 1
    changed = False
    while index < len(current) - 1:
        step = current[index]
        if step_is_engine_followup(step.from_id, step.to_id, step.notes):
            candidate = current[:index] + current[index + 1 :]
            if _replay_admits_steps(
                candidate, index, view=view, is_session_scope_node=is_session_scope_node
            ):
                current = candidate
                changed = True
                continue
        index += 1
    return current if changed else steps

def _steps_start_with(
    following: list[AttackPathStep], closure: list[AttackPathStep]
) -> bool:
    """True when ``following`` begins with ``closure`` (relation and target)."""
    if len(following) < len(closure):
        return False
    return all(
        actual.relation == wanted.relation and actual.to_id == wanted.to_id
        for actual, wanted in zip(following[: len(closure)], closure)
    )


def _perterminal_path_respects_tier0_frontier(
    steps: list[AttackPathStep],
    tier0_ids: frozenset[str],
    tier0_closure: dict[str, list[AttackPathStep]],
    tier0_plan: "Tier0DomainClosures | None" = None,
) -> bool:
    """Return True iff ``steps`` respects the Tier-0 frontier-terminal invariant.

    The per-terminal reverse-flood reconstruction (``compute_perterminal_attack_paths``)
    has no built-in Tier-0 gate: it walks forward toward ANY terminal under a
    distance/slack budget (``admit_frontier_edge`` + ``_RECON_SLACK``), so it can
    materialize routes the sequential/parallel DFS engines never emit once they
    apply the frontier-stop rule — either a route that ends BARE at a Tier-0 node
    that DOES have a closure to the domain (the DFS never stops there; it always
    appends the closure), or a route that continues PAST a Tier-0 node onto a
    DIFFERENT node instead of following that Tier-0's own precomputed closure
    (e.g. ``low -> adm(Tier-0) -> ewp(Tier-0) -> domain`` instead of the DFS's
    ``low -> adm(Tier-0) -> domain``).

    Mirrors the DFS semantics: it re-validates the frontier condition at EVERY
    Tier-0 node the path passes through — not just the first — exactly as the
    sequential DFS re-checks the frontier condition on every recursive step, so
    a path is never admitted just because its FIRST Tier-0 happened to be
    legitimate while a LATER Tier-0 (e.g. reached past a cross-forest
    continuation) is not. For each Tier-0 node encountered, the remaining steps
    from that node must be an exact PREFIX match — relation and target — of
    that node's own ``tier0_closure`` entry. A non-empty match may be followed
    by further steps (a cross-forest continuation past the domain reached by
    the closure is still admissible, mirroring the DFS's cross-domain-
    escalation carve) — including further Tier-0 nodes, each of which is
    independently re-validated by this same rule as the scan continues. When a
    Tier-0 node has NO closure to any domain, the path is only valid if it
    stops exactly there (the DFS's own "no closure exists" bare-terminal case).

    With *tier0_plan*, a Tier-0 node may also be followed by its closure to
    ANOTHER domain when the route then crosses a trust into the home domain and
    ends there: the phase-3 trust continuation ``_frontier_closure_branches``
    emits.
    """
    if not tier0_ids or not steps:
        return True
    home_id = tier0_plan.home_domain_id if tier0_plan is not None else None
    ends_at_home = home_id is not None and steps[-1].to_id == home_id
    node_seq: list[str] = [steps[0].from_id, *[s.to_id for s in steps]]
    for idx, node_id in enumerate(node_seq):
        if node_id not in tier0_ids:
            continue
        # Every Tier-0 node along the path is checked independently — no early
        # return on the first match, so a legitimate continuation past one
        # Tier-0's closure is still held to the same invariant at any FURTHER
        # Tier-0 it subsequently passes through.
        following_steps = steps[idx:]
        closure = tier0_closure.get(node_id) or []
        # Mirror ``_close_route_at_frontier``: a closure that is not admissible
        # after this route's prefix (a Tier-0 host reached by a session that does
        # not own it) is not taken. The route either stops at the node (the
        # Tier-0 foothold) or continues along an edge that session grants; a
        # self-loop re-enters the node and is re-checked with the longer prefix.
        prefix_owns, prefix_lane = _route_access_arrival(
            [_gate_key(s) for s in steps[:idx]]
        )
        if (not prefix_owns and idx > 0) or (
            tier0_plan is not None
            and frontier_session_continues(tier0_plan, node_id, acc_steps=steps[:idx])
        ):
            nxt = following_steps[0] if following_steps else None
            if nxt is None:
                # The DFS never ends a local-admin arrival bare: its DumpLSA
                # self-loop always follows (``_arrival_continues_to_ownership``).
                if _arrival_continues_to_ownership(
                    steps[:idx], has_closure=bool(closure)
                ):
                    return False
                continue
            if not _edge_continues_session(
                nxt.relation,
                is_self_loop=nxt.from_id == nxt.to_id,
                notes=nxt.notes,
                arrival_lane=prefix_lane,
            ):
                return False
            continue
        if closure:
            # The closure THIS route takes: the node's shortest one, or the
            # shortest admissible after this prefix (``select_frontier_closure``,
            # the selection every engine uses). None: the route stops here.
            if tier0_plan is not None and tier0_plan.preferred.get(node_id):
                closure = (
                    select_frontier_closure(
                        tier0_plan, node_id, acc_steps=steps[:idx]
                    )
                    or []
                )
            elif closure_admission_failure(
                steps[:idx], closure, frontier_id=node_id, search=None
            ):
                closure = []
        if not closure:
            if following_steps:
                return False
            continue
        if _steps_start_with(following_steps, closure):
            continue
        if not ends_at_home or tier0_plan is None:
            return False
        preferred_domain = closure[-1].to_id
        reach = tier0_plan.by_domain.get(node_id) or {}
        if not any(
            dom_id not in (preferred_domain, home_id)
            and len(following_steps) > len(foreign)
            and _steps_start_with(following_steps, foreign)
            and _closure_respects_arrival_ownership(steps[:idx], foreign)
            for dom_id, foreign in reach.items()
        ):
            return False
    return True


def _perterminal_path_respects_domain_frontier(
    steps: list[AttackPathStep],
    nodes_map: dict[str, Any],
    adjacency: Mapping[str, list[dict[str, Any]]],
) -> bool:
    """Return True iff ``steps`` respects the Domain-object frontier invariant.

    A materialized route can only reach a SECOND Tier-0 node by first passing
    through a Domain object (every ``tier0_closure`` entry terminates AT a
    domain, by construction), so the Tier-0 revalidation above is not, on its
    own, sufficient for parity on a cross-forest fixture — the per-terminal
    reverse-flood also has no domain-frontier gate of its own.

    A compromised Domain node is normally a hard DFS terminal in object mode;
    the sequential DFS only continues PAST it when it carries an outbound
    ``CrossOrgTgtDelegation``/``RaiseChild`` edge to an as-yet-unvisited node
    (``_domain_has_cross_domain_escalation_out``), and once that clears the
    terminal, ANY of the domain's forward edges become explorable — not only
    the escalation edge itself. A domain that escalates is ALSO a valid stop
    (the DFS emits the domain's own compromise before crossing the trust), so
    the one divergence left to reject is a route continuing PAST a domain that
    does NOT escalate (the DFS never gets past it at all).
    """
    if not steps:
        return True
    node_seq: list[str] = [steps[0].from_id, *[s.to_id for s in steps]]
    visited_so_far: set[str] = {node_seq[0]}
    for idx, node_id in enumerate(node_seq):
        if idx > 0:
            visited_so_far.add(node_id)
        node = nodes_map.get(node_id)
        if not isinstance(node, dict) or not _node_is_domain(node):
            continue
        escalates = _domain_has_cross_domain_escalation_out(
            node_id, adjacency, visited_so_far
        )
        has_following_step = idx < len(steps)
        if not escalates and has_following_step:
            return False  # the DFS would have stopped dead at this domain
    return True


def compute_perterminal_attack_paths(
    *,
    view: "AttackPathExpansionView",
    nodes_map: dict[str, Any],
    sources: list[str],
    is_terminal,
    allowed_reachable_ids: set[str],
    max_depth: int,
    max_paths_cap: int | None,
    budget: "DfsMemoryBudget",
    enforce_terminal_floor: bool = True,
    tier0_ids: frozenset[str] = frozenset(),
    tier0_closure: dict[str, list[AttackPathStep]] | None = None,
    tier0_plan: "Tier0DomainClosures | None" = None,
) -> list[AttackPath]:
    """Per-terminal, budgeted, REVERSE-reachability-first path materialization.

    This is BloodHound's target-rooted shape. It separates exposure (which
    terminals are reachable) from evidence (the routes materialized as proof).
    Instead of ONE shared-visited all-simple-paths DFS per source (which
    explodes on hub-mesh graphs), for EACH reachable terminal it runs an
    INDEPENDENT bounded search: a single reverse-BFS floods backward from the
    terminal over the DFS-visible frontier (real + virtual local-reuse +
    implicit-overlay edges) to compute the SHORTEST distance-to-terminal for
    every node. The terminal's routes are then materialized from the top-N
    most-valuable SOURCES (source budget), each route reconstructed by a
    distance-descending forward walk that respects the SAME edge admissibility
    gate (``admit_frontier_edge``) the production DFS uses — so a route is only
    emitted if it is a legal chain.

    The essential property is per-terminal INDEPENDENCE: each terminal's reverse
    flood is its own, so a hub expanded resolving terminal ``T1`` never blocks
    resolving ``T2`` (the shared-visited coupling that causes the explosion).
    Combined with a per-terminal SOURCE budget, cost is
    ``O(terminals × edges)`` for the floods plus
    ``O(sources_kept × depth × frontier)`` for reconstruction — linear-ish in
    terminals × budget, not combinatorial.

    Args:
        view: The expansion view exposing adjacency and the frontier iterator.
        nodes_map: Node-id → node-dict map for the graph under analysis.
        sources: Candidate start-principal ids (the reach roots).
        is_terminal: Predicate ``(node_id) -> bool`` marking value sinks.
        allowed_reachable_ids: Node ids admissible to the DFS reachability gate.
        max_depth: Actionable-edge depth budget for a materialized route.
        max_paths_cap: Optional global cap on the number of emitted paths.
        budget: Memory/step budget guard, ticked per expansion.
        enforce_terminal_floor: When True (default), a COVERAGE FLOOR runs after
            the main materialization loop: every reachable Tier-0/value terminal
            that ended with ZERO emitted routes (because all its reachable
            sources fell outside the source budget, its reconstruction was cut,
            or ``max_paths_cap`` was exhausted before it was processed) is
            guaranteed at least ONE record — either a shortest legal route forced
            from its single best (highest-value) hit source, or a synthetic
            single-step record stamped ``notes={"coverage":
            "reached_not_materialized"}`` so the terminal is DECLARED, never
            silently absent. Reuses the flood's already-computed
            distance/hit-source data (no re-flood, negligible budget cost). When
            False the output is byte-identical to the pre-floor engine.
        tier0_ids: Node ids the caller has already classified as non-domain
            Tier-0 (mirrors the sequential/parallel DFS's precomputed set). When
            non-empty, every materialized route is post-filtered through
            ``_perterminal_path_respects_tier0_frontier`` so this engine's
            finding set matches the DFS engines on the Tier-0 frontier-terminal
            invariant. Empty (default) skips the filter entirely — byte-identical
            to the pre-invariant engine — which is the correct behaviour for a
            caller that has not computed the closure (e.g. the single-start
            variant).
        tier0_closure: The precomputed shortest forward step-chain from each
            Tier-0 node to the domain object (``_build_tier0_to_domain_closure``).
            Required (non-None) whenever ``tier0_ids`` is non-empty. When
            ``tier0_ids`` is non-empty this also activates the companion
            domain-frontier check (``_perterminal_path_respects_domain_frontier``)
            — a second Tier-0 is only ever reachable through a domain re-entry
            point, so the two filters run together.
        tier0_plan: The per-domain closures (``_build_tier0_closures_by_domain``).
            Lets the Tier-0 filter admit the phase-3 trust continuation into the
            home domain the DFS engines emit. ``None`` admits only the preferred
            closure.

    Returns:
        The list of materialized :class:`AttackPath` routes (deduped by step
        signature).
    """
    adjacency = view.adjacency
    source_budget = _perterminal_source_budget()

    # --- 1. Enumerate the terminal set --------------------------------------
    # Reachability-first exposure model: the terminals are the VALUE sinks we
    # materialize evidence toward. To match the DFS engine's coverage (which
    # emits every maximal path then keeps the high-value + PROVEN ones), the
    # terminal set is the union of:
    #   (a) the is_terminal() sinks (domain object / tier0 in object mode),
    #   (b) any node that is the TARGET of a PROVEN edge (success/exploited/
    #       partial) — a validated control/access reach the report must never
    #       drop, even onto a non-tier0 user/computer (Exposure-Validation), and
    #   (c) high-value / promotable value candidates.
    # The terminal set is the VALUE sinks the report headlines — NOT every
    # controlled object. Making every control-edge TARGET a terminal is what
    # re-creates the O(N)-terminals explosion on a hub graph (e.g. Account
    # Operators → GenericAll → 32k accounts = 32,703 control-edge targets, so a
    # per-terminal reverse flood becomes O(N·E)). The report's value terminals
    # are the high-value / tier0 / promotable candidates + the domain object;
    # plus any node that is the TARGET of a PROVEN edge (a validated reach the
    # Exposure-Validation doctrine forbids dropping — always few in number).
    terminal_ids: set[str] = {
        node_id
        for node_id, node in nodes_map.items()
        if isinstance(node, dict) and is_terminal(node_id)
    }
    try:
        terminal_ids |= _build_high_value_terminal_candidate_ids(
            nodes_map,
            [e for el in adjacency.values() for e in el],
            mode="tier0",
        )
    except Exception:  # noqa: BLE001
        pass
    _PROVEN_EDGE_STATUS = {"success", "exploited", "domain_compromised", "partial"}
    for _nid, _edges in adjacency.items():
        for _e in _edges:
            if str(_e.get("status") or "").strip().lower() in _PROVEN_EDGE_STATUS:
                _to = str(_e.get("to") or "").strip()
                if _to:
                    terminal_ids.add(_to)
    terminals: list[str] = sorted(terminal_ids)

    source_set = set(sources)

    # --- 2. Source value ranking (tier of reach + blast-radius) -------------
    def _source_value(src: str) -> int:
        node = nodes_map.get(src) if isinstance(nodes_map.get(src), dict) else {}
        blast = len(adjacency.get(src, ()))
        tier_bonus = 0
        try:
            if _node_high_value_rank(node) > 0:
                tier_bonus = 50
        except Exception:
            tier_bonus = 0
        return tier_bonus + blast

    src_value = {s: _source_value(s) for s in sources}

    def _terminal_budget(term_id: str) -> int | None:
        node = nodes_map.get(term_id)
        if isinstance(node, dict) and _node_is_domain(node):
            return None  # crown jewel: unlimited
        try:
            if isinstance(node, dict) and _node_is_terminal_target(node, mode="tier0"):
                return max(source_budget * 3, source_budget)
        except Exception:
            pass
        return source_budget

    # --- 3. Reverse adjacency over the DFS-visible frontier ------------------
    # Built ONCE (shared, read-only) — the flood is per-terminal but the graph
    # structure is fixed. Uses the same virtual-edge expansion as the DFS so the
    # skeleton reflects real DFS reachability (empty-prefix over-approximation is
    # re-tightened by the forward admissibility check at reconstruction).
    reverse_adj: dict[str, list[str]] = {}
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        for edge in iter_view_frontier(view, str(node_id), []):
            if not isinstance(edge, dict):
                continue
            to_id = str(edge.get("to") or "").strip()
            if not to_id or to_id == str(node_id):
                continue
            reverse_adj.setdefault(to_id, []).append(str(node_id))

    paths: list[AttackPath] = []
    seen_signatures: set[tuple[tuple[str, str, str, str], ...]] = set()

    # Coverage-floor bookkeeping (only consumed when ``enforce_terminal_floor``):
    #   - ``emitted_terminals`` — terminals with >=1 route emitted FOR THEM. Keyed
    #     by the terminal being PROCESSED (``term_id``), NOT by ``acc_steps[-1].to_id``
    #     (a route toward T may legitimately terminate on T, but keying by the
    #     current terminal avoids miscrediting a shared value node).
    #   - ``terminal_flood`` — each reachable terminal's (best hit sources, dist)
    #     so the floor can force a route WITHOUT re-flooding (negligible budget).
    emitted_terminals: set[str] = set()
    terminal_flood: dict[str, tuple[list[str], dict[str, int]]] = {}
    _current_term_id: dict[str, str | None] = {"id": None}

    followup_scope = session_scope_node_predicate(nodes_map)

    def _emit(acc_steps: list[AttackPathStep]) -> bool:
        if not acc_steps:
            return False
        acc_steps = drop_followups_the_route_does_not_need(
            acc_steps, view=view, is_session_scope_node=followup_scope
        )
        if max_paths_cap is not None and len(paths) >= max_paths_cap:
            return False
        signature = tuple(attack_path_step_signature(s) for s in acc_steps)
        if signature in seen_signatures:
            return False
        seen_signatures.add(signature)
        paths.append(
            AttackPath(
                steps=list(acc_steps),
                source_id=acc_steps[0].from_id,
                target_id=acc_steps[-1].to_id,
            )
        )
        _term = _current_term_id["id"]
        if _term is not None:
            emitted_terminals.add(_term)
        return True

    # Depth cap for the reverse flood (actionable-edge budget + structural slack).
    _flood_cap = max_depth + _MAX_STRUCTURAL_HOPS
    _MAX_ROUTES_PER_SRC_TERM = 6
    # Distance slack for reconstruction: how many hops LONGER than the strict
    # shortest an alternate route may be. 0 => shortest-path-only (loses proven
    # longer routes); larger => more coverage at more examined-states. Env-tunable.
    _RECON_SLACK = _perterminal_recon_slack()

    # --- 4. Per-terminal INDEPENDENT reverse flood + reconstruction ---------
    for term_id in terminals:
        _current_term_id["id"] = term_id
        if max_paths_cap is not None and len(paths) >= max_paths_cap:
            # Cap exhausted: skip materialization but DO NOT skip the flood — the
            # coverage floor still needs this terminal's reachability recorded so
            # a genuinely-reachable value sink cut by the cap is restored below.
            if enforce_terminal_floor:
                _dist_only: dict[str, int] = {term_id: 0}
                _frontier = [term_id]
                _dd = 0
                _hits: list[str] = []
                while _frontier and _dd < _flood_cap:
                    _dd += 1
                    _nxt: list[str] = []
                    for _cur in _frontier:
                        budget.tick()
                        for _pred in reverse_adj.get(_cur, ()):
                            if _pred in _dist_only:
                                continue
                            _dist_only[_pred] = _dd
                            _nxt.append(_pred)
                            if _pred in source_set:
                                _hits.append(_pred)
                    _frontier = _nxt
                if _hits:
                    _hits.sort(
                        key=lambda s: (_dist_only.get(s, 1 << 30), -src_value.get(s, 0))
                    )
                    terminal_flood[term_id] = (_hits, _dist_only)
                continue
            break

        # (a) Reverse-BFS from the terminal: shortest hop-distance for each node.
        dist: dict[str, int] = {term_id: 0}
        frontier = [term_id]
        d = 0
        # collect sources hit, ordered by distance then value
        hit_sources: list[str] = []
        while frontier and d < _flood_cap:
            d += 1
            nxt: list[str] = []
            for cur in frontier:
                budget.tick()
                for pred in reverse_adj.get(cur, ()):  # predecessors of cur
                    if pred in dist:
                        continue
                    dist[pred] = d
                    nxt.append(pred)
                    if pred in source_set:
                        hit_sources.append(pred)
            frontier = nxt

        if not hit_sources:
            continue

        # (b) Value-order the sources that can reach this terminal, apply budget.
        t_budget = _terminal_budget(term_id)
        hit_sources.sort(key=lambda s: (dist.get(s, 1 << 30), -src_value.get(s, 0)))
        # Remember the FULL value-ordered reach for the coverage floor (before the
        # budget truncation) so a terminal whose reconstruction is later cut can
        # still be forced a route from its best source without re-flooding.
        if enforce_terminal_floor:
            terminal_flood[term_id] = (list(hit_sources), dist)
        if t_budget is not None:
            hit_sources = hit_sources[:t_budget]

        # (c) For each kept source, reconstruct route(s) by a distance-descending
        # forward walk gated by admit_frontier_edge. The distance map prunes the
        # forward search to shortest-progressing edges only (no hub re-walk).
        for src in hit_sources:
            if max_paths_cap is not None and len(paths) >= max_paths_cap:
                break
            emitted_for_src = {"n": 0}

            def _walk(current: str, visited: set[str], acc_steps: list[AttackPathStep]):
                budget.tick()
                if emitted_for_src["n"] >= _MAX_ROUTES_PER_SRC_TERM:
                    return
                if max_paths_cap is not None and len(paths) >= max_paths_cap:
                    return
                if acc_steps and current == term_id:
                    if _emit(acc_steps):
                        emitted_for_src["n"] += 1
                    return
                actionable_depth, structural_depth = _depth_counts(acc_steps)
                if (
                    actionable_depth >= max_depth
                    or structural_depth >= _MAX_STRUCTURAL_HOPS
                ):
                    return
                cur_dist = dist.get(current)
                if cur_dist is None:
                    return
                next_edges = iter_view_frontier(view, current, acc_steps)
                if not next_edges:
                    return
                path_rels = [_gate_key(s) for s in acc_steps]
                for edge in next_edges:
                    to_id = str(edge.get("to") or "")
                    if not to_id:
                        continue
                    # Distance-bounded reconstruction: follow an edge that makes
                    # progress toward the terminal within a small SLACK (keeps
                    # near-shortest ALTERNATE routes — the second relation-route to
                    # a value node — bounded, instead of only the single shortest).
                    # A PROVEN edge (success/exploited/partial) is ALWAYS followed
                    # regardless of distance so a validated-but-longer route is
                    # never dropped (Exposure-Validation: never flatten proven).
                    nd = dist.get(to_id)
                    is_self = to_id == current
                    st = str(edge.get("status") or "").strip().lower()
                    proven_edge = st in {
                        "success",
                        "exploited",
                        "domain_compromised",
                        "partial",
                    }
                    if not is_self and not proven_edge:
                        if nd is None or nd >= cur_dist + _RECON_SLACK:
                            continue
                    verdict, is_self_loop, step_notes = admit_frontier_edge(
                        edge,
                        current=current,
                        acc_steps=acc_steps,
                        path_rels=path_rels,
                        visited=visited,
                        view=view,
                        reachable_node_ids=allowed_reachable_ids,
                        terminal_set=None,
                        chokepoint_root_set=set(),
                    )
                    if verdict != "admit":
                        continue
                    step = AttackPathStep(
                        from_id=current,
                        relation=str(edge.get("relation") or ""),
                        to_id=to_id,
                        status=str(edge.get("status") or "discovered"),
                        notes=step_notes,
                    )
                    if not is_self_loop:
                        visited.add(to_id)
                    acc_steps.append(step)
                    _walk(to_id, visited, acc_steps)
                    acc_steps.pop()
                    if not is_self_loop:
                        visited.discard(to_id)
                    if emitted_for_src["n"] >= _MAX_ROUTES_PER_SRC_TERM:
                        return

            _walk(src, visited={src}, acc_steps=[])

    # --- 5. Coverage floor: every reachable Tier-0/value terminal >= 1 record -
    # A terminal that IS reachable (its flood found sources) can still end with
    # ZERO emitted routes — its sources fell outside the source budget, its
    # reconstruction was cut short, or ``max_paths_cap`` was hit before it was
    # processed. That silently drops a genuinely-reachable high-value terminal,
    # which is unacceptable for a coverage-first tool. The floor guarantees the
    # terminal is DECLARED: force one shortest legal route from its best source,
    # or stamp a synthetic ``reached_not_materialized`` record. Reuses the flood
    # data captured above (no re-flood — negligible budget cost).
    if enforce_terminal_floor:
        for term_id in terminals:
            if term_id in emitted_terminals:
                continue
            flood = terminal_flood.get(term_id)
            if not flood:
                continue  # not reachable — nothing to floor
            best_sources, term_dist = flood
            if not best_sources:
                continue
            node = nodes_map.get(term_id)
            if not isinstance(node, dict):
                continue
            # Only value sinks earn the floor guarantee (the terminal set also
            # holds proven-edge targets; a Tier-0/domain terminal is the one we
            # must never silently drop).
            is_value_terminal = _node_is_domain(node)
            if not is_value_terminal:
                try:
                    is_value_terminal = _node_is_terminal_target(node, mode="tier0")
                except Exception:  # noqa: BLE001
                    is_value_terminal = False
            if not is_value_terminal:
                continue

            _current_term_id["id"] = term_id
            best_src = best_sources[0]

            # (a) Try to force ONE shortest legal route from the best source using
            # the SAME distance-descending, admit_frontier_edge-gated walk. This
            # ignores ``max_paths_cap`` (the floor is a coverage guarantee that
            # overrides the display cap) but keeps every admissibility check.
            def _force_walk(
                current: str,
                visited: set[str],
                acc_steps: list[AttackPathStep],
                *,
                _term: str = term_id,
                _dist: dict[str, int] = term_dist,
            ) -> list[AttackPathStep] | None:
                budget.tick()
                if acc_steps and current == _term:
                    return list(acc_steps)
                actionable_depth, structural_depth = _depth_counts(acc_steps)
                if (
                    actionable_depth >= max_depth
                    or structural_depth >= _MAX_STRUCTURAL_HOPS
                ):
                    return None
                cur_dist = _dist.get(current)
                if cur_dist is None:
                    return None
                next_edges = iter_view_frontier(view, current, acc_steps)
                if not next_edges:
                    return None
                path_rels = [_gate_key(s) for s in acc_steps]
                for edge in next_edges:
                    to_id = str(edge.get("to") or "")
                    if not to_id:
                        continue
                    nd = _dist.get(to_id)
                    is_self = to_id == current
                    if not is_self and (nd is None or nd >= cur_dist):
                        # Shortest-progressing edges only — force the single
                        # shortest route (no slack; the floor wants one proof).
                        continue
                    verdict, is_self_loop, step_notes = admit_frontier_edge(
                        edge,
                        current=current,
                        acc_steps=acc_steps,
                        path_rels=path_rels,
                        visited=visited,
                        view=view,
                        reachable_node_ids=allowed_reachable_ids,
                        terminal_set=None,
                        chokepoint_root_set=set(),
                    )
                    if verdict != "admit":
                        continue
                    step = AttackPathStep(
                        from_id=current,
                        relation=str(edge.get("relation") or ""),
                        to_id=to_id,
                        status=str(edge.get("status") or "discovered"),
                        notes=step_notes,
                    )
                    if not is_self_loop:
                        visited.add(to_id)
                    acc_steps.append(step)
                    found = _force_walk(to_id, visited, acc_steps)
                    acc_steps.pop()
                    if not is_self_loop:
                        visited.discard(to_id)
                    if found is not None:
                        return found
                return None

            forced_steps = _force_walk(best_src, visited={best_src}, acc_steps=[])

            if forced_steps:
                signature = tuple(attack_path_step_signature(s) for s in forced_steps)
                if signature not in seen_signatures:
                    seen_signatures.add(signature)
                    paths.append(
                        AttackPath(
                            steps=list(forced_steps),
                            source_id=forced_steps[0].from_id,
                            target_id=forced_steps[-1].to_id,
                        )
                    )
                emitted_terminals.add(term_id)
                continue

            # (b) Reconstruction genuinely failed — DECLARE the terminal with a
            # synthetic single-step record so it is never silently absent.
            marker_step = AttackPathStep(
                from_id=best_src,
                relation="Reaches",
                to_id=term_id,
                status="attempted",
                notes={"coverage": "reached_not_materialized"},
            )
            signature = (attack_path_step_signature(marker_step),)
            if signature not in seen_signatures:
                seen_signatures.add(signature)
                paths.append(
                    AttackPath(
                        steps=[marker_step],
                        source_id=best_src,
                        target_id=term_id,
                    )
                )
            emitted_terminals.add(term_id)

    # Tier-0 frontier-terminal invariant parity (Task 5): the reverse-flood
    # reconstruction above has no built-in Tier-0 gate, so it can materialize a
    # route the sequential/parallel DFS engines never emit once they apply the
    # frontier-stop rule. Post-filter so this engine's finding set matches theirs
    # on any mega-hub graph. No-op (byte-identical) when the caller did not
    # supply the closure (``tier0_ids`` empty — e.g. the single-start variant).
    if tier0_ids:
        _closure_map = tier0_closure or {}
        paths = [
            p
            for p in paths
            if _perterminal_path_respects_tier0_frontier(
                p.steps, tier0_ids, _closure_map, tier0_plan
            )
            and _perterminal_path_respects_domain_frontier(p.steps, nodes_map, adjacency)
        ]

    return paths


# ── Synthetic "Unauthenticated" entry node (path step 0) ───────────────────────
# When a credential-read edge was PROVEN executable with no credential (its notes
# carry ``unauthenticated_reachable == True``), the attack PATH must begin at the
# attacker's real starting POSITION — no account — not mid-chain at the credential
# owner and not at the well-known read-set group (Everyone / Users). The read-set
# groups answer "who the ACL allows", which is a fact carried on the entry edge's
# ``authorized_by_acl`` note; the synthetic node answers "who actually read it (no
# credential)". The two are one read, so one foothold path is emitted — never a
# parallel Everyone-as-start path.
#
# These nodes exist ONLY in the materialized/displayed paths (the prepend mutates
# the working graph inside ``compute_maximal_attack_paths``); the raw
# ``attack_graph.json`` is never changed. Everyone / Users / Guests / Anonymous are
# NEVER made DFS starts — only the synthetic node is, and only gated on the proven
# flag (see the start-carve in ``compute_maximal_attack_paths``).
_UNAUTH_ENTRY_ID_PREFIX = "synthetic:unauthenticated:"
# The node ``kind`` token, the entry labels and the label↔reached_via decoder now
# live in the client-copy SSOT ``adscan_core.reporting.unauthenticated_reach``
# (imported above), so the web backend can recognize the synthetic entry node
# without importing the engine across the tier boundary. ``UNAUTHENTICATED_ENTRY_KIND``
# is re-exported from that import; it stays a shared contract
# (``attack_paths_core.apply_affected_user_metadata`` keys the MAXIMUM-EXPOSURE
# affected-count on it).

# Kept name for existing engine consumers (``attack_path_execution.py``): a thin
# alias onto the SSOT decoder so there is ONE producer of the label and ONE decoder.
unauthenticated_entry_reached_via_from_label = reached_via_from_entry_label


def _node_is_synthetic_unauthenticated_entry(node: dict[str, Any]) -> bool:
    """Return True when ``node`` is the synthetic ``Unauthenticated`` entry node.

    The entry node is the ONLY node the start-selection loop admits past the
    ``_node_is_enabled_user`` gate. It is identified by its ``kind`` marker plus
    the synthetic flag, never by label, so no real directory principal can be
    mistaken for it.
    """
    if not isinstance(node, dict):
        return False
    kind = node.get("kind")
    if isinstance(kind, list):
        kind = str(kind[0]) if kind else ""
    if str(kind or "").strip() != UNAUTHENTICATED_ENTRY_KIND:
        return False
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    return bool(props.get("synthetic"))


def _unauth_entry_reached_via(notes: dict[str, Any]) -> str:
    """Return the ``reached_via`` token from an edge's notes (null/guest).

    Thin wrapper over the shared SSOT reader so the prepend and every render
    surface resolve the bind token the same way.
    """
    return reached_via_from_notes(notes)


def note_secret_group_key(notes: Mapping[str, Any]) -> str:
    """Return the value-free identity of the secret an edge's notes record.

    Two reads of the SAME secret are one foothold. The keyed fingerprint of the
    secret reference says that without the value; a legacy inline value (an old
    graph not yet loaded through the redacting seam) still groups by itself.
    """
    return graph_secret_refs.note_secret_identity(notes, "secret")


def _prepend_unauthenticated_entry_nodes(graph: dict[str, Any]) -> set[str]:
    """Prepend synthetic ``Unauthenticated`` entry nodes for proven no-cred reads.

    Scans the graph for credential-read edges whose notes carry the PROVEN
    ``unauthenticated_reachable`` flag, groups them by the foothold they yield —
    ``(to, relation, secret, artifact)`` — and, for each group, synthesizes ONE
    ``Unauthenticated (<null|guest> session)`` node plus ONE synthetic edge
    ``entry -> <relation> -> <credential owner>`` carrying a copy of the read
    edge's notes PLUS ``authorized_by_acl`` (the read-set group labels, e.g.
    ``["Everyone", "Users"]``). The raw read-set edges are left in place — their
    well-known-group sources are never DFS starts — so the ONLY new start is the
    synthetic node.

    An entry the graph already STORES (a network-position origin such as broadcast
    poisoning, recorded by its writer with the entry node as the edge source) is
    not synthesized again: its id is returned with the synthesized ones so both are
    admitted as starts the same way.

    ``authorized_by_acl`` is the read-set of a SHARE read only, and only readers the
    ACL actually names: the fallback position principals (Anonymous Logon, Guests)
    a read is attributed to when no read-set was measured hold no ACE, so they never
    enter it.

    Mutates ``graph["nodes"]`` / ``graph["edges"]`` in place. Returns the set of
    entry node ids (empty when no proven edge exists, so every other graph is
    byte-identical).
    """
    nodes_map = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes_map, dict) or not isinstance(edges, list):
        return set()

    # Group proven-unauth read edges by the foothold they prove: same owner, same
    # technique, same secret, same artifact = ONE foothold read with N allowed
    # readers. The read-set labels are accumulated per group as authorized_by_acl.
    groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    stored_entry_ids: set[str] = set()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        notes = edge.get("notes")
        if not isinstance(notes, dict) or not notes_are_unauthenticated_reachable(notes):
            continue
        to_id = str(edge.get("to") or "").strip()
        relation = str(edge.get("relation") or "").strip()
        if not to_id or not relation:
            continue
        from_id = str(edge.get("from") or "")
        from_node = nodes_map.get(from_id)
        if _node_is_synthetic_unauthenticated_entry(from_node):
            stored_entry_ids.add(from_id)
            continue
        secret = note_secret_group_key(notes)
        artifact = str(notes.get("artifact") or "").strip()
        key = (to_id, relation, secret, artifact)
        bucket = groups.get(key)
        if bucket is None:
            bucket = {"notes": dict(notes), "acl": [], "via": _unauth_entry_reached_via(notes)}
            groups[key] = bucket
        if not reached_via_is_share_read(bucket["via"]):
            continue
        if _node_is_unmeasured_position_reader(from_node, notes):
            continue
        reader_label = _unauth_entry_reader_label(from_node)
        if reader_label and reader_label not in bucket["acl"]:
            bucket["acl"].append(reader_label)

    if not groups:
        return stored_entry_ids

    synthetic_domain = _unauth_entry_domain(graph)
    synthetic_start_ids: set[str] = set()
    for (to_id, relation, _secret, _artifact), bucket in groups.items():
        via = bucket["via"]
        entry_label = entry_label_for_reached_via(via)
        entry_id = f"{_UNAUTH_ENTRY_ID_PREFIX}{synthetic_domain}:{via}"
        if entry_id not in nodes_map:
            nodes_map[entry_id] = {
                "label": entry_label,
                "kind": UNAUTHENTICATED_ENTRY_KIND,
                "objectId": entry_id,
                "compromise_class": "unauthenticated_principal",
                "privilege_tier": "tier2",
                "properties": {
                    "name": entry_label,
                    "domain": synthetic_domain,
                    "synthetic": True,
                    "synthetic_source": "unauthenticated_entry",
                    "compromise_class": "unauthenticated_principal",
                    "privilege_tier": "tier2",
                    # Persist the bind used for the proven read so the executor
                    # (Task 5) reads it directly — never re-derives it by parsing
                    # the node id / label string.
                    "reached_via": via,
                },
            }
        entry_notes = dict(bucket["notes"])
        if bucket["acl"]:
            entry_notes["authorized_by_acl"] = list(bucket["acl"])
        edges.append(
            {
                "from": entry_id,
                "to": to_id,
                "relation": relation,
                "status": "success",
                "notes": entry_notes,
            }
        )
        synthetic_start_ids.add(entry_id)

    return synthetic_start_ids | stored_entry_ids


#: Well-known principals a credential-less read is attributed to when no read-set
#: was measured: Anonymous Logon (null session) and Guests (guest session). They
#: name the attacker's position, not an ACE.
_UNMEASURED_POSITION_READER_SIDS = frozenset({"S-1-5-7", "S-1-5-32-546"})


def _node_is_unmeasured_position_reader(
    node: dict[str, Any] | None, notes: Mapping[str, Any]
) -> bool:
    """Whether ``node`` is a fallback position principal with no measured ACE.

    A read whose read-set was measured carries a ``verification`` tier on its notes;
    one that fell back to the position principal does not. Only the fallback is
    excluded: a measured ACE that genuinely names Anonymous Logon stays.
    """
    if not isinstance(node, dict) or str(notes.get("verification") or "").strip():
        return False
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    sid = str(
        node.get("objectId") or node.get("objectid") or props.get("objectid") or ""
    ).strip().upper()
    if sid in _UNMEASURED_POSITION_READER_SIDS:
        return True
    name = str(node.get("label") or props.get("name") or "").split("@", 1)[0].strip().lower()
    return name in {"anonymous logon", "guests"}


def _unauth_entry_reader_label(node: dict[str, Any] | None) -> str:
    """Return a short, client-facing read-set label for a well-known reader node.

    Maps the well-known group node label (``Everyone@WELLKNOWN``,
    ``USERS@ACTIVE.HTB``) to the bare group name (``Everyone`` / ``Users``) that
    the ``authorized_by_acl`` note carries. A reader referenced by a raw SID (a
    collector artifact — the phantom Guest ``S-1-5-21-...-501`` node) is resolved
    to its friendly name through the well-known-SID SSOT, so the read-set note
    never carries a raw ``S-1-...`` token. A missing node yields an empty string.
    """
    if not isinstance(node, dict):
        return ""
    label = str(node.get("label") or "").strip()
    if not label:
        return ""
    if label.split("@", 1)[0].strip().upper().startswith("S-1-"):
        try:
            from adscan_internal.services.well_known_principals import (
                humanize_principal_label,
            )

            humanized = humanize_principal_label(label)
            if humanized and not humanized.upper().startswith("S-1-"):
                return humanized.split("@", 1)[0].strip()
        except Exception:  # noqa: BLE001 - best-effort humanization
            pass
    return label.split("@", 1)[0].strip().title()


def _unauth_entry_domain(graph: dict[str, Any]) -> str:
    """Return the upper-cased domain used to key the synthetic entry node id.

    Reads the domain of the first proven-unauth edge's owner node so the id is
    stable per domain; falls back to an empty string (still a valid, unique id
    suffix) when no domain is resolvable.
    """
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    for node in nodes_map.values():
        if not isinstance(node, dict):
            continue
        props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
        dom = str(props.get("domain") or "").strip().upper()
        if dom and dom != "WELLKNOWN":
            return dom
    return ""


def derive_domain_scope_source_ids(
    nodes_map: dict[str, Any], outgoing: dict[str, int]
) -> set[str]:
    """Return the domain-scope (all-principals) DFS source node ids.

    SSOT for "which nodes seed the domain-wide DFS": every node with an outbound
    edge that is EITHER the synthetic ``Unauthenticated`` entry OR an enabled,
    non-effectively-high-value user of the account population
    (:func:`node_is_domain_route_start_account`: no computer, no gMSA/sMSA, no
    inter-domain trust account). This is the exact predicate
    :func:`compute_maximal_attack_paths` applies for its ``sources`` when no
    explicit ``start_node_ids`` set is supplied, factored into one place so the
    reachability basis the explosion-routing predictor
    (``predicts_explosion_reachable``) walks from CANNOT drift from the DFS sources
    it is meant to mirror.

    Args:
        nodes_map: The graph's ``id -> node`` mapping.
        outgoing: Per-node out-degree — a node with no outbound edge cannot seed a
            path. For the in-engine call this is the expansion view's traversable
            out-degree; a lighter per-``from`` count is sufficient at a routing seam.

    Returns:
        The set of domain-scope source node ids (never ``None``).
    """
    result: set[str] = set()
    if not isinstance(nodes_map, dict):
        return result
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        if outgoing.get(node_id, 0) <= 0:
            continue
        # Narrow, proven-flag-gated carve: the synthetic Unauthenticated entry node
        # is a valid DFS start even though it is not an enabled USER. Everyone /
        # Users / Guests / Anonymous stay excluded — only this synthetic node is
        # admitted, and only when ``_prepend_unauthenticated_entry_nodes`` created
        # it from a PROVEN no-credential read.
        if _node_is_synthetic_unauthenticated_entry(node):
            result.add(str(node_id))
            continue
        if not node_starts_domain_scope_route(node):
            continue
        result.add(str(node_id))
    return result


def node_starts_domain_scope_route(node: dict[str, Any]) -> bool:
    """Return True when a node may START a domain-scope route (outbound edge aside).

    The per-node half of :func:`derive_domain_scope_source_ids`: an account of
    the route-start population (:func:`node_is_domain_route_start_account`) that
    is not effectively high value (Tier 0 by the stamp, or flagged high value).
    A Tier 0 account already holds the domain, so it never starts a route and no
    "accounts that can compromise the domain" figure counts it. Shared with the
    per-account reach figures (``object_reach.account_reach_index``) so the
    listing and the figures apply ONE start rule.
    """
    if not isinstance(node, dict):
        return False
    if not node_is_domain_route_start_account(node):
        return False
    return not _node_is_effectively_high_value(node)


def derive_domain_scope_source_ids_for_graph(graph: dict[str, Any]) -> set[str]:
    """Return the domain-scope DFS source ids computed directly from a graph dict.

    A convenience wrapper over :func:`derive_domain_scope_source_ids` for a routing
    seam that holds a raw/base graph (``nodes`` + ``edges``) rather than a
    materialized expansion view. ``outgoing`` is a plain per-``from`` out-degree
    over the edge list — the same ``from`` / ``to`` fields the explosion
    predictor's reachability walk reads — so the source set and the reachability
    walk agree on node identity. Never raises: a malformed graph yields an empty
    set (the conservative "run the DFS" routing).
    """
    nodes_map = graph.get("nodes") if isinstance(graph, dict) else None
    edges = graph.get("edges") if isinstance(graph, dict) else None
    if not isinstance(nodes_map, dict) or not isinstance(edges, list):
        return set()
    outgoing: dict[str, int] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        from_id = str(edge.get("from") or "")
        if not from_id:
            continue
        outgoing[from_id] = outgoing.get(from_id, 0) + 1
    return derive_domain_scope_source_ids(nodes_map, outgoing)


def compute_maximal_attack_paths(
    graph: dict[str, Any],
    *,
    max_depth: int,
    max_paths: int | None = None,
    target: str = "highvalue",
    terminal_mode: str = "domain",
    start_node_ids: set[str] | None = None,
    reachable_node_ids: set[str] | None = None,
    chokepoint_group_ids: set[str] | None = None,
    force_perterminal: bool = False,
) -> list[AttackPath]:
    """Compute maximal paths up to depth for a full-domain graph.

    Layer 3 — choke-point-rooted DFS (``chokepoint_group_ids``): the node-ids of
    ``>1``-member ``MemberOf`` target groups (the collapse choke points, computed
    by the caller from the membership snapshot).  When supplied, each such group
    that has a source direct-member is added as an extra DFS root and walked
    ONCE, while the redundant leading ``member -> MemberOf -> G`` hop is
    suppressed per source.  This turns the ``O(members x subtree)`` Cartesian
    re-walk into ``O(members + subtree)`` without changing the final emitted +
    collapsed path set (``collapse_memberof_prefixes`` still runs and would have
    stripped exactly these prefixes).  Two guards keep byte-identity when a
    subtree loops back to a choke-point member: an emit-span guard drops an
    over-long path whose span already holds EVERY member (no member outside it
    could have generated it), and a truncation emit re-adds the shorter
    member-blocked maximal path a per-source walk would have produced.
    """
    if max_depth <= 0:
        return []
    max_paths_cap = (
        None
        if max_paths is None
        else max(1, int(max_paths))
        if int(max_paths) > 0
        else None
    )

    nodes_map = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes_map, dict) or not isinstance(edges, list):
        return []

    # Materialize a synthetic ``Unauthenticated`` entry node as path step 0 for any
    # credential-read edge PROVEN executable with no credential. This mutates the
    # working graph (node + synthetic ``entry -> owner`` edge) BEFORE the expansion
    # view is built, so the new edge participates in adjacency and the entry node
    # is reachable to the high-value terminal. Gated strictly on the proven flag:
    # with no proven-unauth edge this returns an empty set and the graph is
    # byte-identical. Only these synthetic ids are made start-eligible below.
    unauthenticated_entry_ids = _prepend_unauthenticated_entry_nodes(graph)

    # Concern 1 — pre-materialise the graph-shape layer (adjacency + degrees +
    # local-reuse + implicit overlays + the gen-time collapse). OFF-by-default
    # gentime collapse walks only ONE representative pivot per interchangeable
    # set and stamps its incoming step so the post-materialization
    # ``collapse_sibling_pivot_paths`` merge rebuilds the byte-identical rows.
    gentime_collapse_on = _read_gentime_collapse_enabled()
    view = build_expansion_view(
        graph,
        nodes_map=nodes_map,
        edges=edges,
        track_degrees=True,
        gentime_collapse_on=gentime_collapse_on,
    )
    adjacency = view.adjacency
    outgoing = view.outgoing

    # Tier-0 frontier-terminal invariant: the shortest forward closure from each
    # Tier-0 node to the domain object, precomputed once (Task 1's
    # ``_build_tier0_to_domain_closure``). The sequential DFS below stops
    # expanding at a Tier-0 node and appends this closure instead of walking
    # every subtree past it. The plan holds one closure per reachable domain;
    # ``tier0_closure`` is the one the frontier appends (home domain first).
    tier0_plan = _build_tier0_closures_by_domain(
        view,
        nodes_map,
        local_reuse_by_node=view.local_reuse_by_node,
        local_reuse_existing_pairs=view.local_reuse_existing_pairs,
        local_reuse_useful_nodes=view.local_reuse_useful_nodes,
        home_domain=_graph_home_domain(graph),
        edges=edges,
    )
    tier0_closure = tier0_plan.preferred
    # The Tier-0 predicate result, precomputed once and shipped to the parallel
    # worker via the pool initializer (Task 4) — mirrors the per-node check the
    # sequential DFS runs inline (``not _node_is_domain(node) and
    # _node_is_tier0(node)``), so the worker never needs ``nodes_map``.
    tier0_ids: frozenset[str] = frozenset(
        nid
        for nid, node in nodes_map.items()
        if isinstance(node, dict) and not _node_is_domain(node) and _node_is_tier0_frontier(node)
    )

    mode = normalize_target_mode(terminal_mode)

    def is_terminal(node_id: str) -> bool:
        node = nodes_map.get(node_id)
        if not isinstance(node, dict):
            return False
        if mode in {"object"}:
            return _node_is_domain(node)
        if mode == "impact":
            return _node_is_terminal_target(node, mode=mode)
        return _node_is_terminal_target(node, mode=mode)

    allowed_start_ids: set[str] = (
        {str(node_id) for node_id in start_node_ids if str(node_id).strip()}
        if start_node_ids
        else set()
    )
    allowed_reachable_ids: set[str] = (
        {str(node_id) for node_id in reachable_node_ids if str(node_id).strip()}
        if reachable_node_ids
        else set()
    )
    # The synthetic Unauthenticated entry is admitted past BOTH restrictive
    # allow-sets: when either set is non-empty the caller restricted starts to a
    # specific id set (enabled low-priv users) / reachable set (the HV-reverse-
    # reachable set, computed upstream from the RAW graph that does not yet hold the
    # synthetic node). The synthetic node genuinely reaches the HV terminal through
    # the graph, so admitting it here is correct; it is the ONLY non-enabled-user
    # start the source loop accepts (the proven-flag carve below).
    if unauthenticated_entry_ids:
        if allowed_start_ids:
            allowed_start_ids |= unauthenticated_entry_ids
        if allowed_reachable_ids:
            allowed_reachable_ids |= unauthenticated_entry_ids
    # The domain-scope source predicate (enabled non-effectively-high-value users
    # with an outbound edge + the synthetic Unauthenticated entry) is factored into
    # the ``derive_domain_scope_source_ids`` SSOT so the explosion-routing predictor
    # walks its reachability from EXACTLY this set and cannot drift. The loop below
    # keeps iterating ``nodes_map.items()`` in order — preserving the DFS root
    # order byte-for-byte — and only intersects the derived set with the caller's
    # ``allowed_start_ids`` / ``allowed_reachable_ids`` restrictions.
    domain_source_ids = derive_domain_scope_source_ids(nodes_map, outgoing)
    sources: list[str] = []
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        if allowed_start_ids and node_id not in allowed_start_ids:
            continue
        if allowed_reachable_ids and node_id not in allowed_reachable_ids:
            continue
        # The derived set already encodes the outbound-edge gate, the synthetic
        # Unauthenticated-entry carve, and the enabled-non-high-value-user rule.
        if node_id not in domain_source_ids:
            continue
        sources.append(node_id)

    # --- Layer 3: choke-point-rooted DFS setup -------------------------------
    # Identify the collapse choke points (>1-member groups) that at least one
    # source is a direct member of.  Those groups become extra DFS roots walked
    # ONCE; the redundant leading ``source -> MemberOf -> G`` hop is suppressed
    # (``collapse_memberof_prefixes`` would strip it anyway).  Membership is read
    # from the SAME post-suppression adjacency the DFS walks, so the suppression
    # set and the guard member-set stay exactly consistent with what collapses.
    chokepoint_ids = chokepoint_group_ids or set()
    chokepoint_root_members: dict[str, set[str]] = {}
    if chokepoint_ids:
        for src in sources:
            for edge in adjacency.get(src, ()):
                if str(edge.get("relation") or "") != "MemberOf":
                    continue
                gid = str(edge.get("to") or "")
                if gid and gid in chokepoint_ids:
                    chokepoint_root_members.setdefault(gid, set()).add(src)
    # Only groups that pass the same start/reachable/outgoing gates as sources
    # are actually rooted; suppression is tied strictly to this rooted set so a
    # suppressed leading hop always has a root that regenerates its subtree.
    chokepoint_roots: list[str] = []
    for gid in sorted(chokepoint_root_members):
        if allowed_start_ids and gid not in allowed_start_ids:
            continue
        if allowed_reachable_ids and gid not in allowed_reachable_ids:
            continue
        if outgoing.get(gid, 0) <= 0:
            continue
        chokepoint_roots.append(gid)
    chokepoint_root_set: set[str] = set(chokepoint_roots)

    # --- Per-terminal reverse-flood engine (opt-in via env) ------------------
    # When ADSCAN_ATTACK_PATH_ENGINE == "perterminal", the target-rooted engine
    # replaces BOTH the parallel and sequential DFS below. Default OFF: the DFS
    # path runs byte-identically to before. ``force_perterminal`` is the hybrid
    # switch's call-scoped route (predictor / abort backstop) — same effect,
    # without mutating the process-wide env var.
    if _perterminal_engine_selected() or force_perterminal:
        return annotate_also_reaches_domains(
            compute_perterminal_attack_paths(
                view=view,
                nodes_map=nodes_map,
                sources=sources,
                is_terminal=is_terminal,
                allowed_reachable_ids=allowed_reachable_ids,
                max_depth=max_depth,
                max_paths_cap=max_paths_cap,
                budget=DfsMemoryBudget(),
                tier0_ids=tier0_ids,
                tier0_closure=tier0_closure,
                tier0_plan=tier0_plan,
            ),
            tier0_plan,
            nodes_map,
        )

    # --- Parallel DFS (domain scope) -----------------------------------------
    # When ADSCAN_ATTACK_PATH_WORKERS != 0 and the source set is large enough,
    # distribute the per-source DFS across spawn-context worker processes.
    # Worker processes receive the pre-built adjacency and local-reuse indexes
    # via the pool initializer (pickled once per worker, not per task).
    # On any failure the result list is empty and we fall through to sequential.
    #
    # NOTE (Layer 3): the parallel worker path does NOT yet apply the
    # choke-point-rooted DFS (``chokepoint_group_ids``).  It runs the plain
    # per-source DFS, so its output is byte-IDENTICAL to the sequential engine
    # only AFTER ``collapse_memberof_prefixes`` (which still strips the
    # duplicated MemberOf prefixes downstream) — correctness is preserved, but
    # the parallel path pays the full O(members x subtree) cost.  Porting the
    # root-set + suppression + guards into ``_dfs_sources_batch_worker`` (via the
    # pool initializer) is the follow-up to give workers the same speedup; the
    # DEFAULT engine is sequential (``ADSCAN_ATTACK_PATH_WORKERS=0``), which is
    # fully optimized.
    n_workers = _effective_domain_dfs_workers(len(sources))
    if n_workers >= 2:
        from adscan_internal.rich_output import print_info_debug  # noqa: PLC0415

        print_info_debug(
            f"[domain-dfs] parallel: {n_workers} workers / {len(sources)} sources"
        )
        terminal_set = {
            node_id
            for node_id, node in nodes_map.items()
            if isinstance(node, dict) and is_terminal(node_id)
        }
        parallel_paths = _run_parallel_domain_dfs(
            sources,
            view.adjacency,
            view.local_reuse_by_node,
            view.local_reuse_existing_pairs,
            view.local_reuse_useful_nodes,
            terminal_set,
            target,
            max_depth,
            max_paths_cap,
            n_workers,
            view.implicit_edge_overlay,
            allowed_reachable_ids,
            tier0_ids,
            tier0_closure,
            tier0_plan,
        )
        if parallel_paths or not sources:
            return annotate_also_reaches_domains(parallel_paths, tier0_plan, nodes_map)
        # Fall through to sequential if parallel returned nothing unexpectedly.
        from adscan_internal.rich_output import print_info_debug  # noqa: PLC0415

        print_info_debug(
            "[domain-dfs] parallel returned empty, falling back to sequential"
        )
    # --- Sequential DFS (default / fallback) ---------------------------------

    paths: list[AttackPath] = []
    seen_signatures: set[tuple[tuple[str, str, str, str], ...]] = set()
    # Layer 3: the source-member set of the choke point currently being rooted
    # (None while walking a real source).  Two byte-identity guards use it:
    #   * emit guard — drop a choke-point-rooted path whose span already contains
    #     EVERY source-member of the root: no member is left outside it to have
    #     generated it under per-source blocking, so the post-hoc collapse would
    #     not have produced it either (it would be an over-long extra).
    #   * truncation emit (in the DFS) — when the ONLY onward continuation from a
    #     node is a single source-member ``m``, that member's own DFS would block
    #     there and emit the shorter path; the shared root walk continues past
    #     ``m``, so it must ALSO emit the truncated path to stay byte-identical.
    active_guard_members: set[str] | None = None
    # In-DFS runaway bound: converts a mid-recursion OOM into the SAME declared
    # coverage-bounded stop the outer gate raises, instead of a kernel SIGKILL.
    # Never fires on a graph that fits in RAM (byte-identical coverage there).
    _budget = DfsMemoryBudget()
    # Phase-3 trust continuation INTO the listed domain (see
    # ``_frontier_closure_branches``): while set, only a route ending at this
    # node id is emitted, so a walk that crosses a foreign domain's trust never
    # adds that foreign domain's own compromise to this listing.
    required_terminal: list[str | None] = [None]

    followup_scope = session_scope_node_predicate(nodes_map)

    def emit(acc_steps: list[AttackPathStep]) -> None:
        if not acc_steps:
            return
        acc_steps = drop_followups_the_route_does_not_need(
            acc_steps, view=view, is_session_scope_node=followup_scope
        )
        if max_paths_cap is not None and len(paths) >= max_paths_cap:
            return
        if (
            required_terminal[0] is not None
            and acc_steps[-1].to_id != required_terminal[0]
        ):
            return
        last_node = nodes_map.get(acc_steps[-1].to_id)
        # Tier-0 frontier carve: a Tier-0 node with no forward closure to the
        # domain object is itself a valid terminal (the finding IS reaching that
        # Tier-0 asset), so accept it alongside the existing domain-terminal gate.
        last_is_tier0_frontier = isinstance(last_node, dict) and _node_is_tier0_frontier(
            last_node
        )
        if (
            target == "highvalue"
            and not is_terminal(acc_steps[-1].to_id)
            and not last_is_tier0_frontier
        ) or (target == "lowpriv" and is_terminal(acc_steps[-1].to_id)):
            return
        if (
            active_guard_members is not None
            and len(active_guard_members) <= len(acc_steps) + 1
        ):
            # A span of N nodes can contain EVERY member only when members <= N,
            # so this O(members) subset test is skipped entirely at scale (a
            # universal group's member count vastly exceeds any path length) —
            # keeping the choke-point rooting O(members + subtree), never O(M*S).
            span = {acc_steps[0].from_id}
            span.update(s.to_id for s in acc_steps)
            if active_guard_members.issubset(span):
                return
        signature = tuple(attack_path_step_signature(s) for s in acc_steps)
        if signature in seen_signatures:
            return
        seen_signatures.add(signature)
        paths.append(
            AttackPath(
                steps=list(acc_steps),
                source_id=acc_steps[0].from_id,
                target_id=acc_steps[-1].to_id,
            )
        )

    def dfs(current: str, visited: set[str], acc_steps: list[AttackPathStep]) -> None:
        _budget.tick()
        if max_paths_cap is not None and len(paths) >= max_paths_cap:
            return
        if acc_steps and current == required_terminal[0]:
            # A trust continuation reached the listed domain: that is its end.
            emit(acc_steps)
            return
        actionable_depth, structural_depth = _depth_counts(acc_steps)
        # A Domain terminal normally stops the DFS, but a compromised domain that
        # can escalate cross-forest (CrossOrgTgtDelegation etc.) into an unvisited
        # domain is NOT the end — keep traversing so the cross-domain step chains
        # onto the kill chain (… → DCSync → EXT → CrossOrgTgtDelegation → HTB).
        # The domain's OWN compromise is still a finding of its own (a different
        # root cause from the trust), so the route that stops there is emitted
        # first and the walk then continues across the trust.
        terminal_here = bool(acc_steps) and is_terminal(current)
        if terminal_here and _domain_has_cross_domain_escalation_out(
            current, adjacency, visited
        ):
            emit(acc_steps)
            terminal_here = False
        # Tier-0 frontier-terminal (two-phase invariant): once the walk reaches a
        # Tier-0 object (not the domain itself, which the existing terminal path
        # handles), stop expanding and close with the closure to the listed
        # domain (``_close_at_frontier``); a closure whose domain escalates
        # cross-forest continues from that domain (phase 3) rather than fanning
        # out past the Tier-0 node. A Tier-0 with a cross-forest escalation of
        # its own is NOT frontier-stopped.
        # The invariant is defined only for a highvalue-terminal walk: for
        # ``target == "lowpriv"`` a Tier-0 midpoint is not the goal (the goal is a
        # LOW-priv endpoint reached THROUGH it), so stopping there would truncate
        # and drop the real low-priv path past the Tier-0. Gate the frontier stop
        # to non-lowpriv targets so lowpriv stays byte-identical to before.
        node_here = nodes_map.get(current)
        # A Tier-0 host reached through a session that does not own it keeps
        # expanding, in session scope only (see ``_close_route_at_frontier``).
        session_scope_only = False
        if (
            target != "lowpriv"
            and acc_steps
            and not terminal_here
            and isinstance(node_here, dict)
            and not _node_is_domain(node_here)
            and _node_is_tier0_frontier(node_here)
            and not _domain_has_cross_domain_escalation_out(
                current, adjacency, visited
            )
        ):
            if _close_route_at_frontier(
                tier0_plan,
                current,
                acc_steps=acc_steps,
                visited=visited,
                adjacency=adjacency,
                emit=emit,
                resume=dfs,
                required_terminal=required_terminal,
            ):
                return
            session_scope_only = True
        if (
            actionable_depth >= max_depth
            or structural_depth >= _MAX_STRUCTURAL_HOPS
            or terminal_here
        ):
            if not session_scope_only:
                emit(acc_steps)
            return

        next_edges = iter_view_frontier(view, current, acc_steps)
        if not next_edges:
            if not session_scope_only:
                emit(acc_steps)
            return

        extended = False
        new_targets: set[str] = set()
        self_loop_extended = False
        _path_rels = [_gate_key(s) for s in acc_steps]
        for edge in next_edges:
            # Shared per-frontier prefix predicates (concern 2). The domain DFS
            # uses the plain reachability form (terminal_set=None) and passes the
            # rooted choke-point set for the Layer-3 leading-hop suppression.
            verdict, is_self_loop, step_notes = admit_frontier_edge(
                edge,
                current=current,
                acc_steps=acc_steps,
                path_rels=_path_rels,
                visited=visited,
                view=view,
                reachable_node_ids=allowed_reachable_ids,
                terminal_set=None,
                chokepoint_root_set=chokepoint_root_set,
                session_scope_only=session_scope_only,
            )
            if verdict != "admit":
                continue
            to_id = str(edge.get("to") or "")
            step = AttackPathStep(
                from_id=current,
                relation=str(edge.get("relation") or ""),
                to_id=to_id,
                status=str(edge.get("status") or "discovered"),
                notes=step_notes,
            )
            if not is_self_loop:
                visited.add(to_id)
            acc_steps.append(step)
            dfs(to_id, visited, acc_steps)
            acc_steps.pop()
            if not is_self_loop:
                visited.remove(to_id)
            extended = True
            if is_self_loop:
                self_loop_extended = True
            else:
                new_targets.add(to_id)

        # Layer 3 — member-loop-back truncation: when the ONLY onward move from
        # here is a single source-member ``m`` of the choke point being rooted
        # (and there is no self-loop ``m`` could otherwise take), ``m``'s own DFS
        # would block on itself and emit the path truncated HERE.  The shared
        # root walk continues past ``m``, so it must emit that truncated path too
        # — otherwise a real, shorter maximal path (the one the post-hoc collapse
        # kept) would go missing.
        if (
            active_guard_members is not None
            and acc_steps
            and not self_loop_extended
            and len(new_targets) == 1
            and next(iter(new_targets)) in active_guard_members
        ):
            emit(acc_steps)

        if not extended and not session_scope_only:
            emit(acc_steps)

    # Per-principal progress for the live compute panel. The sequential DFS is
    # the dominant, otherwise-unobserved phase (each source's walk is the
    # ~seconds-per-principal cost the ETA extrapolates from), so report the
    # position from inside the loop. ``notify_principal`` is a no-op single
    # global read when no UI is registered — the DFS is byte-identical for
    # web / report / debug-script callers. Sources + rooted choke points share
    # one denominator so the bar reaches 100% exactly when the DFS finishes.
    _dfs_total = len(sources) + len(chokepoint_roots)
    _dfs_done = 0

    # Sources first: they drop their redundant leading MemberOf hop into every
    # rooted choke point (see the DFS suppression), so each shared subtree is
    # walked once below instead of once per member.
    for source in sources:
        if max_paths_cap is not None and len(paths) >= max_paths_cap:
            break
        attack_path_progress.notify_principal(_dfs_done, _dfs_total)
        dfs(source, visited={source}, acc_steps=[])
        _dfs_done += 1

    # Then walk each choke-point subtree ONCE, rooted at the group, with the two
    # byte-identity guards active (emit-span guard for over-long extras, and the
    # member-loop-back truncation emit).  ``active_guard_members`` is the root's
    # own source-member set.
    for chokepoint in chokepoint_roots:
        if max_paths_cap is not None and len(paths) >= max_paths_cap:
            break
        attack_path_progress.notify_principal(_dfs_done, _dfs_total)
        active_guard_members = chokepoint_root_members.get(chokepoint)
        dfs(chokepoint, visited={chokepoint}, acc_steps=[])
        _dfs_done += 1
    active_guard_members = None
    attack_path_progress.notify_principal(_dfs_done, _dfs_total)

    return annotate_also_reaches_domains(paths, tier0_plan, nodes_map)


def compute_maximal_attack_paths_from_start(
    graph: dict[str, Any],
    *,
    start_node_id: str,
    max_depth: int,
    max_paths: int | None = None,
    target: str = "highvalue",
    terminal_mode: str = "domain",
    reachable_node_ids: set[str] | None = None,
    force_perterminal: bool = False,
) -> list[AttackPath]:
    """Compute maximal paths starting from a specific node."""
    if max_depth <= 0 or not start_node_id:
        return []
    max_paths_cap = (
        None
        if max_paths is None
        else max(1, int(max_paths))
        if int(max_paths) > 0
        else None
    )

    nodes_map = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes_map, dict) or not isinstance(edges, list):
        return []

    allowed_reachable_ids: set[str] = (
        {str(node_id) for node_id in reachable_node_ids if str(node_id).strip()}
        if reachable_node_ids
        else set()
    )
    if allowed_reachable_ids and start_node_id not in allowed_reachable_ids:
        return []

    # Concern 1 — pre-materialise the graph-shape layer (adjacency + local-reuse
    # + implicit overlays + gen-time collapse). This is the owned/user/principals
    # per-start DFS, where the interchangeable-pivot fan-out (Account Operators
    # --GenericAll--> thousands of accounts) explodes per principal; the OFF-by-
    # default gen-time collapse walks one representative and rebuilds the sibling
    # rows before the proven post-materialization merge. No degree maps needed.
    gentime_collapse_on = _read_gentime_collapse_enabled()
    view = build_expansion_view(
        graph,
        nodes_map=nodes_map,
        edges=edges,
        track_degrees=False,
        gentime_collapse_on=gentime_collapse_on,
    )
    adjacency = view.adjacency

    mode = normalize_target_mode(terminal_mode)

    def is_terminal(node_id: str) -> bool:
        node = nodes_map.get(node_id)
        if not isinstance(node, dict):
            return False
        if mode in {"object"}:
            return _node_is_domain(node)
        if mode == "impact":
            return _node_is_terminal_target(node, mode=mode)
        return _node_is_terminal_target(node, mode=mode)

    # Tier-0 frontier-terminal invariant (mirrors ``compute_maximal_attack_paths``
    # 6027-6047). The single-start DFS below stops expanding at a Tier-0 node and
    # appends the shortest forward closure to the domain instead of walking every
    # subtree past it — so a per-start display / ``execute attack_paths`` run
    # frontier-stops exactly like the domain-scope engine (no Tier-0→Tier-2
    # descents, no lateral mega-hub explosion). See the two-phase design spec
    # ``2026-09-23-attack-path-tier0-terminal-two-phase-engine-design.md``.
    tier0_plan = _build_tier0_closures_by_domain(
        view,
        nodes_map,
        local_reuse_by_node=view.local_reuse_by_node,
        local_reuse_existing_pairs=view.local_reuse_existing_pairs,
        local_reuse_useful_nodes=view.local_reuse_useful_nodes,
        home_domain=_graph_home_domain(graph),
        edges=edges,
    )
    tier0_closure = tier0_plan.preferred
    tier0_ids: frozenset[str] = frozenset(
        nid
        for nid, node in nodes_map.items()
        if isinstance(node, dict) and not _node_is_domain(node) and _node_is_tier0_frontier(node)
    )

    # --- Per-terminal reverse-flood engine (opt-in via env) ------------------
    # When ADSCAN_ATTACK_PATH_ENGINE == "perterminal", the target-rooted engine
    # replaces the per-start DFS below. Default OFF: the DFS path runs
    # byte-identically to before. The single start node is the only source.
    # ``force_perterminal`` is the hybrid switch's call-scoped route (predictor /
    # abort backstop) — same effect, without mutating the process-wide env var.
    # The Tier-0 frontier filter is passed so this engine's finding set matches
    # the native single-start DFS below (and, transitively, the domain-scope
    # engine's per-start subset) on the frontier-terminal invariant. The
    # per-terminal filter re-validates the frontier at EVERY Tier-0 including a
    # Tier-0 START node, so the degenerate Tier-0-start case is handled here too.
    if _perterminal_engine_selected() or force_perterminal:
        return annotate_also_reaches_domains(
            compute_perterminal_attack_paths(
                view=view,
                nodes_map=nodes_map,
                sources=[start_node_id],
                is_terminal=is_terminal,
                allowed_reachable_ids=allowed_reachable_ids,
                max_depth=max_depth,
                max_paths_cap=max_paths_cap,
                budget=DfsMemoryBudget(),
                tier0_ids=tier0_ids if target != "lowpriv" else frozenset(),
                tier0_closure=tier0_closure,
                tier0_plan=tier0_plan,
            ),
            tier0_plan,
            nodes_map,
        )

    paths: list[AttackPath] = []
    seen_signatures: set[tuple[tuple[str, str, str, str], ...]] = set()
    # In-DFS runaway bound: converts a mid-recursion OOM into the SAME declared
    # coverage-bounded stop the outer gate raises, instead of a kernel SIGKILL.
    # Never fires on a graph that fits in RAM (byte-identical coverage there).
    _budget = DfsMemoryBudget()
    # Required terminal of a phase-3 trust continuation (mirrors the domain
    # engine; see ``_close_route_at_frontier``).
    required_terminal: list[str | None] = [None]

    followup_scope = session_scope_node_predicate(nodes_map)

    def emit(acc_steps: list[AttackPathStep]) -> None:
        if not acc_steps:
            return
        acc_steps = drop_followups_the_route_does_not_need(
            acc_steps, view=view, is_session_scope_node=followup_scope
        )
        if max_paths_cap is not None and len(paths) >= max_paths_cap:
            return
        if (
            required_terminal[0] is not None
            and acc_steps[-1].to_id != required_terminal[0]
        ):
            return
        last_node = nodes_map.get(acc_steps[-1].to_id)
        # Tier-0 frontier carve (mirrors the domain engine's ``emit``): a Tier-0
        # node with no forward closure to the domain object is itself a valid
        # terminal (the finding IS reaching that Tier-0 asset), so accept it
        # alongside the existing domain-terminal gate.
        last_is_tier0_frontier = (
            target != "lowpriv"
            and isinstance(last_node, dict)
            and _node_is_tier0_frontier(last_node)
        )
        if (
            target == "highvalue"
            and not is_terminal(acc_steps[-1].to_id)
            and not last_is_tier0_frontier
        ) or (target == "lowpriv" and is_terminal(acc_steps[-1].to_id)):
            return
        signature = tuple(attack_path_step_signature(s) for s in acc_steps)
        if signature in seen_signatures:
            return
        seen_signatures.add(signature)
        paths.append(
            AttackPath(
                steps=list(acc_steps),
                source_id=acc_steps[0].from_id,
                target_id=acc_steps[-1].to_id,
            )
        )

    def dfs(current: str, visited: set[str], acc_steps: list[AttackPathStep]) -> None:
        _budget.tick()
        if max_paths_cap is not None and len(paths) >= max_paths_cap:
            return
        if acc_steps and current == required_terminal[0]:
            emit(acc_steps)
            return
        actionable_depth, structural_depth = _depth_counts(acc_steps)
        # A Domain terminal normally stops the DFS, but a compromised domain that
        # can escalate cross-forest (CrossOrgTgtDelegation etc.) into an unvisited
        # domain is NOT the end — keep traversing so the cross-domain step chains
        # onto the kill chain (… → DCSync → EXT → CrossOrgTgtDelegation → HTB).
        terminal_here = bool(acc_steps) and is_terminal(current)
        if terminal_here and _domain_has_cross_domain_escalation_out(
            current, adjacency, visited
        ):
            # The domain's own compromise is a finding of its own; the walk then
            # continues across the trust (mirrors the domain engine).
            emit(acc_steps)
            terminal_here = False
        # Tier-0 frontier-terminal (two-phase invariant) — exact mirror of the
        # domain engine's block in ``compute_maximal_attack_paths``. Once the walk
        # reaches a Tier-0 object (not the domain itself, handled by the terminal
        # path), stop expanding and close with the shortest path to the domain,
        # unless the Tier-0 (or the domain its closure lands on) can still escalate
        # cross-forest — then keep chaining. Gated to non-lowpriv targets so a
        # lowpriv walk (goal = a low-priv endpoint reached THROUGH the Tier-0)
        # stays byte-identical to before.
        node_here = nodes_map.get(current)
        # A Tier-0 host reached through a session that does not own it keeps
        # expanding, in session scope only (see ``_close_route_at_frontier``).
        session_scope_only = False
        if (
            target != "lowpriv"
            and acc_steps
            and not terminal_here
            and isinstance(node_here, dict)
            and not _node_is_domain(node_here)
            and _node_is_tier0_frontier(node_here)
            and not _domain_has_cross_domain_escalation_out(
                current, adjacency, visited
            )
        ):
            if _close_route_at_frontier(
                tier0_plan,
                current,
                acc_steps=acc_steps,
                visited=visited,
                adjacency=adjacency,
                emit=emit,
                resume=dfs,
                required_terminal=required_terminal,
            ):
                return
            session_scope_only = True
        if (
            actionable_depth >= max_depth
            or structural_depth >= _MAX_STRUCTURAL_HOPS
            or terminal_here
        ):
            if not session_scope_only:
                emit(acc_steps)
            return

        next_edges = iter_view_frontier(view, current, acc_steps)
        if not next_edges:
            if not session_scope_only:
                emit(acc_steps)
            return

        extended = False
        _path_rels = [_gate_key(s) for s in acc_steps]
        for edge in next_edges:
            # Shared per-frontier prefix predicates (concern 2). The per-start DFS
            # uses the plain reachability form (terminal_set=None) and has no
            # choke-point rooting (empty root set).
            verdict, is_self_loop, step_notes = admit_frontier_edge(
                edge,
                current=current,
                acc_steps=acc_steps,
                path_rels=_path_rels,
                visited=visited,
                view=view,
                reachable_node_ids=allowed_reachable_ids,
                terminal_set=None,
                chokepoint_root_set=set(),
                session_scope_only=session_scope_only,
            )
            if verdict != "admit":
                continue
            to_id = str(edge.get("to") or "")
            step = AttackPathStep(
                from_id=current,
                relation=str(edge.get("relation") or ""),
                to_id=to_id,
                status=str(edge.get("status") or "discovered"),
                notes=step_notes,
            )
            if not is_self_loop:
                visited.add(to_id)
            acc_steps.append(step)
            dfs(to_id, visited, acc_steps)
            acc_steps.pop()
            if not is_self_loop:
                visited.remove(to_id)
            extended = True

        if not extended and not session_scope_only:
            emit(acc_steps)

    # Degenerate case — the explicit start node is ITSELF Tier-0 (e.g.
    # ``execute attack_paths <domain> Administrator``, or a Tier-0 principal in an
    # owned/principals set). In domain/owned scope a Tier-0 is never a start (the
    # source loop excludes every effectively-high-value node), but the single-start
    # entry takes an operator-chosen node. The start already sits AT the Tier-0
    # frontier, so Phase-1 discovery would only descend a tier (which the invariant
    # forbids): skip discovery entirely and emit ONLY the Phase-2 shortest closure
    # to the domain — forcing shortest-to-domain even when ``target == "all"`` (from
    # a Tier-0, ``all`` collapses to ``highvalue``). Emit nothing if the Tier-0 start
    # has no closure to the domain (it is already at/above the frontier — there is
    # no onward attack path to show). Gated to non-lowpriv so a lowpriv walk is
    # unaffected. Reuses the same closure map as the frontier stop — one primitive.
    start_node = nodes_map.get(start_node_id)
    if (
        target != "lowpriv"
        and isinstance(start_node, dict)
        and not _node_is_domain(start_node)
        and _node_is_tier0_frontier(start_node)
    ):
        closure_from_start = tier0_closure.get(start_node_id)
        if closure_from_start:
            emit(list(closure_from_start))
        return annotate_also_reaches_domains(paths, tier0_plan, nodes_map)

    dfs(start_node_id, visited={start_node_id}, acc_steps=[])
    return annotate_also_reaches_domains(paths, tier0_plan, nodes_map)


def collect_source_step_signatures_on_high_value_paths(
    graph: dict[str, Any],
    *,
    start_node_id: str,
    max_depth: int,
    target_mode: str = "object",
) -> set[tuple[str, str, str]]:
    """Return source-edge signatures that participate in HV/tier-zero paths.

    This helper is intentionally lower-level than the CLI display pipeline. It
    reuses the core DFS and high-value promotion semantics, but skips all
    display-only minimization, deduplication, and UX shaping.

    Args:
        graph: In-memory attack graph.
        start_node_id: Source node id to expand from.
        max_depth: Maximum path depth.
        target_mode: ``"tier0"`` or ``"impact"``. ``"tier0"`` is the default
            so intermediate high-value pivots do not stop expansion early.

    Returns:
        Set of ``(from_id, relation, to_id)`` signatures for steps that start
        at ``start_node_id`` and are part of at least one path that reaches a
        high-value / tier-zero target under the same promotion semantics used by
        display-path generation.
    """
    mode = normalize_target_mode(target_mode)

    required_rank = 1 if mode == "impact" else 3
    results: set[tuple[str, str, str]] = set()
    memberof_index: dict[str, list[str]] | None = None

    for path in compute_maximal_attack_paths_from_start(
        graph,
        start_node_id=start_node_id,
        max_depth=max_depth,
        max_paths=None,
        target="all",
        terminal_mode=mode,
    ):
        candidate = path
        if not _path_target_is_high_value(graph, path.target_id, mode=mode):
            if memberof_index is None:
                # The DFS returned its full list before this loop runs, so the
                # graph is settled: one index serves every path below.
                memberof_index = memberof_targets_by_source(graph)
            promoted = _try_promote_target_via_membership_edges(
                graph,
                path,
                required_rank=required_rank,
                mode=mode,
                memberof_index=memberof_index,
            )
            if not promoted:
                continue
            candidate = promoted

        for step in candidate.steps:
            if step.from_id != start_node_id:
                continue
            results.add((step.from_id, step.relation, step.to_id))

    return results


#: The real identifiers of a step's endpoints live in ``step_identity`` (a leaf
#: module, so the web edge panel can stamp them without importing this engine
#: module). Kept under their historical names for the callers below.
_node_identity_from_node = node_identity_from_node
_stamp_step_identity = stamp_step_identity


def _keep_graph_endpoints(details: dict[str, Any], from_label: str, to_label: str) -> None:
    """Keep a step's ``from`` / ``to`` naming the graph nodes after its notes merge.

    The route id (``adscan_core.engagement.identity.path_hops``) and the ledger
    step lookup read these two keys as the graph endpoints, so an edge note that
    happened to use either name must never replace them. Assignment keeps the
    keys' position, so the details read exactly as before when no note collides.
    """
    details["from"] = from_label
    details["to"] = to_label


def path_to_display_record(
    graph: dict[str, Any], path: AttackPath, *, decorate: bool = True
) -> dict[str, Any]:
    """Convert an AttackPath to the CLI/UI-friendly dict shape.

    ``decorate`` controls whether the expensive per-step decoration
    (``remediability`` verdict + ``source_privilege_tier``) is computed now.
    The DFS emits thousands of raw candidate records of which minimisation keeps
    ~2%, so decorating every raw record — a remediability classification plus a
    Privilege-Tier resolution PER STEP — is wasted work on the ~98% that are
    collapsed/deduped away (measured: ~40s and ~570 MB on a 3k-node domain, 98%
    discarded). With ``decorate=False`` this builds a *light* record: every field
    the minimisation stages read (``nodes``/``relations``/``steps`` with its
    ``action``+``status``+``details`` share identity, ``_exact_signature``,
    ``length``, ``source``, ``target``, ``status``) is present and byte-identical,
    but each step OMITS the two expensive fields and instead stamps the private
    ``_decorate_from_id``/``_decorate_to_id`` node ids so
    :func:`decorate_display_record` can fill them in on the surviving records
    ONLY. The minimisation stages slice ``steps`` by contiguous index range and
    re-derive status from ``action``/``status`` — they never read
    ``remediability`` or ``source_privilege_tier`` — so the deferred fields cannot
    change what survives. Decorating the light survivors reproduces the exact
    record ``decorate=True`` would have produced. The single decorate seam is at
    the end of ``attack_graph_service._apply_local_postprocessing_pipeline``,
    after every minimisation/filter/dedup stage across both pipelines.
    """
    from adscan_internal.services.attack_step_support_registry import (
        classify_relation_support,
    )
    from adscan_internal.services.compromise_class import privilege_tier_for_node
    from adscan_internal.services.remediability import (
        classify_edge_remediability,
        principal_facts_from_node,
        refine_chain_remediability,
    )

    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    context_relations = _CONTEXT_RELATIONS_LOWER

    # Environment coordinates for the per-step remediation / verification
    # commands (the catalog renders {dc_ip}/{domain}/{netbios_domain} into the
    # copy-paste blocks). These are graph-level facts stamped by
    # ``save_attack_graph`` — the DNS domain always, the DC/KDC IP via the
    # ``resolve_dc_ip`` SSOT, and the NetBIOS (flat) domain from the workspace's
    # persisted ``netbios`` field. Stamping them into every step's ``details``
    # here means the report (which re-renders remediation/verify at PDF-build
    # time) inherits real values instead of a literal <domain>/<dc_ip> token,
    # and a dsacls/NTAccount principal is NetBIOS-qualified (HTB\...), never
    # DNS-qualified (htb.local\...) which Windows rejects. Absent on an older
    # graph → left unset and the catalog degrades honestly.
    _graph_dc_ip = str(graph.get("dc_ip") or "").strip()
    _graph_domain = str(graph.get("domain") or "").strip()
    _graph_netbios = str(graph.get("netbios") or "").strip()

    # NetBIOS (flat) domain for NT-account remediation (dsacls ``HTB\principal``).
    # Prefer the persisted field, but an OLDER graph saved before that field
    # existed (e.g. Forest) has none — and then the PDF render, which reads the
    # PERSISTED step details, has no NetBIOS to fill and degrades a dsacls
    # principal to a literal ``<domain>\`` token (the render-time DNS-derivation
    # fallback only helps the live ``render_step_remediation`` path, not the
    # persisted-details PDF path). So derive it here from the DNS domain (first
    # label uppercased, htb.local -> HTB) — the same heuristic the render
    # fallback uses — and stamp it so every consumer inherits a real value.
    _stamp_netbios = _graph_netbios or (
        _graph_domain.split(".", 1)[0].upper() if _graph_domain else ""
    )

    # The DC's DNS name (Kerberos ``-k`` invocations need it as the SPN host)
    # and the account the scan authenticated as (the principal a read-only
    # verify query runs as), both stamped by ``save_attack_graph``. Neither is a
    # secret. Absent on an older graph -> unset, and the catalog degrades to an
    # honest ``<...>`` fill-in.
    _graph_dc_fqdn = str(graph.get("dc_fqdn") or "").strip()
    _graph_scan_principal = str(graph.get("scan_principal") or "").strip()

    def _stamp_env(details: dict[str, Any]) -> None:
        """Attach the environment coordinates to a step's details."""
        if _graph_dc_ip:
            details["dc_ip"] = _graph_dc_ip
        if _graph_domain:
            details["domain"] = _graph_domain
        if _stamp_netbios:
            details["netbios_domain"] = _stamp_netbios
        if _graph_dc_fqdn:
            details["dc_fqdn"] = _graph_dc_fqdn
        if _graph_scan_principal:
            details["scan_principal"] = _graph_scan_principal

    def label(node_id: str) -> str:
        node = nodes_map.get(node_id)
        if isinstance(node, dict):
            return str(node.get("label") or node_id)
        return node_id

    # Whether a step is something the client can CHANGE is decided here, once,
    # because this is the only layer that holds both the edge and the graph nodes
    # its endpoints resolve to. Deciding it downstream would mean deciding it from
    # the relation name alone, which is wrong per instance: most group
    # memberships are removable and most replication rights are not (see
    # adscan_internal.services.remediability). Every consumer — the paid
    # deliverable's technique ranking, the free report's choke-point table and the
    # web CTEM's remediation page — reads the stamp instead of re-resolving.
    _facts_cache: dict[str, Any] = {}

    def _facts(node_id: str) -> Any:
        if node_id not in _facts_cache:
            _facts_cache[node_id] = principal_facts_from_node(nodes_map.get(node_id))
        return _facts_cache[node_id]

    def remediability_of(
        relation: str, from_id: str, to_id: str, notes: Any = None
    ) -> dict[str, str]:
        try:
            # The share a share-access step is on decides whether its read is a
            # grant or how a domain controller works (SYSVOL, NETLOGON).
            return classify_edge_remediability(
                relation,
                source=_facts(from_id),
                target=_facts(to_id),
                share_name=_extract_share_access_name_from_notes(notes),
            ).as_dict()
        except Exception:  # pragma: no cover - a verdict is never fatal
            return {}

    nodes = [label(path.source_id)]
    relations: list[str] = []
    for step in path.steps:
        relations.append(step.relation)
        nodes.append(label(step.to_id))

    # A pure coverage-declaration marker (the fallback floor's synthetic
    # ``reached_not_materialized`` record) is NOT a real attack step. Branch on it
    # FIRST so it derives the dedicated ``coverage_sample`` status and never rolls
    # into ``attempted`` — it declares a reachable target through the sampled
    # coverage block, it does not count as a tried-and-failed step.
    _is_coverage_marker = is_coverage_marker_path(path.steps)

    derived_status = "theoretical"
    executable_steps = [
        s
        for s in path.steps
        if isinstance(getattr(s, "relation", None), str)
        and str(s.relation).strip().lower() not in context_relations
    ]
    statuses = [
        s.status.lower()
        for s in executable_steps
        if isinstance(s.status, str) and s.status
    ]
    if _is_coverage_marker:
        derived_status = COVERAGE_SAMPLE_STATUS
    elif statuses and all(s == "success" for s in statuses):
        derived_status = "exploited"
    elif any(s == "blocked" for s in statuses) or any(
        classify_relation_support(str(s.relation or "").strip().lower()).kind
        == "policy_blocked"
        for s in executable_steps
    ):
        # BLOCKED outranks the remaining non-proven tokens: it is the only one
        # that states what ADSCAN DECIDED rather than what the environment is or
        # how far our observation got, and the blocked step is the chain's
        # binding constraint. Kept in lockstep with the precedence in the SSOT
        # ``attack_paths_core._derive_display_status_from_steps``; the two
        # ladders are locked together by
        # ``tests/unit/services/test_blocked_status_precedence.py``.
        derived_status = "blocked"
    elif any(s in {"attempted", "failed", "error"} for s in statuses):
        derived_status = "attempted"
    elif any(s == "unavailable" for s in statuses):
        derived_status = "unavailable"
    elif any(s == "closed_by_configuration" for s in statuses):
        # A relay avenue ADscan observed to be CLOSED with certainty by the
        # environment's configuration/topology (signing/CBT/no-ADCS/MAQ/single-DC
        # reflection). A POSITIVE exposure fact — never a risk/held status.
        derived_status = "closed_by_configuration"
    elif any(s == "unsupported" for s in statuses):
        derived_status = "unsupported"
    elif any(s == "not_vulnerable" for s in statuses):
        # A finding ADscan actively proved absent (ESC15 confirm-mode observed a
        # patched CA). The weakness does not exist → a DISMISSED finding,
        # excluded from exposure; never a theoretical "pending validation" edge.
        derived_status = "not_vulnerable"

    steps_for_ui: list[dict[str, Any]] = []
    for idx, step in enumerate(path.steps, start=1):
        # ``details`` always carries ``from``/``to`` labels + the edge ``notes``
        # (the notes hold the SMB share name that ``_display_relation_identity_values``
        # folds into ``_exact_signature`` for share-access edges — so dedup /
        # containment stay byte-identical even in the light build). Only the
        # expensive ``source_privilege_tier`` and the ``remediability`` verdict are
        # deferred; ``decorate_display_record`` adds them for surviving records.
        step_details: dict[str, Any] = {
            "from": label(step.from_id),
            "to": label(step.to_id),
        }
        step_record: dict[str, Any] = {
            "step": idx,
            "action": step.relation,
            # A non-executed ``context_only`` hop (MemberOf, credential-reuse
            # pivot) is a structural FACT — surface it as ``structural`` at the
            # data SSOT so every consumer (snapshot/PDF/web) agrees, never a
            # per-render relabel. Proven / blocked / config-close statuses are
            # preserved unchanged (see ``derive_step_display_status``).
            "status": derive_step_display_status(step.relation, step.status),
            "details": step_details,
        }
        if decorate:
            step_record["remediability"] = remediability_of(
                step.relation, step.from_id, step.to_id, getattr(step, "notes", None)
            )
            # The SOURCE's granted Privilege Tier (axis 1), resolved HERE for the
            # same reason ``remediability`` is: this is a layer that holds both
            # the edge and the graph NODES its endpoints resolve to. A downstream
            # renderer sees only labels, and no label can tell you that MEEREEN$
            # is a domain controller. Consumed by
            # ``attack_step_catalog.render_step_remediation`` to suppress
            # "remove it" advice on a step out of a Tier-0-direct principal
            # (built-in AD hierarchy, not a misconfiguration). Mirrored in the
            # sibling ``attack_graph_service.path_to_display_record``.
            step_details["source_privilege_tier"] = privilege_tier_for_node(
                nodes_map.get(step.from_id)
            ).value
            # REAL object identifiers (sAMAccountName / DN / dNSHostName) for the
            # per-step independent-verification + remediation commands. Stamped
            # here (not derived downstream from the display label) because this
            # is the one place the graph nodes are in hand; the deferred build
            # adds the same keys in ``decorate_display_record`` so both modes
            # produce byte-identical details.
            _stamp_step_identity(
                step_details,
                nodes_map.get(step.from_id),
                nodes_map.get(step.to_id),
            )
            step_details.update(step.notes or {})
            _keep_graph_endpoints(step_details, label(step.from_id), label(step.to_id))
            _stamp_env(step_details)
        else:
            # Light build: fold the notes now (needed for the share-name signature
            # and carried by the index-slicing minimisation) but defer the two
            # expensive fields. Stamp the endpoint node ids privately so the
            # decorate seam can compute them on the survivors without a graph
            # re-walk. These private keys are ignored by every signature/slicing
            # stage and are removed by ``decorate_display_record``.
            step_details.update(step.notes or {})
            _keep_graph_endpoints(step_details, label(step.from_id), label(step.to_id))
            _stamp_env(step_details)
            step_record["_decorate_from_id"] = step.from_id
            step_record["_decorate_to_id"] = step.to_id
        steps_for_ui.append(step_record)

    # WHO ACTS in each step. A step whose source is a collective principal (a
    # group, a well-known identity) was reached THROUGH a concrete one, and only
    # the chain knows which: resolved here, where the whole step list is in hand,
    # so every prose surface reads one answer. Recomputed at the deferred
    # ``decorate_display_record`` seam from the POST-minimisation step list, so a
    # record whose steps were sliced never keeps an actor from a dropped step.
    step_actor_resolution.resolve_path_step_actors(steps_for_ui)
    # A host-scoped change (a dump, a borrowed session) needs the HOST, which a
    # session-borne step only carries through its chain. No-op on a light record
    # (no stamp yet); the decorate seam runs it on the final step list.
    refine_chain_remediability(steps_for_ui)

    record = {
        "nodes": nodes,
        "relations": relations,
        "_exact_signature": (
            tuple(nodes),
            _display_relation_identity_values(
                {
                    "relations": relations,
                    "steps": steps_for_ui,
                },
                normalize=False,
            ),
        ),
        "length": sum(
            1
            for rel in relations
            if str(rel or "").strip().lower() not in context_relations
        ),
        "source": nodes[0] if nodes else "",
        "target": nodes[-1] if nodes else "",
        # The terminal IS the path's own last node. A privileged-group
        # escalation now reaches the domain object through a REAL derived edge
        # (``privileged_group_escalation``), so the walked path already ends at
        # that domain node and the annotation phase resolves it with no
        # render-time rewrite.
        "terminal_target_label": label(path.target_id),
        "status": derived_status,
        "steps": steps_for_ui,
    }
    # The OTHER domains this route's Tier-0 frontier node also reaches (plain
    # dotted names), so a report can say "this route also reaches <domain>" and
    # that fixing the shared step closes both. Absent when there are none, so a
    # single-domain record is byte-identical to before.
    also_reaches = also_reaches_domains_payload(path.also_reaches_domains, nodes_map)
    # Belt and braces against a duplicated Domain node (same domain under two
    # ids): never name a domain the route itself already shows.
    _on_route = {str(n).strip().rstrip(".").lower() for n in nodes}
    also_reaches = [e for e in also_reaches if e["domain"] not in _on_route]
    if also_reaches:
        record[ALSO_REACHES_DOMAINS_KEY] = also_reaches
    # Which arrivals the route holds only as a session (for views that merge
    # routes into one graph). Recomputed at the deferred decorate seam on the
    # final, post-minimisation step list.
    stamp_session_held_targets(record)
    stamp_route_step_actors(record)
    downgrade_route_status_for_foreign_material(record)
    return record


def decorate_display_record(
    graph: dict[str, Any],
    record: dict[str, Any],
    *,
    _caches: "_DecorationCaches | None" = None,
) -> dict[str, Any]:
    """Fill in the deferred per-step decoration on a light display record.

    Counterpart to ``path_to_display_record(..., decorate=False)``. For every
    step still carrying the private ``_decorate_from_id`` marker it computes the
    two expensive fields — the ``remediability`` verdict and the source
    ``source_privilege_tier`` — from the stamped endpoint node ids, and rebuilds
    the step dict so its final shape (top-level key order ``step, action, status,
    remediability, details``; inner ``details`` order ``from, to,
    source_privilege_tier, <notes…>``) is byte-identical to what
    ``decorate=True`` would have produced. Mutates and returns ``record`` in
    place. Idempotent: a step without the marker (already decorated, or an
    externally-built step) is left untouched. Only the ~2% of raw records that
    survive minimisation reach here, which is the whole point — the ~98%
    collapsed away never pay the decoration cost.

    ``_caches`` (internal) shares the per-node fact/tier resolution across every
    record of one batch — see :func:`decorate_display_records`. On a large domain
    thousands of surviving paths terminate at the same handful of Tier-0 nodes, so
    resolving the same node id once per batch instead of once per record collapses
    the repeated ``principal_facts_from_node``/``privilege_tier_for_node`` work.
    Byte-identical: both resolvers are pure functions of the node dict, which is
    stable across the batch (same ``graph``). Omitting ``_caches`` builds a
    per-call cache, preserving the standalone-call behaviour.
    """
    caches = _caches if _caches is not None else _DecorationCaches(graph)

    # The sibling-pivot collapse (``collapse_sibling_pivot_paths``) stashes each
    # sampled sibling's full path SHAPE — including its own ``steps`` — under
    # ``meta.via_account_paths[<label>]`` so a later re-target executes the ACTUAL
    # sibling. Those nested steps are light too, so decorate them here (they never
    # reach the top-level ``steps`` seam otherwise). Same graph, same idempotency,
    # same shared caches.
    # Every fold also keeps each member's own route under ``meta.member_paths``
    # (``stash_member_paths``): decorated the same way, so a member's steps carry
    # the same identifiers as the row's own (the planner compares them).
    meta = record.get("meta")
    if isinstance(meta, dict):
        for key in ("via_account_paths", "member_paths", WAYPOINT_CONTAINERS_META_KEY):
            nested = meta.get(key)
            shapes = nested.values() if isinstance(nested, dict) else nested if isinstance(nested, list) else ()
            for shape in shapes:
                if isinstance(shape, dict) and isinstance(shape.get("steps"), list):
                    decorate_display_record(graph, shape, _caches=caches)

    steps = record.get("steps")
    if not isinstance(steps, list):
        return record

    decorated_steps: list[Any] = []
    for step in steps:
        if not isinstance(step, dict) or "_decorate_from_id" not in step:
            decorated_steps.append(step)
            continue

        from_id = str(step.get("_decorate_from_id") or "")
        to_id = str(step.get("_decorate_to_id") or "")

        old_details = step.get("details")
        old_details = old_details if isinstance(old_details, dict) else {}
        # Rebuild ``details`` so ``source_privilege_tier`` lands between ``to`` and
        # the notes — the exact order the eager build produced (``from``, ``to``,
        # ``source_privilege_tier``, then the folded edge notes). Re-appending the
        # remaining keys preserves the notes and their order.
        new_details: dict[str, Any] = {
            "from": old_details.get("from", ""),
            "to": old_details.get("to", ""),
        }
        new_details["source_privilege_tier"] = caches.tier(from_id)
        # REAL object identifiers for the verify/remediation commands — the same
        # keys, in the same position, the eager ``decorate=True`` build stamps
        # (between ``source_privilege_tier`` and the folded notes), so the two
        # decoration modes stay byte-identical. Resolved from the stamped
        # endpoint node ids; an empty ``_decorate_to_id`` (a synthetic follow-up
        # whose target is a rendered label) honestly degrades to empty strings.
        src_identity = caches.identity(from_id)
        tgt_identity = caches.identity(to_id)
        new_details["source_dn"] = src_identity["dn"]
        new_details["target_dn"] = tgt_identity["dn"]
        new_details["source_samaccountname"] = src_identity["samaccountname"]
        new_details["target_samaccountname"] = tgt_identity["samaccountname"]
        new_details["source_dnshostname"] = src_identity["dnshostname"]
        new_details["target_dnshostname"] = tgt_identity["dnshostname"]
        new_details["source_kind"] = src_identity["kind"]
        new_details["target_kind"] = tgt_identity["kind"]
        # Endpoint SIDs — the invariant key a downstream renderer keys the
        # dynamic-well-known-identity remediation on. Stamped here at the same
        # position (after ``*_kind``, before the folded notes) the eager
        # ``_stamp_step_identity`` uses, so the notes below still override a
        # meaningful edge-notes ``source_sid`` and both decoration modes stay
        # byte-identical.
        if src_identity["sid"]:
            new_details["source_sid"] = src_identity["sid"]
        if tgt_identity["sid"]:
            new_details["target_sid"] = tgt_identity["sid"]
        # A GPO endpoint's policy GUID, at the position the eager stamp uses.
        stamp_gpo_guid(new_details, src_identity, tgt_identity)
        for key, value in old_details.items():
            if key in ("from", "to"):
                continue
            new_details[key] = value

        # Rebuild the step in canonical top-level key order
        # (``step, action, status, remediability, details``), dropping the private
        # ``_decorate_*`` markers.
        new_step: dict[str, Any] = {
            "step": step.get("step"),
            "action": step.get("action"),
            "status": step.get("status"),
            "remediability": caches.remediability(
                str(step.get("action") or ""), from_id, to_id, new_details
            ),
            "details": new_details,
        }
        decorated_steps.append(new_step)

    record["steps"] = decorated_steps
    # Re-resolve the acting principal on the FINAL step list (see
    # ``path_to_display_record``). Idempotent and authoritative: this seam runs
    # after every minimisation/collapse stage, so the chain it walks is the chain
    # the client is shown.
    step_actor_resolution.resolve_path_step_actors(decorated_steps)
    # Host-scoped verbs completed from the chain, on the same final step list.
    from adscan_internal.services.remediability import (  # noqa: PLC0415
        refine_chain_remediability,
    )

    refine_chain_remediability(decorated_steps)
    # Session-held arrivals, recomputed on the same final chain.
    stamp_session_held_targets(record)
    stamp_route_step_actors(record)
    name_proven_elsewhere_origins(record, caches.node_for_label)
    downgrade_route_status_for_foreign_material(record)
    return record


class _DecorationCaches:
    """Per-batch shared resolution cache for :func:`decorate_display_record`.

    Memoizes the two pure per-node resolvers (``principal_facts_from_node`` and
    ``privilege_tier_for_node``) by node id across every record decorated in one
    batch, so a Tier-0 terminal shared by thousands of paths resolves once.
    """

    def __init__(self, graph: dict[str, Any]) -> None:
        from adscan_internal.services.compromise_class import privilege_tier_for_node
        from adscan_internal.services.remediability import (
            classify_edge_remediability,
            principal_facts_from_node,
        )

        nodes = graph.get("nodes")
        self._nodes_map = nodes if isinstance(nodes, dict) else {}
        self._privilege_tier_for_node = privilege_tier_for_node
        self._classify_edge_remediability = classify_edge_remediability
        self._principal_facts_from_node = principal_facts_from_node
        self._facts_cache: dict[str, Any] = {}
        self._tier_cache: dict[str, Any] = {}
        self._identity_cache: dict[str, dict[str, str]] = {}
        self._by_label: dict[str, dict[str, str]] | None = None

    def node_for_label(self, label: str) -> dict[str, str] | None:
        """``{"label", "kind", "samaccountname"}`` of the node a lower-cased label
        names, or None. The index is built once per batch, on first use (only a
        step proven by another route asks, to name that route's endpoints)."""
        if self._by_label is None:
            index: dict[str, dict[str, str]] = {}
            for node in self._nodes_map.values():
                if not isinstance(node, dict):
                    continue
                raw = str(node.get("label") or "").strip()
                if not raw:
                    continue
                props = node.get("properties")
                sam = (
                    str(props.get("samaccountname") or "").strip()
                    if isinstance(props, dict)
                    else ""
                )
                index.setdefault(
                    raw.lower(),
                    {"label": raw, "kind": str(node.get("kind") or ""), "samaccountname": sam},
                )
            self._by_label = index
        return self._by_label.get(str(label or "").strip().lower())

    def identity(self, node_id: str) -> dict[str, str]:
        cached = self._identity_cache.get(node_id, _MISSING)
        if cached is _MISSING:
            cached = _node_identity_from_node(self._nodes_map.get(node_id))
            self._identity_cache[node_id] = cached
        return cached

    def _facts(self, node_id: str) -> Any:
        cached = self._facts_cache.get(node_id, _MISSING)
        if cached is _MISSING:
            cached = self._principal_facts_from_node(self._nodes_map.get(node_id))
            self._facts_cache[node_id] = cached
        return cached

    def tier(self, node_id: str) -> Any:
        cached = self._tier_cache.get(node_id, _MISSING)
        if cached is _MISSING:
            cached = self._privilege_tier_for_node(self._nodes_map.get(node_id)).value
            self._tier_cache[node_id] = cached
        return cached

    def remediability(
        self, relation: str, from_id: str, to_id: str, notes: Any = None
    ) -> dict[str, str]:
        try:
            return self._classify_edge_remediability(
                relation,
                source=self._facts(from_id),
                target=self._facts(to_id),
                share_name=_extract_share_access_name_from_notes(notes),
            ).as_dict()
        except Exception:  # pragma: no cover - a verdict is never fatal
            return {}


#: Sentinel distinguishing "not yet cached" from a legitimately cached ``None``.
_MISSING: Any = object()


def decorate_display_records(
    graph: dict[str, Any], records: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Decorate a batch of light display records in place (see
    :func:`decorate_display_record`).

    Builds ONE shared per-node resolution cache for the whole batch so a node id
    that appears across many records (a shared Tier-0 terminal) is resolved once,
    not once per record — byte-identical output, far fewer resolver calls.
    """
    if not isinstance(records, list):
        return records
    caches = _DecorationCaches(graph)
    # Memory check per route (``attack_path_postprocess_bound``), declared by
    # the caller's seam like a stop in the DFS.
    from adscan_core.reporting.attack_path_postprocess_bound import (  # noqa: PLC0415
        PostprocessMemoryBound,
    )

    memory_bound = PostprocessMemoryBound("decorating the routes for display")
    for record in records:
        memory_bound.tick()
        if isinstance(record, dict):
            decorate_display_record(graph, record, _caches=caches)
    return records


def _find_user_node_id(
    nodes_map: dict[str, Any],
    *,
    username: str,
    canonical_label: str,
) -> str | None:
    username_clean = str(username or "").strip().lower()
    if not username_clean:
        return None
    canonical_label_clean = str(canonical_label or "").strip().lower()
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        if str(node.get("kind") or "") != "User":
            continue
        if str(node.get("label") or "").strip().lower() == canonical_label_clean:
            return str(node_id)
        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )
        sam = str(props.get("samaccountname") or "").strip().lower()
        if sam and sam == username_clean:
            return str(node_id)
    return None


def _node_is_listing_high_value(node: Mapping[str, Any], *, mode: str) -> bool:
    """Whether ``node`` is a high-value TARGET of a listing in ``mode``.

    The one definition of "the terminal belongs to a ``target=highvalue``
    listing": the search reads it when it builds its records
    (``_path_target_is_high_value``) and the listing reads it again after the
    post-processing rules have rewritten routes (``enforce_listing_target``).
    """
    if mode == "domain":
        return _node_is_domain(node)
    if mode == "impact":
        return _node_is_impact_high_value(node)
    return _node_is_tier0(node)


def _path_target_is_high_value(
    graph: dict[str, Any], target_id: str, *, mode: str
) -> bool:
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    node = nodes_map.get(str(target_id or "")) if isinstance(nodes_map, dict) else None
    if not isinstance(node, dict):
        return False
    return _node_is_listing_high_value(node, mode=mode)


def enforce_listing_target(
    records: list[dict[str, Any]],
    *,
    target: str,
    target_mode: str,
    label_to_node: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Drop the records whose terminal is outside the listing's target class.

    The search only emits routes that end at the requested target, but the
    post-processing rules rewrite routes afterwards: cutting a route at a
    redundant ``MemberOf`` leaves a prefix that ends at the principal before
    the hop, which need not be a target of the listing. This is the one place
    the target is applied again, after those rules, with the search's own
    definition (``_node_is_listing_high_value``):

    * ``target="highvalue"``: a terminal that is provably not high-value is
      dropped;
    * ``target="lowpriv"``: a terminal that is provably high-value is dropped;
    * ``target="all"``: nothing is dropped.

    A terminal the index cannot resolve is kept: unknown is never treated as
    out of target. Called by the non-domain listing collapse; the domain
    listing applies its own high-value scope (which also keeps a stepping
    stone on a longer chain) in ``filter_domain_listing_paths``.
    """
    target_norm = str(target or "").strip().lower()
    if target_norm not in {"highvalue", "lowpriv"} or not records:
        return records
    mode = normalize_target_mode(target_mode)
    kept: list[dict[str, Any]] = []
    for record in records:
        nodes = record.get("nodes")
        terminal = str(
            record.get("terminal_target_label")
            or record.get("target")
            or (nodes[-1] if isinstance(nodes, list) and nodes else "")
            or ""
        )
        node = label_to_node.get(terminal) if terminal else None
        if not isinstance(node, Mapping):
            kept.append(record)
            continue
        is_high_value = _node_is_listing_high_value(node, mode=mode)
        if is_high_value == (target_norm == "highvalue"):
            kept.append(record)
    return kept


def _node_is_domain(node: dict[str, Any]) -> bool:
    """Return True when the node represents the AD Domain object."""
    return str(node.get("kind") or "").strip().lower() == "domain"


def resolve_domain_node_labels(graph: dict[str, Any]) -> tuple[str, ...]:
    """Return the labels of all Domain-kind nodes in the attack graph.

    A small but load-bearing helper for the unified ``target_mode="object"``
    pipeline: callers that previously relied on ``target_mode="domain"`` to
    "find paths terminating at any domain object" can now resolve the
    concrete domain-node label(s) here and pass them as ``target_labels`` —
    making the target object explicit rather than implied.

    In single-domain workspaces this returns one label; in cross-domain /
    forest-merged graphs it can return several (one per domain node present).
    Returns an empty tuple when no domain node is materialised in the graph.
    """
    nodes = graph.get("nodes")
    if not isinstance(nodes, dict):
        return ()
    labels: list[str] = []
    seen: set[str] = set()
    for node in nodes.values():
        if not isinstance(node, dict) or not _node_is_domain(node):
            continue
        label = str(node.get("label") or node.get("name") or "").strip()
        if not label or label in seen:
            continue
        seen.add(label)
        labels.append(label)
    return tuple(labels)


def _extract_node_sid_and_rid(node: dict[str, Any]) -> tuple[str | None, int | None]:
    """Return normalized SID and RID for one graph node when available."""
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    candidates = [
        props.get("objectid"),
        props.get("objectId"),
        node.get("objectid"),
        node.get("objectId"),
    ]
    sid: str | None = None
    for value in candidates:
        if isinstance(value, str) and value.strip():
            sid = value.strip()
            break
    if not sid:
        return None, None

    sid_upper = sid.strip().upper()
    sid_idx = sid_upper.find("S-1-")
    if sid_idx != -1:
        sid_upper = sid_upper[sid_idx:]
    try:
        rid = int(sid_upper.rsplit("-", 1)[-1])
    except Exception:
        rid = None
    return sid_upper, rid


def _node_domain_sid(node: dict[str, Any]) -> str | None:
    """Return the AD *domain SID* a node belongs to, or ``None``.

    A domain object's normalized SID (``S-1-5-21-X-Y-Z``) IS its domain SID, so
    it is returned unchanged. For any account/computer node whose SID carries a
    trailing RID (``S-1-5-21-X-Y-Z-<RID>``), the trailing ``-<RID>`` component is
    stripped to recover the SID of the domain that account belongs to. This is
    the canonical AD mapping used to point a DC's synthetic DCSync edge at its
    OWN domain head (never a foreign domain in a multi-domain / forest graph).

    Reuses :func:`_extract_node_sid_and_rid` for the normalized objectid lookup
    so the parser stays single-sourced. Guards against malformed / missing SIDs
    (returns ``None`` rather than raising).
    """
    sid_upper, _rid = _extract_node_sid_and_rid(node)
    if not sid_upper or not sid_upper.startswith("S-1-5-21-"):
        return None
    if _node_is_domain(node):
        # A Domain object's SID is already the domain SID.
        return sid_upper
    # Strip the trailing RID component to recover the parent domain's SID.
    head, _, tail = sid_upper.rpartition("-")
    if not head or not tail.isdigit():
        return None
    return head


def _node_is_tier0_frontier(node: dict[str, Any]) -> bool:
    """Whether the route walk closes a route at this Tier 0 node (the two-phase frontier).

    Every Tier 0 node except one that is Tier 0 BY CONTROL
    (``compromise_class.node_is_tier0_by_control``: an admin grant on a Tier 0
    host, no Tier 0 group). Its Tier 0 lives in that grant edge, which is the
    route's next step toward the domain, so the walk continues through it as it
    did before the holder was graded Tier 0: a route that reaches the holder still
    runs to the domain, and the route set does not change. The holder stays Tier 0
    everywhere else (inventory, route starts, high-value targets).
    """
    if not _node_is_tier0(node):
        return False
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        node_is_tier0_through_control_only,
    )

    return not node_is_tier0_through_control_only(node)


def _node_is_tier0(node: dict[str, Any]) -> bool:
    # Tier-label SSOT: consult the node's stamped, membership-aware
    # ``privilege_tier`` label FIRST. This is a strict superset of the legacy
    # detectors below (a DA member the legacy flag captured is ALSO tier0_direct on
    # the stamp, and the reconciled escalation groups + ADCS CAs the legacy flag
    # missed are now covered), so the stamped-label read can only ADD a correct
    # Tier-0 promotion, never drop one. The legacy detectors still run so a node
    # with no stamp (an older graph) is unaffected. The stamped-label read is
    # unconditional — validated in lab and made permanent (the ADSCAN_TIER_LABEL_SSOT
    # reader switch was removed 2026-09-09).
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        node_is_tier0_by_stamped_label,
    )

    if node_is_tier0_by_stamped_label(node):
        return True
    if bool(node.get("isTierZero")):
        return True
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    if bool(props.get("isTierZero")):
        return True
    if node_is_rodc_computer(node):
        return True
    tags = node.get("system_tags") or props.get("system_tags") or []
    if isinstance(tags, str):
        tags = [tag.strip() for tag in re.split(r"[, ]+", tags) if tag.strip()]
    if any(str(tag).lower() == "admin_tier_0" for tag in tags):
        return True
    if is_adcs_tier_zero_group(node):
        return True
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    if is_dependency_only_tier_zero_group(
        sid=str(props.get("objectid") or node.get("objectid") or ""),
        name=str(props.get("name") or node.get("label") or ""),
    ):
        return True
    return is_future_followup_tier_zero_group(
        sid=str(props.get("objectid") or node.get("objectid") or ""),
        name=str(props.get("name") or node.get("label") or ""),
    )


def _node_is_privileged_group(node: dict[str, Any]) -> bool:
    if str(node.get("kind") or "") != "Group":
        return False
    sid_upper, rid = _extract_node_sid_and_rid(node)
    if not sid_upper:
        return False

    builtin_privileged_rids = {544, 548, 549, 550, 551}
    if rid in builtin_privileged_rids and sid_upper.startswith("S-1-5-32-"):
        return True

    domain_privileged_rids = {512, 518, 519}
    if rid in domain_privileged_rids:
        return True

    if rid == 1101:
        return True

    return False


def _node_is_effectively_high_value(node: dict[str, Any]) -> bool:
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    if _node_is_tier0(node):
        return True
    return bool(node.get("highvalue")) or bool(props.get("highvalue"))


def _node_is_enabled_user(node: dict[str, Any]) -> bool:
    """Return True when the node represents an enabled user principal."""
    if str(node.get("kind") or "") != "User":
        return False
    if is_tombstoned(node):
        # Deleted: reads as enabled, but nobody can sign in as it.
        return False
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    enabled = props.get("enabled")
    if isinstance(enabled, bool):
        return enabled
    enabled = node.get("enabled")
    return enabled is True


def node_is_domain_route_start_account(node: dict[str, Any]) -> bool:
    """Return True when an account may START a domain-scope route.

    The account half of the domain-scope start rule, shared by every surface that
    decides who begins a route in ``scope=domain`` (the DFS sources of
    :func:`derive_domain_scope_source_ids`, the rustworkx engine's source loop and
    the CLI service's start allow-list), so the CLI, the canonical listing (report,
    snapshot, remediation plan) and the web's live recompute apply ONE rule.

    It ANDs two conditions: an enabled ``User`` node (:func:`_node_is_enabled_user`)
    and a member of the domain's account population
    (``graph_queries.inventories.is_account_population_member``: live, enabled, no
    inter-domain trust account, no gMSA/sMSA). A managed service account or a trust
    account is a real graph principal and stays traversable MID-route (a route that
    reads a gMSA password, a trust edge); it is just never the account a route
    starts from, because no person signs in as it and no account-population figure
    counts it. A computer is never a ``User`` node, so it never starts one either.
    Callers keep their other conditions (not high value, in the domain, not exposed
    to direct domain control); this predicate only adds to them.
    """
    if not _node_is_enabled_user(node):
        return False
    return is_account_population_member(node)


def _node_is_impact_high_value(node: dict[str, Any]) -> bool:
    return _node_is_effectively_high_value(node)


def _node_high_value_rank(node: dict[str, Any]) -> int:
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    if _node_is_tier0(node):
        return 3
    if bool(node.get("highvalue")) or bool(props.get("highvalue")):
        return 2
    return 0


def _node_target_priority_class(node: dict[str, Any]) -> str:
    """Return BH-backed target criticality for one node.

    A node Tier 0 BY CONTROL ranks as the target its own identity makes it, not
    ``tierzero`` (:func:`_node_is_tier0_frontier`): the route walk passes through
    it to what its grant controls, so the route set is the one its pre-control
    tier gave, and the Tier-0-source prune never strips that grant edge.
    """
    if _node_is_tier0_frontier(node):
        return "tierzero"
    if _node_is_tier0(node):
        # Tier 0 by control: ranked by its own high-value flag alone, as before
        # its grant was graded (still Tier 0 for route starts and inventories).
        props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
        return "highvalue" if (node.get("highvalue") or props.get("highvalue")) else "pivot"
    if _node_is_effectively_high_value(node):
        return "highvalue"
    return "pivot"


def _node_target_priority_rank(node: dict[str, Any]) -> int:
    """Return a stable priority rank within BH target criticality classes."""
    priority_class = _node_target_priority_class(node)
    sid_upper, rid = _extract_node_sid_and_rid(node)
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    group_name = str(props.get("name") or node.get("label") or "")
    distinguished_name = str(props.get("distinguishedname") or "")
    terminal_class = _node_target_terminal_class(node)

    if terminal_class == "graph_extension":
        if is_graph_extension_group(
            sid=sid_upper,
            name=group_name,
            distinguished_name=distinguished_name,
        ):
            if (
                rid == 548
                and isinstance(sid_upper, str)
                and sid_upper.startswith("S-1-5-32-")
            ):
                return 10
            return 15
        return 19

    if terminal_class == "followup_terminal":
        if node_is_rodc_computer(node):
            return RODC_TARGET_PRIORITY_RANK
        if is_followup_terminal_group(sid=sid_upper, name=group_name):
            if (
                rid == 551
                and isinstance(sid_upper, str)
                and sid_upper.startswith("S-1-5-32-")
            ):
                return 20
            if rid == 1101:
                return 30
        return 35

    if terminal_class == "dependency_only":
        return 32
    if terminal_class == "future_followup":
        return 31

    if priority_class == "tierzero":
        return 0
    if priority_class == "highvalue":
        if bool(node.get("highvalue")) or bool(props.get("highvalue")):
            return 40
        return 60
    return 100


def _node_target_terminal_class(node: dict[str, Any]) -> str:
    """Return ADscan's terminal-behaviour class for one node.

    This is intentionally distinct from ``_node_target_priority_class``:
    - priority class answers "how important is this target for UX ordering?"
    - terminal class answers "should path discovery stop when reaching it?"

    Classes:
        ``direct_compromise``:
            Reaching this node is a direct domain-compromise style outcome.
        ``followup_terminal``:
            Reaching this node is valuable and can terminate a path because a
            dedicated follow-up/exploitation chain starts there.
        ``graph_extension``:
            Reaching this node should *not* terminate path discovery because it
            primarily unlocks additional ACL/graph enrichment and the user
            benefits more from seeing the downstream direct-compromise options.
        ``dependency_only``:
            BloodHound classifies this group as Tier Zero due to local security
            dependency on DCs, but ADscan currently has no abuse/follow-up path
            to run from it, so it should not terminate discovery.
        ``future_followup``:
            BloodHound classifies this group as Tier Zero and ADscan expects to
            support a dedicated follow-up later, but that follow-up is not
            implemented yet, so it remains non-terminal for now.
        ``pivot``:
            Not a terminal-worthy target.
    """
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    group_name = str(props.get("name") or node.get("label") or "")
    distinguished_name = str(props.get("distinguishedname") or "")
    sid_upper, rid = _extract_node_sid_and_rid(node)
    priority_class = _node_target_priority_class(node)
    inherited_terminal_class = str(
        props.get("target_terminal_class") or node.get("target_terminal_class") or ""
    ).strip()
    if bool(
        props.get("tier0_inherited") or node.get("tier0_inherited")
    ) and inherited_terminal_class in {
        "direct_compromise",
        "followup_terminal",
        "graph_extension",
        "future_followup",
        "dependency_only",
    }:
        return inherited_terminal_class

    if node_is_rodc_computer(node):
        return "followup_terminal"
    # Tier 0 BY DELEGATION (``compromise_class.stamp_tier0_by_delegation``): a
    # group whose members are all Tier 0. Its Tier 0 grade says its rights are no
    # Tier 2 exposure; it is not a domain-takeover sink. Reaching it is a step
    # whose value is the rights it holds, so discovery continues through them
    # (and its edges stay in the graph, carrying ``client_finding: false``).
    if isinstance(props.get("tier0_delegation"), dict):
        return "graph_extension"
    if is_graph_extension_group(
        sid=sid_upper,
        name=group_name,
        distinguished_name=distinguished_name,
    ):
        return "graph_extension"
    if is_followup_terminal_group(sid=sid_upper, name=group_name):
        return "followup_terminal"
    if is_future_followup_tier_zero_group(sid=sid_upper, name=group_name):
        return "future_followup"
    if is_dependency_only_tier_zero_group(sid=sid_upper, name=group_name):
        return "dependency_only"
    if str(node.get("kind") or "").strip().lower() == "gpo" and priority_class == "tierzero":
        # A writable GPO graded Tier 0 by its REACH (gpo_reach_effect) is one
        # technique from the domain (the GPOImmediateTask -> DC -> DCSync closure),
        # never a direct-compromise sink: reaching the GPO is not owning the
        # domain. followup_terminal stops phase-1 discovery at the GPO (the
        # two-phase engine) while keeping it OUT of ``direct_compromise`` so the
        # Tier-0-source prune (_edge_has_tier0_source) never strips its reach
        # edge, which IS the closure phase 2 appends. A non-Tier-0 GPO falls
        # through to ``pivot`` below, unchanged.
        return "followup_terminal"
    if priority_class == "tierzero":
        return "direct_compromise"
    if priority_class != "highvalue":
        return "pivot"

    return "followup_terminal"


def _node_is_terminal_target(node: dict[str, Any], *, mode: str = "tier0") -> bool:
    """Return True when one node should terminate ADscan path discovery."""
    terminal_class = _node_target_terminal_class(node)
    if terminal_class == "direct_compromise":
        return True
    if terminal_class == "followup_terminal":
        return True
    return False


def build_snapshot_label_to_node(
    snapshot: dict[str, Any] | None,
    base_graph: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Build a {label: node_dict} index for HV / tier lookups.

    Sources (merged, base_graph wins on conflict):
      1. Membership snapshot nodes  — users and groups with HV properties.
      2. Attack graph nodes         — domain nodes and other targets that the DFS
         uses as terminals; these carry the ``highvalue``/``isTierZero``/
         ``system_tags`` properties that ``_node_is_effectively_high_value`` checks.

    The snapshot alone is insufficient because it only contains user/group
    membership data and never includes domain-level nodes (e.g. ``ESSOS.LOCAL``).
    Without the attack graph, domain terminals are always tagged as pivot.

    Shell-free (snapshot + base_graph only) so BOTH the CLI service pipeline and the
    shared core non-domain listing collapse build the SAME index — see
    ``attack_paths_core.apply_nondomain_display_listing_collapse``.
    """
    result: dict[str, dict[str, Any]] = {}

    # Layer 1: snapshot nodes (users/groups).
    if snapshot:
        snap_nodes = snapshot.get("nodes")
        if isinstance(snap_nodes, dict):
            for node in snap_nodes.values():
                if isinstance(node, dict):
                    label = str(node.get("label") or "").strip()
                    if label:
                        result[label] = node

    # Layer 2: attack graph nodes (domains, computers, CAs, etc.) — override snapshot.
    if base_graph:
        ag_nodes = base_graph.get("nodes")
        if isinstance(ag_nodes, dict):
            for node in ag_nodes.values():
                if isinstance(node, dict):
                    label = str(node.get("label") or "").strip()
                    if label:
                        result[label] = node

    return result


def trim_trailing_memberof_edges(
    rec: dict[str, Any],
    *,
    label_to_node: dict[str, Any],
    except_hv: bool,
) -> dict[str, Any] | None:
    """Strip trailing MemberOf-to-non-HV edges from a path record.

    Recursively removes trailing (MemberOf, Group) pairs until the last relation
    is not MemberOf, the terminal node is HV (when except_hv=True, matching BH CE
    behaviour where HV terminals are kept), or the path becomes degenerate (< 2 nodes).

    Args:
        rec: Path record dict with ``nodes`` and ``relations``/``rels`` keys.
        label_to_node: Label-to-node index built from snapshot + attack graph.
        except_hv: When True, stop trimming as soon as the terminal node is HV
            (mirrors BH CE ``target="all"`` semantics).

    Returns:
        Trimmed copy of *rec* with updated ``nodes``, ``relations``/``rels``, and
        ``target`` fields, or ``None`` if the path has fewer than 2 nodes after
        trimming (degenerate — discard).
    """
    nodes = list(rec.get("nodes") or [])
    rel_key = "relations" if "relations" in rec else "rels"
    rels = list(rec.get(rel_key) or [])

    while rels:
        last_rel = str(rels[-1]).strip().lower()
        if last_rel != "memberof":
            break
        if except_hv:
            tgt_label = str(nodes[-1]) if nodes else ""
            tgt_node = label_to_node.get(tgt_label) or {}
            if _node_target_priority_class(tgt_node) != "pivot":
                break  # HV terminal — stop trimming, keep as-is
        # Remove the last node and last relation.
        nodes = nodes[:-1]
        rels = rels[:-1]

    if len(nodes) < 2:
        return None

    trimmed = dict(rec)
    trimmed["nodes"] = nodes
    trimmed[rel_key] = rels
    trimmed["target"] = nodes[-1]
    # ``terminal_target_label`` is stamped at path-creation time from the pre-trim
    # ``path.target_id``. When we strip trailing MemberOf hops the terminal node
    # changes, so the stamped label is now stale and points at the discarded pivot
    # group. Stage-7 classification resolves the target node via
    # ``terminal_target_label`` first, so leaving it stale mislabels the path. Reset
    # it to the trimmed terminal label so the classifier resolves the real terminal.
    if "terminal_target_label" in trimmed:
        trimmed["terminal_target_label"] = nodes[-1]
    return trimmed


def stamp_record_target_priority(
    record: dict[str, Any], target_node: Mapping[str, Any] | None
) -> None:
    """Stamp the target-criticality fields of a record from its terminal node.

    The fields the search writes for every route it emits
    (``target_priority_class``, ``target_priority_rank``, ``target_terminal_class``,
    ``is_tier_zero``, ``target_is_high_value``); re-applied when a rule changes
    the route's terminal. An unknown terminal reads as a pivot.
    """
    if isinstance(target_node, Mapping):
        node = dict(target_node)
        priority_class = _node_target_priority_class(node)
        priority_rank = _node_target_priority_rank(node)
        terminal_class = _node_target_terminal_class(node)
    else:
        priority_class, priority_rank, terminal_class = "pivot", 100, "pivot"
    record["target_priority_class"] = priority_class
    record["target_priority_rank"] = priority_rank
    record["target_terminal_class"] = terminal_class
    record["is_tier_zero"] = priority_class == "tierzero"
    record["target_is_high_value"] = priority_class in {"tierzero", "highvalue"}


def record_terminal_is_hv(
    rec: dict[str, Any],
    label_to_node: dict[str, Any],
) -> bool:
    """Return True when *rec*'s terminal node is high-value / tier-0.

    Consults the same ``_node_target_priority_class`` predicate the HV-tag stage
    uses so the containment filter and any UX ordering logic use identical criteria.
    """
    tgt_node = label_to_node.get(str(rec.get("target") or "")) or {}
    return _node_target_priority_class(tgt_node) != "pivot"


def memberof_targets_by_source(graph: Mapping[str, Any]) -> dict[str, list[str]]:
    """Index a graph's ``MemberOf`` edges: source id -> group ids, in edge order.

    Built ONCE by a caller that promotes many paths over the same graph, then
    handed to ``_try_promote_target_via_membership_edges`` so each promotion reads
    only its target's own memberships instead of walking every edge of the graph
    (that per-path scan was ~98% of a large domain's attack-path time). It keeps
    exactly the edges the scan would have looked at (a dict, a ``memberof``
    relation, a non-empty ``to``), in their order of appearance, so the promotion
    loop and its ``break`` see the same sequence. The index is a snapshot of the
    graph it was built from: build it where the paths are walked, never cache it
    across calls, because the runtime and the planner's simulated graphs mutate.
    """
    index: dict[str, list[str]] = {}
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "").strip().lower() != "memberof":
            continue
        to_id = str(edge.get("to") or "")
        if not to_id:
            continue
        index.setdefault(str(edge.get("from") or ""), []).append(to_id)
    return index


def _try_promote_target_via_membership_edges(
    graph: dict[str, Any],
    path: AttackPath,
    *,
    required_rank: int,
    mode: str,
    memberof_index: Mapping[str, list[str]] | None = None,
) -> AttackPath | None:
    """Promote a non-high-value User/Computer target via MemberOf edges in the graph.

    ``memberof_index`` is ``memberof_targets_by_source(graph)`` built once by a
    caller promoting many paths over the same, unchanged graph; without it the
    index is built for this one call (the same single pass over the edges).
    """
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    if not isinstance(nodes_map, dict) or not isinstance(edges, list):
        return None

    target_id = str(path.target_id or "")
    target_node = nodes_map.get(target_id)
    if not isinstance(target_node, dict):
        return None
    if str(target_node.get("kind") or "") not in {"User", "Computer"}:
        return None

    if memberof_index is None:
        memberof_index = memberof_targets_by_source(graph)
    best_rank = 0
    best_group_id: str | None = None
    for to_id in memberof_index.get(target_id, ()):
        group_node = nodes_map.get(to_id)
        if not isinstance(group_node, dict):
            continue
        if str(group_node.get("kind") or "") != "Group":
            continue
        rank = _node_high_value_rank(group_node)
        if rank < required_rank:
            continue
        if rank > best_rank:
            best_rank = rank
            best_group_id = to_id
            if best_rank >= 3:
                break

    if not best_group_id:
        return None

    extended_steps = list(path.steps)
    extended_steps.append(
        AttackPathStep(
            from_id=target_id,
            relation="MemberOf",
            to_id=best_group_id,
            status="discovered",
            notes={
                "edge": "runtime",
                "context": "high_value_via_group"
                if mode == "impact"
                else "tier0_via_group",
            },
        )
    )
    return AttackPath(
        steps=extended_steps,
        source_id=path.source_id,
        target_id=best_group_id,
    )
