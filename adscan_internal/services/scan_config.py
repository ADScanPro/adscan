"""Typed scan-configuration model and loader (the ``--scan-config`` contract).

A scan configuration lets a client shape a scan *before* (or instead of)
deciding interactively during the run: disable optional phases, skip or scope
trust enumeration, and choose whether attack paths are executed.

This module is the single source of truth for the config schema. Two producers
target it — the web "Create New Scan" form (which builds the object and writes
it to a file the Celery worker passes via ``--scan-config``) and a hand-written
YAML/JSON file for CLI/CI users. One consumer reads it: ``adscan ci`` through
:func:`load_scan_config`.

Hard invariant: an **absent** config (no file, or an empty file) yields
:data:`DEFAULT_SCAN_CONFIG` — every policy defaults to ``interactive`` and no
phase is disabled — which is byte-for-byte today's behavior. The config only
ever *removes* interactivity or *narrows* scope; it never silently changes a
default.

The schema (all keys optional)::

    phases:
      disabled: [password_spraying, share_credential_hunt]
      steps:                  # disable individual subphases (steps) of a phase
        quick_credential_wins:
          disabled: [timeroast]            # drop just Timeroast, keep LDAP/GPP
        password_spraying:
          disabled: [blank, pre2k]         # spray strategies to skip
    trust_enumeration:
      policy: selected        # origin_only | all | selected | interactive (default). Decides
                              # which DOMAINS get COLLECTED; trust relationships are ALWAYS
                              # mapped. (`skip` is a back-compat alias of origin_only.)
      domains: [essos.local]  # only consulted when policy == selected
    attack_paths:
      policy: interactive     # none | all | selected | interactive (default)
      selected: []            # path ids/targets, only when policy == selected
    audit_extras:
      target_scope: domain_controllers     # default | domain_controllers | all_hosts
    host_cap: 150           # max hosts actively scanned (0 = unlimited)
    cracking:
      effort: balanced       # fast | balanced | thorough (default: balanced)
      wordlist: ''            # escape hatch: an explicit wordlist path, bypasses effort tiering
    poisoning:
      enabled: true           # broadcast poisoning on/off (absent = workspace-type default)
    pivoting:
      enabled: true           # allow ADscan to pivot (ligolo tunnels via MSSQL, WinRM, etc.) into newly-reachable networks (absent = workspace-type default: ctf on, audit off)
    writeshare_bait:
      enabled: true           # drop NTLMv2-bait files on writable shares (absent = workspace-type default: ctf on, audit off)
    durable_changes:
      auto_revert: true       # automatic reversion of ADscan's directory changes (absent = workspace-type
                              # default: on for audit and Enterprise, off for ctf). The single switch the
                              # REPL `set auto_revert` and the web toggle drive.
      keep: false             # legacy inverse of auto_revert for the durable AD objects at exit
                              # (both set and contradictory = error)
      machine_account_policy: revert_each_run  # retain_one = keep ONE ADscan computer account
                              # between runs (consented continuous engagement); absent = revert_each_run
      allow_ca_key_backup: false  # allow the CA private-key backup step of an executed path
                              # (absent = off in non-interactive audit runs, on interactively and in ctf)
    cleanup_credential:       # optional client account used ONLY to revert ADscan's changes
      username: svc_cleanup
      domain: corp.example    # optional; absent = every domain the run touches
      secret_env: ADSCAN_CLEANUP_SECRET  # the ADSCAN_* variable holding the secret (never inline)
    checks:                   # scan policy: which checks may run (absent = every check)
      base: production_sensitive            # lab_ctf | audit | production_sensitive (legacy ids full_validation, detection_only, safe_for_production still load)
      disabled: [step:kerberoasting, family:delegation_trusts]
      enabled: [step:readgmsapassword]
      new_checks: disabled                 # follow_base (default) | disabled
      saved_at_registry_version: 12
      pacing: {level: polite}              # the policy's pace: a CEILING for this scan
      policy: {id: 7c0e-example, name: "Corp example", revision: 3}
    pacing:                   # scan speed (absent = normal, today's behaviour)
      level: polite                        # fragile | polite | normal (default) | fast
      overrides: {max_parallel_hosts: 4}   # any knob of adscan_core.scan_pacing
      ceiling: {level: polite}             # written by the web from a saved policy
    agreed_policy:            # the policy agreed with the client (disclosure only): the
      name: "Corp example"    # report states whether this run's digest matches it
      revision: 3
      digest: "sha256:<64 hex>"
    run_execution:            # a scheduled run's execution mode (the platform writes it):
      mode: unattended        # unattended (execute the policy's steps on its own) | policy
      reason: scheduled       # why the run carries it; disclosed in the report
      schedule: "Weekly"      # the schedule's name, and who set its mode
      set_by: "admin"
    asset_scope:              # the asset-level engagement scope (absent = keep the
                              # workspace's recorded scope; present, even empty, REPLACES it)
      allow: [198.51.100.0/24]             # entries (same grammar as --scope-allow)
      deny: [fs01.corp.example, "CORP\\svc_backup"]   # deny always wins
      dc_access: directory                 # directory (default) | full
      decided_by: web_user                 # scan_configuration (default) | web_user
      decided_by_label: "Jane Example"     # who, for the record (free text)

The ``checks`` section is validated for shape and selector syntax by
:func:`adscan_core.scan_policy.policy.parse_policy_definition`; registry-aware
validation (unknown ids, locked checks) happens when ``adscan ci`` resolves it.
The ``pacing`` section is validated by
:func:`adscan_core.scan_pacing.parse_pacing_block`, the validator the web and
the policy layer share.

Unknown keys raise :class:`ScanConfigError` — a typo must fail loud, never be
silently ignored. The web mirrors this same valid-set so both sides validate
identically (CLI<->web lockstep, contract test).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from adscan_core.scan_pacing import PacingBlock, PacingConfigError, parse_pacing_block
from adscan_internal.services.cleanup_credential_reference import (
    CleanupCredentialError,
    CleanupCredentialReference,
    parse_cleanup_reference,
)
from adscan_core.scan_policy.policy import (
    ScanPolicyDefinition,
    ScanPolicyError,
    parse_policy_definition,
)

# ---------------------------------------------------------------------------
# Valid sets — the web form MUST mirror these exactly (contract).
# ---------------------------------------------------------------------------

# Domain-enumeration policies (formerly "trust_enumeration"; the key name is kept
# for config back-compat). This policy decides WHICH DOMAINS ADscan COLLECTS
# (BloodHound / attack-graph) after a trust is discovered — NOT whether trust
# RELATIONSHIPS are mapped. Trust-relationship enumeration ALWAYS runs (mapping
# the trust graph is cheap and an operator may want the map without collecting a
# trusted forest they are not authorized to touch). So:
#   * origin_only — collect only the origin domain (the safe audit default).
#   * all         — collect every reachable domain (origin + trusted forests).
#   * selected    — collect only the listed domains (allow-list in ``domains``).
#   * interactive — ask during the scan (the platform default).
# ``skip`` is kept as a BACK-COMPAT ALIAS of ``origin_only`` (an existing config
# that said "skip" still means "don't collect trusted domains" — but it no longer
# suppresses trust-relationship mapping, which is the decoupling fix).
TRUST_POLICY_ORIGIN_ONLY = "origin_only"
TRUST_POLICY_SKIP = "skip"  # back-compat alias of origin_only
TRUST_POLICY_ALL = "all"
TRUST_POLICY_SELECTED = "selected"
TRUST_POLICY_INTERACTIVE = "interactive"
TRUST_POLICIES: frozenset[str] = frozenset(
    {
        TRUST_POLICY_ORIGIN_ONLY,
        TRUST_POLICY_SKIP,
        TRUST_POLICY_ALL,
        TRUST_POLICY_SELECTED,
        TRUST_POLICY_INTERACTIVE,
    }
)

# Attack-path execution policies.
ATTACK_PATH_POLICY_NONE = "none"
ATTACK_PATH_POLICY_ALL = "all"
ATTACK_PATH_POLICY_SELECTED = "selected"
ATTACK_PATH_POLICY_INTERACTIVE = "interactive"
ATTACK_PATH_POLICIES: frozenset[str] = frozenset(
    {
        ATTACK_PATH_POLICY_NONE,
        ATTACK_PATH_POLICY_ALL,
        ATTACK_PATH_POLICY_SELECTED,
        ATTACK_PATH_POLICY_INTERACTIVE,
    }
)

# CVE-verification target scope (the ``audit_extras`` phase option). ``default``
# is the sentinel for "the operator did not touch this control" — it preserves
# today's behavior (audit scans DCs *and* every host). ``domain_controllers``
# narrows the scan to DCs only; ``all_hosts`` forces the every-host scan.
CVE_TARGET_SCOPE_DEFAULT = "default"
CVE_TARGET_SCOPE_DCS = "domain_controllers"
CVE_TARGET_SCOPE_ALL = "all_hosts"
CVE_TARGET_SCOPES: frozenset[str] = frozenset(
    {CVE_TARGET_SCOPE_DEFAULT, CVE_TARGET_SCOPE_DCS, CVE_TARGET_SCOPE_ALL}
)

# Active-host cap. Bounds every ACTIVE host operation (port scan + SMB enrichment
# + per-service sweeps) to at most this many hosts, ordered representative-first
# (Tier 0 / DCs / ADCS first), so a positive cap always covers the highest-value
# hosts and bounds the wall-clock at scale (~2k-host estates). The directory graph
# (LDAP) is always mapped in full regardless of the cap. Default 150 matches a
# typical one-day PoV scope ("up to ~150 endpoints") and ~one /24 subnet / single
# AD site. ``0`` (the sentinel) means unlimited — byte-for-byte today's full sweep.
HOST_CAP_DEFAULT = 150
HOST_CAP_UNLIMITED = 0

# Cracking-effort profiles (the time-budget engine — see
# docs/superpowers/specs/2026-07-07-cracking-effort-engine-design.md).
# Intentionally NOT imported from cracking_wordlist_policy.EFFORT_LEVELS —
# scan_config.py stays dependency-free (no adscan_internal.services imports)
# so the web's standalone contract test can import it cheaply; the two are
# locked together by test_web_cracking_effort_levels_match_engine.
CRACKING_EFFORT_FAST = "fast"
CRACKING_EFFORT_BALANCED = "balanced"
CRACKING_EFFORT_THOROUGH = "thorough"
CRACKING_EFFORT_DEFAULT = CRACKING_EFFORT_BALANCED
CRACKING_EFFORT_LEVELS: frozenset[str] = frozenset(
    {CRACKING_EFFORT_FAST, CRACKING_EFFORT_BALANCED, CRACKING_EFFORT_THOROUGH}
)

# Top-level config keys (anything else is a typo -> ScanConfigError).
_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "phases",
        "trust_enumeration",
        "attack_paths",
        "audit_extras",
        "host_cap",
        "cracking",
        "poisoning",
        "pivoting",
        "writeshare_bait",
        "durable_changes",
        "checks",
        "pacing",
        "cleanup_credential",
        "agreed_policy",
        "asset_scope",
        "run_execution",
    }
)
_AGREED_POLICY_KEYS: frozenset[str] = frozenset({"name", "revision", "digest"})
# The asset-scope section (the web platform writes it; mirrored by the web
# schema ``ScanAssetScopeInput``, locked by the CLI<->web contract test).
ASSET_SCOPE_KEYS: frozenset[str] = frozenset(
    {"allow", "deny", "domains", "dc_access", "decided_by", "decided_by_label"}
)
ASSET_SCOPE_DC_ACCESS_VALUES: frozenset[str] = frozenset({"directory", "directory_only", "full"})
ASSET_SCOPE_DECIDED_BY_VALUES: frozenset[str] = frozenset({"scan_configuration", "web_user"})
_PHASES_KEYS: frozenset[str] = frozenset({"disabled", "steps"})
_TRUST_KEYS: frozenset[str] = frozenset({"policy", "domains"})
_ATTACK_PATH_KEYS: frozenset[str] = frozenset({"policy", "selected"})
_AUDIT_EXTRAS_KEYS: frozenset[str] = frozenset({"target_scope"})
_STEPS_KEYS: frozenset[str] = frozenset({"disabled"})
_CRACKING_KEYS: frozenset[str] = frozenset({"effort", "wordlist"})
_POISONING_KEYS: frozenset[str] = frozenset({"enabled"})
_PIVOTING_KEYS: frozenset[str] = frozenset({"enabled"})
_WRITESHARE_BAIT_KEYS: frozenset[str] = frozenset({"enabled"})
_DURABLE_CHANGES_KEYS: frozenset[str] = frozenset(
    {"keep", "allow_ca_key_backup", "auto_revert", "machine_account_policy"}
)


class ScanConfigError(ValueError):
    """Raised when a scan-config file is malformed or has unknown/invalid keys."""


# ---------------------------------------------------------------------------
# Typed model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PhasesConfig:
    """Phase-toggle section of a scan config.

    Attributes:
        disabled: Phase ids the operator asked to skip. Only ids that map to an
            *optional* :class:`~adscan_internal.services.scan_phases.ScanPhase`
            are honored; a request to disable a mandatory phase is refused with
            a warning by :func:`scan_phases.build_scan_plan` (never silently
            dropped). Unknown ids are kept here verbatim and surfaced as a
            warning at plan-build time.
        steps: Per-phase subphase (step-level) disables, keyed by phase id. The
            value is the tuple of subphase ids the operator disabled within that
            phase (e.g. ``{"quick_credential_wins": ("timeroast",)}`` to drop
            only Timeroast while keeping the LDAP / GPP quick-wins). Only ids
            that map to an *optional*
            :class:`~adscan_internal.services.scan_phases.Subphase` are honored;
            a request to disable a mandatory subphase is refused with a warning
            at plan-build time. Empty by default → no step is disabled.
    """

    disabled: tuple[str, ...] = ()
    steps: "dict[str, tuple[str, ...]]" = field(default_factory=dict)

    def disabled_subphases(self, phase_id: str) -> frozenset[str]:
        """Return the disabled subphase ids requested under ``phase_id``."""
        return frozenset(self.steps.get(phase_id, ()))


@dataclass(frozen=True)
class TrustEnumerationConfig:
    """Trust-enumeration section of a scan config.

    Attributes:
        policy: One of :data:`TRUST_POLICIES`. ``interactive`` (default) keeps
            today's behavior. ``skip`` short-circuits enumeration. ``all``
            enumerates every discovered trust. ``selected`` enumerates only the
            partner domains listed in ``domains``.
        domains: Partner domains to enumerate when ``policy == selected``;
            ignored for every other policy. Lower-cased on load.
    """

    policy: str = TRUST_POLICY_INTERACTIVE
    domains: tuple[str, ...] = ()


@dataclass(frozen=True)
class AttackPathsConfig:
    """Attack-path execution section of a scan config.

    Attributes:
        policy: One of :data:`ATTACK_PATH_POLICIES`. ``interactive`` (default)
            keeps today's during-scan offer. ``none`` skips execution. ``all``
            executes every viable path. ``selected`` executes only the entries
            in ``selected``.
        selected: Path ids/targets to execute when ``policy == selected``;
            ignored for every other policy.
    """

    policy: str = ATTACK_PATH_POLICY_INTERACTIVE
    selected: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuditExtrasConfig:
    """CVE-verification (``audit_extras`` phase) section of a scan config.

    Attributes:
        target_scope: One of :data:`CVE_TARGET_SCOPES`. ``default`` (the
            sentinel) keeps today's behavior — the audit scans domain
            controllers *and* every host. ``domain_controllers`` narrows the CVE
            scan to DCs only; ``all_hosts`` forces the every-host scan. Only a
            non-``default`` value changes anything, so an absent config stays a
            byte-for-byte no-op.
    """

    target_scope: str = CVE_TARGET_SCOPE_DEFAULT


@dataclass(frozen=True)
class CrackingConfig:
    """Offline-cracking effort section of a scan config.

    Attributes:
        effort: One of :data:`CRACKING_EFFORT_LEVELS`. ``balanced`` (default)
            matches today's audit auto-crack behavior upgraded to rules-aware
            tiering. ``fast`` stays near-instant everywhere; ``thorough``
            always runs as a background job and auto-downgrades on CPU-only
            hardware (see the cracking-effort-engine design spec).
        wordlist: Optional escape hatch — an explicit wordlist file path that
            bypasses effort-tier resolution entirely and is passed straight
            to hashcat. Empty (default) defers to the effort tier.
    """

    effort: str = CRACKING_EFFORT_DEFAULT
    wordlist: str = ""


@dataclass(frozen=True)
class PoisoningConfig:
    """Broadcast-poisoning (LLMNR / NBT-NS / mDNS) background-job toggle.

    Poisoning runs as a **background job** (it must wait for a victim to resolve
    a bad name), never as a sequential scan phase — so this is a sibling of
    ``cracking``, NOT an entry in ``phases.disabled``. ``enabled`` is
    tri-state:

    * ``None`` (default) — use the workspace-type default (audit auto-launches,
      ctf does not). An absent section is therefore a no-op that reproduces
      today's behavior exactly.
    * ``True`` — force the background poisoning job on, overriding the type
      default.
    * ``False`` — force it off, overriding the type default.

    The gate that consumes this is
    :func:`adscan_internal.services.background_jobs.scan_seam.maybe_launch_poisoning_job`.
    The hard opt-out env var ``ADSCAN_NO_POISONING=1`` still takes precedence
    over an explicit ``True`` (a monitored/out-of-scope engagement kill switch).

    Attributes:
        enabled: ``None`` = workspace-type default; ``True`` = force on;
            ``False`` = force off.
    """

    enabled: Optional[bool] = None


@dataclass(frozen=True)
class PivotingConfig:
    """Network-pivoting toggle — a GENERAL engagement-scope decision.

    Controls whether ADscan may establish network pivots (ligolo tunnels via
    MSSQL, WinRM, or future methods) to reach hosts/domains not directly
    reachable from the scanning vantage. This is deliberately NOT
    service-specific: MSSQL-driven pivoting is the first consumer, but every
    future pivot method (WinRM, etc.) shares this SAME flag rather than
    growing its own toggle.

    Same tri-state shape as :class:`PoisoningConfig` — ``enabled`` is:

    * ``None`` (default) — use the workspace-type default. ``ctf`` workspaces
      default to ``True`` (a CTF/lab engagement has no client-facing OPSEC
      concern, so ADscan attempts pivoting by default); every other workspace
      type (``audit``, the real-client-engagement case) defaults to ``False``
      — pivoting into a network outside the agreed scope stays opt-in only.
      An absent section is therefore a no-op that reproduces today's audit
      behavior exactly.
    * ``True`` — force pivoting on, overriding the type default.
    * ``False`` — force it off, overriding the type default.

    The gate that consumes this is
    :func:`adscan_internal.services.pivot_service.is_pivoting_enabled`.

    Attributes:
        enabled: ``None`` = workspace-type default (ctf on, audit off);
            ``True`` = force on; ``False`` = force off.
    """

    enabled: Optional[bool] = None


@dataclass(frozen=True)
class WriteShareBaitConfig:
    """Write-share NTLMv2-bait background-job toggle.

    The write-share bait plants a coercing file (``.url`` / ``.lnk`` / ``.scf``
    / ``.library-ms``) on a writable share and captures the NetNTLMv2 a browsing
    user is coerced into sending. Like poisoning, it must **wait for a victim**
    to trigger it, so it runs as a **background job**, never as a sequential
    scan phase — a sibling of ``poisoning`` / ``pivoting``, NOT an entry in
    ``phases.disabled``. ``enabled`` is tri-state:

    * ``None`` (default) — use the workspace-type default. ``ctf`` workspaces
      default to ``True`` (a CTF/lab engagement has no client-facing OPSEC
      concern and can wait for a share to be browsed); every other workspace
      type (``audit``, the real-client engagement) defaults to ``False`` —
      leaving a bait file on a client share stays opt-in only. An absent
      section is therefore a no-op that reproduces today's behavior exactly.
    * ``True`` — force the background write-share bait job on, overriding the
      type default.
    * ``False`` — force it off, overriding the type default.

    The gate that consumes this is
    :func:`adscan_internal.services.background_jobs.scan_seam.writeshare_bait_enabled`.
    The hard opt-out env var ``ADSCAN_NO_WRITESHARE_BAIT=1`` still takes
    precedence over an explicit ``True`` (a monitored/out-of-scope engagement
    kill switch).

    Attributes:
        enabled: ``None`` = workspace-type default (ctf on, audit off);
            ``True`` = force on; ``False`` = force off.
    """

    enabled: Optional[bool] = None


@dataclass(frozen=True)
class DurableChangesConfig:
    """What happens to changes that outlive a step (decided once, per run).

    Both fields are tri-state; ``None`` defers to the deployment default that
    :mod:`adscan_internal.services.durable_change_policy` owns (the single place
    that decides, so no service re-derives it):

    * ``keep`` — the durable ``operator_confirmed`` AD objects (machine account,
      RBCD delegation, KeyCredentialLink) at workspace exit. ``None``: reverted
      in a non-interactive run (``adscan ci``, the appliance worker), asked with
      "Revert all" preset interactively. ``True``: kept (the operator's explicit
      choice). ``False``: reverted without asking.
    * ``allow_ca_key_backup`` — whether an executed path may run the step that
      copies the CA private key. A copy of that key cannot be withdrawn (only a
      CA key rotation invalidates it), so ``None`` means OFF in a non-interactive
      ``audit`` run and unchanged elsewhere. ``True``: allowed. ``False``: never.

    Attributes:
        keep: Keep durable AD objects at exit (``None`` = deployment default).
        allow_ca_key_backup: Allow the CA key backup step (``None`` = default).
    """

    keep: Optional[bool] = None
    allow_ca_key_backup: Optional[bool] = None
    #: Automatic reversion of ADscan's directory changes, the ONE switch
    #: (``None`` = workspace-type default: on for audit and Enterprise, off for
    #: ctf). ``keep`` is its legacy inverse for the durable objects at exit.
    auto_revert: Optional[bool] = None
    #: ``retain_one`` keeps ONE named ADscan computer account between runs (a
    #: consented continuous engagement); ``revert_each_run`` (default, ``None``)
    #: leaves nothing behind. See machine_account_provisioning_service.
    machine_account_policy: Optional[str] = None


@dataclass(frozen=True)
class ChecksConfig:
    """The ``checks`` section: the scan policy this run is held to.

    Attributes:
        definition: The parsed policy definition (shape and syntax validated;
            the registry-aware resolution runs in ``adscan ci``).
    """

    definition: ScanPolicyDefinition = field(default_factory=ScanPolicyDefinition)

    @property
    def is_default(self) -> bool:
        """True when no policy was given: no restriction AND no named policy.

        A named policy whose rules happen to equal full validation (the web's
        "Full validation" built-in, a saved policy that excludes nothing) is
        still a policy the run must disclose, so it is not the default.
        """
        identity = self.definition.identity
        return self.definition.is_default and not identity.policy_id and not identity.name


@dataclass(frozen=True)
class AssetScopeSection:
    """The ``asset_scope`` section: allow and deny entries, validated.

    Present (even with both lists empty) means the run REPLACES the workspace's
    recorded asset scope; absent means the recorded one stays.

    Attributes:
        allow: Allow entries as given (each validated by the shared grammar).
        deny: Deny entries as given.
        dc_access: ``directory``/``directory_only``/``full``, or ``None``
            (directory reads only).
        decided_by: ``scan_configuration`` (default) or ``web_user``.
        decided_by_label: Free text recorded with the decision (a user name).
    """

    allow: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()
    #: The engagement domain list. ``None`` (the key absent) KEEPS the list the
    #: workspace recorded; a tuple, even empty, replaces it. A newly added key
    #: must not wipe a list an operator set from the CLI or the trust prompt
    #: because the request that came after simply did not name it.
    domains: Optional[tuple[str, ...]] = None
    dc_access: Optional[str] = None
    decided_by: str = "scan_configuration"
    decided_by_label: str = ""


@dataclass(frozen=True)
class ScanConfig:
    """A fully-resolved scan configuration.

    :data:`DEFAULT_SCAN_CONFIG` is the all-defaults instance returned for an
    absent/empty config — identical to today's interactive behavior.
    """

    phases: PhasesConfig = field(default_factory=PhasesConfig)
    trust_enumeration: TrustEnumerationConfig = field(
        default_factory=TrustEnumerationConfig
    )
    attack_paths: AttackPathsConfig = field(default_factory=AttackPathsConfig)
    audit_extras: AuditExtrasConfig = field(default_factory=AuditExtrasConfig)
    # Max hosts ACTIVELY scanned (port scan + SMB enrichment + per-service
    # sweeps), representative-first (Tier 0 first). ``HOST_CAP_DEFAULT`` (150)
    # bounds active scanning on large estates; ``HOST_CAP_UNLIMITED`` (0) restores
    # the full sweep. The directory graph (LDAP) is always mapped in full.
    host_cap: int = HOST_CAP_DEFAULT
    cracking: CrackingConfig = field(default_factory=CrackingConfig)
    # Broadcast-poisoning background-job toggle (sibling of ``cracking``, NOT a
    # phase). ``enabled is None`` = workspace-type default (audit on, ctf off);
    # so an absent section is a no-op.
    poisoning: PoisoningConfig = field(default_factory=PoisoningConfig)
    # Network-pivoting toggle (sibling of ``poisoning``, NOT service-specific —
    # MSSQL/WinRM/future pivot methods all share this ONE flag). Opt-in, off by
    # default regardless of workspace type; an absent section is a no-op.
    pivoting: PivotingConfig = field(default_factory=PivotingConfig)
    # Write-share NTLMv2-bait background-job toggle (sibling of ``poisoning`` /
    # ``pivoting``, NOT a phase). ``enabled is None`` = workspace-type default
    # (ctf on, audit off); so an absent section is a no-op.
    writeshare_bait: WriteShareBaitConfig = field(
        default_factory=WriteShareBaitConfig
    )
    # Durable-change decisions (exit revert/keep, CA key backup step). Both
    # tri-state; an absent section defers to durable_change_policy defaults.
    durable_changes: DurableChangesConfig = field(
        default_factory=DurableChangesConfig
    )
    # Scan policy (which checks may run). An absent section is no policy.
    checks: ChecksConfig = field(default_factory=ChecksConfig)
    # Scan speed: the request (level + knob overrides) and, when a saved policy
    # applies, its ceiling. An absent section is ``normal`` = today's behaviour.
    pacing: PacingBlock = field(default_factory=PacingBlock)
    # The client's cleanup-only account, by REFERENCE (principal + the ADSCAN_*
    # variable holding its secret). Never the secret itself: this file is
    # written to the run workspace. ``None`` = no cleanup account.
    cleanup_credential: Optional[CleanupCredentialReference] = None
    # The scan policy agreed with the client for the engagement
    # (``{name, revision, digest}``), so the report can state whether this run
    # used it. Disclosure only: it never changes which checks run.
    agreed_policy: Optional[dict[str, Any]] = None
    # The asset-level engagement scope (allow/deny lists). ``None`` = keep the
    # workspace's recorded scope.
    asset_scope: Optional[AssetScopeSection] = None
    # The run-level execution mode a scheduled run carries
    # (``{mode, reason, schedule, set_by}``,
    # ``adscan_core.scan_policy.execution.normalize_run_execution``). ``None`` =
    # the policy's own execution mode. Never changes WHICH checks run.
    run_execution: Optional[dict[str, str]] = None

    # -- convenience predicates used by the gated decision points -----------

    @property
    def is_default(self) -> bool:
        """True when this config requests no change from today's behavior."""
        return (
            not self.phases.disabled
            and not self.phases.steps
            and self.trust_enumeration.policy == TRUST_POLICY_INTERACTIVE
            and self.attack_paths.policy == ATTACK_PATH_POLICY_INTERACTIVE
            and self.audit_extras.target_scope == CVE_TARGET_SCOPE_DEFAULT
            and self.host_cap == HOST_CAP_DEFAULT
            and self.cracking.effort == CRACKING_EFFORT_DEFAULT
            and not self.cracking.wordlist
            and self.poisoning.enabled is None
            and self.pivoting.enabled is None
            and self.writeshare_bait.enabled is None
            and self.durable_changes.keep is None
            and self.durable_changes.allow_ca_key_backup is None
            and self.durable_changes.auto_revert is None
            and self.durable_changes.machine_account_policy is None
            and self.cleanup_credential is None
            and self.agreed_policy is None
            and self.asset_scope is None
            and self.run_execution is None
            and self.checks.is_default
            and self.pacing.is_default
        )

    def disabled_phase_ids(self) -> frozenset[str]:
        """Return the requested-disabled phase ids as a set."""
        return frozenset(self.phases.disabled)


DEFAULT_SCAN_CONFIG = ScanConfig()


# ---------------------------------------------------------------------------
# Parsing / validation
# ---------------------------------------------------------------------------


def _require_mapping(value: Any, *, where: str) -> dict[str, Any]:
    """Return ``value`` as a dict or raise a clear :class:`ScanConfigError`."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ScanConfigError(
            f"'{where}' must be a mapping, got {type(value).__name__}."
        )
    return value


def _reject_unknown_keys(
    mapping: dict[str, Any], allowed: frozenset[str], *, where: str
) -> None:
    """Raise if ``mapping`` carries a key outside ``allowed``."""
    unknown = sorted(set(mapping) - allowed)
    if unknown:
        raise ScanConfigError(
            f"Unknown key(s) under '{where}': {', '.join(unknown)}. "
            f"Allowed keys: {', '.join(sorted(allowed))}."
        )


def _coerce_str_list(value: Any, *, where: str) -> tuple[str, ...]:
    """Coerce a YAML/JSON scalar-or-list into a tuple of non-empty strings."""
    if value is None:
        return ()
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise ScanConfigError(
            f"'{where}' must be a string or a list of strings, "
            f"got {type(value).__name__}."
        )
    out: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise ScanConfigError(
                f"'{where}' entries must be strings, got {type(item).__name__}."
            )
        text = item.strip()
        if text:
            out.append(text)
    return tuple(out)


def _parse_phase_steps(raw: Any) -> dict[str, tuple[str, ...]]:
    """Parse ``phases.steps`` — a mapping of phase id → disabled subphase ids.

    Shape::

        phases:
          steps:
            quick_credential_wins:
              disabled: [timeroast]
            password_spraying:
              disabled: [blank, pre2k]

    Each phase entry is a mapping whose only key is ``disabled`` (a string or a
    list of subphase ids). A phase with no disabled steps is dropped so an empty
    section is equivalent to no section (keeps ``is_default`` honest).
    """
    mapping = _require_mapping(raw, where="phases.steps")
    out: dict[str, tuple[str, ...]] = {}
    for phase_id, value in mapping.items():
        phase_key = str(phase_id).strip()
        if not phase_key:
            continue
        section = _require_mapping(value, where=f"phases.steps.{phase_key}")
        _reject_unknown_keys(
            section, _STEPS_KEYS, where=f"phases.steps.{phase_key}"
        )
        disabled = _coerce_str_list(
            section.get("disabled"),
            where=f"phases.steps.{phase_key}.disabled",
        )
        if disabled:
            out[phase_key] = disabled
    return out


def _parse_phases(raw: Any) -> PhasesConfig:
    mapping = _require_mapping(raw, where="phases")
    _reject_unknown_keys(mapping, _PHASES_KEYS, where="phases")
    disabled = _coerce_str_list(mapping.get("disabled"), where="phases.disabled")
    steps = _parse_phase_steps(mapping.get("steps"))
    return PhasesConfig(disabled=disabled, steps=steps)


def _parse_audit_extras(raw: Any) -> AuditExtrasConfig:
    mapping = _require_mapping(raw, where="audit_extras")
    _reject_unknown_keys(mapping, _AUDIT_EXTRAS_KEYS, where="audit_extras")
    target_scope = (
        str(mapping.get("target_scope", CVE_TARGET_SCOPE_DEFAULT) or CVE_TARGET_SCOPE_DEFAULT)
        .strip()
        .lower()
    )
    if target_scope not in CVE_TARGET_SCOPES:
        raise ScanConfigError(
            f"Invalid audit_extras.target_scope '{target_scope}'. "
            f"Valid values: {', '.join(sorted(CVE_TARGET_SCOPES))}."
        )
    return AuditExtrasConfig(target_scope=target_scope)


def _parse_trust(raw: Any) -> TrustEnumerationConfig:
    mapping = _require_mapping(raw, where="trust_enumeration")
    _reject_unknown_keys(mapping, _TRUST_KEYS, where="trust_enumeration")
    policy = str(
        mapping.get("policy", TRUST_POLICY_INTERACTIVE) or TRUST_POLICY_INTERACTIVE
    ).strip().lower()
    if policy not in TRUST_POLICIES:
        raise ScanConfigError(
            f"Invalid trust_enumeration.policy '{policy}'. "
            f"Valid values: {', '.join(sorted(TRUST_POLICIES))}."
        )
    # Normalize the back-compat alias so every consumer sees the canonical value.
    if policy == TRUST_POLICY_SKIP:
        policy = TRUST_POLICY_ORIGIN_ONLY
    domains = tuple(
        d.lower()
        for d in _coerce_str_list(
            mapping.get("domains"), where="trust_enumeration.domains"
        )
    )
    if policy == TRUST_POLICY_SELECTED and not domains:
        raise ScanConfigError(
            "trust_enumeration.policy is 'selected' but no 'domains' were listed."
        )
    return TrustEnumerationConfig(policy=policy, domains=domains)


def _parse_attack_paths(raw: Any) -> AttackPathsConfig:
    mapping = _require_mapping(raw, where="attack_paths")
    _reject_unknown_keys(mapping, _ATTACK_PATH_KEYS, where="attack_paths")
    policy = str(
        mapping.get("policy", ATTACK_PATH_POLICY_INTERACTIVE)
        or ATTACK_PATH_POLICY_INTERACTIVE
    ).strip().lower()
    if policy not in ATTACK_PATH_POLICIES:
        raise ScanConfigError(
            f"Invalid attack_paths.policy '{policy}'. "
            f"Valid values: {', '.join(sorted(ATTACK_PATH_POLICIES))}."
        )
    selected = _coerce_str_list(
        mapping.get("selected"), where="attack_paths.selected"
    )
    if policy == ATTACK_PATH_POLICY_SELECTED and not selected:
        raise ScanConfigError(
            "attack_paths.policy is 'selected' but no 'selected' entries were listed."
        )
    return AttackPathsConfig(policy=policy, selected=selected)


def _parse_cracking(raw: Any) -> CrackingConfig:
    mapping = _require_mapping(raw, where="cracking")
    _reject_unknown_keys(mapping, _CRACKING_KEYS, where="cracking")
    effort = str(
        mapping.get("effort", CRACKING_EFFORT_DEFAULT) or CRACKING_EFFORT_DEFAULT
    ).strip().lower()
    if effort not in CRACKING_EFFORT_LEVELS:
        raise ScanConfigError(
            f"Invalid cracking.effort '{effort}'. "
            f"Valid values: {', '.join(sorted(CRACKING_EFFORT_LEVELS))}."
        )
    wordlist = str(mapping.get("wordlist") or "").strip()
    return CrackingConfig(effort=effort, wordlist=wordlist)


def _parse_poisoning(raw: Any) -> PoisoningConfig:
    mapping = _require_mapping(raw, where="poisoning")
    _reject_unknown_keys(mapping, _POISONING_KEYS, where="poisoning")
    enabled = mapping.get("enabled")
    if enabled is not None and not isinstance(enabled, bool):
        raise ScanConfigError(
            f"'poisoning.enabled' must be a boolean or absent, "
            f"got {type(enabled).__name__}."
        )
    return PoisoningConfig(enabled=enabled)


def _parse_pivoting(raw: Any) -> PivotingConfig:
    mapping = _require_mapping(raw, where="pivoting")
    _reject_unknown_keys(mapping, _PIVOTING_KEYS, where="pivoting")
    enabled = mapping.get("enabled")
    if enabled is not None and not isinstance(enabled, bool):
        raise ScanConfigError(
            f"'pivoting.enabled' must be a boolean or absent, "
            f"got {type(enabled).__name__}."
        )
    return PivotingConfig(enabled=enabled)


def _parse_writeshare_bait(raw: Any) -> WriteShareBaitConfig:
    mapping = _require_mapping(raw, where="writeshare_bait")
    _reject_unknown_keys(mapping, _WRITESHARE_BAIT_KEYS, where="writeshare_bait")
    enabled = mapping.get("enabled")
    if enabled is not None and not isinstance(enabled, bool):
        raise ScanConfigError(
            f"'writeshare_bait.enabled' must be a boolean or absent, "
            f"got {type(enabled).__name__}."
        )
    return WriteShareBaitConfig(enabled=enabled)


def _parse_durable_changes(raw: Any) -> DurableChangesConfig:
    mapping = _require_mapping(raw, where="durable_changes")
    _reject_unknown_keys(mapping, _DURABLE_CHANGES_KEYS, where="durable_changes")
    policy = mapping.get("machine_account_policy")
    if policy is not None and policy not in ("retain_one", "revert_each_run"):
        raise ScanConfigError(
            "'durable_changes.machine_account_policy' must be 'retain_one' or "
            f"'revert_each_run', got {policy!r}."
        )
    values: dict[str, Optional[bool]] = {}
    for key in ("keep", "allow_ca_key_backup", "auto_revert"):
        value = mapping.get(key)
        if value is not None and not isinstance(value, bool):
            raise ScanConfigError(
                f"'durable_changes.{key}' must be a boolean or absent, "
                f"got {type(value).__name__}."
            )
        values[key] = value
    keep, auto_revert = values.get("keep"), values.get("auto_revert")
    if keep is not None and auto_revert is not None and keep == auto_revert:
        raise ScanConfigError(
            "'durable_changes.keep' and 'durable_changes.auto_revert' contradict each "
            "other; set only 'auto_revert'."
        )
    return DurableChangesConfig(**values, machine_account_policy=policy)


def _parse_cleanup_credential(raw: Any) -> Optional[CleanupCredentialReference]:
    try:
        return parse_cleanup_reference(raw)
    except CleanupCredentialError as exc:
        raise ScanConfigError(str(exc)) from exc


def _parse_agreed_policy(raw: Any) -> Optional[dict[str, Any]]:
    """Parse the ``agreed_policy`` section (disclosure only, never a control)."""
    if raw is None:
        return None
    from adscan_core.scan_policy.agreed import normalize_agreed_policy

    mapping = _require_mapping(raw, where="agreed_policy")
    _reject_unknown_keys(mapping, _AGREED_POLICY_KEYS, where="agreed_policy")
    normalized = normalize_agreed_policy(mapping)
    if normalized is None:
        raise ScanConfigError(
            "'agreed_policy.digest' must be the policy digest ('sha256:<hex>')."
        )
    return normalized


def _parse_run_execution(raw: Any) -> Optional[dict[str, str]]:
    """Parse the ``run_execution`` section (a scheduled run's execution mode)."""
    if raw is None:
        return None
    from adscan_core.scan_policy.execution import (  # noqa: PLC0415
        RUN_EXECUTION_KEYS,
        RUN_EXECUTION_MODES,
        RUN_EXECUTION_REASONS,
        normalize_run_execution,
    )

    mapping = _require_mapping(raw, where="run_execution")
    _reject_unknown_keys(mapping, RUN_EXECUTION_KEYS, where="run_execution")
    normalized = normalize_run_execution(mapping)
    if normalized is None:
        raise ScanConfigError(
            f"'run_execution.mode' must be one of {', '.join(RUN_EXECUTION_MODES)} and "
            f"'run_execution.reason' one of {', '.join(RUN_EXECUTION_REASONS)}."
        )
    return normalized


def _parse_asset_scope(raw: Any) -> Optional[AssetScopeSection]:
    """Parse the ``asset_scope`` section through the shared scope grammar.

    Every entry is validated here, so a syntax error stops the run (exit 2)
    before anything is sent, and names the list and the entry.
    """
    if raw is None:
        return None
    from adscan_core.engagement_scope_model import (  # noqa: PLC0415
        ScopeSyntaxError,
        normalise_scope_domains,
        parse_scope_values,
    )

    mapping = _require_mapping(raw, where="asset_scope")
    _reject_unknown_keys(mapping, ASSET_SCOPE_KEYS, where="asset_scope")
    lists: dict[str, tuple[str, ...]] = {}
    for name in ("allow", "deny"):
        values = _coerce_str_list(mapping.get(name), where=f"asset_scope.{name}")
        # An empty list is meaningful here (the section replaces the recorded
        # scope, so empty lists clear it); only entries that exist are parsed.
        try:
            if values:
                parse_scope_values(values, origin=f"asset_scope.{name}")
        except ScopeSyntaxError as exc:
            raise ScanConfigError(f"Invalid engagement scope entry: {exc}") from exc
        lists[name] = values
    domains: Optional[tuple[str, ...]] = None
    if mapping.get("domains") is not None:
        domain_values = _coerce_str_list(mapping.get("domains"), where="asset_scope.domains")
        try:
            domains = normalise_scope_domains(domain_values)
        except ScopeSyntaxError as exc:
            raise ScanConfigError(f"Invalid engagement scope domain: {exc}") from exc
    dc_access = mapping.get("dc_access")
    if dc_access is not None and str(dc_access).strip().lower() not in ASSET_SCOPE_DC_ACCESS_VALUES:
        raise ScanConfigError(
            f"'asset_scope.dc_access' must be one of {sorted(ASSET_SCOPE_DC_ACCESS_VALUES)}, "
            f"got {dc_access!r}."
        )
    decided_by = str(mapping.get("decided_by") or "scan_configuration").strip()
    if decided_by not in ASSET_SCOPE_DECIDED_BY_VALUES:
        raise ScanConfigError(
            f"'asset_scope.decided_by' must be one of {sorted(ASSET_SCOPE_DECIDED_BY_VALUES)}, "
            f"got {decided_by!r}."
        )
    label = mapping.get("decided_by_label")
    if label is not None and not isinstance(label, str):
        raise ScanConfigError("'asset_scope.decided_by_label' must be a string.")
    return AssetScopeSection(
        allow=lists["allow"],
        deny=lists["deny"],
        domains=domains,
        dc_access=str(dc_access).strip().lower() if dc_access is not None else None,
        decided_by=decided_by,
        decided_by_label=str(label or "")[:200],
    )


def _parse_checks(raw: Any) -> ChecksConfig:
    """Parse the ``checks`` section through the scan-policy SSOT validator."""
    if raw is None:
        return ChecksConfig()
    try:
        return ChecksConfig(definition=parse_policy_definition(raw))
    except ScanPolicyError as exc:
        raise ScanConfigError(str(exc)) from exc


def _parse_pacing(raw: Any) -> PacingBlock:
    """Parse the ``pacing`` section through the pacing SSOT validator."""
    try:
        return parse_pacing_block(raw, source="scan_config")
    except PacingConfigError as exc:
        raise ScanConfigError(str(exc)) from exc


def pacing_section(block: PacingBlock) -> dict[str, Any]:
    """Canonical, non-default form of a parsed ``pacing`` section.

    ``level`` is emitted only when the section named one, so a section carrying
    only a policy ceiling round-trips without turning into an explicit
    ``normal`` request (which would then outrank the workspace's own setting).
    """
    out: dict[str, Any] = {}
    request = block.request
    if request.level_source != "default":
        out["level"] = request.level.value
    if request.overrides:
        out["overrides"] = dict(request.overrides)
    if request.profile is not None:
        out["profile"] = request.profile.to_dict()
    if block.ceiling is not None:
        out["ceiling"] = block.ceiling.to_dict()
    return out


def pacing_request_is_explicit(block: PacingBlock) -> bool:
    """True when the section asked for a level, a knob or a saved profile (not just a ceiling)."""
    return (
        block.request.level_source != "default"
        or bool(block.request.overrides)
        or block.request.profile is not None
    )


def _parse_host_cap(raw: Any) -> int:
    """Parse the top-level ``host_cap`` scalar (a non-negative integer).

    Absent → :data:`HOST_CAP_DEFAULT`. ``0`` is the explicit "unlimited"
    sentinel. A negative or non-integer value fails loud.
    """
    if raw is None:
        return HOST_CAP_DEFAULT
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ScanConfigError(
            f"'host_cap' must be a non-negative integer, got {type(raw).__name__}."
        )
    if raw < 0:
        raise ScanConfigError(
            f"'host_cap' must be >= 0 (0 = unlimited), got {raw}."
        )
    return raw


def parse_scan_config(data: Any) -> ScanConfig:
    """Validate a parsed YAML/JSON object into a :class:`ScanConfig`.

    Args:
        data: The object produced by ``yaml.safe_load`` / ``json.loads``.
            ``None`` or an empty mapping yields :data:`DEFAULT_SCAN_CONFIG`.

    Returns:
        A validated :class:`ScanConfig`.

    Raises:
        ScanConfigError: When the object is not a mapping, carries an unknown
            top-level key, or any section is malformed.
    """
    if data is None:
        return DEFAULT_SCAN_CONFIG
    mapping = _require_mapping(data, where="<root>")
    if not mapping:
        return DEFAULT_SCAN_CONFIG
    _reject_unknown_keys(mapping, _TOP_LEVEL_KEYS, where="<root>")
    return ScanConfig(
        phases=_parse_phases(mapping.get("phases")),
        trust_enumeration=_parse_trust(mapping.get("trust_enumeration")),
        attack_paths=_parse_attack_paths(mapping.get("attack_paths")),
        audit_extras=_parse_audit_extras(mapping.get("audit_extras")),
        host_cap=_parse_host_cap(mapping.get("host_cap")),
        cracking=_parse_cracking(mapping.get("cracking")),
        poisoning=_parse_poisoning(mapping.get("poisoning")),
        pivoting=_parse_pivoting(mapping.get("pivoting")),
        writeshare_bait=_parse_writeshare_bait(mapping.get("writeshare_bait")),
        durable_changes=_parse_durable_changes(mapping.get("durable_changes")),
        checks=_parse_checks(mapping.get("checks")),
        pacing=_parse_pacing(mapping.get("pacing")),
        cleanup_credential=_parse_cleanup_credential(mapping.get("cleanup_credential")),
        agreed_policy=_parse_agreed_policy(mapping.get("agreed_policy")),
        asset_scope=_parse_asset_scope(mapping.get("asset_scope")),
        run_execution=_parse_run_execution(mapping.get("run_execution")),
    )


def load_scan_config(path: str | Path | None) -> ScanConfig:
    """Load and validate a scan-config file (YAML or JSON).

    Args:
        path: Path to the config file. ``None`` or an empty string returns
            :data:`DEFAULT_SCAN_CONFIG` (= today's behavior).

    Returns:
        A validated :class:`ScanConfig`.

    Raises:
        ScanConfigError: When the file is missing, unreadable, not valid
            YAML/JSON, or fails schema validation.
    """
    if not path:
        return DEFAULT_SCAN_CONFIG

    config_path = Path(path)
    if not config_path.is_file():
        raise ScanConfigError(f"Scan config file not found: {config_path}")

    try:
        text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ScanConfigError(
            f"Could not read scan config file {config_path}: {exc}"
        ) from exc

    if not text.strip():
        return DEFAULT_SCAN_CONFIG

    # YAML is a superset of JSON, so yaml.safe_load parses both. We import here
    # so the module stays importable in any context even if PyYAML is absent
    # (it is a hard dependency, but the import is cheap and locally scoped).
    import yaml

    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ScanConfigError(
            f"Scan config file {config_path} is not valid YAML/JSON: {exc}"
        ) from exc

    return parse_scan_config(data)
