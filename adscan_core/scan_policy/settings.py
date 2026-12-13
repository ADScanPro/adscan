"""Scan-policy behaviour settings: how a scan works, decided by the active policy.

The check toggles decide WHAT may run. These settings decide HOW the scan
behaves around them: what it aims at, how far it reaches on its own, what the
operator is asked and what each prompt preselects. Before they existed every
one of these behaviours was a comparison against the binary workspace type
(``ctf`` / ``audit``), so a custom policy could not change any of them.

Each setting declares one value per environment, and may declare a different
one per BASE where two built-ins of the same environment genuinely differ (the
downloaded-file settings: Audit and Production-sensitive are both for a real
environment and keep copies for different lengths of time). The built-ins carry
no explicit settings, so each resolves to its base's value, else its
environment's: exactly the behaviour the workspace type used to select, and the
disclosure of a built-in still reports nothing changed. A custom policy
overrides any setting in its ``settings`` block, within the values its
environment allows (a policy for a real environment never expands the scope on
its own, never plants bait unattended and never sends a hash to an online lookup
without asking).

A setting is usually a choice from a fixed list. One that is genuinely a
quantity declares a :class:`NumberRange` instead and stores its value as the
canonical decimal string, so the policy block, its digest and the saved YAML
keep the one ``{key: value}`` shape every surface already reads.

Read a setting through :func:`policy_setting` (a shell) or
:func:`setting_value` (a definition). A new behaviour that would branch on the
workspace type is added here instead; the structural test
``tests/unit/scan_policy/test_no_workspace_type_decisions.py`` fails CI when a
new type comparison appears outside its allow-list.

Stdlib only; never imports ``adscan_internal``.

Design: docs/superpowers/specs/2026-11-05-scan-policy-settings-replace-workspace-type.md
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from adscan_core.scan_policy.account_effects import GROUP_DIRECTORY_CHANGES
from adscan_core.downloaded_file_retention import (
    KEEP_ALL,
    KEEP_EVIDENCE_ONLY,
    KEEP_NOTHING,
    KEEP_REVIEWABLE,
    MAX_EXPIRY_DAYS,
    SMALL_BINARY_MAX_BYTES,
)

_LAB = "lab"
_REAL = "real"

# ── Setting keys and values ──────────────────────────────────────────────────
OBJECTIVE = "objective"
OBJECTIVE_DOMAIN_COMPROMISE = "domain_compromise"
OBJECTIVE_FULL_ASSESSMENT = "full_assessment"

SCOPE_EXPANSION = "scope_expansion"
SCOPE_EXPANSION_AUTOMATIC = "automatic"
SCOPE_EXPANSION_ASK = "ask"

DEFAULT_REACH = "default_reach"
DEFAULT_REACH_WIDE = "wide"
DEFAULT_REACH_BOUNDED = "bounded"

OPERATOR_PROMPTS = "operator_prompts"
OPERATOR_PROMPTS_ANSWER_DEFAULTS = "answer_defaults"
OPERATOR_PROMPTS_ASK = "ask"

CRACKING_WORDLIST = "cracking_wordlist"
CRACKING_WORDLIST_ROCKYOU = "rockyou"
CRACKING_WORDLIST_REAL_WORLD = "real_world"

CRACKING_EFFORT = "cracking_effort"
CRACKING_EFFORT_FAST = "fast"
CRACKING_EFFORT_BALANCED = "balanced"
CRACKING_EFFORT_THOROUGH = "thorough"

# Which languages' password habits the cracking and spraying candidates
# include, besides English (decided 2026-11-18). One choice per locale of the
# directory-locale registry (``adscan_core.directory_locale``), so a new locale
# needs no change here. Read by the environment language profile
# (``adscan_internal.services.environment_language_profile``), which always
# runs detection: with nothing chosen it decides alone; ``add`` uses the chosen
# languages together with the detected ones; ``only`` uses exactly the chosen
# ones plus English and reports what it detected without using it. A language
# only adds offline cracking candidates and reorders spray candidates; it never
# raises how many sign-in attempts a spray makes, so every environment allows
# every value.
ENVIRONMENT_LANGUAGES = "environment_languages"
ENVIRONMENT_LANGUAGES_MODE = "environment_languages_mode"
ENVIRONMENT_LANGUAGES_ADD = "add"
ENVIRONMENT_LANGUAGES_ONLY = "only"

# The single-choice setting it replaced (auto, off, or one pack code). Read
# only to migrate a saved policy (:func:`migrate_legacy_settings`).
LEGACY_PASSWORD_LANGUAGE = "password_language"
LEGACY_PASSWORD_LANGUAGE_AUTO = "auto"
LEGACY_PASSWORD_LANGUAGE_OFF = "off"

ONLINE_HASH_LOOKUP = "online_hash_lookup"
ONLINE_HASH_LOOKUP_ON = "on"
ONLINE_HASH_LOOKUP_OFF = "off"
# Retired 2026-11-27 (Decide-during-scan asks only attack-step execution and
# trusted-domain scope, so an "ask" here never fired a runtime prompt). Kept only
# so a saved policy that stored it still loads: it is recognised as a dropped
# value, migrated to the environment's default (``on`` for a lab, ``off`` for a
# real environment) and announced with a one-line notice. Never offered as a
# choice. See :func:`settings_migration_notice`.
ONLINE_HASH_LOOKUP_ASK = "ask"

POISONING = "poisoning"
POISONING_ON = "on"
POISONING_OFF = "off"

WRITESHARE_BAIT = "writeshare_bait"
WRITESHARE_BAIT_AUTOMATIC = "automatic"
WRITESHARE_BAIT_OFF = "off"
# Retired 2026-11-27, same reason as :data:`ONLINE_HASH_LOOKUP_ASK`. Kept only to
# recognise and migrate a saved policy that stored it (to ``off`` for a real
# environment, its environment's default otherwise).
WRITESHARE_BAIT_ASK = "ask"

REMOTE_EXECUTION = "remote_execution"
REMOTE_EXECUTION_SPEED = "speed"
REMOTE_EXECUTION_LOW_FOOTPRINT = "low_footprint"

# What a scan leaves in the directory. Read by
# ``adscan_internal.services.durable_change_policy`` (reversion, CA key backup)
# and ``machine_account_provisioning_service`` (the retained account), below an
# explicit per-run choice (scan config, ``set auto_revert``, ``--auto-revert``,
# the ``ADSCAN_*`` env overrides), which still wins.
AUTO_REVERT = "auto_revert"
AUTO_REVERT_ON = "on"
AUTO_REVERT_OFF = "off"

#: Whether a step whose change no account known before the scan can undo is on
#: BY DEFAULT (a ``reverted_when_permitted`` technique, a write on an object
#: protected by AdminSDHolder, an account effect switch). It governs defaults
#: only, decided when the policy is resolved (``resolve_policy``): an explicit
#: choice always wins and nothing re-decides at run time.
UNREVERTABLE_CHANGES = "unrevertable_changes"
UNREVERTABLE_CHANGES_SKIP = "skip"
UNREVERTABLE_CHANGES_LIST = "list_for_manual_cleanup"

MACHINE_ACCOUNT = "machine_account"
MACHINE_ACCOUNT_REVERT_EACH_RUN = "revert_each_run"
MACHINE_ACCOUNT_RETAIN_ONE = "retain_one"

CA_KEY_BACKUP = "ca_key_backup"
CA_KEY_BACKUP_OFF = "off"
CA_KEY_BACKUP_ON = "on"

# What the file reviews keep of the copies they made, and for how long (founder
# decision 2026-11-17). Read by
# ``adscan_internal.services.share_content_retention``; the behaviour itself
# lives in ``adscan_core.downloaded_file_retention``.
DOWNLOADED_FILES = "downloaded_files"
DOWNLOADED_FILE_EXPIRY = "downloaded_file_expiry"

# How many credentials a DCSync replicates (founder decision 2026-11-26). The
# full scope replicates every account, as before. The targeted scope replicates
# only what the post-compromise collector needs that the assessment does not
# already hold: krbtgt (the proof of the replication right), plus one usable
# Domain Admin for the directory and one MSSQL sysadmin (a Domain Admin is not a
# SQL sysadmin by default), each only when a durable credential for one is not
# already held and, for the sysadmin, only when the domain has MSSQL sysadmin
# sources. Read by the DCSync replication-scope SSOT
# (``adscan_internal.services.dcsync_replication_scope``) through
# :func:`dcsync_scope`; the per-object DRSUAPI replication already supports a
# targeted account set, so the full NTDS walk and the noise of re-cracking every
# hash are avoided without a subprocess tool.
DCSYNC_SCOPE = "dcsync_scope"
DCSYNC_SCOPE_FULL = "full"
DCSYNC_SCOPE_TARGETED = "targeted"

# Whether the post-compromise route phase runs at all (founder decision
# 2026-11-26). Distinct from its route LIMIT below: the limit's ``0`` means
# "every route" and cannot double as "off", so the on/off is its own setting.
# When off, ADscan does not execute the routes the other accounts have to the
# domain after it falls; those routes are still mapped and reported. Turning it
# ON requires full DCSync (:data:`DCSYNC_SCOPE_FULL`), because the phase
# executes other accounts' routes and needs the credentials a full replication
# recovers; the coupling is enforced once in the policy model
# (:func:`settings_coupling_error`). Applies only to a full assessment (a
# domain-compromise objective stops at compromise, so the phase never runs).
# Read by ``adscan.py`` through :func:`post_compromise_phase_enabled`.
POST_COMPROMISE_PHASE = "post_compromise_phase"
POST_COMPROMISE_PHASE_ON = "on"
POST_COMPROMISE_PHASE_OFF = "off"

# How many routes the post-compromise phase validates (founder decision
# 2026-11-17). Once a full assessment holds the domain, it executes every
# route from the other accounts to the domain; this caps how many, ``0``
# (or ``all``) meaning every one. A route the cap leaves out is declared on
# the route, never dropped silently. Read by ``adscan.py`` (the post-compromise
# phase) through :func:`post_compromise_route_limit`.
POST_COMPROMISE_ROUTES = "post_compromise_routes"
POST_COMPROMISE_ROUTES_MAX = 1000

# How long an unattended scan waits, at its end, for the password cracks still
# running in the background before it validates what they recovered and writes
# its report (founder decision 2026-11-20). A crack that finishes within the wait
# reaches the attack graph, the credential testing record and the report of this
# scan; one still running afterwards is stopped when the session ends and only
# its record is kept. ``0`` does not wait. Ignored by an interactive ``adscan
# start``, whose cracks reach the prompt as they finish. Read by
# ``adscan_internal.services.background_jobs.scan_seam`` through
# :func:`background_crack_wait_minutes`.
BACKGROUND_CRACK_WAIT = "background_crack_wait"
BACKGROUND_CRACK_WAIT_MAX = 1440
# What happens to the cracks still running once the wait is over (founder
# decision 2026-11-24, spec 2026-11-20 section 10.2): ``stop`` them (a bare
# number, the meaning every value saved before the mode existed keeps), or
# ``continue`` password recovery after the scan, owned by the platform's worker.
# Stored as a suffix of the same value (``"30:continue"``), so the setting keeps
# one key. Read through :func:`background_crack_after_wait`.
BACKGROUND_CRACK_AFTER_WAIT_STOP = "stop"
BACKGROUND_CRACK_AFTER_WAIT_CONTINUE = "continue"

# Whether a re-scan repeats password tests whose answer cannot have changed
# (the credential testing ledger, adscan_core.credential_ledger). ``skip``
# leaves out what an earlier scan already ran against an account whose password
# is provably unchanged; ``retest`` runs everything again, for an assessment
# that must start from zero. Read by
# ``adscan_internal.services.credential_ledger_state``.
RETEST_UNCHANGED_PASSWORDS = "retest_unchanged_passwords"
RETEST_UNCHANGED_PASSWORDS_SKIP = "skip"
RETEST_UNCHANGED_PASSWORDS_RETEST = "retest"

# How long ADscan will BLOCK, waiting for a computer to apply a planted Group
# Policy change (the GPOImmediateTask attack step), before it reverts and settles
# the step honestly. A computer applies policy at its own refresh interval; when
# that interval plus its random offset is longer than this cap, ADscan does not
# plant and the step is declared not executed. Read by the GPOImmediateTask executor
# through :func:`gpo_applies_to_wait_cap_minutes`. (Founder decision 2026-11-23.)
GPO_APPLIES_TO_WAIT_CAP = "gpo_applies_to_wait_cap"
GPO_APPLIES_TO_WAIT_CAP_DEFAULT_MINUTES = 20
GPO_APPLIES_TO_WAIT_CAP_MAX_MINUTES = 120

# Whether ADscan may FORCE the target's Group Policy refresh (the Invoke-GPUpdate
# equivalent: a short-lived native scheduled task running ``gpupdate /force``)
# instead of waiting for the next background refresh, so a member computer with a
# 90-120 minute window can be validated. Forcing a refresh applies ALL pending
# policy on that computer, so it is off for a production-sensitive environment.
# (Founder decision 2026-11-23.) Read by the GPOImmediateTask executor through
# :func:`force_gpo_refresh_enabled`.
FORCE_GPO_REFRESH = "force_gpo_refresh"
FORCE_GPO_REFRESH_ON = "on"
FORCE_GPO_REFRESH_OFF = "off"


# The AD CS ESC8 (web-enrollment relay) step relays the coerced DC's
# authentication to the CA over NTLM by default, and over Kerberos when the
# target has NTLM disabled. The Kerberos variant uses the CredMarshalTargetInfo
# DNS-prefix trick, which writes a short-lived ADIDNS record in the client's DNS
# (removed after, recorded in the change ledger as ``dns_record_added``). The
# NTLM variant writes no DNS record. This setting lets a policy refuse the
# Kerberos variant while still allowing the NTLM one, so an environment that
# forbids any DNS write still proves the NTLM ESC8 path. Read by the ESC8
# executor through :func:`esc8_kerberos_relay_allowed`.
ESC8_KERBEROS_RELAY = "esc8_kerberos_relay"
ESC8_KERBEROS_RELAY_ALLOW = "allow"
ESC8_KERBEROS_RELAY_REFUSE = "refuse"


# ── Setting placement (where a setting lives in the editor and disclosure) ────
# Every setting is placed at the lowest level it belongs to (design
# 2026-11-27-scan-policy-editor-settings-by-family-and-inline-scope, Decision 1):
#
# * ``global`` — scan-wide posture, or a setting that spans many families.
# * ``step:<check_id>`` — a parameter of exactly ONE check. Shown only when that
#   check is enabled.
# * ``family:<family_id>`` — shared by several checks of one family. Shown when
#   any check of that family is enabled.
#
# The owner ids below are verified against the real check registry
# (``registry_data.py``) and the family taxonomy (``families.py``); a structural
# test fails CI if one stops naming a real check or family.
PLACEMENT_GLOBAL = "global"
_PLACEMENT_STEP_PREFIX = "step:"
_PLACEMENT_FAMILY_PREFIX = "family:"

#: The DCSync attack step (``DCSYNC_SCOPE`` parameterises its replication scope).
PLACEMENT_STEP_DCSYNC = "step:dcsync"
#: The Group Policy write / GPOImmediateTask step (the wait cap and force-refresh
#: both govern how it is validated).
PLACEMENT_STEP_GPO_WRITE = "step:grouppolicyabuse"
#: AD CS ESC5, whose execution copies the CA private key (``CA_KEY_BACKUP``).
PLACEMENT_STEP_CA_KEY_BACKUP = "step:adcsesc5"
#: AD CS ESC8 (web-enrollment relay), whose Kerberos variant writes a DNS record
#: (``ESC8_KERBEROS_RELAY`` governs whether that variant may run).
PLACEMENT_STEP_ESC8 = "step:adcsesc8"
#: Kerberos delegation and trusts (RBCD and S4U both mint a computer account, so
#: the machine-account lifecycle is a family setting, not a per-step one).
PLACEMENT_FAMILY_DELEGATION_TRUSTS = "family:delegation_trusts"
#: Coercion, poisoning and NTLM relay (the poisoning listener and the
#: writable-share bait both belong here).
PLACEMENT_FAMILY_COERCION_RELAY = "family:coercion_relay"

PLACEMENT_KIND_GLOBAL = "global"
PLACEMENT_KIND_STEP = "step"
PLACEMENT_KIND_FAMILY = "family"


def placement_kind(placement: str) -> str:
    """``"global"``, ``"step"`` or ``"family"`` for a placement string."""
    token = str(placement or PLACEMENT_GLOBAL)
    if token.startswith(_PLACEMENT_STEP_PREFIX):
        return PLACEMENT_KIND_STEP
    if token.startswith(_PLACEMENT_FAMILY_PREFIX):
        return PLACEMENT_KIND_FAMILY
    return PLACEMENT_KIND_GLOBAL


def placement_owner_id(placement: str) -> str:
    """The owner the placement names: the full ``step:<id>`` check id, the bare
    ``<family_id>`` for a family, or ``""`` for a global placement."""
    kind = placement_kind(placement)
    if kind == PLACEMENT_KIND_STEP:
        return str(placement)
    if kind == PLACEMENT_KIND_FAMILY:
        return str(placement).split(":", 1)[1]
    return ""


@dataclass(frozen=True)
class NumberRange:
    """A setting that is a quantity rather than a choice from a list.

    Attributes:
        minimum: The smallest value accepted.
        maximum: The largest value accepted.
        unit: The plural noun the value counts (``"days"``).
        zero_label: How ``0`` reads when it means "no limit" (``""`` when zero
            is an ordinary quantity).
    """

    minimum: int
    maximum: int
    unit: str
    zero_label: str = ""
    #: Words accepted for ``0`` in a policy file (``all`` for "every route").
    zero_aliases: tuple[str, ...] = ()
    #: Optional ``(value, label, description)`` modes a quantity may carry as a
    #: ``"<number>:<mode>"`` suffix (``"30:continue"``). The FIRST mode is the
    #: default and is stored bare (``"30"``), so a value saved before the setting
    #: had modes keeps its meaning. Empty means the setting is a plain number.
    modes: tuple[tuple[str, str, str], ...] = ()

    @property
    def default_mode(self) -> str:
        """The mode a bare number means (``""`` when the setting has no modes)."""
        return self.modes[0][0] if self.modes else ""

    def _split(self, value: Any) -> tuple[str, str] | None:
        """``(number token, mode)`` of a value, or ``None`` when its mode is unknown."""
        token = str(value if value is not None else "").strip()
        number_token, sep, mode = token.partition(":")
        if not sep:
            return token, self.default_mode
        mode = mode.strip().lower()
        if not self.modes or mode not in {m for m, _label, _desc in self.modes}:
            return None
        return number_token.strip(), mode

    def parse_mode(self, value: Any) -> str:
        """The mode of ``value`` (the default mode for a bare or unreadable value)."""
        split = self._split(value)
        return split[1] if split is not None else self.default_mode

    def parse(self, value: Any) -> int | None:
        """``value`` as a whole number in range, or ``None`` when it is neither.

        A value carrying a declared mode suffix parses to its number; an
        undeclared suffix is not a value of the setting.
        """
        split = self._split(value)
        if split is None:
            return None
        token = split[0]
        if token.lower() in self.zero_aliases and self.minimum <= 0 <= self.maximum:
            return 0
        if token[:1] in {"+", "-"}:
            sign, digits = token[0], token[1:]
        else:
            sign, digits = "+", token
        if not digits or not (digits.isascii() and digits.isdigit()):
            return None
        number = int(digits) if sign == "+" else -int(digits)
        if number < self.minimum or number > self.maximum:
            return None
        return number

    def normalize(self, value: Any) -> str:
        """The canonical stored form: ``"<n>"`` for the default mode, else ``"<n>:<mode>"``."""
        number = self.parse(value)
        if number is None:
            return str(value)
        mode = self.parse_mode(value)
        if not self.modes or mode == self.default_mode:
            return str(number)
        return f"{number}:{mode}"

    def label(self, value: Any) -> str:
        """How a value reads for a person (``"30 days"``, ``"1 day"``, zero's label)."""
        number = self.parse(value)
        if number is None:
            return str(value)
        if number == 0 and self.zero_label:
            text = self.zero_label
        else:
            unit = self.unit[:-1] if number == 1 and self.unit.endswith("s") else self.unit
            text = f"{number} {unit}"
        if self.modes:
            mode = self.parse_mode(value)
            mode_label = next((label for m, label, _d in self.modes if m == mode), mode)
            text = f"{text} ({mode_label[:1].lower()}{mode_label[1:]})"
        return text

    def to_dict(self) -> dict[str, Any]:
        return {
            "minimum": int(self.minimum),
            "maximum": int(self.maximum),
            "unit": self.unit,
            "zero_label": self.zero_label,
            "zero_aliases": list(self.zero_aliases),
            # ``[]`` for a plain number. The first mode is the default, stored
            # bare; any other is stored as ``"<n>:<mode>"``.
            "modes": [
                {"value": value, "label": label, "description": description}
                for value, label, description in self.modes
            ],
        }


@dataclass(frozen=True)
class PolicySetting:
    """One behaviour setting.

    Attributes:
        key: The YAML / API key.
        label: Client-facing name.
        description: One sentence on what the setting changes.
        choices: ``(value, label, description)`` in display order. Empty for a
            setting that carries a ``number`` instead.
        lab_default: The value a lab policy uses unless it sets one.
        real_default: The value a policy for a real environment uses.
        real_values: The values a policy for a real environment may set (the
            safety floor). Empty means every choice.
        base_values: The values a policy on a given BASE may set, narrower
            than its environment's (Production-sensitive promises to change
            nothing, so it never lists a change for manual cleanup). A value
            outside them reads as the base's default, like a value outside
            ``real_values``. Empty means the environment's set.
        base_defaults: The value a given BASE uses when the policy sets none,
            for the settings where two built-ins of one environment differ.
            Falls back to the environment's default.
        number: Declared when the setting is a quantity; its value is then any
            whole number in range, stored as its canonical decimal string.
        applies_when: ``{setting key: value}`` the policy must also have for this
            setting to mean anything (the post-compromise route limit only
            under a full assessment). A setting that does not apply is not
            shown, not disclosed and not read. Empty means always.
        attended_note: Set on a setting that only governs UNATTENDED execution
            (a run where the policy, not a person, decides each attack step).
            Under a policy that leaves each step to an operator the setting is
            ignored, and this note is what every surface prints instead of its
            value.
        multi: The value is a SET of choices, stored as their values joined by
            commas in choice order (``"es,fr"``), so the policy block keeps its
            one ``{key: value}`` string shape.
        empty_label: For a ``multi`` setting, how no choice at all reads
            (``""`` is then a value of the setting).
        group: The editor group the setting is shown under (``""``: the
            general behaviour list). Labels in ``account_effects.GROUP_LABELS``.
        default_note: Shown beside the default when the default a policy
            inherits is not fixed by its environment alone (an effect switch
            whose Audit default follows what the cleanup account can undo).
        placement: Where the setting lives: :data:`PLACEMENT_GLOBAL` (scan-wide),
            ``step:<check_id>`` (a parameter of one check, shown only when it is
            enabled) or ``family:<family_id>`` (shared by a family, shown when
            any of its checks is enabled). See :func:`placement_kind`.
        editor_hidden: A retired setting kept only so a policy saved with it
            still loads and still behaves as saved. The editor, the CLI
            walkthrough and the disclosure leave it out unless the policy
            explicitly stores a value other than its default (then it is shown,
            so the operator can see and reset what the policy does). See
            :meth:`offered`.
    """

    key: str
    label: str
    description: str
    choices: tuple[tuple[str, str, str], ...]
    lab_default: str
    real_default: str
    real_values: tuple[str, ...] = ()
    base_defaults: Mapping[str, str] = field(default_factory=dict)
    base_values: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    number: NumberRange | None = None
    applies_when: Mapping[str, str] = field(default_factory=dict)
    attended_note: str = ""
    multi: bool = False
    empty_label: str = ""
    group: str = ""
    default_note: str = ""
    placement: str = PLACEMENT_GLOBAL
    editor_hidden: bool = False

    def offered(
        self, explicit: Mapping[str, Any] | None, environment: str | None, base: str | None = None
    ) -> bool:
        """Whether the editor, the CLI walkthrough and the disclosure show this setting.

        Always, unless it is :attr:`editor_hidden`; a hidden one only when the
        policy's ``explicit`` block stores a value other than the default it
        would inherit (an older saved policy keeps showing what it does).
        """
        if not self.editor_hidden:
            return True
        block = migrate_legacy_settings(explicit) if isinstance(explicit, Mapping) else {}
        raw = str(block.get(self.key) or "").strip().lower()
        if not raw or not self.allows(raw, environment, base):
            return False
        return self.normalize(raw) != self.normalize(self.default_for(environment, base))

    def _tokens(self, value: Any) -> list[str] | None:
        """A ``multi`` value's choices, or ``None`` when it is not a valid set."""
        if isinstance(value, (list, tuple, set, frozenset)):
            raw = [str(item) for item in value]
        else:
            raw = str(value if value is not None else "").split(",")
        tokens = [token.strip().lower() for token in raw if token.strip()]
        if len(tokens) != len(set(tokens)):
            return None
        return tokens

    def applies(self, values: Mapping[str, Any]) -> bool:
        """Whether this setting means anything given the policy's other ``values``."""
        return all(
            str(values.get(key) or "") == str(expected)
            for key, expected in self.applies_when.items()
        )

    @property
    def values(self) -> tuple[str, ...]:
        return tuple(value for value, _label, _description in self.choices)

    def allowed_for(self, environment: str | None, base: str | None = None) -> tuple[str, ...]:
        """The values a policy for ``environment`` (on ``base``) may set (``()`` for a quantity)."""
        if environment == _LAB or not self.real_values:
            allowed = self.values
        else:
            allowed = self.real_values
        narrowed = self.base_values.get(str(base)) if base else None
        if narrowed:
            allowed = tuple(v for v in allowed if v in narrowed)
        return allowed

    def accepts(self, value: Any) -> bool:
        """Whether ``value`` is a value of this setting at all."""
        if self.number is not None:
            return self.number.parse(value) is not None
        if self.multi:
            tokens = self._tokens(value)
            if tokens is None:
                return False
            if not tokens:
                return bool(self.empty_label)
            return all(token in self.values for token in tokens)
        return str(value) in self.values

    def allows(self, value: Any, environment: str | None, base: str | None = None) -> bool:
        """Whether a policy for ``environment`` (on ``base``) may set ``value``."""
        if self.number is not None:
            return self.accepts(value)
        if self.multi:
            allowed = self.allowed_for(environment, base)
            tokens = self._tokens(value)
            return self.accepts(value) and all(token in allowed for token in tokens or ())
        return str(value) in self.allowed_for(environment, base)

    def normalize(self, value: Any) -> str:
        """The canonical stored form of a value this setting accepts."""
        if self.number is not None:
            return self.number.normalize(value)
        if self.multi:
            tokens = self._tokens(value)
            if tokens is None:
                return str(value)
            chosen = set(tokens)
            return ",".join(choice for choice in self.values if choice in chosen)
        return str(value)

    def selected(self, value: Any) -> tuple[str, ...]:
        """A ``multi`` value's choices, in choice order (``()`` for none)."""
        normalized = self.normalize(value)
        return tuple(token for token in normalized.split(",") if token)

    def default_for(self, environment: str | None, base: str | None = None) -> str:
        """The value a policy on ``base`` for ``environment`` uses when it sets none."""
        if base:
            declared = self.base_defaults.get(str(base))
            if declared is not None:
                return declared
        return self.lab_default if environment == _LAB else self.real_default

    def value_label(self, value: str) -> str:
        if self.number is not None:
            return self.number.label(value)
        if self.multi:
            picked = self.selected(value)
            if not picked:
                return self.empty_label or str(value)
            labels = {choice: label for choice, label, _description in self.choices}
            return ", ".join(labels.get(token, token) for token in picked)
        for choice, label, _description in self.choices:
            if choice == value:
                return label
        return value


def _environment_language_choices() -> tuple[tuple[str, str, str], ...]:
    """One choice per registered directory locale, in registry order."""
    from adscan_core.directory_locale.registry import directory_locales  # noqa: PLC0415

    return tuple(
        (
            locale.code.lower(),
            locale.english_name,
            f"Adds {locale.english_name} password habits to the candidates.",
        )
        for locale in directory_locales()
    )


#: How the default of an effect switch that depends on the cleanup account reads
#: in the editor and ``policy show``.
ACCOUNT_EFFECT_DEFAULT_NOTE = (
    "On by default in Lab / CTF, off in Production-sensitive. In Audit it is on by "
    "default only when the cleanup account you supply is verified before the scan to "
    "be able to undo the change. Turning it on yourself always runs the step, and a "
    "change no account can undo is listed for your team to remove."
)

#: ``policy show`` value of such a switch a real-environment policy leaves at its
#: default (the resolved policy states the answer for the run).
REVERT_DEPENDENT_DEFAULT_LABEL = "Allowed when an account known before the scan can undo it"


def _account_effect_settings() -> tuple[PolicySetting, ...]:
    """The "Accounts and privileges" switches, one per account effect."""
    from adscan_core.scan_policy.account_effects import (  # noqa: PLC0415
        ACCOUNT_EFFECTS,
        BASES_EFFECTS_OFF,
        EFFECT_OFF,
        EFFECT_ON,
        GROUP_ACCOUNTS_AND_PRIVILEGES,
        REVERT_NEVER,
        REVERT_RIGHTS,
    )

    return tuple(
        PolicySetting(
            key=effect.key,
            label=effect.label,
            description=effect.description,
            choices=(
                (EFFECT_ON, "Allowed", "Steps that produce this change run."),
                (
                    EFFECT_OFF,
                    "Not allowed",
                    "Steps that would produce this change are not executed, and the "
                    "report says which setting kept them from running.",
                ),
            ),
            lab_default=EFFECT_ON,
            # Never fully undone (the SDProp residue): off unless chosen.
            real_default=EFFECT_OFF if effect.revert_mode == REVERT_NEVER else EFFECT_ON,
            base_defaults={base: EFFECT_OFF for base in sorted(BASES_EFFECTS_OFF)},
            group=GROUP_ACCOUNTS_AND_PRIVILEGES,
            default_note=(
                ACCOUNT_EFFECT_DEFAULT_NOTE if effect.revert_mode == REVERT_RIGHTS else ""
            ),
        )
        for effect in ACCOUNT_EFFECTS
    )


SETTINGS: tuple[PolicySetting, ...] = (
    PolicySetting(
        key=OBJECTIVE,
        label="Objective",
        description=(
            "What the scan works towards, control of the domain or every exposure "
            "ADscan can assess."
        ),
        choices=(
            (
                OBJECTIVE_DOMAIN_COMPROMISE,
                "Domain compromise",
                "Stops the work a compromised domain makes redundant, skips "
                "unauthenticated enumeration once a credential works and leaves out "
                "the phases that only report exposure.",
            ),
            (
                OBJECTIVE_FULL_ASSESSMENT,
                "Full assessment",
                "Keeps assessing after the domain is compromised and runs every "
                "exposure phase, CVE verification and directory hygiene included.",
            ),
        ),
        lab_default=OBJECTIVE_DOMAIN_COMPROMISE,
        real_default=OBJECTIVE_FULL_ASSESSMENT,
    ),
    PolicySetting(
        key=SCOPE_EXPANSION,
        label="Scope expansion",
        description=(
            "Whether ADscan opens pivots, follows trusted domains and widens the "
            "attack-path search on its own."
        ),
        choices=(
            (
                SCOPE_EXPANSION_AUTOMATIC,
                "Automatic",
                "Opens pivots and follows newly found trusted domains without asking.",
            ),
            (
                SCOPE_EXPANSION_ASK,
                "Ask first",
                "Asks before reaching a network or a domain that was not in the "
                "original scope.",
            ),
        ),
        lab_default=SCOPE_EXPANSION_AUTOMATIC,
        real_default=SCOPE_EXPANSION_ASK,
        real_values=(SCOPE_EXPANSION_ASK,),
    ),
    PolicySetting(
        key=DEFAULT_REACH,
        label="Default reach",
        description=(
            "How much ADscan selects for you when a step offers a choice of targets "
            "or depth."
        ),
        choices=(
            (
                DEFAULT_REACH_WIDE,
                "Wide",
                "Preselects every share, every analysis phase and every host a step "
                "can reach.",
            ),
            (
                DEFAULT_REACH_BOUNDED,
                "Bounded",
                "Preselects the highest-risk targets and the lighter analysis phases. "
                "The rest stays one choice away.",
            ),
        ),
        lab_default=DEFAULT_REACH_WIDE,
        real_default=DEFAULT_REACH_BOUNDED,
    ),
    PolicySetting(
        key=OPERATOR_PROMPTS,
        label="Operator prompts",
        description="Whether an interactive scan asks its questions or takes their defaults.",
        choices=(
            (
                OPERATOR_PROMPTS_ANSWER_DEFAULTS,
                "Take the defaults",
                "Starts in auto mode, so each question takes its default answer.",
            ),
            (
                OPERATOR_PROMPTS_ASK,
                "Ask",
                "Asks the operator each question.",
            ),
        ),
        lab_default=OPERATOR_PROMPTS_ANSWER_DEFAULTS,
        real_default=OPERATOR_PROMPTS_ASK,
    ),
    PolicySetting(
        key=CRACKING_WORDLIST,
        label="Cracking wordlist",
        description="The wordlist password cracking starts from.",
        choices=(
            (
                CRACKING_WORDLIST_ROCKYOU,
                "Public breach list",
                "rockyou, where most lab passwords come from.",
            ),
            (
                CRACKING_WORDLIST_REAL_WORLD,
                "Real-world base",
                "A curated base of corporate passwords, and the operator chooses the "
                "wordlist.",
            ),
        ),
        lab_default=CRACKING_WORDLIST_ROCKYOU,
        real_default=CRACKING_WORDLIST_REAL_WORLD,
    ),
    PolicySetting(
        key=CRACKING_EFFORT,
        label="Cracking effort",
        description="How long password cracking keeps trying before it stops.",
        choices=(
            (CRACKING_EFFORT_FAST, "Fast", "A few seconds per hash type."),
            (CRACKING_EFFORT_BALANCED, "Balanced", "Adds rules within a bounded time."),
            (CRACKING_EFFORT_THOROUGH, "Thorough", "The full rule ladder."),
        ),
        lab_default=CRACKING_EFFORT_FAST,
        real_default=CRACKING_EFFORT_BALANCED,
    ),
    PolicySetting(
        key=ENVIRONMENT_LANGUAGES,
        label="Environment languages",
        description=(
            "The languages whose password habits cracking and spraying use, besides "
            "English. Leave it empty and ADscan detects them from the directory: the "
            "accounts' countries, phone codes and language settings, and the language "
            "of names and descriptions. A language never adds a sign-in attempt."
        ),
        choices=_environment_language_choices(),
        lab_default="",
        real_default="",
        multi=True,
        empty_label="Detected automatically",
    ),
    PolicySetting(
        key=ENVIRONMENT_LANGUAGES_MODE,
        label="Languages chosen",
        description="How the languages chosen above combine with the ones ADscan detects.",
        choices=(
            (
                ENVIRONMENT_LANGUAGES_ADD,
                "Add to detection",
                "Uses the chosen languages together with the ones the directory shows.",
            ),
            (
                ENVIRONMENT_LANGUAGES_ONLY,
                "Only these",
                "Uses only the chosen languages, plus English. What the directory shows "
                "is still reported, not used.",
            ),
        ),
        lab_default=ENVIRONMENT_LANGUAGES_ADD,
        real_default=ENVIRONMENT_LANGUAGES_ADD,
    ),
    PolicySetting(
        key=ONLINE_HASH_LOOKUP,
        label="Online hash lookup",
        description=(
            "Whether a recovered hash may be looked up in a public online database."
        ),
        choices=(
            (ONLINE_HASH_LOOKUP_ON, "On", "Looks hashes up without asking."),
            (ONLINE_HASH_LOOKUP_OFF, "Off", "No hash leaves the scanner."),
        ),
        lab_default=ONLINE_HASH_LOOKUP_ON,
        # A saved policy for a real environment never sends a hash to an online
        # service on its own, so it may only turn the lookup off.
        real_default=ONLINE_HASH_LOOKUP_OFF,
        real_values=(ONLINE_HASH_LOOKUP_OFF,),
    ),
    PolicySetting(
        key=RETEST_UNCHANGED_PASSWORDS,
        label="Unchanged passwords",
        description=(
            "Whether a new scan of the workspace repeats the password tests an earlier "
            "scan already ran against an account whose password has not changed since."
        ),
        choices=(
            (
                RETEST_UNCHANGED_PASSWORDS_SKIP,
                "Skip what was already tried",
                "Leaves out the cracking passes and spraying guesses an earlier scan "
                "already ran against the same password, and says how many it left out. "
                "A changed password is always tested again.",
            ),
            (
                RETEST_UNCHANGED_PASSWORDS_RETEST,
                "Test everything again",
                "Runs every test from zero, as if no earlier scan had run.",
            ),
        ),
        lab_default=RETEST_UNCHANGED_PASSWORDS_SKIP,
        real_default=RETEST_UNCHANGED_PASSWORDS_SKIP,
    ),
    PolicySetting(
        key=POISONING,
        label="Name-resolution poisoning",
        description=(
            "Whether the poisoning listener starts on its own when the policy "
            "enables it."
        ),
        choices=(
            (POISONING_ON, "Start it", "Starts the listener when the scan begins."),
            (
                POISONING_OFF,
                "Offer it",
                "Leaves it off. An interactive scan offers to start it.",
            ),
        ),
        lab_default=POISONING_OFF,
        real_default=POISONING_ON,
        placement=PLACEMENT_FAMILY_COERCION_RELAY,
    ),
    PolicySetting(
        key=WRITESHARE_BAIT,
        label="Writable-share bait",
        description=(
            "Whether ADscan plants a capture file on writable shares when the policy "
            "enables it."
        ),
        choices=(
            (
                WRITESHARE_BAIT_AUTOMATIC,
                "Automatic",
                "Plants it on every writable share without asking.",
            ),
            (
                WRITESHARE_BAIT_OFF,
                "Offer it",
                "Leaves it off. An interactive scan offers to plant it.",
            ),
        ),
        lab_default=WRITESHARE_BAIT_AUTOMATIC,
        # A saved policy for a real environment never plants bait on a client's
        # shares unattended, so it may only leave it off.
        real_default=WRITESHARE_BAIT_OFF,
        real_values=(WRITESHARE_BAIT_OFF,),
        placement=PLACEMENT_FAMILY_COERCION_RELAY,
    ),
    PolicySetting(
        key=REMOTE_EXECUTION,
        label="Remote execution",
        description=(
            "Which way of running a command on a host ADscan tries first when "
            "several would work."
        ),
        choices=(
            (
                REMOTE_EXECUTION_SPEED,
                "Fastest first",
                "Tries the quickest methods first, even the ones endpoint "
                "protection notices more easily.",
            ),
            (
                REMOTE_EXECUTION_LOW_FOOTPRINT,
                "Lowest footprint first",
                "Ranks methods by how little they leave behind and how rarely "
                "endpoint protection flags them.",
            ),
        ),
        lab_default=REMOTE_EXECUTION_SPEED,
        real_default=REMOTE_EXECUTION_LOW_FOOTPRINT,
        real_values=(REMOTE_EXECUTION_LOW_FOOTPRINT,),
    ),
    PolicySetting(
        key=AUTO_REVERT,
        label="Directory changes",
        description=(
            "Whether ADscan undoes the changes it made in the directory on its own."
        ),
        choices=(
            (
                AUTO_REVERT_ON,
                "Revert them",
                "Undoes every change and re-reads each object to confirm it is gone. "
                "Anything it cannot confirm is listed with the command to run.",
            ),
            (
                AUTO_REVERT_OFF,
                "Keep them",
                "Leaves every change in place and reports it as kept.",
            ),
        ),
        lab_default=AUTO_REVERT_OFF,
        real_default=AUTO_REVERT_ON,
        # A saved policy for a real environment always reverts: residue in a
        # client's directory is never a reusable default. Keeping changes in one
        # run stays an explicit per-run choice.
        real_values=(AUTO_REVERT_ON,),
        group=GROUP_DIRECTORY_CHANGES,
    ),
    PolicySetting(
        key=UNREVERTABLE_CHANGES,
        label="Changes the available accounts cannot undo",
        description=(
            "Whether a step whose change only an account holding a specific right can "
            "undo is on by default. The answer is fixed before the scan, from what the "
            "cleanup account you supply is verified to be able to undo. A step you turn "
            "on yourself always runs. A step that can never be undone, such as a "
            "password reset, is decided only by its own switch."
        ),
        choices=(
            (
                UNREVERTABLE_CHANGES_SKIP,
                "Off unless it can be undone",
                "Such steps are on by default only when the cleanup account is verified "
                "before the scan to be able to undo the change. Otherwise they stay off "
                "and the report says why, unless you turn them on yourself.",
            ),
            (
                UNREVERTABLE_CHANGES_LIST,
                "On, and listed for cleanup",
                "Such steps are on by default. When no account can undo the change, the "
                "report lists it with the exact steps your team runs to remove it.",
            ),
        ),
        lab_default=UNREVERTABLE_CHANGES_LIST,
        real_default=UNREVERTABLE_CHANGES_SKIP,
        # Production-sensitive promises to change nothing in the directory, so
        # listing a change for manual cleanup is never offered there (founder,
        # 2026-11-30).
        base_values={"production_sensitive": (UNREVERTABLE_CHANGES_SKIP,)},
        group=GROUP_DIRECTORY_CHANGES,
    ),
    PolicySetting(
        key=MACHINE_ACCOUNT,
        label="Computer account between scans",
        description=(
            "Whether the computer account ADscan creates is removed after each scan "
            "or one is kept and reused."
        ),
        choices=(
            (
                MACHINE_ACCOUNT_REVERT_EACH_RUN,
                "Remove it",
                "Every scan creates the account it needs and removes it at the end.",
            ),
            (
                MACHINE_ACCOUNT_RETAIN_ONE,
                "Keep one",
                "For continuous validation agreed with the client. One account named "
                "ADSCAN followed by 8 characters is reused and named in every report. "
                "Applies only while reverting is on.",
            ),
        ),
        lab_default=MACHINE_ACCOUNT_REVERT_EACH_RUN,
        real_default=MACHINE_ACCOUNT_REVERT_EACH_RUN,
        placement=PLACEMENT_FAMILY_DELEGATION_TRUSTS,
    ),
    PolicySetting(
        key=CA_KEY_BACKUP,
        label="Certificate authority key backup",
        description=(
            "Whether an unattended scan runs the step that copies a certificate "
            "authority's private key."
        ),
        choices=(
            (
                CA_KEY_BACKUP_OFF,
                "Skip it",
                "Skips the step and reports the path as not exercised. A copy of the "
                "key stays valid until the CA key is rotated.",
            ),
            (
                CA_KEY_BACKUP_ON,
                "Run it",
                "Copies the key when an executed path reaches the step.",
            ),
        ),
        lab_default=CA_KEY_BACKUP_ON,
        real_default=CA_KEY_BACKUP_OFF,
        # A copy of a CA key cannot be withdrawn without rotating the key, so a
        # saved policy for a real environment never runs it unattended.
        real_values=(CA_KEY_BACKUP_OFF,),
        placement=PLACEMENT_STEP_CA_KEY_BACKUP,
    ),
    PolicySetting(
        key=DOWNLOADED_FILES,
        label="Downloaded file copies",
        description=(
            "What ADscan keeps of the files it copied from shares and hosts in order "
            "to read them. The findings are the same whichever value you choose; only "
            "your ability to re-read the files by hand afterwards changes."
        ),
        choices=(
            (
                KEEP_ALL,
                "Keep every copy",
                "Keeps every file the review copied, whatever its type or size.",
            ),
            (
                KEEP_REVIEWABLE,
                "Keep what you can read",
                "Keeps every copy a person can open or search (text, configuration, "
                "scripts, logs, documents) at any size, and every other file up to "
                f"{SMALL_BINARY_MAX_BYTES // 1024**2} MB. A larger binary is kept only "
                "when it yielded something.",
            ),
            (
                KEEP_EVIDENCE_ONLY,
                "Keep only what yielded something",
                "Keeps the copies a finding, a recovered secret or a processed artifact "
                "names, and the files flagged for a manual look. Deletes every other "
                "copy once the review has reported.",
            ),
            (
                KEEP_NOTHING,
                "Keep nothing",
                "Each file is read, analysed and its copy deleted as soon as its own "
                "analysis ends, so no copy of your files is left on the scanner. You "
                "keep every finding; you cannot re-read the files afterwards.",
            ),
        ),
        lab_default=KEEP_ALL,
        real_default=KEEP_REVIEWABLE,
        # Audit and Production-sensitive are both for a real environment and
        # keep different things, so the difference lives here rather than in a
        # second environment. A client assessing their own production network
        # usually wants no copy of their documents on the scanner at all, and
        # they already hold the originals.
        base_defaults={"production_sensitive": KEEP_NOTHING},
    ),
    PolicySetting(
        key=DOWNLOADED_FILE_EXPIRY,
        label="Keep copies for",
        description=(
            "How long the copies kept from the file reviews stay in the workspace. "
            "0 keeps them until the workspace is deleted, and nothing at all is kept "
            "when the setting above keeps nothing. The findings, the reports and the "
            "record of what was examined are never removed by this."
        ),
        choices=(),
        number=NumberRange(
            minimum=0, maximum=MAX_EXPIRY_DAYS, unit="days", zero_label="Never expire"
        ),
        lab_default="0",
        real_default="30",
        base_defaults={"production_sensitive": "7"},
    ),
    PolicySetting(
        key=DCSYNC_SCOPE,
        label="DCSync replication scope",
        description=(
            "How much a DCSync replicates. Full replicates every account, which "
            "feeds the password-audit cracking. Targeted replicates only what is "
            "needed to prove the domain and run the rest of the assessment: krbtgt, "
            "one usable Domain Admin and one MSSQL sysadmin, and only the ones not "
            "already held. It avoids pulling and re-cracking the whole directory."
        ),
        choices=(
            (
                DCSYNC_SCOPE_FULL,
                "Full",
                "Replicate every account's secrets (the full NTDS walk).",
            ),
            (
                DCSYNC_SCOPE_TARGETED,
                "Targeted",
                "Replicate only krbtgt, one usable Domain Admin and one MSSQL "
                "sysadmin, each only when a credential for it is not already held.",
            ),
        ),
        lab_default=DCSYNC_SCOPE_FULL,
        real_default=DCSYNC_SCOPE_FULL,
        # Audit (real_default) replicates everything for the password audit;
        # Production-sensitive replicates only what the assessment needs, to keep
        # the directory's full secret set off the scanner and cut the noise.
        base_defaults={"production_sensitive": DCSYNC_SCOPE_TARGETED},
        placement=PLACEMENT_STEP_DCSYNC,
    ),
    PolicySetting(
        key=POST_COMPROMISE_PHASE,
        label="Validate routes after the domain is compromised",
        description=(
            "Once ADscan controls the domain, whether it executes the routes the "
            "other accounts have to it, with the credentials it then holds. When "
            "off, those routes are mapped and reported but not executed. Turning it "
            "on needs full DCSync, because executing another account's route needs "
            "that account's credential."
        ),
        choices=(
            (
                POST_COMPROMISE_PHASE_ON,
                "On",
                "Execute the other accounts' routes to the domain after it falls.",
            ),
            (
                POST_COMPROMISE_PHASE_OFF,
                "Off",
                "Map and report those routes, but do not execute them.",
            ),
        ),
        lab_default=POST_COMPROMISE_PHASE_OFF,
        real_default=POST_COMPROMISE_PHASE_ON,
        # Audit (real_default) validates every route after compromise;
        # Production-sensitive does not run the phase. Lab / CTF never reaches
        # it (its objective stops at compromise), so its default is moot and set
        # off for coherence.
        base_defaults={"production_sensitive": POST_COMPROMISE_PHASE_OFF},
        applies_when={OBJECTIVE: OBJECTIVE_FULL_ASSESSMENT},
    ),
    PolicySetting(
        key=POST_COMPROMISE_ROUTES,
        label="Routes validated after the domain is compromised",
        description=(
            "Once ADscan controls the domain, it executes the routes other accounts "
            "have to it, with the credentials it now holds. A limit validates that "
            "many routes and reports the rest as not validated because of this "
            "limit. 0 or all validates every route."
        ),
        choices=(),
        number=NumberRange(
            minimum=0,
            maximum=POST_COMPROMISE_ROUTES_MAX,
            unit="routes",
            zero_label="Every route",
            zero_aliases=("all",),
        ),
        lab_default="0",
        real_default="0",
        applies_when={
            OBJECTIVE: OBJECTIVE_FULL_ASSESSMENT,
            POST_COMPROMISE_PHASE: POST_COMPROMISE_PHASE_ON,
        },
        attended_note=(
            "Applies to unattended scans only; in this mode you decide each route."
        ),
    ),
    PolicySetting(
        key=GPO_APPLIES_TO_WAIT_CAP,
        label="Wait for a Group Policy change to apply",
        description=(
            "When ADscan proves control of a writable Group Policy object, it can plant "
            "a test change and wait for a computer the policy applies to to pick it up "
            "at its next refresh. This caps how long ADscan blocks waiting. When a "
            "computer's refresh interval is longer than this, ADscan does not plant and "
            "reports the step as not executed, with the reason."
        ),
        choices=(),
        number=NumberRange(
            minimum=1,
            maximum=GPO_APPLIES_TO_WAIT_CAP_MAX_MINUTES,
            unit="minutes",
        ),
        lab_default=str(GPO_APPLIES_TO_WAIT_CAP_DEFAULT_MINUTES),
        real_default=str(GPO_APPLIES_TO_WAIT_CAP_DEFAULT_MINUTES),
        placement=PLACEMENT_STEP_GPO_WRITE,
    ),
    PolicySetting(
        key=FORCE_GPO_REFRESH,
        label="Force Group Policy refresh on the target",
        description=(
            "When proving control of a writable Group Policy object, trigger the target "
            "computer's Group Policy refresh instead of waiting for its next scheduled "
            "one, so a computer with a long refresh window can still be validated. This "
            "applies ALL pending Group Policy on that computer, and ADscan removes the "
            "trigger afterwards. An attacker would simply wait for the next refresh."
        ),
        choices=(
            (
                FORCE_GPO_REFRESH_ON,
                "Force the refresh",
                "Trigger the refresh so the change is verified without a long wait.",
            ),
            (
                FORCE_GPO_REFRESH_OFF,
                "Wait only",
                "Only wait for the computer's next scheduled refresh; never force it.",
            ),
        ),
        lab_default=FORCE_GPO_REFRESH_ON,
        real_default=FORCE_GPO_REFRESH_ON,
        base_defaults={"production_sensitive": FORCE_GPO_REFRESH_OFF},
        placement=PLACEMENT_STEP_GPO_WRITE,
    ),
    PolicySetting(
        key=ESC8_KERBEROS_RELAY,
        label="AD CS ESC8 relay over Kerberos",
        description=(
            "When the AD CS web-enrollment relay step (ESC8) runs against a target with "
            "NTLM disabled, ADscan can relay the coerced authentication over Kerberos "
            "instead. This variant writes a short-lived DNS record in the domain (the "
            "name the coerced host authenticates to) and removes it afterwards. The NTLM "
            "variant writes no DNS record. Refusing this keeps the NTLM ESC8 path; where "
            "NTLM is disabled and this is refused, ESC8 reports as not run, with the "
            "reason, rather than relaying over NTLM that would fail."
        ),
        choices=(
            (
                ESC8_KERBEROS_RELAY_ALLOW,
                "Allow the Kerberos variant",
                "Relay over Kerberos when NTLM is disabled, writing and then removing a "
                "short-lived DNS record.",
            ),
            (
                ESC8_KERBEROS_RELAY_REFUSE,
                "NTLM relay only",
                "Never write the DNS record the Kerberos variant needs; prove only the "
                "NTLM ESC8 path.",
            ),
        ),
        lab_default=ESC8_KERBEROS_RELAY_ALLOW,
        real_default=ESC8_KERBEROS_RELAY_ALLOW,
        base_defaults={"production_sensitive": ESC8_KERBEROS_RELAY_REFUSE},
        placement=PLACEMENT_STEP_ESC8,
    ),
    PolicySetting(
        key=BACKGROUND_CRACK_WAIT,
        label="Wait for background password cracks",
        description=(
            "How many minutes an unattended scan waits at its end for the password "
            "cracks still running, so what they recover is validated and reported in "
            "this scan. A crack still running after the wait is stopped and reported "
            "as tested in part, unless the policy continues password recovery after "
            "the scan. Then the platform keeps cracking on its own hardware and "
            "issues a new report version when it ends. 0 does not wait. An "
            "interactive scan does not wait at its end: its cracks report at the "
            "prompt, and exiting asks whether to wait for the ones still running."
        ),
        choices=(),
        number=NumberRange(
            minimum=0,
            maximum=BACKGROUND_CRACK_WAIT_MAX,
            unit="minutes",
            zero_label="Do not wait",
            modes=(
                (
                    BACKGROUND_CRACK_AFTER_WAIT_STOP,
                    "Stop after the wait",
                    "Cracks still running after the wait are stopped and reported as "
                    "tested in part.",
                ),
                (
                    BACKGROUND_CRACK_AFTER_WAIT_CONTINUE,
                    "Continue after the scan",
                    "The platform keeps cracking after the scan ends and issues a new "
                    "report version when it finishes. Offline work on the platform's "
                    "own hardware, nothing is sent to the assessed network. Applies "
                    "only to scans the platform runs.",
                ),
            ),
        ),
        # Founder decision 2026-12-09: a scan never waits for password cracks.
        # Until the report stops waiting for a continuation (15.1.1: report v1 at
        # scan end, recovery after, v2 when it ends), every built-in stops the
        # cracks still running when the scan ends and the report comes out at
        # once, with those accounts reported as tested in part. A report that
        # waited for a continuation would delay the client's first report by
        # hours. "Continue after the scan" stays selectable, and a saved custom
        # policy keeps its own value. Re-running routes after a late recovery is
        # never automatic (decision D6).
        lab_default="0",
        real_default="0",
        base_defaults={"production_sensitive": "0"},
        # Spec 2026-12-09 section 16(2): a scan never waits for password
        # recovery; the report is written at scan end and a new version is
        # issued when recovery settles. The setting is retired from the editors
        # and read only for a policy saved with it (back-compatible).
        editor_hidden=True,
    ),
    *_account_effect_settings(),
)

SETTINGS_BY_KEY: dict[str, PolicySetting] = {s.key: s for s in SETTINGS}
SETTING_KEYS: tuple[str, ...] = tuple(SETTINGS_BY_KEY)


class PolicySettingError(ValueError):
    """A ``settings`` block names an unknown setting or a value it cannot take."""


#: Settings whose only retired value is a dropped ``ask`` (Decision 2,
#: 2026-11-27): ``{setting key: the retired value}``. A saved policy that still
#: stores one keeps loading, because :func:`parse_settings` retains the value as
#: a recognised legacy marker rather than refusing it. ``effective_settings``
#: then falls back to the environment's default (``on`` for the hash lookup in a
#: lab, ``off`` in a real environment; ``off`` for the bait in a real
#: environment), and :func:`settings_migration_notice` announces the change on
#: every surface, exactly as the new-checks notice does, until the policy is
#: re-saved with an explicit on/off.
DROPPED_ASK_SETTINGS: dict[str, str] = {
    ONLINE_HASH_LOOKUP: ONLINE_HASH_LOOKUP_ASK,
    WRITESHARE_BAIT: WRITESHARE_BAIT_ASK,
}


def migrate_legacy_settings(raw: Mapping[str, Any]) -> dict[str, Any]:
    """``raw`` with the settings an earlier release saved rewritten to today's keys.

    ``password_language`` (``auto``, ``off`` or one language code) became
    :data:`ENVIRONMENT_LANGUAGES` plus :data:`ENVIRONMENT_LANGUAGES_MODE`:
    ``auto`` is the default (nothing chosen); ``off`` is "only these" with none
    chosen, which is English only; a language code is "only these" with that
    language, which is what the old explicit choice meant. A key the block
    already sets in the new form wins over the migrated one.
    """
    out = dict(raw)
    if LEGACY_PASSWORD_LANGUAGE not in out:
        return out
    legacy = str(out.pop(LEGACY_PASSWORD_LANGUAGE) or "").strip().lower().replace("_", "-")
    if not legacy or legacy == LEGACY_PASSWORD_LANGUAGE_AUTO:
        return out
    if legacy == LEGACY_PASSWORD_LANGUAGE_OFF:
        out.setdefault(ENVIRONMENT_LANGUAGES_MODE, ENVIRONMENT_LANGUAGES_ONLY)
        return out
    if ENVIRONMENT_LANGUAGES not in out:
        out[ENVIRONMENT_LANGUAGES] = legacy
        out.setdefault(ENVIRONMENT_LANGUAGES_MODE, ENVIRONMENT_LANGUAGES_ONLY)
    return out


def parse_settings(
    raw: Any, *, environment: str, where: str = "checks.settings"
) -> dict[str, str] | None:
    """Validate a ``settings`` block for a policy of ``environment``.

    Returns only the keys it sets (``None`` for an absent or empty block).

    Raises:
        PolicySettingError: On an unknown key, an unknown value, or a value the
            environment does not allow.
    """
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise PolicySettingError(f"'{where}' must be a mapping.")
    out: dict[str, str] = {}
    for key, value in migrate_legacy_settings(
        {str(k or "").strip().lower(): v for k, v in raw.items()}
    ).items():
        name = str(key or "").strip().lower()
        setting = SETTINGS_BY_KEY.get(name)
        if setting is None:
            raise PolicySettingError(
                f"Unknown setting '{key}' in '{where}'. Valid: {', '.join(SETTING_KEYS)}."
            )
        if isinstance(value, (list, tuple, set, frozenset)) and setting.multi:
            value = ",".join(str(item) for item in value)
        if value is None or not str(value).strip():
            continue
        token = str(value).strip().lower()
        if DROPPED_ASK_SETTINGS.get(name) == token:
            # A retired "ask" value (Decision 2, 2026-11-27): keep it as a legacy
            # marker so the policy still loads and the migration notice can
            # announce it. Every reader resolves it through ``effective_settings``,
            # which falls back to the environment's default.
            out[name] = token
            continue
        if not setting.accepts(token):
            if setting.number is not None:
                raise PolicySettingError(
                    f"'{where}.{name}' must be a whole number of {setting.number.unit} "
                    f"between {setting.number.minimum} and {setting.number.maximum}"
                    + (
                        f" (0 means {setting.number.zero_label.lower()})"
                        if setting.number.zero_label
                        else ""
                    )
                    + (
                        ", optionally followed by :"
                        + " or :".join(m for m, _l, _d in setting.number.modes[1:])
                        + "."
                        if len(setting.number.modes) > 1
                        else "."
                    )
                )
            if setting.multi:
                raise PolicySettingError(
                    f"'{where}.{name}' must be a list of {', '.join(setting.values)} "
                    "(each once)."
                )
            raise PolicySettingError(
                f"'{where}.{name}' must be one of {', '.join(setting.values)}."
            )
        if not setting.allows(token, environment):
            raise PolicySettingError(
                f"'{where}.{name}: {token}' is allowed only on a policy for a lab. "
                f"A policy for a real environment may use {', '.join(setting.allowed_for(environment))}."
            )
        out[name] = setting.normalize(token)
    return dict(sorted(out.items())) or None


def effective_settings(
    explicit: Mapping[str, Any] | None, *, environment: str | None, base: str | None = None
) -> dict[str, str]:
    """Every setting's value: the explicit one when allowed, else the default.

    The default is the policy's base's where it declares one (two built-ins of
    one environment may differ), else the environment's.
    """
    block = migrate_legacy_settings(explicit) if isinstance(explicit, Mapping) else {}
    out: dict[str, str] = {}
    for setting in SETTINGS:
        value = str(block.get(setting.key) or "").strip().lower()
        if not setting.allows(value, environment, base):
            value = setting.default_for(environment, base)
        out[setting.key] = setting.normalize(value)
    return out


#: The one client-facing sentence the coupling rule refuses with, worded once.
POST_COMPROMISE_PHASE_NEEDS_FULL_DCSYNC = (
    "The post-compromise route phase executes other accounts' routes, which needs "
    "their credentials, so it can only be on with full DCSync. Either set the DCSync "
    "replication scope to full, or turn the post-compromise route phase off."
)


def settings_coupling_error(values: Mapping[str, Any]) -> str | None:
    """The coupling violation an EFFECTIVE settings map carries, or ``None``.

    The ONE place the cross-setting rules live: the post-compromise route phase
    may be on only with full DCSync (it executes other accounts' routes, which
    needs their credentials). ``full`` DCSync with the phase off is valid; only
    "phase on + targeted" is refused. ``values`` is the resolved map
    (:func:`effective_settings`), so the rule sees the value a policy inherits,
    not only the keys it set explicitly. The phase is considered only when it
    applies (a full-assessment objective); a domain-compromise policy never runs
    the phase, so it is never in violation.
    """
    phase_setting = SETTINGS_BY_KEY[POST_COMPROMISE_PHASE]
    if not phase_setting.applies(values):
        return None
    phase_on = str(values.get(POST_COMPROMISE_PHASE) or "").strip().lower() == POST_COMPROMISE_PHASE_ON
    targeted = str(values.get(DCSYNC_SCOPE) or "").strip().lower() == DCSYNC_SCOPE_TARGETED
    if phase_on and targeted:
        return POST_COMPROMISE_PHASE_NEEDS_FULL_DCSYNC
    return None


def _definition_base(definition: Any) -> str | None:
    """The base of a policy definition, for a setting with a per-base default."""
    base = getattr(definition, "base", None) if definition is not None else None
    return str(base) if isinstance(base, str) and base else None


def setting_value(definition: Any, key: str, *, environment: str | None = None) -> str:
    """The value of ``key`` for a policy definition (``None`` = a real environment).

    ``environment`` overrides the definition's.
    """
    setting = SETTINGS_BY_KEY[key]
    from adscan_core.scan_policy.policy import effective_environment  # noqa: PLC0415

    env = environment or (effective_environment(definition) if definition is not None else "")
    explicit = getattr(definition, "settings", None) if definition is not None else None
    return effective_settings(
        explicit, environment=env or _REAL, base=_definition_base(definition)
    )[setting.key]


def _shell_definition_and_environment(shell: Any) -> tuple[Any, str | None]:
    """The active policy definition on ``shell`` and its environment.

    Reads the resolved policy the scan controls installed. A workspace whose
    policy was cleared keeps the environment it had. A shell that carries no
    policy at all (a test double, or a session before a workspace is open)
    falls back to its legacy ``type`` attribute, the one place this module reads
    it.
    """
    from adscan_core.scan_policy.policy import (  # noqa: PLC0415
        ENVIRONMENTS,
        ScanPolicyDefinition,
        effective_environment,
        environment_for_workspace_type,
    )

    policy = getattr(shell, "scan_policy", None)
    definition = getattr(policy, "definition", None)
    if isinstance(definition, ScanPolicyDefinition):
        return definition, effective_environment(definition)
    cleared = getattr(shell, "scan_policy_cleared", None)
    if isinstance(cleared, Mapping):
        previous = cleared.get("previous")
        if isinstance(previous, Mapping) and previous.get("environment") in ENVIRONMENTS:
            return None, str(previous["environment"])
    try:
        legacy = getattr(shell, "type", None)
    except Exception:  # noqa: BLE001 - an unreadable shell reads as unknown
        legacy = None
    return None, environment_for_workspace_type(legacy if isinstance(legacy, str) else None)


def policy_setting(shell: Any, key: str) -> str:
    """The value of setting ``key`` for the policy active on ``shell``.

    Never raises: an unreadable shell gets the real-environment value, the
    conservative one.
    """
    setting = SETTINGS_BY_KEY[key]
    try:
        definition, environment = _shell_definition_and_environment(shell)
    except Exception:  # noqa: BLE001
        return setting.real_default
    explicit = getattr(definition, "settings", None) if definition is not None else None
    return effective_settings(
        explicit, environment=environment, base=_definition_base(definition)
    )[key]


def policy_sets(shell: Any, key: str) -> bool:
    """Whether the active policy sets ``key`` itself, as opposed to inheriting its environment's value.

    Lets a resolver say where a value came from ("the policy" vs "the
    environment's default") in its log line. Never raises.
    """
    try:
        definition, environment = _shell_definition_and_environment(shell)
    except Exception:  # noqa: BLE001
        return False
    explicit = getattr(definition, "settings", None) if definition is not None else None
    if not isinstance(explicit, Mapping) or key not in explicit:
        return False
    setting = SETTINGS_BY_KEY[key]
    return setting.allows(str(explicit[key]).strip().lower(), environment)


def policy_environment(shell: Any) -> str | None:
    """The environment of the policy active on ``shell`` (``lab`` / ``real``), or ``None``."""
    try:
        return _shell_definition_and_environment(shell)[1]
    except Exception:  # noqa: BLE001
        return None


def is_lab(shell: Any) -> bool:
    """Whether the active policy is for a lab (bucket (c) readers: genuinely environment)."""
    return policy_environment(shell) == _LAB


# ── Convenience predicates (one per recurring question) ──────────────────────
def aims_at_domain_compromise(shell: Any) -> bool:
    """Whether the policy's objective is domain compromise."""
    return policy_setting(shell, OBJECTIVE) == OBJECTIVE_DOMAIN_COMPROMISE


def runs_full_assessment(shell: Any, *, require_environment: bool = False) -> bool:
    """Whether the policy's objective is a full assessment.

    ``require_environment`` fails closed when the shell carries no policy
    environment at all: the password-guessing techniques that only a full
    assessment runs (month/season and variation spraying) never run on a
    session whose environment is unknown.
    """
    if require_environment and policy_environment(shell) is None:
        return False
    return policy_setting(shell, OBJECTIVE) == OBJECTIVE_FULL_ASSESSMENT


def domain_compromise_reached(shell: Any, domain: str) -> bool:
    """Whether the policy aims at domain compromise and ``domain`` is compromised.

    The question every "stop, the objective is reached" gate asks.
    """
    if not aims_at_domain_compromise(shell):
        return False
    try:
        domains_data = getattr(shell, "domains_data", None) or {}
        record = domains_data.get(domain, {}) if isinstance(domains_data, Mapping) else {}
        return str(record.get("auth") or "").strip().lower() == "pwned"
    except Exception:  # noqa: BLE001
        return False


def expands_scope_automatically(shell: Any) -> bool:
    """Whether the policy opens pivots and follows trusts without asking."""
    return policy_setting(shell, SCOPE_EXPANSION) == SCOPE_EXPANSION_AUTOMATIC


def prefers_fast_remote_execution(shell: Any) -> bool:
    """Whether the policy ranks the fastest remote-execution methods first."""
    return policy_setting(shell, REMOTE_EXECUTION) == REMOTE_EXECUTION_SPEED


def reaches_wide(shell: Any) -> bool:
    """Whether the policy preselects every target a step can reach."""
    return policy_setting(shell, DEFAULT_REACH) == DEFAULT_REACH_WIDE


def downloaded_file_retention(shell: Any) -> Any:
    """The retention plan the policy active on ``shell`` imposes on file copies.

    Returns a :class:`adscan_core.downloaded_file_retention.RetentionPlan`: what
    the file reviews keep of the copies they made, and for how long. Never
    raises; an unreadable shell gets the real-environment defaults.
    """
    from adscan_core.downloaded_file_retention import RetentionPlan  # noqa: PLC0415

    return RetentionPlan(
        keep=policy_setting(shell, DOWNLOADED_FILES),
        expire_after_days=int(
            SETTINGS_BY_KEY[DOWNLOADED_FILE_EXPIRY].number.parse(  # type: ignore[union-attr]
                policy_setting(shell, DOWNLOADED_FILE_EXPIRY)
            )
            or 0
        ),
    )


def downloaded_file_retention_for_definition(
    definition: Any, *, environment: str | None = None
) -> Any:
    """The retention plan a policy DEFINITION imposes (the web and the CLI editor)."""
    from adscan_core.downloaded_file_retention import RetentionPlan  # noqa: PLC0415

    return RetentionPlan(
        keep=setting_value(definition, DOWNLOADED_FILES, environment=environment),
        expire_after_days=int(
            SETTINGS_BY_KEY[DOWNLOADED_FILE_EXPIRY].number.parse(  # type: ignore[union-attr]
                setting_value(definition, DOWNLOADED_FILE_EXPIRY, environment=environment)
            )
            or 0
        ),
    )


def post_compromise_route_limit(shell: Any) -> int:
    """How many routes the post-compromise phase validates; ``0`` means every one.

    The limit governs UNATTENDED execution only (the policy decides each step:
    ``adscan ci``, the web worker under an unattended policy). When a person
    decides each route (``adscan start``, a "decide during scan" policy) it is
    ignored, resolved through the one execution decision
    (:func:`adscan_core.scan_policy.execution.execution_decision`). Never raises:
    an unreadable value reads as ``0`` (validate every route), the complete
    answer.
    """
    from adscan_core.scan_policy.execution import (  # noqa: PLC0415
        DECISION_UNATTENDED,
        execution_decision,
    )

    try:
        if execution_decision(shell) != DECISION_UNATTENDED:
            return 0
    except Exception:  # noqa: BLE001
        return 0
    number = SETTINGS_BY_KEY[POST_COMPROMISE_ROUTES].number
    try:
        return int(number.parse(policy_setting(shell, POST_COMPROMISE_ROUTES)) or 0)  # type: ignore[union-attr]
    except Exception:  # noqa: BLE001
        return 0


def dcsync_scope(shell: Any) -> str:
    """The DCSync replication scope the policy active on ``shell`` imposes.

    :data:`DCSYNC_SCOPE_FULL` (replicate every account) or
    :data:`DCSYNC_SCOPE_TARGETED` (replicate only what is not already held).
    Never raises: an unreadable shell reads as ``full``, today's behaviour.
    """
    try:
        value = policy_setting(shell, DCSYNC_SCOPE)
    except Exception:  # noqa: BLE001
        return DCSYNC_SCOPE_FULL
    return DCSYNC_SCOPE_TARGETED if value == DCSYNC_SCOPE_TARGETED else DCSYNC_SCOPE_FULL


def dcsync_scope_for_definition(definition: Any, *, environment: str | None = None) -> str:
    """The DCSync replication scope a policy DEFINITION imposes (editor, disclosure)."""
    value = setting_value(definition, DCSYNC_SCOPE, environment=environment)
    return DCSYNC_SCOPE_TARGETED if value == DCSYNC_SCOPE_TARGETED else DCSYNC_SCOPE_FULL


def post_compromise_phase_enabled(shell: Any) -> bool:
    """Whether the policy runs the post-compromise route phase at all.

    The phase only applies to a full assessment (a domain-compromise objective
    stops at compromise and never reaches it). Never raises: an unreadable shell
    reads as off (the conservative answer, never execute other accounts' routes
    the policy did not ask for).
    """
    try:
        if not runs_full_assessment(shell):
            return False
        return policy_setting(shell, POST_COMPROMISE_PHASE) == POST_COMPROMISE_PHASE_ON
    except Exception:  # noqa: BLE001
        return False


def gpo_applies_to_wait_cap_minutes(shell: Any) -> int:
    """The GPOImmediateTask blocking-wait cap in minutes for the active policy.

    Never raises: an unreadable shell or value reads as the default cap
    (:data:`GPO_APPLIES_TO_WAIT_CAP_DEFAULT_MINUTES`), the conservative answer.
    """
    number = SETTINGS_BY_KEY[GPO_APPLIES_TO_WAIT_CAP].number
    try:
        parsed = number.parse(policy_setting(shell, GPO_APPLIES_TO_WAIT_CAP))  # type: ignore[union-attr]
    except Exception:  # noqa: BLE001
        parsed = None
    if parsed is None or parsed < 1:
        return GPO_APPLIES_TO_WAIT_CAP_DEFAULT_MINUTES
    return int(parsed)


def force_gpo_refresh_enabled(shell: Any) -> bool:
    """Whether the active policy allows forcing the target's Group Policy refresh.

    Never raises: an unreadable shell reads as ``off`` (the conservative answer,
    never force a refresh the policy did not ask for).
    """
    try:
        return policy_setting(shell, FORCE_GPO_REFRESH) == FORCE_GPO_REFRESH_ON
    except Exception:  # noqa: BLE001
        return False


def esc8_kerberos_relay_allowed(shell: Any) -> bool:
    """Whether the active policy allows the ESC8 relay to use Kerberos.

    The Kerberos variant writes a short-lived DNS record, so a
    production-sensitive policy refuses it while keeping the NTLM ESC8 path.
    Never raises: an unreadable shell reads as the real-environment default
    (allow), the same value :func:`policy_setting` falls back to.
    """
    try:
        return policy_setting(shell, ESC8_KERBEROS_RELAY) == ESC8_KERBEROS_RELAY_ALLOW
    except Exception:  # noqa: BLE001
        return True


def background_crack_wait_minutes(shell: Any) -> int:
    """Minutes an unattended scan waits at its end for running background cracks.

    ``0`` means it does not wait. Never raises: an unreadable value reads as
    ``0``, which keeps the scan from blocking on a setting it cannot read (the
    cracks still running are then recorded at the end of the session).
    """
    number = SETTINGS_BY_KEY[BACKGROUND_CRACK_WAIT].number
    try:
        return int(number.parse(policy_setting(shell, BACKGROUND_CRACK_WAIT)) or 0)  # type: ignore[union-attr]
    except Exception:  # noqa: BLE001
        return 0


def background_crack_after_wait(shell: Any) -> str:
    """What the policy does with the cracks still running after the wait.

    ``"stop"`` or ``"continue"``. This is the POLICY's answer; whether a
    continuation can actually be honoured (a platform worker must own it after
    ``adscan ci`` exits) is decided by the engine's hand-over seam. Never raises:
    an unreadable value reads as ``"stop"``, today's behaviour.
    """
    number = SETTINGS_BY_KEY[BACKGROUND_CRACK_WAIT].number
    try:
        mode = number.parse_mode(policy_setting(shell, BACKGROUND_CRACK_WAIT))  # type: ignore[union-attr]
    except Exception:  # noqa: BLE001
        return BACKGROUND_CRACK_AFTER_WAIT_STOP
    if mode == BACKGROUND_CRACK_AFTER_WAIT_CONTINUE:
        return BACKGROUND_CRACK_AFTER_WAIT_CONTINUE
    return BACKGROUND_CRACK_AFTER_WAIT_STOP


def scan_phase_family(shell: Any) -> str:
    """The phase-registry key the scan policy's objective selects: the objective itself.

    The phase registry (``adscan_internal.services.scan_phases``) maps
    ``full_assessment`` to the phase set with the full-assessment phases
    (unauthenticated attack surface, CVE verification) and accepts the legacy
    ``audit`` / ``ctf`` keys older ``scan_progress`` records persisted.
    """
    return policy_setting(shell, OBJECTIVE)


def _definition_is_attended(definition: Any) -> bool:
    """Whether a policy definition leaves each attack step to an operator."""
    if definition is None:
        return False
    from adscan_core.scan_policy.policy import (  # noqa: PLC0415
        EXECUTION_ATTENDED,
        effective_execution_mode,
    )

    try:
        return effective_execution_mode(definition) == EXECUTION_ATTENDED
    except Exception:  # noqa: BLE001 - an unreadable definition: treat as unattended
        return False


def _setting_display(
    s: PolicySetting,
    values: Mapping[str, str],
    *,
    attended: bool,
    explicit_block: Mapping[str, Any],
    env: str | None,
) -> str:
    """How one setting's value reads (the part after its label).

    Shared by :func:`settings_lines` and :func:`settings_disclosure` so the
    flat disclosure and the grouped one word a value identically.
    """
    if attended and s.attended_note:
        return s.attended_note
    if (
        s.default_note
        and s.key not in explicit_block
        and env != _LAB
        and values[s.key] == s.real_default
    ):
        # The Audit default of an effect switch follows what an account known
        # before the scan can undo; the resolved policy states the answer.
        return REVERT_DEPENDENT_DEFAULT_LABEL
    return s.value_label(values[s.key])


def settings_lines(definition: Any, *, environment: str | None = None) -> list[str]:
    """``Label: value`` for every setting that applies (``policy show``).

    A setting that only governs unattended execution reads its note instead of
    its value on a policy that leaves each step to an operator.
    """
    from adscan_core.scan_policy.policy import effective_environment  # noqa: PLC0415

    env = environment or (effective_environment(definition) if definition is not None else _REAL)
    explicit = getattr(definition, "settings", None) if definition is not None else None
    values = effective_settings(explicit, environment=env, base=_definition_base(definition))
    attended = _definition_is_attended(definition)
    explicit_block = migrate_legacy_settings(explicit) if isinstance(explicit, Mapping) else {}
    return [
        f"{s.label}: {_setting_display(s, values, attended=attended, explicit_block=explicit_block, env=env)}"
        for s in SETTINGS
        if s.applies(values) and s.offered(explicit, env, _definition_base(definition))
    ]


@dataclass(frozen=True)
class SettingDisclosureEntry:
    """One setting as the grouped disclosure renders it.

    Attributes:
        key: The setting key.
        label: Client-facing name.
        display: The value (or note) the way :func:`settings_lines` words it.
        placement: :data:`PLACEMENT_KIND_GLOBAL`, ``"step"`` or ``"family"``.
        owner_label: The owning check's title or family's label (``""`` global).
        owner_enabled: ``True`` for a global setting; for a step/family setting,
            whether its owner runs under this policy (so the CLI shows a
            step/family setting only when its owner is enabled).
    """

    key: str
    label: str
    display: str
    placement: str
    owner_label: str
    owner_enabled: bool


def settings_disclosure(
    definition: Any, *, resolved: Any = None, environment: str | None = None
) -> list[SettingDisclosureEntry]:
    """Every applicable setting, placement-aware, for a grouped disclosure.

    ``resolved`` is a :class:`adscan_core.scan_policy.resolve.ResolvedScanPolicy`.
    When given, a step/family setting's ``owner_enabled`` reflects whether its
    check (or any check of its family) will run; without it every owner reads as
    enabled (a static view with no run selection). The entries are in
    :data:`SETTINGS` order; the caller groups by ``placement`` / ``owner_label``.
    """
    from adscan_core.scan_policy.families import FAMILIES_BY_ID  # noqa: PLC0415
    from adscan_core.scan_policy.policy import effective_environment  # noqa: PLC0415
    from adscan_core.scan_policy.registry import load_registry  # noqa: PLC0415

    env = environment or (effective_environment(definition) if definition is not None else _REAL)
    explicit = getattr(definition, "settings", None) if definition is not None else None
    values = effective_settings(explicit, environment=env, base=_definition_base(definition))
    attended = _definition_is_attended(definition)
    explicit_block = migrate_legacy_settings(explicit) if isinstance(explicit, Mapping) else {}
    registry = load_registry()

    def _owner(placement: str) -> tuple[str, bool]:
        kind = placement_kind(placement)
        if kind == PLACEMENT_KIND_STEP:
            check_id = placement_owner_id(placement)
            check = registry.get(check_id)
            label = check.title if check is not None and check.title else check_id
            enabled = resolved.is_effective(check_id) if resolved is not None else True
            return label, enabled
        if kind == PLACEMENT_KIND_FAMILY:
            family_id = placement_owner_id(placement)
            family = FAMILIES_BY_ID.get(family_id)
            label = family.label if family is not None else family_id
            if resolved is None:
                return label, True
            enabled = any(
                resolved.is_effective(c.check_id) for c in registry.checks_in_family(family_id)
            )
            return label, enabled
        return "", True

    entries: list[SettingDisclosureEntry] = []
    for s in SETTINGS:
        if not s.applies(values) or not s.offered(explicit, env, _definition_base(definition)):
            continue
        owner_label, owner_enabled = _owner(s.placement)
        entries.append(
            SettingDisclosureEntry(
                key=s.key,
                label=s.label,
                display=_setting_display(
                    s, values, attended=attended, explicit_block=explicit_block, env=env
                ),
                placement=placement_kind(s.placement),
                owner_label=owner_label,
                owner_enabled=owner_enabled,
            )
        )
    return entries


def changed_settings(definition: Any, *, environment: str | None = None) -> dict[str, str]:
    """The settings whose value differs from the default the policy would inherit.

    The default is its base's where one is declared, so a built-in reports
    nothing changed and a custom policy reports only what it departed from.
    """
    from adscan_core.scan_policy.policy import effective_environment  # noqa: PLC0415

    env = environment or (effective_environment(definition) if definition is not None else _REAL)
    explicit = getattr(definition, "settings", None) if definition is not None else None
    base = _definition_base(definition)
    values = effective_settings(explicit, environment=env, base=base)
    attended = _definition_is_attended(definition)
    return {
        s.key: values[s.key]
        for s in SETTINGS
        if s.applies(values)
        and not (attended and s.attended_note)
        and values[s.key] != s.default_for(env, base)
    }


def changed_settings_line(changed: Mapping[str, str] | None) -> str:
    """One client-facing sentence naming the behaviour a policy changed, or ``""``.

    A built-in changes nothing, so its disclosure is unchanged.
    """
    if not isinstance(changed, Mapping) or not changed:
        return ""
    parts = []
    for key, value in changed.items():
        setting = SETTINGS_BY_KEY.get(str(key))
        if setting is None:
            continue
        parts.append(f"{setting.label.lower()} to {setting.value_label(str(value)).lower()}")
    if not parts:
        return ""
    listed = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]
    return f"The scan policy departs from its environment's defaults. It sets {listed}."


def migrated_dropped_ask_settings(definition: Any) -> list[str]:
    """Keys whose retired ``ask`` value the policy still stores (Decision 2).

    Reads the policy's EXPLICIT settings block (the retained legacy marker), so
    it keeps returning them until the policy is re-saved with an explicit on/off.
    """
    explicit = getattr(definition, "settings", None) if definition is not None else None
    if not isinstance(explicit, Mapping):
        return []
    block = {str(k or "").strip().lower(): v for k, v in explicit.items()}
    return [
        key
        for key, retired in DROPPED_ASK_SETTINGS.items()
        if str(block.get(key) or "").strip().lower() == retired
    ]


def settings_migration_notice(definition: Any) -> str:
    """One client-facing sentence when a saved policy stored a retired ``ask``.

    Surfaced like the new-checks notice (CLI ``policy`` disclosure and the web
    policy card): ``""`` when nothing was migrated, otherwise a line naming the
    settings whose ``ask`` was retired and that now follow their default.
    """
    migrated = migrated_dropped_ask_settings(definition)
    if not migrated:
        return ""
    labels = [SETTINGS_BY_KEY[key].label.lower() for key in migrated if key in SETTINGS_BY_KEY]
    if not labels:
        return ""
    listed = labels[0] if len(labels) == 1 else ", ".join(labels[:-1]) + " and " + labels[-1]
    noun = "setting" if len(labels) == 1 else "settings"
    verb = "no longer offers" if len(labels) == 1 else "no longer offer"
    return (
        f"The {listed} {noun} {verb} an Ask option. This policy now uses each one's "
        "default for its environment. Re-save it to apply the new value."
    )


def settings_catalog() -> list[dict[str, Any]]:
    """The settings as data, for the web editor and the CLI help."""
    return [
        {
            "key": s.key,
            "label": s.label,
            "description": s.description,
            "choices": [
                {"value": value, "label": label, "description": description}
                for value, label, description in s.choices
            ],
            "defaults": {_LAB: s.lab_default, _REAL: s.real_default},
            "allowed": {_LAB: list(s.allowed_for(_LAB)), _REAL: list(s.allowed_for(_REAL))},
            # Bases that narrow the environment's set (``{base: [values]}``):
            # the editor offers only these on a policy of that base.
            "base_allowed": {b: list(v) for b, v in s.base_values.items()},
            # The bases that override the environment's default, so the editor
            # shows what a policy on each base inherits.
            "base_defaults": dict(s.base_defaults),
            # Set when the setting is a quantity: the editor takes a number in
            # this range instead of offering choices.
            "number": s.number.to_dict() if s.number is not None else None,
            # Shown only when the policy also has these values (``{}`` = always).
            "applies_when": dict(s.applies_when),
            # Set when the setting governs unattended execution only: what a
            # policy that leaves each step to an operator shows instead.
            "attended_note": s.attended_note,
            # Set when the value is a set of choices, stored comma-joined; the
            # editor offers one check box per choice. ``empty_label`` names no
            # choice at all.
            "multi": s.multi,
            "empty_label": s.empty_label,
            # The editor group (``""`` = general behaviour) and its label.
            "group": s.group,
            "group_label": _group_label(s.group),
            # Set when the inherited default is not fixed by the environment
            # alone (the Audit default of an effect switch).
            "default_note": s.default_note,
            # Where the setting belongs so the editor can nest it: the raw
            # placement (``global`` / ``step:<id>`` / ``family:<id>``), its kind,
            # the owning check or family id, and that owner's client-facing
            # label. A step/family setting is shown only when its owner is on.
            "placement": s.placement,
            "placement_kind": placement_kind(s.placement),
            "placement_owner": placement_owner_id(s.placement),
            "placement_owner_label": _placement_owner_label(s.placement),
            # A retired setting: the editor shows it only when the policy
            # stores a value other than its default (see PolicySetting.offered).
            "hidden": s.editor_hidden,
        }
        for s in SETTINGS
    ]


def _placement_owner_label(placement: str) -> str:
    """The owning check's title or family's label for a placement (``""`` global)."""
    kind = placement_kind(placement)
    if kind == PLACEMENT_KIND_STEP:
        from adscan_core.scan_policy.registry import load_registry  # noqa: PLC0415

        check = load_registry().get(placement_owner_id(placement))
        return check.title if check is not None and check.title else placement_owner_id(placement)
    if kind == PLACEMENT_KIND_FAMILY:
        from adscan_core.scan_policy.families import FAMILIES_BY_ID  # noqa: PLC0415

        family = FAMILIES_BY_ID.get(placement_owner_id(placement))
        return family.label if family is not None else placement_owner_id(placement)
    return ""


def _group_label(group: str) -> str:
    if not group:
        return ""
    from adscan_core.scan_policy.account_effects import GROUP_LABELS  # noqa: PLC0415

    return GROUP_LABELS.get(group, group)


__all__ = (
    "UNREVERTABLE_CHANGES",
    "UNREVERTABLE_CHANGES_LIST",
    "UNREVERTABLE_CHANGES_SKIP",
    "AUTO_REVERT",
    "AUTO_REVERT_OFF",
    "AUTO_REVERT_ON",
    "CA_KEY_BACKUP",
    "CA_KEY_BACKUP_OFF",
    "CA_KEY_BACKUP_ON",
    "MACHINE_ACCOUNT",
    "MACHINE_ACCOUNT_RETAIN_ONE",
    "MACHINE_ACCOUNT_REVERT_EACH_RUN",
    "policy_sets",
    "CRACKING_EFFORT",
    "CRACKING_EFFORT_BALANCED",
    "CRACKING_EFFORT_FAST",
    "CRACKING_EFFORT_THOROUGH",
    "CRACKING_WORDLIST",
    "CRACKING_WORDLIST_REAL_WORLD",
    "CRACKING_WORDLIST_ROCKYOU",
    "DEFAULT_REACH",
    "DEFAULT_REACH_BOUNDED",
    "DEFAULT_REACH_WIDE",
    "DCSYNC_SCOPE",
    "DCSYNC_SCOPE_FULL",
    "DCSYNC_SCOPE_TARGETED",
    "dcsync_scope",
    "dcsync_scope_for_definition",
    "POST_COMPROMISE_PHASE",
    "POST_COMPROMISE_PHASE_ON",
    "POST_COMPROMISE_PHASE_OFF",
    "POST_COMPROMISE_PHASE_NEEDS_FULL_DCSYNC",
    "post_compromise_phase_enabled",
    "settings_coupling_error",
    "DOWNLOADED_FILES",
    "DOWNLOADED_FILE_EXPIRY",
    "ESC8_KERBEROS_RELAY",
    "ESC8_KERBEROS_RELAY_ALLOW",
    "ESC8_KERBEROS_RELAY_REFUSE",
    "esc8_kerberos_relay_allowed",
    "FORCE_GPO_REFRESH",
    "FORCE_GPO_REFRESH_OFF",
    "FORCE_GPO_REFRESH_ON",
    "force_gpo_refresh_enabled",
    "GPO_APPLIES_TO_WAIT_CAP",
    "GPO_APPLIES_TO_WAIT_CAP_DEFAULT_MINUTES",
    "GPO_APPLIES_TO_WAIT_CAP_MAX_MINUTES",
    "gpo_applies_to_wait_cap_minutes",
    "NumberRange",
    "downloaded_file_retention",
    "downloaded_file_retention_for_definition",
    "OBJECTIVE",
    "OBJECTIVE_DOMAIN_COMPROMISE",
    "OBJECTIVE_FULL_ASSESSMENT",
    "ONLINE_HASH_LOOKUP",
    "ONLINE_HASH_LOOKUP_ASK",
    "ONLINE_HASH_LOOKUP_OFF",
    "ONLINE_HASH_LOOKUP_ON",
    "OPERATOR_PROMPTS",
    "OPERATOR_PROMPTS_ANSWER_DEFAULTS",
    "OPERATOR_PROMPTS_ASK",
    "ENVIRONMENT_LANGUAGES",
    "ENVIRONMENT_LANGUAGES_ADD",
    "ENVIRONMENT_LANGUAGES_MODE",
    "ENVIRONMENT_LANGUAGES_ONLY",
    "LEGACY_PASSWORD_LANGUAGE",
    "migrate_legacy_settings",
    "POISONING",
    "POISONING_OFF",
    "POISONING_ON",
    "BACKGROUND_CRACK_WAIT",
    "BACKGROUND_CRACK_WAIT_MAX",
    "BACKGROUND_CRACK_AFTER_WAIT_CONTINUE",
    "BACKGROUND_CRACK_AFTER_WAIT_STOP",
    "background_crack_after_wait",
    "background_crack_wait_minutes",
    "POST_COMPROMISE_ROUTES",
    "POST_COMPROMISE_ROUTES_MAX",
    "post_compromise_route_limit",
    "REMOTE_EXECUTION",
    "REMOTE_EXECUTION_LOW_FOOTPRINT",
    "REMOTE_EXECUTION_SPEED",
    "SCOPE_EXPANSION",
    "SCOPE_EXPANSION_ASK",
    "SCOPE_EXPANSION_AUTOMATIC",
    "SETTINGS",
    "SETTINGS_BY_KEY",
    "SETTING_KEYS",
    "WRITESHARE_BAIT",
    "WRITESHARE_BAIT_ASK",
    "WRITESHARE_BAIT_AUTOMATIC",
    "WRITESHARE_BAIT_OFF",
    "DROPPED_ASK_SETTINGS",
    "PLACEMENT_GLOBAL",
    "PLACEMENT_KIND_FAMILY",
    "PLACEMENT_KIND_GLOBAL",
    "PLACEMENT_KIND_STEP",
    "PLACEMENT_STEP_DCSYNC",
    "PLACEMENT_STEP_GPO_WRITE",
    "PLACEMENT_STEP_CA_KEY_BACKUP",
    "PLACEMENT_STEP_ESC8",
    "PLACEMENT_FAMILY_DELEGATION_TRUSTS",
    "PLACEMENT_FAMILY_COERCION_RELAY",
    "SettingDisclosureEntry",
    "placement_kind",
    "placement_owner_id",
    "settings_disclosure",
    "settings_migration_notice",
    "migrated_dropped_ask_settings",
    "PolicySetting",
    "PolicySettingError",
    "aims_at_domain_compromise",
    "changed_settings",
    "changed_settings_line",
    "domain_compromise_reached",
    "effective_settings",
    "expands_scope_automatically",
    "is_lab",
    "parse_settings",
    "policy_environment",
    "policy_setting",
    "prefers_fast_remote_execution",
    "reaches_wide",
    "runs_full_assessment",
    "scan_phase_family",
    "setting_value",
    "settings_catalog",
    "settings_lines",
)
