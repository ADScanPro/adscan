"""Password hygiene: what credential recovery proved about the client's accounts.

Import-safe SSOT (stdlib + typing only) so ONE derivation feeds every surface:
the operator's panel, the telemetry emit, the paid deliverable and the web CTEM.

ADscan already computed all of this inside ``cli/secretsdump.py``: the recovery
rate, the per-tier coverage, and password reuse split between the hashes it
recovered and the hashes it did not. It reached the pentester's terminal and our
analytics, and never the client who paid for it. Lifting it here rather than
rebuilding it is the point: the panel, the telemetry and the deliverable read one
implementation, so they cannot disagree about the client's own numbers.

THE SEGMENTS ARE PRIVILEGE TIERS, AND THERE ARE FOUR OF THEM
------------------------------------------------------------
The breakdown reports the recovery coverage per PRIVILEGE TIER, which is axis 1
of the nomenclature standard and has four canonical values plus the declared
absence of a grade. It used to project a two-boolean model onto three display
buckets (Tier-0 / High-Value / Standard), which was wrong three ways: Tier 1 did
not exist at all, so a server or application admin was reported to the client as
a standard account; "high value" is the graph's own orthogonal flag rather than a
tier, so rendering it as a peer of Tier 0 conflated the two axes the standard
keeps apart; and Tier 0 was not split, so recovering a Domain Admins member read
exactly like recovering a Backup Operators member. Understating a Tier-1 admin as
standard is the direction the Exposure-Validation doctrine rules out.

Each segment therefore carries the TIER TOKEN as its identity and the label the
ONE owner words (``compromise_class.privilege_tier_label``, through the provider
seam in :mod:`adscan_core.reporting.privilege_tier_labels`). The label is
resolved once, where the block is authored, and persisted with it, so every
downstream surface reads the same words verbatim and none of them needs the
classifier. ``high_value`` survives as its own orthogonal pair of counters, never
as a bucket.

AN UNGRADED ACCOUNT IS NOT A STANDARD ONE
-----------------------------------------
An account the assessment could not place (no graph node, or a node carrying no
tier stamp) lands in the ``ungraded`` segment, which words itself "Not graded".
It is counted, so the segments still sum to the extracted total and the table
reconciles, and it is reported, because the default has to be to surface rather
than to assume harmless. What it must never do is read as Tier 2.

THE ABSENCE RULE, and why it is structural
------------------------------------------
When no cracking was attempted, nothing was recovered, so every rate computes as
**0.0** and reads as "your passwords are strong". That is the dangerous false
negative the Exposure-Validation doctrine forbids, and the exact inverse of a
coverage note claiming a stronger method than the one that ran. A guard on the
rendered figure is not enough, because the arithmetic produces 0.0 on its own
whenever the recovered total is 0 against a non-zero extracted total.

So the attempt is an INPUT, not an inference: ``cracking_attempted`` is a
required keyword with no default, every rate is ``None`` without it, and
:attr:`PasswordHygiene.has_figures` is the single gate every surface asks. The
presence of hygiene data IS the statement that cracking ran, which makes the
absence structural rather than a disclaimer somebody has to remember to print.

A real zero is different and is reported: cracking that RAN and recovered
nothing is evidence about the client's passwords, and it is only meaningful
because the attempt is on the record.

WHAT THIS BLOCK NEVER CARRIES
-----------------------------
A recovered password. A reuse group names the ACCOUNTS that share one; the secret
itself belongs on the operator's terminal and in the credential appendix, not in
an aggregate the web platform stores in a database.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

from adscan_core.reporting.cracking_coverage import CRACKING_COVERAGE_KEY
from adscan_core.reporting.held_credentials import (
    METHOD_FOUND_STORED,
    METHOD_SET_BY_ASSESSMENT,
    is_weak_method,
)
from adscan_core.reporting.i18n import (
    format_int,
    format_list,
    gettext,
    gettext_noop,
    tr,
    trn,
)
from adscan_core.reporting.recovery_passes import (
    PASS_KAONASHI,
    normalize_pass,
    pass_account_key,
    recovered_by_pass,
    recovery_pass_rows,
)
from adscan_core.reporting.privilege_tier_labels import (
    PRIVILEGE_TIER_TOKEN_ORDER,
    TIER0_ROLLUP_LABEL,
    TIER_TOKEN_TIER0_DIRECT,
    TIER_TOKEN_TIER0_ESCALATION_CAPABLE,
    TIER_TOKEN_TIER1,
    TIER_TOKEN_TIER2,
    TIER_TOKEN_UNGRADED,
    normalize_privilege_tier_token,
    privilege_tier_label_for_token,
    privilege_tier_token_rank,
    token_is_tier0,
)
from adscan_core.reporting.i18n.formatting import join_sentences

#: Per-domain key this block is stamped under, in ``technical_report.json`` and
#: in the renderer's ``report_data``. One name, so the writer, the panel, the PDF
#: and the web platform cannot drift apart on where the record lives.
PASSWORD_HYGIENE_KEY = "password_hygiene"

#: The segments, in the order every surface renders them: the tier that decides
#: the engagement first, the declared absence of a grade last. The tokens and
#: their order are the shared privilege-tier SSOT's, never redeclared here.
SEGMENT_ORDER: tuple[str, ...] = PRIVILEGE_TIER_TOKEN_ORDER

#: The identity of the combined Tier-0 roll-up a headline figure reads. Not a
#: segment: it is the two Tier-0 tokens added together, for the one sentence
#: that cares about the containment boundary rather than the directness split.
SEGMENT_TIER0_ROLLUP = "tier0"

#: Key of the disabled-account block inside the persisted hygiene block. Absent
#: on a block whose author could not tell disabled accounts apart, which renders
#: nothing rather than a zero nobody measured.
LATENT_DISABLED_KEY = "latent_disabled"

#: The NT hash of the empty password. Every account without a password carries
#: it (built-in accounts that were never given one, mostly), so a group formed
#: on it is "no password" rather than a password two accounts chose to share.
EMPTY_PASSWORD_NT_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"

#: The tiers whose disabled accounts are reported as privileged: Tier 0 (both
#: directness grades) and Tier 1. Read from the STAMPED tier the authoring seam
#: resolved, never from the legacy ``isTierZero`` flag.
PRIVILEGED_DISABLED_TIERS: frozenset[str] = frozenset(
    {TIER_TOKEN_TIER0_DIRECT, TIER_TOKEN_TIER0_ESCALATION_CAPABLE, TIER_TOKEN_TIER1}
)

#: A disabled account with no sign-in for longer than this is counted as
#: long unused. A year, the same horizon the stale-account findings use for a
#: decision a client can act on without a second look.
DISABLED_LONG_UNUSED_DAYS = 365


def _pct(part: int, whole: int) -> float | None:
    """Return a percentage, or ``None`` when there is no denominator."""
    if whole <= 0:
        return None
    return round(part / whole * 100, 1)


@dataclass(frozen=True)
class HygieneSegment:
    """One privilege tier's recovery coverage.

    ``tier`` is the identity (the tier token, or ``tier0`` for the combined
    roll-up) and ``label`` is the wording the ONE owner produced, resolved where
    the block is authored and carried with it so no downstream surface has to
    re-resolve it.

    ``coverage_pct`` is ``None`` rather than 0.0 when no attempt was made, which
    is what stops a segment row reading as "none of your Tier-0 passwords are
    weak" on a run that never tested one.
    """

    tier: str
    label: str
    extracted: int
    recovered: int
    attempted: bool = True

    @property
    def coverage_pct(self) -> float | None:
        """Share of this segment's extracted hashes that were recovered."""
        if not self.attempted:
            return None
        return _pct(self.recovered, self.extracted)

    @property
    def is_tier0(self) -> bool:
        """Whether this segment sits inside the Tier 0 containment boundary."""
        return self.tier == SEGMENT_TIER0_ROLLUP or token_is_tier0(self.tier)

    def as_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier,
            "label": self.label,
            "extracted": self.extracted,
            "recovered": self.recovered,
            "coverage_pct": self.coverage_pct,
            "is_tier0": self.is_tier0,
        }


@dataclass(frozen=True)
class PasswordReuseGroup:
    """Accounts sharing one password, named without naming the password."""

    accounts: tuple[str, ...]
    #: How many of those accounts fall in each privilege tier, keyed by TIER
    #: TOKEN, so a group covering a Tier-0 account can be surfaced ahead of one
    #: that does not, and so the client learns whether that Tier-0 account holds
    #: direct domain control or is escalation-capable.
    segment_counts: dict[str, int] = field(default_factory=dict)

    @property
    def size(self) -> int:
        return len(self.accounts)

    def as_dict(self) -> dict[str, Any]:
        return {
            "accounts": list(self.accounts),
            "size": self.size,
            "segment_counts": dict(self.segment_counts),
        }


@dataclass(frozen=True)
class PasswordHygiene:
    """What credential recovery proved, or the honest absence of it."""

    cracking_attempted: bool
    extracted_total: int
    recovered_total: int
    segments: tuple[HygieneSegment, ...]
    reuse_groups_recovered: tuple[PasswordReuseGroup, ...] = ()
    reuse_groups_unrecovered: tuple[PasswordReuseGroup, ...] = ()
    krbtgt_recovered: bool = False
    #: The graph's ``highvalue`` flag, counted ORTHOGONALLY to the tiers. It is
    #: an impact marker rather than a tier, so it overlaps every segment and is
    #: never a bucket: a count here plus a count in a segment is the same
    #: account seen on two axes, and the two must never be added together.
    high_value_extracted: int = 0
    high_value_recovered: int = 0
    #: ``tier token -> client-facing label``, resolved once where the block is
    #: authored. Carried with the block so the PDF, the operator panel and the
    #: web platform read identical wording without reaching the tier classifier.
    tier_labels: dict[str, str] = field(default_factory=dict)
    #: The Tier 0 accounts whose password was recovered, named, so the headline
    #: can say WHICH administrative accounts it counts. Every surface that
    #: counts administrative recoveries otherwise names a different subset (the
    #: assessment report's recovered-password finding counts enabled accounts
    #: only) and the reader cannot reconcile the two.
    tier0_recovered_accounts: tuple[str, ...] = ()
    #: How the recoveries were found, counts only: ``counts`` per client pass
    #: (``recovery_passes``), the ``executed`` passes, and ``total`` (their
    #: sum). ``unattributed`` is the remainder against ``recovered_total``, so
    #: ``total + unattributed == recovered_total`` holds by construction. Empty
    #: for a block authored without a pass map.
    recovered_by_pass: dict[str, Any] = field(default_factory=dict)
    #: How many recovered passwords follow a predictable pattern (a word with a
    #: year or a trailing symbol), read by the shape analyzer in memory, and how
    #: many recovered passwords were analysed. ``None`` when nothing could be
    #: analysed, which renders nothing rather than a zero.
    predictable_pattern_count: int | None = None
    predictable_assessed_total: int = 0
    #: ``enabled_accounts`` when the figures above count ONLY the domain's
    #: account population (``services/account_population``: live, enabled,
    #: no trust account, no managed service account), the population every
    #: other account figure of the kit reads. ``""`` for an older block that
    #: counted every extracted account, disabled ones included.
    population_basis: str = ""
    #: The accounts of the population whose password was recovered, by name,
    #: so a remediation command can list them instead of an ``<account>`` token.
    recovered_accounts: tuple[str, ...] = ()
    #: The extracted accounts OUTSIDE that population (krbtgt, disabled and
    #: built-in accounts), each with whether its password was recovered. They
    #: are stated apart, never folded into the figures and never dropped.
    outside_population: tuple[tuple[str, bool], ...] = ()
    #: The disabled accounts among ``outside_population``, kept apart from the
    #: figures and reported on their own: which were recovered, which are
    #: privileged, and which share a password with an enabled account. ``None``
    #: when the author could not tell disabled accounts apart (an older block,
    #: or a population that could not be read). See :func:`latent_disabled_view`.
    latent_disabled: dict[str, Any] | None = None

    @property
    def has_figures(self) -> bool:
        """The ONE gate every surface asks before rendering anything.

        False when no cracking was attempted, and false when nothing was
        extracted (no denominator). A surface that renders on anything else
        reintroduces the 0% false negative.
        """
        return self.cracking_attempted and self.extracted_total > 0

    @property
    def recovery_rate_pct(self) -> float | None:
        """Overall recovery rate, or ``None`` when there is no figure to give."""
        if not self.has_figures:
            return None
        return _pct(self.recovered_total, self.extracted_total)

    @property
    def tier0_segment(self) -> HygieneSegment | None:
        """The combined Tier-0 roll-up, for the one headline figure.

        Both Tier-0 tokens added together, because the headline asks about the
        containment boundary. The directness split stays visible in
        :attr:`segments`, which is where the client reads which of the two it
        is. ``None`` when the run extracted nothing from either.
        """
        return _tier0_rollup(self.segments)

    def as_dict(self) -> dict[str, Any]:
        """The JSON-safe persisted form. Carries no password, by construction."""
        return {
            "cracking_attempted": self.cracking_attempted,
            "extracted_total": self.extracted_total,
            "recovered_total": self.recovered_total,
            "recovery_rate_pct": self.recovery_rate_pct,
            "krbtgt_recovered": self.krbtgt_recovered,
            "high_value_extracted": self.high_value_extracted,
            "high_value_recovered": self.high_value_recovered,
            "tier_labels": dict(self.tier_labels),
            "tier0_recovered_accounts": list(self.tier0_recovered_accounts),
            "recovered_by_pass": dict(self.recovered_by_pass),
            "predictable_pattern_count": self.predictable_pattern_count,
            "predictable_assessed_total": self.predictable_assessed_total,
            "population_basis": self.population_basis,
            "recovered_accounts": list(self.recovered_accounts),
            "outside_population_accounts": [
                {"account": name, "recovered": recovered} for name, recovered in self.outside_population
            ],
            "outside_population_extracted": len(self.outside_population),
            "outside_population_recovered": sum(1 for _n, rec in self.outside_population if rec),
            "segments": [segment.as_dict() for segment in self.segments],
            "reuse_groups_recovered": [
                group.as_dict() for group in self.reuse_groups_recovered
            ],
            "reuse_groups_unrecovered": [
                group.as_dict() for group in self.reuse_groups_unrecovered
            ],
            **(
                {LATENT_DISABLED_KEY: _copy_latent(self.latent_disabled)}
                if isinstance(self.latent_disabled, Mapping)
                else {}
            ),
        }


def _copy_latent(block: Mapping[str, Any]) -> dict[str, Any]:
    """A JSON-safe copy of a latent-disabled block (lists and dicts copied)."""
    return {
        "accounts": [str(name) for name in block.get("accounts") or ()],
        "recovered": [dict(row) for row in block.get("recovered") or () if isinstance(row, Mapping)],
        "reuse_with_enabled": [
            {
                "disabled_accounts": [str(a) for a in group.get("disabled_accounts") or ()],
                "enabled_accounts": [str(a) for a in group.get("enabled_accounts") or ()],
                "recovered": bool(group.get("recovered")),
                "enabled_segment_counts": {
                    str(tier): int(count)
                    for tier, count in (group.get("enabled_segment_counts") or {}).items()
                },
            }
            for group in block.get("reuse_with_enabled") or ()
            if isinstance(group, Mapping)
        ],
    }


def _fold(values: Iterable[str]) -> set[str]:
    return {
        str(value or "").strip().casefold()
        for value in values
        if str(value or "").strip()
    }


def _tier0_rollup(segments: Iterable[Any]) -> HygieneSegment | None:
    """Add the two Tier-0 segments together, or ``None`` when neither has rows.

    Accepts either :class:`HygieneSegment` instances or the persisted mappings,
    so the headline derivation and the render projection roll the boundary up
    the same way rather than each summing it themselves.
    """
    extracted = 0
    recovered = 0
    attempted = False
    found = False
    for segment in segments or ():
        if isinstance(segment, Mapping):
            tier = str(segment.get("tier") or "")
            seg_extracted = segment.get("extracted")
            seg_recovered = segment.get("recovered")
            # A persisted segment states its attempt through ``coverage_pct``:
            # ``None`` is the absence rule, a number means recovery ran.
            seg_attempted = segment.get("coverage_pct") is not None
        else:
            tier = str(getattr(segment, "tier", "") or "")
            seg_extracted = getattr(segment, "extracted", 0)
            seg_recovered = getattr(segment, "recovered", 0)
            seg_attempted = bool(getattr(segment, "attempted", False))
        if not token_is_tier0(tier):
            continue
        found = True
        try:
            extracted += max(int(seg_extracted or 0), 0)
            recovered += max(int(seg_recovered or 0), 0)
        except (TypeError, ValueError):
            continue
        attempted = attempted or bool(seg_attempted)
    if not found:
        return None
    return HygieneSegment(
        tier=SEGMENT_TIER0_ROLLUP,
        label=TIER0_ROLLUP_LABEL,
        extracted=extracted,
        recovered=recovered,
        attempted=attempted,
    )


def _is_predictable(secret: str) -> bool | None:
    """Whether a recovered password follows a predictable pattern.

    The shape analyzer's verdict, read in memory only. ``None`` when there is no
    password to read, so the caller counts it as not analysed rather than as a
    password that held no pattern.
    """
    text = str(secret or "")
    if not text:
        return None
    try:
        from adscan_core.password_patterns import PREDICTABLE_VERDICTS, analyze
    except Exception:  # noqa: BLE001 - the analyzer is optional to the figures
        return None
    try:
        return analyze(text).verdict in PREDICTABLE_VERDICTS
    except Exception:  # noqa: BLE001 - one password never fails the block
        return None


def _by_pass_block(
    counts: Mapping[str, int], executed: Iterable[str], recovered_total: int
) -> dict[str, Any]:
    """The persisted by-pass block, reconciled against ``recovered_total``.

    The remainder no pass accounts for is ``unattributed``, never dropped, so
    the per-pass figures and that remainder always add up to the recovered
    total the headline states.
    """
    pass_by_account = {
        f"{token}#{index}": token
        for token, count in counts.items()
        for index in range(max(int(count or 0), 0))
    }
    block = recovered_by_pass(pass_by_account, executed_passes=executed)
    attributed = int(block.get("total") or 0)
    block["unattributed"] = max(int(recovered_total or 0) - attributed, 0)
    return block


def build_password_hygiene(
    *,
    accounts: Iterable[Mapping[str, Any]],
    tier_by_username: Mapping[str, str] | None = None,
    high_value_usernames: Iterable[str] = (),
    cracking_attempted: bool,
    label_for_tier: Callable[[str], str] | None = None,
    pass_by_account: Mapping[str, str] | None = None,
    executed_passes: Iterable[str] = (),
    population: Iterable[str] | None = None,
    disabled_accounts: Mapping[str, Mapping[str, Any]] | None = None,
) -> PasswordHygiene:
    """Derive the hygiene block from the extracted account material.

    Args:
        accounts: One record per account whose credential material was
            extracted, each ``{samaccountname, secret, recovered}``. ``secret``
            is the recovered password when ``recovered`` is true and the hash
            otherwise; it is used only to group reuse and never persisted.
        tier_by_username: ``sAMAccountName -> privilege tier token`` for the
            accounts the assessment could GRADE. An account absent from this
            mapping (or carrying an unrecognised token) is ``ungraded``, which
            is reported as the declared absence of a grade and never as Tier 2:
            "we could not place this account" and "this account is a standard
            user" are different statements, and only one of them is true.
        high_value_usernames: Accounts the graph flags ``highvalue``. Counted on
            its own axis, never as a tier.
        cracking_attempted: Whether password recovery actually RAN. Required and
            without a default on purpose: see the module docstring. Passing
            ``False`` yields a block whose every rate is ``None``, so no surface
            can render a 0% that reads as strength.
        label_for_tier: Resolves a tier token's client-facing label. Defaults to
            the shared provider seam, which the authoring layer wires to the ONE
            label owner. A token that resolves to nothing keeps the token as its
            own label: truthful and greppable, where falling back to a tier name
            would state a grade nothing observed supports.
        pass_by_account: ``{account: pass token}`` (keyed through
            ``recovery_passes.pass_account_key``) for the accounts a crack
            recovered, the pass being the one that FIRST recovered it. A
            recovered account without an entry is ``unattributed``, never
            guessed into a pass.
        executed_passes: The passes that ran for this domain, so a pass that
            ran and recovered nothing reads 0 and one that never ran reads
            "not run".
        population: The domain's account population (sAMAccountNames, the
            ONE population every account figure reads). Given, the figures
            count only its members and every other extracted account is
            stated apart (``outside_population``). ``None`` keeps the older
            every-extracted-account basis.
        disabled_accounts: ``{sAMAccountName: detail}`` for the extracted
            accounts the directory reports DISABLED, krbtgt and the built-in
            accounts already left out by the caller. ``detail`` may carry
            ``last_logon`` (an ISO date, the directory's last sign-in) and
            ``last_logon_days`` (its age in days when the material was
            extracted). Given together with ``population``, the block carries
            :data:`LATENT_DISABLED_KEY`: which disabled accounts were
            recovered, and which share a password with an enabled account.
            Never counted in the figures, which stay on the enabled population.

    Returns:
        A :class:`PasswordHygiene`.
    """
    tier_map = {
        str(user or "").strip().casefold(): normalize_privilege_tier_token(tier)
        for user, tier in (tier_by_username or {}).items()
        if str(user or "").strip()
    }
    high_value = _fold(high_value_usernames)
    resolve_label = label_for_tier or privilege_tier_label_for_token

    def _label_for(tier: str) -> str:
        try:
            label = str(resolve_label(tier) or "").strip()
        except Exception:  # noqa: BLE001 — a label never fails the derivation
            label = ""
        return label or tier

    def _segment_for(username: str) -> str:
        folded = str(username or "").strip().casefold()
        return tier_map.get(folded) or TIER_TOKEN_UNGRADED

    extracted = Counter()
    recovered = Counter()
    extracted_total = 0
    recovered_total = 0
    high_value_extracted = 0
    high_value_recovered = 0
    krbtgt_recovered = False
    # ``secret -> [account]``, kept local and never returned: grouping needs the
    # value, the output does not.
    by_secret_recovered: dict[str, list[str]] = {}
    by_secret_unrecovered: dict[str, list[str]] = {}
    segment_by_account: dict[str, str] = {}
    tier0_recovered_accounts: list[str] = []
    pass_map = {
        pass_account_key(account): normalize_pass(token)
        for account, token in (pass_by_account or {}).items()
        if pass_account_key(account) and normalize_pass(token)
    }
    executed = tuple(executed_passes or ())
    pass_counts: Counter = Counter()
    predictable = 0
    assessed = 0

    members = {pass_account_key(name) for name in population or () if pass_account_key(name)}
    filtered = population is not None and bool(members)
    outside: list[tuple[str, bool]] = []
    recovered_names: list[str] = []
    disabled_detail = {
        pass_account_key(name): detail if isinstance(detail, Mapping) else {}
        for name, detail in (disabled_accounts or {}).items()
        if pass_account_key(name)
    }
    track_disabled = filtered and disabled_accounts is not None
    # ``secret -> [account]`` for the disabled accounts and for the population,
    # kept local like the reuse buckets: matching one against the other is how
    # a password recovered from a disabled account is found on an enabled one.
    disabled_by_secret: dict[str, list[str]] = {}
    members_by_secret: dict[str, list[str]] = {}
    disabled_seen: list[tuple[str, bool]] = []
    member_recovered: set[str] = set()
    for record in accounts or ():
        if not isinstance(record, Mapping):
            continue
        username = str(record.get("samaccountname") or "").strip()
        if not username:
            continue
        secret = str(record.get("secret") or "").strip()
        was_recovered = bool(record.get("recovered"))
        if was_recovered and pass_account_key(username) == "krbtgt":
            krbtgt_recovered = True
        if filtered and pass_account_key(username) not in members:
            outside.append((username, was_recovered))
            if track_disabled and pass_account_key(username) in disabled_detail:
                disabled_seen.append((username, was_recovered))
                if _shareable_secret(secret):
                    disabled_by_secret.setdefault(secret, []).append(username)
            continue
        if _shareable_secret(secret):
            members_by_secret.setdefault(secret, []).append(username)
        if was_recovered:
            member_recovered.add(pass_account_key(username))
        segment = _segment_for(username)
        segment_by_account[username] = segment
        extracted[segment] += 1
        extracted_total += 1
        is_high_value = username.casefold() in high_value
        if is_high_value:
            high_value_extracted += 1
        if was_recovered:
            recovered[segment] += 1
            recovered_total += 1
            recovered_names.append(username)
            if token_is_tier0(segment):
                tier0_recovered_accounts.append(username)
            if is_high_value:
                high_value_recovered += 1
            if username.casefold() == "krbtgt":
                krbtgt_recovered = True
            token = pass_map.get(pass_account_key(username))
            if token:
                pass_counts[token] += 1
            # A recovered account whose only material here is its hash (a
            # password found in the environment) has no password to analyse.
            verdict = None if record.get("secret_is_hash") else _is_predictable(secret)
            if verdict is not None:
                assessed += 1
                predictable += int(verdict)
            if secret:
                by_secret_recovered.setdefault(secret, []).append(username)
        elif secret:
            by_secret_unrecovered.setdefault(secret, []).append(username)

    def _groups(buckets: dict[str, list[str]]) -> tuple[PasswordReuseGroup, ...]:
        groups = [
            PasswordReuseGroup(
                accounts=tuple(sorted(users)),
                segment_counts=dict(
                    Counter(
                        segment_by_account.get(user, TIER_TOKEN_UNGRADED)
                        for user in users
                    )
                ),
            )
            for users in buckets.values()
            if len(users) > 1
        ]
        # Largest first, then by name, so the group a client acts on leads.
        groups.sort(key=lambda group: (-group.size, group.accounts))
        return tuple(groups)

    # Every tier is emitted, including the ones with no accounts, so the set is
    # the same on every run and the segments always sum to the extracted total.
    # Dropping the empty rows is a DISPLAY decision and belongs to the render
    # projection, not to the record a client's figures are reconciled against.
    segments = tuple(
        HygieneSegment(
            tier=tier,
            label=_label_for(tier),
            extracted=extracted.get(tier, 0),
            recovered=recovered.get(tier, 0),
            attempted=bool(cracking_attempted),
        )
        for tier in SEGMENT_ORDER
    )
    return PasswordHygiene(
        cracking_attempted=bool(cracking_attempted),
        extracted_total=extracted_total,
        recovered_total=recovered_total,
        segments=segments,
        reuse_groups_recovered=_groups(by_secret_recovered),
        reuse_groups_unrecovered=_groups(by_secret_unrecovered),
        krbtgt_recovered=krbtgt_recovered,
        high_value_extracted=high_value_extracted,
        high_value_recovered=high_value_recovered,
        tier_labels={tier: _label_for(tier) for tier in SEGMENT_ORDER},
        tier0_recovered_accounts=tuple(
            sorted(set(tier0_recovered_accounts), key=str.casefold)
        ),
        recovered_by_pass=(
            _by_pass_block(pass_counts, executed, recovered_total)
            if (pass_map or executed)
            else {}
        ),
        predictable_pattern_count=predictable if assessed else None,
        predictable_assessed_total=assessed,
        population_basis="enabled_accounts" if filtered else "",
        recovered_accounts=tuple(sorted(set(recovered_names), key=str.casefold)),
        outside_population=tuple(sorted(outside, key=lambda item: item[0].casefold())),
        latent_disabled=(
            _latent_disabled_block(
                disabled_seen,
                detail=disabled_detail,
                segment_for=_segment_for,
                disabled_by_secret=disabled_by_secret,
                members_by_secret=members_by_secret,
                member_recovered=member_recovered,
            )
            if track_disabled
            else None
        ),
    )


def _shareable_secret(secret: str) -> bool:
    """Whether a secret can stand for a password two accounts SHARE.

    The empty password's hash is excluded: two accounts carrying it have no
    password, which is a different fact from one password reused.
    """
    text = str(secret or "").strip()
    return bool(text) and text.lower() != EMPTY_PASSWORD_NT_HASH


def _age_days(value: Any) -> int | None:
    """A non-negative day count, or ``None`` when absent or unreadable."""
    if value is None or isinstance(value, bool):
        return None
    try:
        days = int(value)
    except (TypeError, ValueError):
        return None
    return days if days >= 0 else None


def _latent_disabled_block(
    disabled: Sequence[tuple[str, bool]],
    *,
    detail: Mapping[str, Mapping[str, Any]],
    segment_for: Callable[[str], str],
    disabled_by_secret: Mapping[str, Sequence[str]],
    members_by_secret: Mapping[str, Sequence[str]],
    member_recovered: set[str],
) -> dict[str, Any]:
    """The persisted disabled-account block. Names and tiers, never a secret.

    ``reuse_with_enabled`` pairs each password a disabled account shares with
    the enabled accounts that carry it too. One password is one NT hash, so the
    two sides fall together: a group is ``recovered`` when either side was.
    """
    recovered_rows: list[dict[str, Any]] = []
    for name, was_recovered in disabled:
        if not was_recovered:
            continue
        info = detail.get(pass_account_key(name)) or {}
        recovered_rows.append(
            {
                "account": name,
                "tier": segment_for(name),
                "last_logon": str(info.get("last_logon") or ""),
                "last_logon_days": _age_days(info.get("last_logon_days")),
            }
        )
    recovered_rows.sort(
        key=lambda row: (privilege_tier_token_rank(row["tier"]), str(row["account"]).casefold())
    )
    recovered_disabled = {pass_account_key(name) for name, rec in disabled if rec}
    groups: list[dict[str, Any]] = []
    for secret, disabled_names in disabled_by_secret.items():
        enabled_names = members_by_secret.get(secret)
        if not enabled_names:
            continue
        groups.append(
            {
                "disabled_accounts": sorted(set(disabled_names), key=str.casefold),
                "enabled_accounts": sorted(set(enabled_names), key=str.casefold),
                "recovered": any(
                    pass_account_key(name) in recovered_disabled for name in disabled_names
                )
                or any(pass_account_key(name) in member_recovered for name in enabled_names),
                "enabled_segment_counts": dict(Counter(segment_for(name) for name in enabled_names)),
            }
        )
    groups.sort(key=_reuse_with_enabled_sort_key)
    return {
        "accounts": sorted({name for name, _rec in disabled}, key=str.casefold),
        "recovered": recovered_rows,
        "reuse_with_enabled": groups,
    }


def _reuse_with_enabled_sort_key(group: Mapping[str, Any]) -> tuple:
    """Recovered first, then the most privileged enabled side, then by name."""
    counts = group.get("enabled_segment_counts") or {}
    top = min(
        (privilege_tier_token_rank(tier) for tier, count in counts.items() if int(count or 0) > 0),
        default=privilege_tier_token_rank(""),
    )
    return (
        not group.get("recovered"),
        top,
        tuple(str(a).casefold() for a in group.get("enabled_accounts") or ()),
    )


def tier0_rollup_segment(segments: Iterable[Any]) -> HygieneSegment | None:
    """The combined Tier-0 roll-up for a segment list, or ``None``.

    The public name for :func:`_tier0_rollup`, so a render surface that needs
    the containment-boundary figure adds the two Tier-0 tokens together exactly
    once, here, rather than summing them itself.
    """
    return _tier0_rollup(segments)


def _group_accounts_folded(group: Mapping[str, Any]) -> set[str]:
    """The casefolded account names a persisted reuse group names."""
    return _fold(str(account) for account in group.get("accounts") or ())


def _stored_tier_label(block: Mapping[str, Any], tier: str) -> str:
    """A tier's label as the stored block worded it, falling back to the token.

    The fold runs where the tier classifier may not be wired, so it reads the
    wording the authoring layer already persisted rather than resolving it
    again. A tier the block never worded keeps its token, which is truthful,
    where picking a tier name would state a grade nothing observed supports.
    """
    labels = block.get("tier_labels")
    if isinstance(labels, Mapping):
        label = str(labels.get(tier) or "").strip()
        if label:
            return label
    return privilege_tier_label_for_token(tier) or tier


def rebase_recovered_by_pass(
    block: Any, pass_by_account: Mapping[str, str]
) -> Optional[dict[str, Any]]:
    """Re-count the by-pass block from the ONE recovered set's pass per account.

    The block's per-pass counts were accumulated as recoveries arrived, each lane
    crediting its own view; the credential-testing derivation is the one that
    settles each account's pass (the environment included,
    ``credential_testing.with_environment_pass``). This re-counts the accounts
    the block already holds as recovered against that map, so the hygiene table
    and the credential-testing table cannot credit one account to two passes. An
    account with no pass stays ``unattributed``. ``None`` when nothing changed.
    """
    if not isinstance(block, Mapping):
        return None
    names = [str(a).strip() for a in block.get("recovered_accounts") or () if str(a or "").strip()]
    if not names:
        return None
    by_key = {pass_account_key(k): str(v or "") for k, v in (pass_by_account or {}).items() if pass_account_key(k)}
    counts: dict[str, int] = {}
    for name in names:
        token = by_key.get(pass_account_key(name), "")
        if token and not token.startswith("spray:"):
            counts[token] = counts.get(token, 0) + 1
    stored = block.get("recovered_by_pass") if isinstance(block.get("recovered_by_pass"), Mapping) else {}
    executed = [*(stored.get("executed") or ()), *counts]
    total = _non_negative_int(block.get("recovered_total"))
    rebased = _by_pass_block(counts, executed, max(total, len(names)))
    if stored and dict(stored.get("counts") or {}) == rebased.get("counts") and int(
        stored.get("unattributed") or 0
    ) == int(rebased.get("unattributed") or 0):
        return None
    out = dict(block)
    out["recovered_by_pass"] = rebased
    return out


#: Key of the list of held passwords the figures do NOT count as recovered:
#: found stored in the environment, or set by the assessment itself
#: (``adscan_core.reporting.held_credentials``). Names and method tokens only.
HELD_NOT_WEAK_KEY = "held_not_weak"


def apply_held_classification(
    block: Any,
    held: Mapping[str, Mapping[str, Any]] | None,
    *,
    tier_for: Optional[Callable[[str], str]] = None,
    high_value_for: Optional[Callable[[str], bool]] = None,
    secret_for: Optional[Callable[[str], str]] = None,
) -> Optional[dict[str, Any]]:
    """Keep only WEAK passwords in the figures; state the other held ones apart.

    The block's "recovered" figures measure password STRENGTH: a hash that fell
    to a wordlist, or a password a guess found. A password the assessment holds
    because it was found stored (a description, a share, a policy file, an LSA
    secret) or because the assessment set it is not evidence of a weak
    password, yet it reached these figures twice over: the extraction counted a
    found password as resolved, and the reuse pass "cracked" an account's hash
    with the account's own held password. The held classification
    (``credential_testing.held_credentials``) settles each account once; this
    moves every recovered account it reads as not weak out of the recovered
    counters (its segment, the Tier 0 names, the high-value counter, the rate
    and, when ``secret_for`` reads its password in memory, the pattern count)
    and lists every non-weak held password in :data:`HELD_NOT_WEAK_KEY`.

    An account the classification does not know is left alone. The extracted
    population is never touched. ``None`` when nothing changed. Pure apart from
    the resolvers it is handed.
    """
    if not isinstance(block, Mapping) or not isinstance(held, Mapping):
        return None
    by_key = {pass_account_key(name): (str(name), entry) for name, entry in held.items() if pass_account_key(name)}
    not_weak = sorted(
        (
            {
                "account": name,
                "method": str((entry or {}).get("method") or ""),
                "detail": str((entry or {}).get("detail") or ""),
            }
            for name, entry in by_key.values()
            if isinstance(entry, Mapping) and not is_weak_method(entry.get("method"))
        ),
        key=lambda row: (row["method"], row["account"].casefold()),
    )
    recovered_names = [str(a).strip() for a in block.get("recovered_accounts") or () if str(a or "").strip()]
    demote = [
        name
        for name in recovered_names
        if pass_account_key(name) in by_key
        and not is_weak_method(by_key[pass_account_key(name)][1].get("method"))
    ]
    stored_not_weak = block.get(HELD_NOT_WEAK_KEY)
    if not demote and isinstance(stored_not_weak, list) and stored_not_weak == not_weak:
        return None
    if not demote and not not_weak and HELD_NOT_WEAK_KEY not in block:
        return None
    out = dict(block)
    out[HELD_NOT_WEAK_KEY] = not_weak
    out["held_not_weak_total"] = len(not_weak)
    if not demote:
        return out
    demoted_keys = {pass_account_key(name) for name in demote}
    out["recovered_accounts"] = [n for n in recovered_names if pass_account_key(n) not in demoted_keys]
    recovered_total = max(_non_negative_int(block.get("recovered_total")) - len(demote), 0)
    out["recovered_total"] = recovered_total
    extracted = _non_negative_int(block.get("extracted_total"))
    if block.get("cracking_attempted"):
        out["recovery_rate_pct"] = _pct(recovered_total, extracted)
    per_segment: Counter = Counter()
    for name in demote:
        tier = TIER_TOKEN_UNGRADED
        if tier_for is not None:
            try:
                tier = normalize_privilege_tier_token(tier_for(name)) or TIER_TOKEN_UNGRADED
            except Exception:  # noqa: BLE001 - an ungradable account stays ungraded
                tier = TIER_TOKEN_UNGRADED
        per_segment[tier] += 1
    segments: list[dict[str, Any]] = []
    remaining = Counter(per_segment)
    for segment in block.get("segments") or ():
        if not isinstance(segment, Mapping):
            continue
        row = dict(segment)
        tier = str(row.get("tier") or "")
        take = min(remaining.get(tier, 0), _non_negative_int(row.get("recovered")))
        if take:
            row["recovered"] = _non_negative_int(row.get("recovered")) - take
            remaining[tier] -= take
            if row.get("coverage_pct") is not None or block.get("cracking_attempted"):
                row["coverage_pct"] = _pct(row["recovered"], _non_negative_int(row.get("extracted")))
        segments.append(row)
    # A demoted account graded differently than when it was credited: take the
    # rest from the ungraded row first, then from any row that still has one,
    # so the segments always sum to the recovered total.
    leftover = sum(remaining.values())
    for row in sorted(segments, key=lambda r: 0 if r.get("tier") == TIER_TOKEN_UNGRADED else 1):
        if leftover <= 0:
            break
        take = min(leftover, _non_negative_int(row.get("recovered")))
        if take:
            row["recovered"] -= take
            leftover -= take
            row["coverage_pct"] = _pct(row["recovered"], _non_negative_int(row.get("extracted")))
    out["segments"] = segments
    out["tier0_recovered_accounts"] = [
        n for n in block.get("tier0_recovered_accounts") or () if pass_account_key(n) not in demoted_keys
    ]
    if high_value_for is not None:
        drop = 0
        for name in demote:
            try:
                drop += 1 if high_value_for(name) else 0
            except Exception:  # noqa: BLE001 - a flag never fails the classification
                continue
        out["high_value_recovered"] = max(_non_negative_int(block.get("high_value_recovered")) - drop, 0)
    if secret_for is not None and block.get("predictable_pattern_count") is not None:
        predictable = _non_negative_int(block.get("predictable_pattern_count"))
        assessed = _non_negative_int(block.get("predictable_assessed_total"))
        for name in demote:
            try:
                verdict = _is_predictable(str(secret_for(name) or ""))
            except Exception:  # noqa: BLE001 - the pattern count is optional
                verdict = None
            if verdict is None:
                continue
            assessed = max(assessed - 1, 0)
            predictable = max(predictable - int(verdict), 0)
        out["predictable_pattern_count"] = predictable if assessed else None
        out["predictable_assessed_total"] = assessed
    return out


def held_not_weak_statement(block: Mapping[str, Any]) -> str:
    """The held passwords the figures do not count, stated apart (``""`` when none)."""
    rows = [r for r in block.get(HELD_NOT_WEAK_KEY) or () if isinstance(r, Mapping)]
    if not rows:
        return ""
    stored = sum(1 for r in rows if r.get("method") == METHOD_FOUND_STORED)
    set_by = sum(1 for r in rows if r.get("method") == METHOD_SET_BY_ASSESSMENT)
    other = len(rows) - stored - set_by
    parts: list[str] = []
    if stored:
        parts.append(
            trn(
                "{n} password was found stored in the environment (a description, a share, a policy file "
                "or a system secret). That shows it was exposed, not that it was weak, so it is reported "
                "in the finding for where it was stored and not counted here.",
                "{n} passwords were found stored in the environment (a description, a share, a policy file "
                "or a system secret). That shows they were exposed, not that they were weak, so they are "
                "reported in the findings for where they were stored and not counted here.",
                stored,
                n=format_int(stored),
            )
        )
    if set_by:
        parts.append(
            trn(
                "{n} password was set by the assessment during a step, so it is not counted here.",
                "{n} passwords were set by the assessment during a step, so they are not counted here.",
                set_by,
                n=format_int(set_by),
            )
        )
    if other:
        parts.append(
            trn(
                "{n} further password is held by a route that shows nothing about its strength, so it is "
                "not counted here.",
                "{n} further passwords are held by a route that shows nothing about their strength, so "
                "they are not counted here.",
                other,
                n=format_int(other),
            )
        )
    return join_sentences(parts)


def raise_hygiene_attempt(
    block: Any, *, executed_passes: Iterable[str] = ()
) -> Optional[dict[str, Any]]:
    """Mark a derived block as describing a recovery attempt that RAN TO THE END.

    The block is derived when credential material is extracted. When the local
    attack on those hashes was still running at that moment and nothing had
    been recovered, the block carried no attempt (an unfinished test must not
    assert a recovery rate) and was never written. Once that attack has walked
    its whole candidate set, "tested, N of M recovered" is a fact, including
    when N is zero: this turns the same figures into the block a finished
    attack would have produced at extraction time.

    It moves no account and invents no recovery: only the attempt flag, the
    rates that follow from it, and the list of passes that ran. The caller
    owns the proof that the attack finished; a block with nothing extracted
    stays without figures. ``None`` when there is nothing to raise.
    """
    if not isinstance(block, Mapping):
        return None
    extracted = _non_negative_int(block.get("extracted_total"))
    if extracted <= 0:
        return None
    recovered = _non_negative_int(block.get("recovered_total"))
    stored_by_pass = (
        block.get("recovered_by_pass") if isinstance(block.get("recovered_by_pass"), Mapping) else {}
    )
    executed = list(dict.fromkeys([*(stored_by_pass.get("executed") or ()), *(executed_passes or ())]))
    if block.get("cracking_attempted") and list(stored_by_pass.get("executed") or ()) == executed:
        return None
    out = dict(block)
    out["cracking_attempted"] = True
    out["recovery_rate_pct"] = _pct(recovered, extracted)
    segments: list[dict[str, Any]] = []
    for segment in block.get("segments") or ():
        if not isinstance(segment, Mapping):
            continue
        row = dict(segment)
        row["coverage_pct"] = _pct(
            _non_negative_int(row.get("recovered")), _non_negative_int(row.get("extracted"))
        )
        segments.append(row)
    out["segments"] = segments
    if stored_by_pass or executed:
        out["recovered_by_pass"] = _by_pass_block(
            dict(stored_by_pass.get("counts") or {}), executed, recovered
        )
    return out


def merge_recovered_into_hygiene(
    block: Any,
    *,
    recovered_accounts: Iterable[str],
    tier_for: Optional[Callable[[str], str]] = None,
    high_value_for: Optional[Callable[[str], bool]] = None,
    pass_for: Optional[Callable[[str], str]] = None,
    secret_for: Optional[Callable[[str], str]] = None,
    executed_passes: Iterable[str] = (),
    disabled_detail_for: Optional[Callable[[str], Mapping[str, Any]]] = None,
) -> Optional[dict[str, Any]]:
    """Fold a LATER recovery into the block, keeping the account population apart.

    An account the block recorded OUTSIDE the account population (krbtgt, a
    disabled or built-in account) is marked recovered in that list and never
    folded into the population's figures; every other account goes through
    :func:`_merge_population_recoveries`. A disabled account the block lists in
    :data:`LATENT_DISABLED_KEY` is added to that block's recovered rows, and a
    disabled/enabled pair that shares a password falls as one: naming either
    side resolves both (one password, one NT hash). ``disabled_detail_for``
    resolves a newly recovered disabled account's last sign-in, optional.
    Returns ``None`` when nothing changed.
    """
    if not isinstance(block, Mapping):
        return None
    latent = block.get(LATENT_DISABLED_KEY)
    latent = _copy_latent(latent) if isinstance(latent, Mapping) else None
    named = [str(raw or "").strip() for raw in recovered_accounts or () if str(raw or "").strip()]
    if latent is not None:
        # One shared password is one shared hash: a later recovery that names
        # either side of a disabled/enabled pair resolves the other side too.
        named_keys = {pass_account_key(name) for name in named}
        for group in latent["reuse_with_enabled"]:
            sides = [*group["disabled_accounts"], *group["enabled_accounts"]]
            if any(pass_account_key(name) in named_keys for name in sides):
                for name in sides:
                    if pass_account_key(name) not in named_keys:
                        named.append(name)
                        named_keys.add(pass_account_key(name))
    outside_rows = [
        dict(row) for row in block.get("outside_population_accounts") or () if isinstance(row, Mapping)
    ]
    outside_index = {pass_account_key(row.get("account")): row for row in outside_rows}
    members: list[str] = []
    outside_changed = False
    newly_outside: list[str] = []
    for raw in named:
        row = outside_index.get(pass_account_key(raw))
        if row is None:
            members.append(raw)
        elif not row.get("recovered"):
            row["recovered"] = True
            outside_changed = True
            newly_outside.append(str(row.get("account") or raw))
    merged = _merge_population_recoveries(
        block,
        recovered_accounts=members,
        tier_for=tier_for,
        high_value_for=high_value_for,
        pass_for=pass_for,
        secret_for=secret_for,
        executed_passes=executed_passes,
    )
    latent_changed = False
    if latent is not None:
        latent_changed = _fold_latent_disabled(
            latent,
            newly_recovered=newly_outside,
            named=named,
            tier_for=tier_for,
            disabled_detail_for=disabled_detail_for,
        )
    if not outside_changed and not latent_changed:
        return merged
    result = dict(merged if merged is not None else block)
    result["outside_population_accounts"] = outside_rows
    result["outside_population_extracted"] = len(outside_rows)
    result["outside_population_recovered"] = sum(1 for row in outside_rows if row.get("recovered"))
    if any(pass_account_key(row.get("account")) == "krbtgt" and row.get("recovered") for row in outside_rows):
        result["krbtgt_recovered"] = True
    if latent is not None:
        result[LATENT_DISABLED_KEY] = latent
    return result


def _fold_latent_disabled(
    latent: dict[str, Any],
    *,
    newly_recovered: Iterable[str],
    named: Iterable[str],
    tier_for: Optional[Callable[[str], str]],
    disabled_detail_for: Optional[Callable[[str], Mapping[str, Any]]],
) -> bool:
    """Move later-recovered disabled accounts into the latent block, in place.

    Only an account the block already lists as disabled is added, so the fold
    never reclassifies an account it was not told about. Returns whether
    anything changed.
    """
    disabled = {pass_account_key(name): name for name in latent.get("accounts") or ()}
    have = {pass_account_key(row.get("account")) for row in latent.get("recovered") or ()}
    changed = False
    for raw in newly_recovered or ():
        key = pass_account_key(raw)
        if key not in disabled or key in have:
            continue
        name = disabled[key]
        tier = TIER_TOKEN_UNGRADED
        if tier_for is not None:
            try:
                tier = normalize_privilege_tier_token(tier_for(name)) or TIER_TOKEN_UNGRADED
            except Exception:  # noqa: BLE001 - an ungradable account stays ungraded
                tier = TIER_TOKEN_UNGRADED
        info: Mapping[str, Any] = {}
        if disabled_detail_for is not None:
            try:
                resolved = disabled_detail_for(name)
                info = resolved if isinstance(resolved, Mapping) else {}
            except Exception:  # noqa: BLE001 - the age is optional to the row
                info = {}
        latent["recovered"].append(
            {
                "account": name,
                "tier": tier,
                "last_logon": str(info.get("last_logon") or ""),
                "last_logon_days": _age_days(info.get("last_logon_days")),
            }
        )
        have.add(key)
        changed = True
    if changed:
        latent["recovered"].sort(
            key=lambda row: (privilege_tier_token_rank(row.get("tier")), str(row.get("account")).casefold())
        )
    named_keys = {pass_account_key(name) for name in named or ()}
    for group in latent.get("reuse_with_enabled") or ():
        if group.get("recovered"):
            continue
        sides = [*(group.get("disabled_accounts") or ()), *(group.get("enabled_accounts") or ())]
        if any(pass_account_key(name) in named_keys for name in sides):
            group["recovered"] = True
            changed = True
    if changed:
        latent["reuse_with_enabled"].sort(key=_reuse_with_enabled_sort_key)
    return changed


def _merge_population_recoveries(
    block: Any,
    *,
    recovered_accounts: Iterable[str],
    tier_for: Optional[Callable[[str], str]] = None,
    high_value_for: Optional[Callable[[str], bool]] = None,
    pass_for: Optional[Callable[[str], str]] = None,
    secret_for: Optional[Callable[[str], str]] = None,
    executed_passes: Iterable[str] = (),
) -> Optional[dict[str, Any]]:
    """Fold a LATER recovery into an already-persisted hygiene block.

    Recovery is not a single moment. The block is derived when the credential
    material is extracted, and a local wordlist attack on the same hashes runs
    in the background and finishes afterwards, so the figures persisted at
    extraction time can be older than the recovery picture by the time a client
    reads them. The error runs in the direction that reads as "these passwords
    held", which is the false negative the Exposure-Validation doctrine forbids,
    so the block is folded forward at the seam where the attack's result is
    drained rather than left to describe a moment that has passed.

    Why a fold and not a re-derivation: the exact inputs cannot be replayed.
    :func:`build_password_hygiene` groups reuse by the SECRET, and the secret is
    deliberately never persisted, so the only honest operation on a stored block
    is to move accounts from the unrecovered side to the recovered one.

    Three properties hold by construction, and each one is load-bearing:

    * **It cannot fabricate.** Only a NAMED recovered account credits anything,
      and ``cracking_attempted`` is raised only when something was actually
      credited. "Nothing was recovered, so assume we tried" stays impossible.
    * **It cannot retract.** ``extracted_total`` and every segment's
      ``extracted`` are carried through untouched, the recovered counters only
      ever rise, and the rise is clamped to the headroom its own denominator
      allows. So a fold can never produce a smaller figure or an impossible rate.
    * **It carries no password.** It takes account NAMES. An NT hash is
      unsalted, so one shared password is one shared hash: recovering it
      resolves the WHOLE reuse group at once, which is why a promoted group
      credits all of its accounts and not only the one the attack named it by.

    Args:
        block: The persisted hygiene block, or the view of it.
        recovered_accounts: ``sAMAccountName`` of each account whose password
            the later recovery resolved.
        tier_for: Resolves one account's privilege tier token, for an account
            the persisted block does not already place in a reuse group.
            Defaults to :data:`TIER_TOKEN_UNGRADED`, matching what
            :func:`build_password_hygiene` does with an account it could not
            grade, so the two derivations agree on the same fallback and neither
            of them reports an ungraded account as a standard one.
        high_value_for: Whether one account carries the graph's ``highvalue``
            flag, so the orthogonal counter rises with the fold instead of
            staying at its extraction-time value. Absent, the counters are
            carried through unchanged.
        pass_for: The client pass that recovered one account
            (``recovery_passes`` token), so the by-pass counts rise with every
            credit. An account it cannot place is counted ``unattributed``.
        secret_for: The recovered password of one account, read IN MEMORY
            only, so the predictable-pattern count rises with the fold. Never
            persisted and never returned.
        executed_passes: Passes known to have run, unioned into the block's.

    Returns:
        The merged block in persisted form, or ``None`` when nothing changed, so
        a caller can skip the write entirely.
    """
    if not isinstance(block, Mapping):
        return None

    names: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in recovered_accounts or ():
        display = str(raw or "").strip()
        folded = display.casefold()
        if not folded or folded in seen:
            continue
        seen.add(folded)
        names.append((display, folded))
    if not names:
        return None

    try:
        extracted_total = int(block.get("extracted_total") or 0)
        recovered_total = int(block.get("recovered_total") or 0)
    except (TypeError, ValueError):
        return None
    if extracted_total <= 0:
        return None

    # Segments are keyed by their TIER token. A block written before the tiers
    # existed carries only a label, so the label is the fallback key: the fold
    # still moves its totals, which is what that older block can honestly say.
    keys: list[str] = []
    label_by_key: dict[str, str] = {}
    extracted_by_segment: dict[str, int] = {}
    recovered_by_segment: dict[str, int] = {}
    for segment in block.get("segments") or ():
        if not isinstance(segment, Mapping):
            continue
        label = str(segment.get("label") or "").strip()
        key = str(segment.get("tier") or "").strip().lower() or label
        if not key or key in extracted_by_segment:
            continue
        try:
            extracted_by_segment[key] = max(int(segment.get("extracted") or 0), 0)
            recovered_by_segment[key] = max(int(segment.get("recovered") or 0), 0)
        except (TypeError, ValueError):
            return None
        label_by_key[key] = label or key
        keys.append(key)

    unrecovered_groups = [
        dict(group)
        for group in block.get("reuse_groups_unrecovered") or ()
        if isinstance(group, Mapping)
    ]
    recovered_groups = [
        dict(group)
        for group in block.get("reuse_groups_recovered") or ()
        if isinstance(group, Mapping)
    ]
    # The accounts the block already counts as recovered, as far as it can name
    # them. Re-crediting one of these would inflate the numerator.
    already_recovered: set[str] = set()
    for group in recovered_groups:
        already_recovered |= _group_accounts_folded(group)
    # The block names every account it counts (``recovered_accounts``): a fold
    # that names one of them again (every rebuild of the recovered set does)
    # must not count it twice.
    already_recovered |= {
        str(name or "").strip().casefold()
        for name in block.get("recovered_accounts") or ()
        if str(name or "").strip()
    }

    krbtgt_recovered = bool(block.get("krbtgt_recovered"))
    credited = 0
    headroom_total = max(extracted_total - recovered_total, 0)

    def _segment_headroom(key: str) -> int:
        return max(extracted_by_segment.get(key, 0) - recovered_by_segment.get(key, 0), 0)

    # Where a credit goes when the segment the account grades into has no room
    # left. That happens when the extraction-time grade and the drain-time grade
    # disagree (the grading improved in between), and the account was therefore
    # counted in a different row. Dropping the credit would LOSE a recovery,
    # which is the understatement the doctrine forbids, so it moves to a row
    # that has room: the ungraded row first, because an account the extraction
    # could not place is where it most likely sits, then the least privileged
    # rows, because overstating Tier-0 recovery is the one direction that must
    # never happen.
    _CREDIT_FALLBACK_ORDER = (
        TIER_TOKEN_UNGRADED,
        TIER_TOKEN_TIER2,
        TIER_TOKEN_TIER1,
        TIER_TOKEN_TIER0_ESCALATION_CAPABLE,
        TIER_TOKEN_TIER0_DIRECT,
    )

    def _credit(key: str, count: int) -> None:
        """Credit ``count`` recoveries, clamped to the block's own headroom."""
        nonlocal credited, headroom_total
        take = min(max(int(count or 0), 0), headroom_total)
        if take <= 0:
            return
        remaining = take
        candidates = [key] + [
            fallback
            for fallback in (*_CREDIT_FALLBACK_ORDER, *keys)
            if fallback != key
        ]
        seen: set[str] = set()
        for candidate in candidates:
            if remaining <= 0:
                break
            if candidate in seen or candidate not in extracted_by_segment:
                continue
            seen.add(candidate)
            room = min(_segment_headroom(candidate), remaining)
            if room <= 0:
                continue
            recovered_by_segment[candidate] += room
            remaining -= room
        take -= remaining
        if take <= 0:
            return
        headroom_total -= take
        credited += take

    def _segment_of(account: str) -> str:
        if tier_for is None:
            return TIER_TOKEN_UNGRADED
        try:
            resolved = str(tier_for(account) or "").strip().lower()
        except Exception:  # noqa: BLE001 — an ungradable account stays ungraded
            return TIER_TOKEN_UNGRADED
        return resolved or TIER_TOKEN_UNGRADED

    try:
        high_value_extracted = max(int(block.get("high_value_extracted") or 0), 0)
        high_value_recovered = max(int(block.get("high_value_recovered") or 0), 0)
    except (TypeError, ValueError):
        high_value_extracted = high_value_recovered = 0

    def _credit_high_value(accounts: Iterable[str]) -> None:
        """Raise the orthogonal high-value counter, clamped to its own total."""
        nonlocal high_value_recovered
        if high_value_for is None:
            return
        for account in accounts:
            if high_value_recovered >= high_value_extracted:
                return
            try:
                if high_value_for(account):
                    high_value_recovered += 1
            except Exception:  # noqa: BLE001 — a flag never fails the fold
                return

    tier0_named: list[str] = [
        str(account)
        for account in block.get("tier0_recovered_accounts") or ()
        if str(account or "").strip()
    ]

    stored_by_pass = block.get("recovered_by_pass")
    stored_by_pass = stored_by_pass if isinstance(stored_by_pass, Mapping) else {}
    pass_counts: Counter = Counter()
    for token, count in (stored_by_pass.get("counts") or {}).items():
        key = normalize_pass(token)
        if key:
            pass_counts[key] += _non_negative_int(count)
    executed = [
        *(str(token) for token in stored_by_pass.get("executed") or ()),
        *(str(token) for token in executed_passes or ()),
    ]
    stored_predictable = block.get("predictable_pattern_count")
    predictable = _non_negative_int(stored_predictable)
    assessed = _non_negative_int(block.get("predictable_assessed_total"))

    def _first(resolver: Optional[Callable[[str], str]], accounts: Iterable[str]) -> str:
        if resolver is None:
            return ""
        for account in accounts:
            try:
                value = str(resolver(account) or "")
            except Exception:  # noqa: BLE001 - a lookup never fails the fold
                continue
            if value:
                return value
        return ""

    def _attribute(accounts: Sequence[str], count: int) -> None:
        """Credit ``count`` recoveries of one shared password to its pass and shape."""
        nonlocal predictable, assessed
        if count <= 0:
            return
        token = normalize_pass(_first(pass_for, accounts))
        if token:
            pass_counts[token] += count
        verdict = _is_predictable(_first(secret_for, accounts))
        if verdict is not None:
            assessed += count
            predictable += count * int(verdict)

    consumed: set[str] = set()
    for display, folded in names:
        if folded in already_recovered or folded in consumed:
            continue
        group = next(
            (
                candidate
                for candidate in unrecovered_groups
                if folded in _group_accounts_folded(candidate)
            ),
            None,
        )
        if group is None:
            before = credited
            segment_key = _segment_of(display)
            _credit(segment_key, 1)
            _attribute((display,), credited - before)
            # Named only when the credit landed AND the account grades into
            # Tier 0; the headline names them only when the list matches the
            # Tier 0 count, so a credit that fell back to another row never
            # puts a wrong name on the page.
            if credited > before and token_is_tier0(segment_key):
                tier0_named.append(display)
            _credit_high_value((display,))
            consumed.add(folded)
            if folded == "krbtgt":
                krbtgt_recovered = True
            continue
        # One shared password is one shared hash, so the whole group falls with
        # the account the attack happened to name it by.
        unrecovered_groups.remove(group)
        members = _group_accounts_folded(group)
        before_group = credited
        counts = group.get("segment_counts")
        if isinstance(counts, Mapping) and counts:
            for label, count in counts.items():
                _credit(str(label), count)
        else:
            for member in sorted(members):
                _credit(_segment_of(member), 1)
        _attribute(
            (display, *(str(a) for a in group.get("accounts") or ())),
            credited - before_group,
        )
        recovered_groups.append(group)
        _credit_high_value(sorted(members))
        consumed |= members
        if "krbtgt" in members:
            krbtgt_recovered = True

    if credited <= 0:
        return None

    recovered_groups.sort(
        key=lambda group: (
            -len(group.get("accounts") or ()),
            tuple(str(account) for account in group.get("accounts") or ()),
        )
    )
    ordered_keys = keys or list(SEGMENT_ORDER)
    segments = tuple(
        HygieneSegment(
            tier=key,
            label=label_by_key.get(key) or _stored_tier_label(block, key),
            extracted=extracted_by_segment.get(key, 0),
            recovered=recovered_by_segment.get(key, 0),
            attempted=True,
        )
        for key in ordered_keys
    )
    merged_recovered_total = min(recovered_total + credited, extracted_total)
    return PasswordHygiene(
        # Something was credited, so recovery demonstrably ran. This is the one
        # sound direction of the inference; the inverse never happens here,
        # because a fold with nothing credited returns None above.
        cracking_attempted=True,
        extracted_total=extracted_total,
        recovered_total=merged_recovered_total,
        segments=segments,
        reuse_groups_recovered=tuple(
            PasswordReuseGroup(
                accounts=tuple(str(account) for account in group.get("accounts") or ()),
                segment_counts={
                    str(label): int(count)
                    for label, count in (group.get("segment_counts") or {}).items()
                },
            )
            for group in recovered_groups
        ),
        reuse_groups_unrecovered=tuple(
            PasswordReuseGroup(
                accounts=tuple(str(account) for account in group.get("accounts") or ()),
                segment_counts={
                    str(label): int(count)
                    for label, count in (group.get("segment_counts") or {}).items()
                },
            )
            for group in unrecovered_groups
        ),
        krbtgt_recovered=krbtgt_recovered,
        high_value_extracted=high_value_extracted,
        high_value_recovered=high_value_recovered,
        tier_labels={
            str(tier): str(label)
            for tier, label in (block.get("tier_labels") or {}).items()
        }
        if isinstance(block.get("tier_labels"), Mapping)
        else {},
        tier0_recovered_accounts=tuple(
            sorted({name.casefold(): name for name in tier0_named}.values(), key=str.casefold)
        ),
        recovered_by_pass=(
            _by_pass_block(pass_counts, executed, merged_recovered_total)
            if (stored_by_pass or pass_counts or executed)
            else {}
        ),
        predictable_pattern_count=(
            predictable if (assessed or stored_predictable is not None) else None
        ),
        predictable_assessed_total=assessed,
        # Carried through unchanged: the population split is decided once, at
        # extraction, and the outside list is updated by the public fold.
        population_basis=str(block.get("population_basis") or ""),
        recovered_accounts=tuple(
            sorted(
                {
                    *(str(a) for a in block.get("recovered_accounts") or () if str(a or "").strip()),
                    *(display for display, folded in names if folded in consumed),
                },
                key=str.casefold,
            )
        ),
        outside_population=tuple(
            (str(row.get("account") or ""), bool(row.get("recovered")))
            for row in block.get("outside_population_accounts") or ()
            if isinstance(row, Mapping) and str(row.get("account") or "").strip()
        ),
        latent_disabled=(
            dict(block.get(LATENT_DISABLED_KEY))
            if isinstance(block.get(LATENT_DISABLED_KEY), Mapping)
            else None
        ),
    ).as_dict()


def _non_negative_int(value: Any) -> int:
    """An integer figure read defensively; never negative, never raising."""
    try:
        return max(int(value or 0), 0)
    except (TypeError, ValueError):
        return 0


def _segment_by_tier(block: Mapping[str, Any], tier: str) -> Mapping[str, Any] | None:
    """One persisted segment by its TIER token, or ``None``.

    By token, never by label: the label is client wording that a localized or
    re-worded deliverable may legitimately change, and matching on it is how a
    renderer silently loses a segment.
    """
    for segment in block.get("segments") or ():
        if isinstance(segment, Mapping) and str(segment.get("tier") or "") == tier:
            return segment
    return None


#: The population the password-recovery figures count, as the client reads it:
#: every account whose password hash was extracted and put through recovery,
#: krbtgt and the account the assessment ran as included. Worded apart from the
#: rotation action's population (``post_compromise_obligations``), which counts
#: the accounts a usable credential is held for.
#:
#: A relative clause, not a sentence, because the two sentences that carry it
#: have to carry the SAME words: that identity is what stops a reader taking
#: two populations for one figure, and a test asserts it. So it is marked here
#: and translated where it is read, as ``{population}`` of a whole sentence.
HASHES_TESTED_POPULATION = gettext_noop("whose password hashes were extracted and tested")


def _headline(block: Mapping[str, Any]) -> str:
    """One client-safe line stating the measured outcome, never the method."""
    try:
        recovered = int(block.get("recovered_total") or 0)
        extracted = int(block.get("extracted_total") or 0)
    except (TypeError, ValueError):
        return ""
    if extracted <= 0:
        return ""
    # The population is stated in the sentence: this block counts EVERY account
    # whose material was extracted, disabled ones included, while the
    # assessment report's recovered-password finding counts enabled accounts
    # only. Unlabelled, "9 of 18, 2 administrative" sat next to "8 accounts, 1
    # administrative" in one kit with nothing to reconcile them.
    #
    # It also names WHAT was extracted: password hashes that were then tested.
    # The rotation action of the same kit counts something else (the accounts
    # a usable credential is held for, krbtgt handled apart), and while both
    # said "credential material" a reader took "18 accounts" and "16 accounts"
    # for one figure reported twice. See ``HASHES_TESTED_POPULATION``.
    population = gettext(HASHES_TESTED_POPULATION)
    if str(block.get("population_basis") or "") == "enabled_accounts":
        # The figures count the domain's account population, the one every
        # other account figure of the kit reads (exposure, rotation, the
        # recovered-password finding). The accounts outside it are stated in
        # their own sentence below, never folded in and never dropped.
        lead = trn(
            "Password recovery resolved the password of {recovered} of the {extracted} enabled "
            "account {population}.",
            "Password recovery resolved the password of {recovered} of the {extracted} enabled "
            "accounts {population}.",
            extracted,
            recovered=format_int(recovered),
            extracted=format_int(extracted),
            population=population,
        )
    else:
        lead = trn(
            "Password recovery resolved the password of {recovered} of the {extracted} account "
            "{population}, enabled and disabled alike.",
            "Password recovery resolved the password of {recovered} of the {extracted} accounts "
            "{population}, enabled and disabled alike.",
            extracted,
            recovered=format_int(recovered),
            extracted=format_int(extracted),
            population=population,
        )
    # The boundary leads the sentence, then the directness split, because a
    # recovered Domain Admins password and a recovered Backup Operators password
    # are not the same headline for the reader deciding what to do tonight.
    #
    # Each branch is one whole sentence rather than a clause spliced into a
    # frame: the agreement a language puts on "account", "is" and "those"
    # differs per language, so a frame assembled from fragments cannot be
    # translated without breaking one of them.
    tier0 = _tier0_rollup(block.get("segments") or ())
    if tier0 is not None and tier0.extracted > 0 and tier0.recovered > 0:
        total = tier0.recovered
        direct = _segment_by_tier(block, TIER_TOKEN_TIER0_DIRECT)
        direct_recovered = _non_negative_int((direct or {}).get("recovered"))
        named = _named_tier0_recoveries(block, total)
        if direct_recovered >= total:
            tail = trn(
                "Of those, {n} is an administrative account with direct control of the "
                "domain{named}, which is where to act first.",
                "Of those, {n} are administrative accounts with direct control of the "
                "domain{named}, which is where to act first.",
                total,
                n=format_int(total),
                named=named,
            )
        elif direct_recovered > 0:
            # Some but not all, so there are at least two: the outer count is
            # always plural here and only the inner one varies.
            tail = trn(
                "Of those, {accounts} are administrative accounts, and {direct} of them has "
                "direct control of the domain{named}, which is where to act first.",
                "Of those, {accounts} are administrative accounts, and {direct} of them have "
                "direct control of the domain{named}, which is where to act first.",
                direct_recovered,
                accounts=format_int(total),
                direct=format_int(direct_recovered),
                named=named,
            )
        else:
            tail = trn(
                "Of those, {n} is an administrative account one step from control of the "
                "domain{named}, which is where to act first.",
                "Of those, {n} are administrative accounts one step from control of the "
                "domain{named}, which is where to act first.",
                total,
                n=format_int(total),
                named=named,
            )
        lead = join_sentences((lead, tail))
    shared = disabled_reuse_headline_statement(block)
    if shared:
        lead = join_sentences((lead, shared))
    outside = outside_population_statement(block)
    lead = join_sentences((lead, outside)) if outside else lead
    not_weak = held_not_weak_statement(block)
    return join_sentences((lead, not_weak)) if not_weak else lead


def _display_account(name: Any) -> str:
    """An account name as client prose writes it (the humanization SSOT)."""
    from adscan_core.reporting.principal_display import (  # noqa: PLC0415
        humanize_principal_for_prose,
    )

    text = str(name or "").strip()
    return humanize_principal_for_prose(label=text) if text else ""


#: The most disabled/enabled pairs a headline names. Past it, the headline
#: gives the count and the Password Hygiene Report lists every pair.
_HEADLINE_PAIR_LIMIT = 5


def disabled_reuse_headline_statement(block: Mapping[str, Any]) -> str:
    """The headline sentence for enabled accounts recovered through a disabled one.

    An enabled account that shares its password with a disabled account was
    recovered by the same crack, and it is counted in the headline's figure
    like any other. This sentence says which ones, and through which disabled
    account, because the reader acts on the pair: resetting only the enabled
    account leaves a known password on an account anyone may enable again.
    Only enabled accounts the block counts as recovered are named, so the
    sentence never states a recovery the figure does not include.
    """
    latent = block.get(LATENT_DISABLED_KEY)
    if not isinstance(latent, Mapping):
        return ""
    counted = {pass_account_key(name) for name in block.get("recovered_accounts") or ()}
    pairs: list[tuple[list[str], list[str]]] = []
    for group in latent.get("reuse_with_enabled") or ():
        if not isinstance(group, Mapping) or not group.get("recovered"):
            continue
        enabled = [
            str(name)
            for name in group.get("enabled_accounts") or ()
            if pass_account_key(name) in counted
        ]
        disabled = [str(name) for name in group.get("disabled_accounts") or () if str(name or "").strip()]
        if enabled and disabled:
            pairs.append((enabled, disabled))
    total = sum(len(enabled) for enabled, _disabled in pairs)
    if total <= 0:
        return ""
    named = ""
    if len(pairs) <= _HEADLINE_PAIR_LIMIT:
        named = " ({})".format(
            format_list(
                tr(
                    "{enabled} with {disabled}",
                    enabled=format_list(_display_account(name) for name in enabled),
                    disabled=format_list(_display_account(name) for name in disabled),
                )
                for enabled, disabled in pairs
            )
        )
    return trn(
        "{n} of them shares its password with a disabled account{named}.",
        "{n} of them share their password with a disabled account{named}.",
        total,
        n=format_int(total),
        named=named,
    )


def outside_population_statement(block: Mapping[str, Any]) -> str:
    """The extracted accounts outside the account population, stated apart.

    krbtgt, disabled and built-in accounts are not part of the population the
    figures count, and a password recovered for one of them is still a fact
    the client needs (a disabled account can be enabled again). One sentence,
    counts only, ``""`` when there are none or the block predates the split.
    """
    if str(block.get("population_basis") or "") != "enabled_accounts":
        return ""
    extracted = _non_negative_int(block.get("outside_population_extracted"))
    if extracted <= 0:
        return ""
    recovered = min(_non_negative_int(block.get("outside_population_recovered")), extracted)
    lead = trn(
        "{n} further account outside the enabled accounts (krbtgt, disabled or built-in) was "
        "extracted and is not counted in these figures.",
        "{n} further accounts outside the enabled accounts (krbtgt, disabled or built-in) were "
        "extracted and are not counted in these figures.",
        extracted,
        n=format_int(extracted),
    )
    if recovered <= 0:
        return lead
    if extracted == 1:
        return tr("{lead} Recovery resolved its password.", lead=lead)
    return trn(
        "{lead} Recovery resolved the password of {n} of them.",
        "{lead} Recovery resolved the passwords of {n} of them.",
        recovered,
        lead=lead,
        n=format_int(recovered),
    )


def _named_tier0_recoveries(block: Mapping[str, Any], total: int) -> str:
    """`` (name, name)`` for the Tier 0 recoveries, or ``""``.

    Named only when the persisted list accounts for EXACTLY the Tier 0 count the
    sentence states, so a name is never attached to a figure it does not match.
    A block written before the names were recorded renders without them.
    """
    names = [
        str(account).strip()
        for account in block.get("tier0_recovered_accounts") or ()
        if str(account or "").strip()
    ]
    if total <= 0 or len(names) != total:
        return ""
    return f" ({', '.join(names)})"


def recovered_password_population_note(details: Any) -> str:
    """State which population the recovered-password FINDING counts.

    The finding's ratio is against the ENABLED accounts (the population a client
    can act on and verify against their own directory). The Password Hygiene
    Report counts every account whose credential material was extracted, so a
    disabled account's recovered password is in its totals and not in the
    finding's. This sentence names that difference, and the disabled accounts
    when the scan recorded them, so the two documents reconcile on the page.

    Args:
        details: The ``recovered_account_passwords`` finding's details.

    Returns:
        One client-facing sentence, or ``""`` when the details carry no ratio.
    """
    if not isinstance(details, Mapping):
        return ""
    enabled_recovered = _non_negative_int(details.get("enabled_recovered"))
    enabled_total = _non_negative_int(details.get("enabled_total"))
    recovered_total = _non_negative_int(details.get("recovered_total"))
    if enabled_total <= 0 or enabled_recovered <= 0:
        return ""
    note = tr(
        "This finding counts enabled accounts only: {recovered} of the {total} enabled accounts.",
        recovered=format_int(enabled_recovered),
        total=format_int(enabled_total),
    )
    extra = max(recovered_total - enabled_recovered, 0)
    if extra <= 0:
        return note
    raw_names = details.get("not_enabled_recovered")
    names = (
        [str(name).strip() for name in raw_names if str(name or "").strip()]
        if isinstance(raw_names, (list, tuple))
        else []
    )
    named = f" ({', '.join(names)})" if len(names) == extra else ""
    # One sentence per count, carrying the note, because the pronoun that
    # closes it ("include it" / "include them") agrees with the count.
    # The AD Password Hygiene Report counts the same enabled population and
    # states disabled and built-in accounts apart, so this sentence names them
    # without pointing at a total that includes them.
    return trn(
        "{note} One further recovered password belongs to a disabled account{named}, which "
        "this finding does not count.",
        "{note} {n} further recovered passwords belong to disabled accounts{named}, which "
        "this finding does not count.",
        extra,
        note=note,
        n=format_int(extra),
        named=named,
    )


def predictable_pattern_statement(predictable: Any, assessed: Any) -> str:
    """One client sentence on how many recovered passwords follow a pattern.

    Counts only, never a password or its template. ``""`` when nothing was
    analysed, so a block authored before the analyzer states nothing rather
    than a zero it never measured.
    """
    count = _non_negative_int(predictable)
    total = _non_negative_int(assessed)
    if total <= 0 or predictable is None:
        return ""
    count = min(count, total)
    if count == 0:
        if total == 1:
            return tr(
                "The recovered password analysed does not follow a predictable pattern of a "
                "word with a year or a trailing symbol."
            )
        return tr(
            "None of the {total} recovered passwords analysed follows a predictable pattern "
            "of a word with a year or a trailing symbol.",
            total=format_int(total),
        )
    if total == 1:
        lead = tr(
            "The recovered password analysed follows a predictable pattern, a word with a "
            "year or a trailing symbol."
        )
    else:
        lead = trn(
            "{n} of the {total} recovered passwords analysed follows a predictable pattern, "
            "a word with a year or a trailing symbol.",
            "{n} of the {total} recovered passwords analysed follow a predictable pattern, "
            "a word with a year or a trailing symbol.",
            count,
            n=format_int(count),
            total=format_int(total),
        )
    tail = gettext(
        "A password built this way is guessed again after a reset unless the pattern itself "
        "changes."
    )
    return join_sentences((lead, tail))


def _kaonashi_ran(corpus_tiers: Any) -> bool:
    """Whether the cracking-coverage record says the Kaonashi tier ran."""
    if not isinstance(corpus_tiers, Mapping):
        return False
    entry = corpus_tiers.get(PASS_KAONASHI)
    return isinstance(entry, Mapping) and (
        bool(entry.get("ran")) or _non_negative_int(entry.get("recovered")) > 0
    )


def _empty_latent_view() -> dict[str, Any]:
    return {
        "present": False,
        "disabled_extracted": 0,
        "disabled_recovered": 0,
        "long_unused": 0,
        "recovered": [],
        "privileged": [],
        "reuse": [],
        "summary": "",
        "privileged_statement": "",
        "reuse_statement": "",
        "age_statement": "",
    }


def _latent_summary(extracted: int, recovered: int) -> str:
    """What recovery resolved among the disabled accounts, counts only."""
    if recovered <= 0:
        return trn(
            "{n} disabled account was extracted with the rest, and recovery did not resolve its "
            "password.",
            "{n} disabled accounts were extracted with the rest, and recovery did not resolve any "
            "of their passwords.",
            extracted,
            n=format_int(extracted),
        )
    if extracted == 1:
        lead = gettext("Recovery resolved the password of the one disabled account that was extracted.")
    elif recovered >= extracted:
        lead = tr(
            "Recovery resolved the passwords of all {n} disabled accounts that were extracted.",
            n=format_int(extracted),
        )
    else:
        lead = trn(
            "Recovery resolved the password of {recovered} of the {extracted} disabled accounts "
            "that were extracted.",
            "Recovery resolved the passwords of {recovered} of the {extracted} disabled accounts "
            "that were extracted.",
            recovered,
            recovered=format_int(recovered),
            extracted=format_int(extracted),
        )
    risk = gettext(
        "A disabled account cannot sign in, but once enabled again it signs in with the "
        "password recovered here."
    )
    return join_sentences((lead, risk))


def _latent_age_statement(recovered: int, long_unused: int) -> str:
    """How many recovered disabled accounts have gone more than a year unused."""
    if recovered <= 0 or long_unused <= 0:
        return ""
    if long_unused >= recovered:
        return trn(
            "It has had no sign-in for more than a year, which makes it a candidate to delete.",
            "None of the {n} has signed in for more than a year, which makes them candidates to "
            "delete.",
            recovered,
            n=format_int(recovered),
        )
    return trn(
        "{n} of them has had no sign-in for more than a year, which makes it a candidate to delete.",
        "{n} of them have had no sign-in for more than a year, which makes them candidates to "
        "delete.",
        long_unused,
        n=format_int(long_unused),
    )


def _latent_privileged_statement(names: Sequence[str]) -> str:
    """The privileged disabled accounts whose password was recovered, named."""
    if not names:
        return ""
    return trn(
        "{names} is a disabled account at Tier 0 or Tier 1 whose password was recovered. "
        "Enabled again, it returns with a password that is already known, so delete it, or "
        "reset its password before enabling it.",
        "{names} are disabled accounts at Tier 0 or Tier 1 whose passwords were recovered. "
        "Enabled again, they return with passwords that are already known, so delete them, or "
        "reset their passwords before enabling them.",
        len(names),
        names=format_list(_display_account(name) for name in names),
    )


def _disabled_phrase(names: Sequence[str]) -> str:
    """``the disabled account x`` / ``the disabled accounts x and y``."""
    return trn(
        "the disabled account {names}",
        "the disabled accounts {names}",
        len(names),
        names=format_list(_display_account(name) for name in names),
    )


def _latent_reuse_statement(groups: Sequence[Mapping[str, Any]]) -> str:
    """One sentence per recovered disabled/enabled pair, one for the unrecovered."""
    sentences: list[str] = []
    unrecovered = 0
    for group in groups:
        enabled = [str(a) for a in group.get("enabled_accounts") or () if str(a or "").strip()]
        disabled = [str(a) for a in group.get("disabled_accounts") or () if str(a or "").strip()]
        if not enabled or not disabled:
            continue
        if not group.get("recovered"):
            unrecovered += 1
            continue
        sentences.append(
            trn(
                "{enabled} shares its password with {disabled}. That password was recovered, so "
                "it opens this enabled account as well.",
                "{enabled} share their password with {disabled}. That password was recovered, so "
                "it opens these enabled accounts as well.",
                len(enabled),
                enabled=format_list(_display_account(name) for name in enabled),
                disabled=_disabled_phrase(disabled),
            )
        )
    if unrecovered:
        sentences.append(
            trn(
                "{n} more password is shared between a disabled account and an enabled one. "
                "Recovery did not resolve it, and the accounts that share it fall together if it "
                "is ever found.",
                "{n} more passwords are shared between a disabled account and an enabled one. "
                "Recovery did not resolve them, and the accounts that share each one fall "
                "together if it is ever found.",
                unrecovered,
                n=format_int(unrecovered),
            )
        )
    return join_sentences(sentence for sentence in sentences if sentence)


def latent_disabled_view(block: Any) -> dict[str, Any]:
    """The render-ready view of the disabled-account block of a hygiene block.

    The ONE derivation of "latent risk in disabled accounts" that the AD
    Password Hygiene Report, the assessment report's summary and the web
    platform all read: the count of disabled accounts extracted and recovered,
    the recovered ones by name with their tier and last sign-in, the privileged
    ones among them, the passwords a disabled account shares with an enabled
    one, and the sentences that state each. ``present`` is ``False`` when the
    block carries no disabled-account record (an older block), which renders
    nothing rather than a zero nobody measured.

    These accounts are never in the hygiene figures, which count the enabled
    population; the figures here are their own.
    """
    if not isinstance(block, Mapping):
        return _empty_latent_view()
    latent = block.get(LATENT_DISABLED_KEY)
    if not isinstance(latent, Mapping):
        return _empty_latent_view()
    accounts = [str(a) for a in latent.get("accounts") or () if str(a or "").strip()]
    rows: list[dict[str, Any]] = []
    for row in latent.get("recovered") or ():
        if not isinstance(row, Mapping) or not str(row.get("account") or "").strip():
            continue
        tier = normalize_privilege_tier_token(row.get("tier")) or TIER_TOKEN_UNGRADED
        rows.append(
            {
                "account": str(row.get("account")),
                "tier": tier,
                "tier_label": _stored_tier_label(block, tier),
                "privileged": tier in PRIVILEGED_DISABLED_TIERS,
                "last_logon": str(row.get("last_logon") or ""),
                "last_logon_days": _age_days(row.get("last_logon_days")),
            }
        )
    rows.sort(key=lambda r: (privilege_tier_token_rank(r["tier"]), r["account"].casefold()))
    extracted = max(len(accounts), len(rows))
    if extracted <= 0:
        return _empty_latent_view()
    recovered = len(rows)
    privileged = [row["account"] for row in rows if row["privileged"]]
    long_unused = sum(
        1
        for row in rows
        if row["last_logon_days"] is not None and row["last_logon_days"] > DISABLED_LONG_UNUSED_DAYS
    )
    groups: list[dict[str, Any]] = []
    for group in latent.get("reuse_with_enabled") or ():
        if not isinstance(group, Mapping):
            continue
        counts = group.get("enabled_segment_counts")
        present_tiers = (
            [str(tier) for tier, count in counts.items() if _non_negative_int(count) > 0]
            if isinstance(counts, Mapping)
            else []
        )
        top = min(present_tiers, key=privilege_tier_token_rank, default="")
        groups.append(
            {
                "disabled_accounts": [str(a) for a in group.get("disabled_accounts") or ()],
                "enabled_accounts": [str(a) for a in group.get("enabled_accounts") or ()],
                "recovered": bool(group.get("recovered")),
                "top_tier": top,
                "top_tier_label": _stored_tier_label(block, top) if top else "",
            }
        )
    groups.sort(key=lambda g: (not g["recovered"], privilege_tier_token_rank(g["top_tier"])))
    return {
        "present": True,
        "disabled_extracted": extracted,
        "disabled_recovered": recovered,
        "long_unused": long_unused,
        "recovered": rows,
        "privileged": privileged,
        "reuse": groups,
        "summary": _latent_summary(extracted, recovered),
        "privileged_statement": _latent_privileged_statement(privileged),
        "reuse_statement": _latent_reuse_statement(groups),
        "age_statement": _latent_age_statement(recovered, long_unused),
    }


def password_hygiene_view(block: Any, *, corpus_tiers: Any = None) -> dict[str, Any]:
    """Return the render-ready view of a persisted hygiene block.

    The ONE shape the operator panel, the PDF and the web platform read, so the
    absence rule is enforced in a single place rather than at three renderers.

    ``present`` is the gate: ``False`` means render NOTHING, which is the honest
    answer when no cracking was attempted. An absent, unreadable or
    pre-dating-this-record block is also ``present=False``, so a surface never
    invents a figure for a scan that produced none.

    ``corpus_tiers`` is the domain's ``cracking_coverage.corpus_tiers`` record:
    the Kaonashi tier's run is recorded there, so a by-pass row reads "not run"
    only when that record agrees.
    """
    empty: dict[str, Any] = {
        "present": False,
        "cracking_attempted": False,
        "extracted_total": 0,
        "recovered_total": 0,
        "recovery_rate_pct": None,
        "krbtgt_recovered": False,
        "high_value_extracted": 0,
        "high_value_recovered": 0,
        "tier_labels": {},
        "segments": [],
        "reuse_groups_recovered": [],
        "reuse_groups_unrecovered": [],
        "headline": "",
        "recovered_by_pass": recovery_pass_rows(None, recovered_total=0),
        "predictable_pattern": {"count": None, "assessed": 0, "statement": ""},
        LATENT_DISABLED_KEY: _empty_latent_view(),
    }
    if not isinstance(block, Mapping):
        return empty
    attempted = bool(block.get("cracking_attempted"))
    try:
        extracted = int(block.get("extracted_total") or 0)
        recovered = int(block.get("recovered_total") or 0)
    except (TypeError, ValueError):
        return empty
    if not attempted or extracted <= 0:
        return empty
    rate = block.get("recovery_rate_pct")
    if rate is None:
        rate = _pct(recovered, extracted)
    return {
        "present": True,
        "cracking_attempted": True,
        "extracted_total": extracted,
        "recovered_total": recovered,
        "recovery_rate_pct": rate,
        "krbtgt_recovered": bool(block.get("krbtgt_recovered")),
        # Orthogonal to the tiers, carried verbatim: an account counted here is
        # also counted in its tier's segment, so the two are never added up.
        "high_value_extracted": _non_negative_int(block.get("high_value_extracted")),
        "high_value_recovered": _non_negative_int(block.get("high_value_recovered")),
        "tier_labels": {
            str(tier): str(label)
            for tier, label in (block.get("tier_labels") or {}).items()
        }
        if isinstance(block.get("tier_labels"), Mapping)
        else {},
        "segments": [
            dict(segment)
            for segment in block.get("segments") or ()
            if isinstance(segment, Mapping)
        ],
        "reuse_groups_recovered": [
            dict(group)
            for group in block.get("reuse_groups_recovered") or ()
            if isinstance(group, Mapping)
        ],
        "reuse_groups_unrecovered": [
            dict(group)
            for group in block.get("reuse_groups_unrecovered") or ()
            if isinstance(group, Mapping)
        ],
        "headline": _headline(block),
        "recovered_by_pass": recovery_pass_rows(
            block.get("recovered_by_pass") or None,
            recovered_total=recovered,
            also_executed=(PASS_KAONASHI,) if _kaonashi_ran(corpus_tiers) else (),
        ),
        "predictable_pattern": {
            "count": (
                None
                if block.get("predictable_pattern_count") is None
                else _non_negative_int(block.get("predictable_pattern_count"))
            ),
            "assessed": _non_negative_int(block.get("predictable_assessed_total")),
            "statement": predictable_pattern_statement(
                block.get("predictable_pattern_count"),
                block.get("predictable_assessed_total"),
            ),
        },
        LATENT_DISABLED_KEY: latent_disabled_view(block),
    }


def iter_present_password_hygiene(
    named_blocks: Iterable[tuple[str, Any]],
) -> list[tuple[str, dict[str, Any]]]:
    """Return ``(name, view)`` for each domain whose recovery produced figures.

    The ONE "which domains have a hygiene block to render" walk, so the kit's
    inclusion decision, the companion document and the SAR cross-reference all
    agree on the same set rather than re-implementing the gate three times. Each
    view is the shape :func:`read_password_hygiene` returns, already carrying the
    absence rule: a domain that attempted no recovery is simply absent from the
    list.

    Args:
        named_blocks: ``(domain_name, domain_block)`` pairs, each block a
            ``technical_report.json`` domain entry or the renderer's
            ``report_data`` entry for that domain.

    Returns:
        ``(name, view)`` for the present domains, in input order.
    """
    out: list[tuple[str, dict[str, Any]]] = []
    for name, block in named_blocks or ():
        view = read_password_hygiene(block)
        if view.get("present"):
            out.append((str(name), view))
    return out


def any_password_hygiene_present(domain_blocks: Iterable[Any]) -> bool:
    """True when ANY domain block carries a hygiene block with figures.

    The scalar gate the kit's inclusion decision and the SAR cross-reference
    ask: is there a companion document at all? A run that attempted no recovery
    anywhere answers ``False`` and the fourth kit document is absent, which is
    the structural absence rule, not a disclaimer.
    """
    for block in domain_blocks or ():
        if read_password_hygiene(block).get("present"):
            return True
    return False


def read_password_hygiene(domain_block: Any) -> dict[str, Any]:
    """Return the hygiene view for one domain's report block.

    The engine persists the block as a ``control_evidence`` entry (it is an
    observation about the environment, not a finding), and ``control_evidence``
    is NOT ingested generically by the web: every block the platform renders is
    lifted into ``domain_record.stats`` by an explicit key. So both the PDF and
    the web read it through this ONE extractor, which also applies the absence
    rule, rather than each of them walking the evidence list and deciding for
    itself what an empty result means.

    Args:
        domain_block: One ``technical_report.json`` domain entry, or the
            renderer's ``report_data`` entry for that domain.

    Returns:
        The same shape :func:`password_hygiene_view` returns. ``present`` is
        ``False`` for a domain with no block, which is the honest answer for a
        run that attempted no recovery.
    """
    if not isinstance(domain_block, Mapping):
        return password_hygiene_view(None)
    coverage = domain_block.get(CRACKING_COVERAGE_KEY)
    corpus_tiers = coverage.get("corpus_tiers") if isinstance(coverage, Mapping) else None
    # The direct form a renderer may already hold.
    direct = domain_block.get(PASSWORD_HYGIENE_KEY)
    if isinstance(direct, Mapping):
        # Either the raw persisted block or an already-built view.
        if "present" in direct:
            return dict(direct)
        return password_hygiene_view(direct, corpus_tiers=corpus_tiers)
    entries = domain_block.get("control_evidence")
    if not isinstance(entries, list):
        return password_hygiene_view(None)
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        if str(entry.get("key") or "").strip() != PASSWORD_HYGIENE_KEY:
            continue
        return password_hygiene_view(entry.get("details"), corpus_tiers=corpus_tiers)
    return password_hygiene_view(None)


__all__ = [
    "DISABLED_LONG_UNUSED_DAYS",
    "EMPTY_PASSWORD_NT_HASH",
    "LATENT_DISABLED_KEY",
    "PASSWORD_HYGIENE_KEY",
    "PRIVILEGED_DISABLED_TIERS",
    "SEGMENT_ORDER",
    "SEGMENT_TIER0_ROLLUP",
    "HygieneSegment",
    "PasswordHygiene",
    "PasswordReuseGroup",
    "any_password_hygiene_present",
    "build_password_hygiene",
    "disabled_reuse_headline_statement",
    "iter_present_password_hygiene",
    "latent_disabled_view",
    "merge_recovered_into_hygiene",
    "HELD_NOT_WEAK_KEY",
    "apply_held_classification",
    "held_not_weak_statement",
    "raise_hygiene_attempt",
    "password_hygiene_view",
    "predictable_pattern_statement",
    "read_password_hygiene",
    "tier0_rollup_segment",
]
