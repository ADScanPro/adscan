"""Credential recovery telemetry: what recovers passwords, without naming anything.

Two summary events per run and per domain, built from what the engine already
records (the credential testing ledger, the crack-pass attribution, the spray
run summary) and sent once, when the session ends:

* ``credential_recovery_summary``: the offline cracking phase. Per pass and per
  run (wordlist, rule set, hash mode), how many accounts' hashes it attacked and
  how many it recovered; the same by hash kind and by account type; how the
  recovered passwords were built (verdict and shape classes); which cracking
  engine ran; what the cross-scan ledger spared.
* ``spray_summary``: the spraying phase. Per spray category, how many accounts
  received a guess from it and how many it recovered; the same by account type;
  the accounts left out, by reason; the lockout margin that applied.

WHAT NEVER LEAVES
-----------------
No account, group, host or domain name, no password or fragment of one, no
hash, no path, no name of a wordlist the operator supplied, and no exact count
an estate size can be read from. Concretely:

* every dimension is a token from a CLOSED vocabulary defined here (a pass, a
  wordlist we distribute, a rule set we distribute, a hash mode, an account
  type, a spray category, an exclusion reason, a verdict, a shape class, a
  language code); anything else collapses to ``custom`` / ``other``;
* dimensions travel in property KEYS (``pass_generic_recovered``) built only
  from those vocabularies, so a value never needs to carry a category the
  telemetry sanitizer could rewrite;
* counts are coarsened by :func:`coarse_count` (exact below ten, then rounded),
  and the domain's size is a band (:func:`domain_size_band`), never a number;
* the password analysis runs in memory; only its verdict and its shape token
  (:func:`adscan_core.password_patterns.shape.shape_class`) are counted.

:func:`summary_problems` is the whitelist: it lists every key or value outside
the contract. The engine drops any such key before sending (fail closed) and the
contract test fails on one.

WHERE IT GOES
-------------
Through ``adscan_core.telemetry.capture`` only, so the deployment gates hold
unchanged: off with ``ADSCAN_TELEMETRY=0``, ``ADSCAN_OFFLINE`` or
``ADSCAN_NO_EXTERNAL``, and therefore never sent from the Enterprise appliance,
which enforces both.

Stdlib only (plus ``adscan_core``): the engine builds the events, the tests
validate them, and nothing here imports ``adscan_internal``.
"""

from __future__ import annotations

import os
import re
from typing import Any, Iterable, Mapping

from adscan_core.password_patterns.shape import SHAPE_CLASSES

# --------------------------------------------------------------------------- #
# Events                                                                       #
# --------------------------------------------------------------------------- #

EVENT_CRACK_SUMMARY = "credential_recovery_summary"
EVENT_SPRAY_SUMMARY = "spray_summary"
SUMMARY_EVENTS: tuple[str, ...] = (EVENT_CRACK_SUMMARY, EVENT_SPRAY_SUMMARY)

#: Bumped when a property is renamed or changes meaning (an added property does not).
SUMMARY_VERSION = 1

#: How many run rows a crack summary carries; the rest are counted in ``runs_omitted``.
MAX_RUN_ROWS = 40

# --------------------------------------------------------------------------- #
# Closed vocabularies                                                          #
# --------------------------------------------------------------------------- #

#: Client recovery passes (``adscan_core.reporting.recovery_passes``), mirrored
#: as strings so this module stays free of the report i18n.
PASSES: tuple[str, ...] = ("reuse", "account_context", "org_context", "language", "generic", "kaonashi")

#: Wordlists ADscan builds or distributes. Any other file is ``custom``.
WORDLIST_IDS: tuple[str, ...] = (
    "recovered_passwords",
    "account_context",
    "custom_targeted",
    "combined_audit_base",
    "hashmob_large",
    "kaonashi14m_delta",
    "rockyou",
    "custom",
)

#: Wordlist file name prefixes (lower case, ``.xz`` stripped) to their id.
_WORDLIST_PREFIXES: tuple[tuple[str, str], ...] = (
    ("recovered_passwords", "recovered_passwords"),
    ("custom_targeted", "custom_targeted"),
    ("combined_audit_base", "combined_audit_base"),
    ("hashmob_combined_large", "hashmob_large"),
    ("kaonashi14m_delta", "kaonashi14m_delta"),
    ("rockyou", "rockyou"),
)

#: Rule sets ADscan distributes, plus ``none`` and ``other``.
RULESET_IDS: tuple[str, ...] = ("none", "best64", "onerule10k", "onerule", "other")
#: The lists a recovered password can be traced to (``recovery_sources``), as
#: telemetry ids: only lists ADscan distributes. Anything else, the client's own
#: context and an operator's file included, is ``custom``; a language pack is
#: ``locale`` without its code.
SOURCE_IDS: tuple[str, ...] = (
    "hashmob",
    "kerberoast_pws",
    "kaonashi",
    "rockyou",
    "audit_base",
    "recovered",
    "locale",
    "licensed_richelieu",
    "licensed_pwdb_public",
    "licensed_jeanphorn_wordlist",
    "custom",
)
_RULESET_FILES: dict[str, str] = {
    "best64.rule": "best64",
    "oneruletorulethemstill-10k.rule": "onerule10k",
    "oneruletorulethemstill.rule": "onerule",
}

#: Hash modes the engine cracks, by hashcat mode number. Anything else is ``other``.
HASH_MODES: tuple[str, ...] = (
    "1000",  # NT
    "5500",  # NetNTLMv1
    "5600",  # NetNTLMv2
    "13100",  # Kerberoast RC4
    "19600",  # Kerberoast AES128
    "19700",  # Kerberoast AES256
    "18200",  # AS-REP RC4
    "32100",  # AS-REP AES128
    "32200",  # AS-REP AES256
    "2100",  # DCC2
    "31300",  # timeroast
    "other",
)

#: Offline hash kinds (``adscan_core.reporting.credential_testing.OFFLINE_KINDS``).
HASH_KINDS: tuple[str, ...] = ("kerberoast", "asreproast", "netntlm", "nt", "other")

#: ``adscan_core.account_type.AccountType`` values.
ACCOUNT_TYPES: tuple[str, ...] = ("person", "service", "test_temp", "shared", "unknown")

#: Spray categories (``adscan_core.reporting.credential_testing.SPRAY_CATEGORY_ORDER``).
SPRAY_CATEGORIES: tuple[str, ...] = (
    "default_password",
    "recovered_template",
    "pwdlastset_season",
    "pwdlastset_month",
    "context",
    "service_word",
    "licensed_list",
    "useraspass",
    "blank_password",
    "recovered_doubtful",
    "computer_pre2k",
    "chosen_password",
    "other",
)

#: Why an account received no spray guess (``credential_testing.EXCLUSION_ORDER``).
EXCLUSION_REASONS: tuple[str, ...] = (
    "owned",
    "crackable_hash_held",
    "managed_service_account",
    "lockout_margin",
    "locked_out",
    "out_of_scope",
    "cleanup_account",
)

#: ``adscan_core.password_patterns.Verdict`` values.
VERDICTS: tuple[str, ...] = ("pattern", "word_with_adornments", "random", "doubtful", "hex", "unknown")

ENVIRONMENTS: tuple[str, ...] = ("lab", "real", "unknown")
SCAN_POLICIES: tuple[str, ...] = ("lab_ctf", "audit", "production_sensitive", "custom", "none")
SCAN_POLICY_BASES: tuple[str, ...] = (
    "lab_ctf",
    "audit",
    "production_sensitive",
    "full_validation",
    "detection_only",
    "safe_for_production",
    "none",
)
DEPLOYMENTS: tuple[str, ...] = (
    "community",
    "pro",
    "pro_trial",
    "pro_partner",
    "pro_engagement",
    "pro_unlicensed",
    "enterprise",
)
EFFORTS: tuple[str, ...] = ("fast", "balanced", "thorough", "unknown")
WORDLIST_PROFILES: tuple[str, ...] = ("real_world", "rockyou", "unknown")
ENGINES: tuple[str, ...] = ("hashcat_gpu", "hashcat_cpu", "john_cpu", "unknown")
DOMAIN_SIZE_BANDS: tuple[str, ...] = (
    "lt_50",
    "50_249",
    "250_999",
    "1000_4999",
    "5000_19999",
    "20000_plus",
    "unknown",
)
LOCKOUT_RESERVE_BANDS: tuple[str, ...] = ("0", "1", "2", "3_5", "6_plus", "unknown")

#: Language codes are checked for shape here and against the directory-locale
#: registry by :func:`language_key`.
_LANGUAGE_CODE = re.compile(r"^[a-z]{2,3}(?:-[a-z]{2,4})?$")

# --------------------------------------------------------------------------- #
# Normalisers                                                                  #
# --------------------------------------------------------------------------- #


def coarse_count(value: object) -> int:
    """A count coarse enough not to fingerprint an estate.

    Exact from 0 to 9; to the nearest 5 up to 99; to the nearest 50 up to 999;
    to the nearest 500 above. Rounding half up keeps sums across many runs
    unbiased enough for rates. Never negative; anything unreadable is 0.
    """
    try:
        number = int(value or 0)
    except (TypeError, ValueError):
        return 0
    if number <= 9:
        return max(number, 0)
    step = 5 if number <= 99 else 50 if number <= 999 else 500
    return max(step, int((number + step / 2) // step) * step)


def domain_size_band(user_count: object) -> str:
    """The band of a domain's enabled-account count (``unknown`` when not enumerated)."""
    if user_count is None:
        return "unknown"
    try:
        number = int(user_count)
    except (TypeError, ValueError):
        return "unknown"
    if number < 0:
        return "unknown"
    if number < 50:
        return "lt_50"
    if number < 250:
        return "50_249"
    if number < 1000:
        return "250_999"
    if number < 5000:
        return "1000_4999"
    if number < 20000:
        return "5000_19999"
    return "20000_plus"


def lockout_reserve_band(reserve: object) -> str:
    """The band of the spray's lockout reserve (attempts kept back below the threshold)."""
    if reserve is None:
        return "unknown"
    try:
        number = int(reserve)
    except (TypeError, ValueError):
        return "unknown"
    if number < 0:
        return "unknown"
    if number <= 2:
        return str(number)
    return "3_5" if number <= 5 else "6_plus"


def _closed(value: object, allowed: tuple[str, ...], fallback: str) -> str:
    text = str(value or "").strip().lower()
    return text if text in allowed else fallback


def wordlist_id(file_name: object, client_pass: object = "") -> str:
    """The id of a crack wordlist: one we build or distribute, else ``custom``.

    Matched on the file NAME only (never a path). The per-account context list
    is named after its account, so it is identified by its pass and its name is
    never read.
    """
    if str(client_pass or "").strip().lower() == "account_context":
        return "account_context"
    name = os.path.basename(str(file_name or "")).strip().lower()
    if name.endswith(".xz"):
        name = name[:-3]
    for prefix, token in _WORDLIST_PREFIXES:
        if name.startswith(prefix):
            return token
    return "custom"


def source_id(token: object) -> str:
    """The telemetry id of a ``recovery_sources`` list token (``custom`` when not distributed)."""
    text = str(token or "").strip().lower()
    if text.startswith("locale:"):
        return "locale"
    if text.startswith("licensed:"):
        text = "licensed_" + text[len("licensed:"):].replace("-", "_").replace(".", "_")
    return text if text in SOURCE_IDS else "custom"


def ruleset_id(file_name: object) -> str:
    """The id of a rule set: ``none``, one we distribute, else ``other``."""
    name = os.path.basename(str(file_name or "")).strip().lower()
    if not name:
        return "none"
    return _RULESET_FILES.get(name, "other")


def hash_mode_id(mode: object) -> str:
    """A hashcat mode number from :data:`HASH_MODES`, else ``other``."""
    return _closed(mode, HASH_MODES, "other")


def pass_id(token: object) -> str:
    """A client pass token, or ``""`` when unknown (the run is then not counted)."""
    text = str(token or "").strip().lower()
    return text if text in PASSES else ""


def spray_category_id(category: object) -> str:
    """A spray category from :data:`SPRAY_CATEGORIES`, else ``other``."""
    return _closed(category, SPRAY_CATEGORIES, "other")


def language_key(code: object) -> str:
    """The property key for an active language pack, or ``""`` for an unknown code."""
    text = str(code or "").strip().lower().replace("_", "-")
    if not _LANGUAGE_CODE.match(text):
        return ""
    try:
        from adscan_core.directory_locale import get_directory_locale  # noqa: PLC0415

        if text != "en" and get_directory_locale(text) is None:
            return ""
    except Exception:  # noqa: BLE001 - an unreadable registry drops the code
        return ""
    return "language_" + text.replace("-", "_")


def run_key(client_pass: str, wordlist: str, ruleset: str, mode: str) -> str:
    """The key of one run row: ``<pass>|<wordlist>|<ruleset>|<mode>``, closed tokens only."""
    return "|".join((client_pass, wordlist, ruleset, mode))


# --------------------------------------------------------------------------- #
# Context shared by both events                                                #
# --------------------------------------------------------------------------- #


def context_properties(
    *,
    environment: object,
    scan_policy: object,
    scan_policy_base: object,
    deployment: object,
    user_count: object,
    languages: Iterable[object] = (),
) -> dict[str, Any]:
    """The run context both summaries carry, normalised to the closed vocabularies."""
    props: dict[str, Any] = {
        "summary_version": SUMMARY_VERSION,
        "environment": _closed(environment, ENVIRONMENTS, "unknown"),
        "scan_policy": _closed(scan_policy, SCAN_POLICIES, "none"),
        "scan_policy_base": _closed(scan_policy_base, SCAN_POLICY_BASES, "none"),
        "deployment": _closed(deployment, DEPLOYMENTS, "community"),
        "domain_size_band": domain_size_band(user_count),
    }
    for code in languages or ():
        key = language_key(code)
        if key:
            props[key] = True
    return props


#: What the cross-scan credential ledger spared or saw, per run and domain, by
#: the event that reports it. ``crack_known_reverified`` counts the accounts
#: whose password an earlier scan had already recovered at the same epoch: they
#: are left out of the crack counts, since cracking them again tests nothing.
CRACK_LEDGER_KEYS: tuple[str, ...] = (
    "crack_passes_skipped",
    "crack_accounts_spared",
    "crack_known_reverified",
    "epochs_unchanged",
    "epochs_changed",
)
SPRAY_LEDGER_KEYS: tuple[str, ...] = (
    "spray_candidates_skipped",
    "spray_accounts_spared",
    "epochs_unchanged",
    "epochs_changed",
)
LEDGER_KEYS: tuple[str, ...] = tuple(dict.fromkeys((*CRACK_LEDGER_KEYS, *SPRAY_LEDGER_KEYS)))


def ledger_properties(event: str, ledger: Mapping[str, object] | None) -> dict[str, int]:
    """The ``ledger_*`` counters ``event`` carries, coarsened (absent when zero)."""
    names = CRACK_LEDGER_KEYS if event == EVENT_CRACK_SUMMARY else SPRAY_LEDGER_KEYS
    out: dict[str, int] = {}
    for name in names:
        value = coarse_count((ledger or {}).get(name))
        if value:
            out[f"ledger_{name}"] = value
    return out


def _pattern_properties(shapes: Iterable[tuple[str, str]]) -> dict[str, int]:
    verdicts: dict[str, int] = {}
    templates: dict[str, int] = {}
    for verdict, shape in shapes or ():
        v = _closed(verdict, VERDICTS, "unknown")
        s = _closed(shape, SHAPE_CLASSES, "other")
        verdicts[v] = verdicts.get(v, 0) + 1
        templates[s] = templates.get(s, 0) + 1
    out: dict[str, int] = {}
    for v in VERDICTS:
        if verdicts.get(v):
            out[f"verdict_{v}"] = coarse_count(verdicts[v])
    for s in SHAPE_CLASSES:
        if templates.get(s):
            out[f"template_{s}"] = coarse_count(templates[s])
    return out


# --------------------------------------------------------------------------- #
# Offline cracking summary                                                     #
# --------------------------------------------------------------------------- #


def build_crack_summary(
    *,
    runs: Iterable[Mapping[str, Any]],
    recovered_pass: Mapping[str, str],
    account_kind: Mapping[str, str],
    account_type: Mapping[str, str],
    shapes: Iterable[tuple[str, str]],
    context: Mapping[str, Any],
    engine: object,
    effort: object,
    wordlist_profile: object,
    recovered_sources: Mapping[str, Iterable[str]] | None = None,
) -> dict[str, Any] | None:
    """The ``credential_recovery_summary`` properties, or ``None`` when nothing ran.

    Args:
        runs: One entry per crack run THIS scan, in the order they were recorded:
            ``{"pass", "wordlist", "ruleset", "mode", "accounts": {key: truncated}}``
            with closed tokens (see the normalisers) and the account keys it
            attacked, each mapped to whether the run was cut short for it.
        recovered_pass: ``{account key: pass}`` for every account a crack
            recovered THIS scan, the pass that recovered it.
        account_kind: ``{account key: hash kind}``.
        account_type: ``{account key: account type}``.
        shapes: ``(verdict, shape)`` for each password recovered THIS scan.
        context: :func:`context_properties`.
        engine: The cracking engine class (:data:`ENGINES`).
        effort: The effort level (:data:`EFFORTS`).
        wordlist_profile: The wordlist profile (:data:`WORDLIST_PROFILES`).
        recovered_sources: ``{account key: [list token, ...]}`` for the
            recoveries traced to a list (``recovery_sources``). Counted as
            ``source_<id>_recovered``, an account once per list.

    A recovery is credited to a run row only when exactly one run of its pass
    attacked that account this scan; otherwise it stays credited to its pass and
    is counted in ``recovered_run_unattributed``. Account keys never leave here.
    """
    run_rows: dict[str, dict[str, Any]] = {}
    runs_by_account: dict[str, list[str]] = {}
    attempted: set[str] = set()
    cut_short: set[str] = set()
    completed: set[str] = set()
    pass_accounts: dict[str, set[str]] = {}
    pass_truncated: dict[str, set[str]] = {}
    for run in runs or ():
        token = pass_id(run.get("pass"))
        if not token:
            continue
        key = run_key(
            token,
            _closed(run.get("wordlist"), WORDLIST_IDS, "custom"),
            _closed(run.get("ruleset"), RULESET_IDS, "other"),
            hash_mode_id(run.get("mode")),
        )
        row = run_rows.setdefault(key, {"accounts": set(), "truncated": set(), "pass": token})
        accounts = run.get("accounts") if isinstance(run.get("accounts"), Mapping) else {}
        for account, cut in accounts.items():
            name = str(account or "")
            if not name:
                continue
            row["accounts"].add(name)
            attempted.add(name)
            pass_accounts.setdefault(token, set()).add(name)
            if cut:
                row["truncated"].add(name)
                pass_truncated.setdefault(token, set()).add(name)
                cut_short.add(name)
            else:
                completed.add(name)
            runs_by_account.setdefault(name, [])
            if key not in runs_by_account[name]:
                runs_by_account[name].append(key)
    if not attempted:
        return None

    recovered = {a: pass_id(p) for a, p in (recovered_pass or {}).items() if a in attempted and pass_id(p)}
    run_recovered: dict[str, int] = {}
    unattributed = 0
    for account, token in recovered.items():
        candidates = [k for k in runs_by_account.get(account, []) if run_rows[k]["pass"] == token]
        if len(candidates) == 1:
            run_recovered[candidates[0]] = run_recovered.get(candidates[0], 0) + 1
        else:
            unattributed += 1

    props: dict[str, Any] = dict(context)
    props.update(
        {
            "engine": _closed(engine, ENGINES, "unknown"),
            "effort": _closed(effort, EFFORTS, "unknown"),
            "wordlist_profile": _closed(wordlist_profile, WORDLIST_PROFILES, "unknown"),
            "accounts_attempted": coarse_count(len(attempted)),
            "accounts_recovered": coarse_count(len(recovered)),
            # An account counts as cut short only when no run against it completed.
            "accounts_truncated": coarse_count(len(cut_short - completed - set(recovered))),
        }
    )
    if unattributed:
        props["recovered_run_unattributed"] = coarse_count(unattributed)
    for token in PASSES:
        if token not in pass_accounts:
            continue
        props[f"pass_{token}_attempted"] = coarse_count(len(pass_accounts[token]))
        props[f"pass_{token}_recovered"] = coarse_count(sum(1 for p in recovered.values() if p == token))
        if pass_truncated.get(token):
            props[f"pass_{token}_truncated"] = coarse_count(len(pass_truncated[token]))
    source_counts: dict[str, int] = {}
    for account, tokens in (recovered_sources or {}).items():
        if account not in recovered:
            continue
        for sid in {source_id(t) for t in tokens or ()}:
            source_counts[sid] = source_counts.get(sid, 0) + 1
    for sid in SOURCE_IDS:
        if source_counts.get(sid):
            props[f"source_{sid}_recovered"] = coarse_count(source_counts[sid])
    _add_breakdown(props, "kind", HASH_KINDS, attempted, set(recovered), account_kind)
    _add_breakdown(props, "type", ACCOUNT_TYPES, attempted, set(recovered), account_type)
    props.update(_pattern_properties(shapes))

    ordered = sorted(run_rows, key=lambda k: (PASSES.index(run_rows[k]["pass"]), k))
    rows: dict[str, dict[str, int]] = {}
    for key in ordered[:MAX_RUN_ROWS]:
        row = run_rows[key]
        rows[key] = {
            "attempted": coarse_count(len(row["accounts"])),
            "recovered": coarse_count(run_recovered.get(key, 0)),
            "truncated": coarse_count(len(row["truncated"])),
        }
    props["runs"] = rows
    if len(ordered) > MAX_RUN_ROWS:
        props["runs_omitted"] = len(ordered) - MAX_RUN_ROWS
    return props


def _add_breakdown(
    props: dict[str, Any],
    prefix: str,
    vocabulary: tuple[str, ...],
    attempted: Iterable[str],
    recovered: set[str],
    labels: Mapping[str, str],
    *,
    attempted_suffix: str = "attempted",
    recovered_suffix: str = "recovered",
) -> None:
    fallback = vocabulary[-1]
    counts: dict[str, list[int]] = {}
    for account in attempted:
        label = _closed((labels or {}).get(account), vocabulary, fallback)
        bucket = counts.setdefault(label, [0, 0])
        bucket[0] += 1
        if account in recovered:
            bucket[1] += 1
    for label in vocabulary:
        if label in counts:
            props[f"{prefix}_{label}_{attempted_suffix}"] = coarse_count(counts[label][0])
            props[f"{prefix}_{label}_{recovered_suffix}"] = coarse_count(counts[label][1])


# --------------------------------------------------------------------------- #
# Spraying summary                                                             #
# --------------------------------------------------------------------------- #


def build_spray_summary(
    *,
    tried: Mapping[str, Mapping[str, int]],
    hit_category: Mapping[str, str],
    account_type: Mapping[str, str],
    shapes: Iterable[tuple[str, str]],
    context: Mapping[str, Any],
    run_summary: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """The ``spray_summary`` properties, or ``None`` when no guess was sent.

    Args:
        tried: ``{account key: {category: guesses sent}}`` THIS scan.
        hit_category: ``{account key: category}`` for every account a guess
            recovered THIS scan.
        account_type: ``{account key: account type}``.
        shapes: ``(verdict, shape)`` for each password a spray recovered.
        context: :func:`context_properties`.
        run_summary: This scan's spray run summary (``excluded_by_reason``,
            ``not_run_by_category``, ``reserve_attempts``, ``lockout_enforced``,
            ``threshold_ignored``), or ``None``.
    """
    accounts = {a for a, cats in (tried or {}).items() if a and isinstance(cats, Mapping) and cats}
    if not accounts:
        return None
    hits = {a: spray_category_id(c) for a, c in (hit_category or {}).items() if a in accounts}
    per_category_accounts: dict[str, int] = {}
    per_category_sent: dict[str, int] = {}
    sent_total = 0
    for account in accounts:
        for category, count in tried[account].items():
            token = spray_category_id(category)
            per_category_accounts[token] = per_category_accounts.get(token, 0) + 1
            try:
                number = max(int(count or 0), 0)
            except (TypeError, ValueError):
                number = 0
            per_category_sent[token] = per_category_sent.get(token, 0) + number
            sent_total += number
    per_category_hits: dict[str, int] = {}
    for token in hits.values():
        per_category_hits[token] = per_category_hits.get(token, 0) + 1

    props: dict[str, Any] = dict(context)
    props.update(
        {
            "accounts_sprayed": coarse_count(len(accounts)),
            "accounts_hit": coarse_count(len(hits)),
            "guesses_sent": coarse_count(sent_total),
        }
    )
    for token in SPRAY_CATEGORIES:
        if token not in per_category_accounts:
            continue
        props[f"category_{token}_accounts"] = coarse_count(per_category_accounts[token])
        props[f"category_{token}_guesses"] = coarse_count(per_category_sent.get(token, 0))
        props[f"category_{token}_hits"] = coarse_count(per_category_hits.get(token, 0))
    _add_breakdown(
        props,
        "type",
        ACCOUNT_TYPES,
        accounts,
        set(hits),
        account_type,
        attempted_suffix="sprayed",
        recovered_suffix="hit",
    )
    run = run_summary if isinstance(run_summary, Mapping) else {}
    excluded = run.get("excluded_by_reason") if isinstance(run.get("excluded_by_reason"), Mapping) else {}
    for reason in EXCLUSION_REASONS:
        if excluded.get(reason):
            props[f"excluded_{reason}"] = coarse_count(excluded.get(reason))
    not_run = run.get("not_run_by_category") if isinstance(run.get("not_run_by_category"), Mapping) else {}
    unreached: dict[str, int] = {}
    for category, count in not_run.items():
        token = spray_category_id(category)
        try:
            unreached[token] = unreached.get(token, 0) + max(int(count or 0), 0)
        except (TypeError, ValueError):
            continue
    for token in SPRAY_CATEGORIES:
        if unreached.get(token):
            props[f"not_run_{token}"] = coarse_count(unreached[token])
    if run:
        props["lockout_reserve_band"] = lockout_reserve_band(run.get("reserve_attempts"))
        props["lockout_enforced"] = bool(run.get("lockout_enforced", True))
        props["threshold_ignored"] = bool(run.get("threshold_ignored"))
    props.update(_pattern_properties(shapes))
    return props


# --------------------------------------------------------------------------- #
# The whitelist                                                                #
# --------------------------------------------------------------------------- #

_STRING_VALUES: dict[str, tuple[str, ...]] = {
    "environment": ENVIRONMENTS,
    "scan_policy": SCAN_POLICIES,
    "scan_policy_base": SCAN_POLICY_BASES,
    "deployment": DEPLOYMENTS,
    "domain_size_band": DOMAIN_SIZE_BANDS,
    "engine": ENGINES,
    "effort": EFFORTS,
    "wordlist_profile": WORDLIST_PROFILES,
    "lockout_reserve_band": LOCKOUT_RESERVE_BANDS,
}
_BOOL_KEYS = frozenset({"lockout_enforced", "threshold_ignored"})


def _common_count_keys() -> set[str]:
    keys = {"summary_version"}
    keys.update(f"verdict_{v}" for v in VERDICTS)
    keys.update(f"template_{s}" for s in SHAPE_CLASSES)
    return keys


def _crack_count_keys() -> set[str]:
    keys = _common_count_keys()
    keys.update(f"ledger_{name}" for name in CRACK_LEDGER_KEYS)
    keys.update({"accounts_attempted", "accounts_recovered", "accounts_truncated", "recovered_run_unattributed", "runs_omitted"})
    for token in PASSES:
        keys.update({f"pass_{token}_attempted", f"pass_{token}_recovered", f"pass_{token}_truncated"})
    for kind in HASH_KINDS:
        keys.update({f"kind_{kind}_attempted", f"kind_{kind}_recovered"})
    keys.update(f"source_{sid}_recovered" for sid in SOURCE_IDS)
    for label in ACCOUNT_TYPES:
        keys.update({f"type_{label}_attempted", f"type_{label}_recovered"})
    return keys


def _spray_count_keys() -> set[str]:
    keys = _common_count_keys()
    keys.update(f"ledger_{name}" for name in SPRAY_LEDGER_KEYS)
    keys.update({"accounts_sprayed", "accounts_hit", "guesses_sent"})
    for token in SPRAY_CATEGORIES:
        keys.update({f"category_{token}_accounts", f"category_{token}_guesses", f"category_{token}_hits", f"not_run_{token}"})
    for label in ACCOUNT_TYPES:
        keys.update({f"type_{label}_sprayed", f"type_{label}_hit"})
    keys.update(f"excluded_{reason}" for reason in EXCLUSION_REASONS)
    return keys


_COUNT_KEYS: dict[str, frozenset[str]] = {
    EVENT_CRACK_SUMMARY: frozenset(_crack_count_keys()),
    EVENT_SPRAY_SUMMARY: frozenset(_spray_count_keys()),
}
_STRING_KEYS: dict[str, frozenset[str]] = {
    EVENT_CRACK_SUMMARY: frozenset(set(_STRING_VALUES) - {"lockout_reserve_band"}),
    EVENT_SPRAY_SUMMARY: frozenset(set(_STRING_VALUES) - {"engine", "effort", "wordlist_profile"}),
}
_EVENT_BOOL_KEYS: dict[str, frozenset[str]] = {
    EVENT_CRACK_SUMMARY: frozenset(),
    EVENT_SPRAY_SUMMARY: _BOOL_KEYS,
}
_RUN_ROW_FIELDS = frozenset({"attempted", "recovered", "truncated"})


def _is_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _valid_run_key(key: object) -> bool:
    parts = str(key).split("|")
    if len(parts) != 4:
        return False
    return (
        parts[0] in PASSES
        and parts[1] in WORDLIST_IDS
        and parts[2] in RULESET_IDS
        and parts[3] in HASH_MODES
    )


def _key_problem(event: str, key: str, value: Any) -> str | None:
    """Why ``key: value`` is outside the contract of ``event``, or ``None``."""
    if key.startswith("language_"):
        code = key[len("language_"):].replace("_", "-")
        if value is not True or language_key(code) != key:
            return f"{key}: not a known language flag"
        return None
    if key in _COUNT_KEYS[event]:
        return None if _is_count(value) else f"{key}: not a non-negative integer"
    if key in _STRING_KEYS[event]:
        return None if value in _STRING_VALUES[key] else f"{key}: value outside its closed set"
    if key in _EVENT_BOOL_KEYS[event]:
        return None if isinstance(value, bool) else f"{key}: not a boolean"
    if key == "runs" and event == EVENT_CRACK_SUMMARY:
        if not isinstance(value, Mapping):
            return "runs: not a mapping"
        for run, row in value.items():
            if not _valid_run_key(run):
                return "runs: a row key outside the closed vocabulary"
            if not isinstance(row, Mapping) or set(row) - _RUN_ROW_FIELDS:
                return "runs: a row with an unknown field"
            if not all(_is_count(v) for v in row.values()):
                return "runs: a row value that is not a count"
        return None
    return f"{key}: not on the whitelist"


def summary_problems(event: str, properties: Mapping[str, Any]) -> list[str]:
    """Every key or value of a summary outside its contract (empty when clean)."""
    if event not in SUMMARY_EVENTS:
        return [f"{event}: not a summary event"]
    problems: list[str] = []
    for key, value in (properties or {}).items():
        problem = _key_problem(event, str(key), value)
        if problem:
            problems.append(problem)
    return problems


def enforce_whitelist(event: str, properties: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Drop every key outside the contract (fail closed); return what is kept and why the rest went."""
    kept: dict[str, Any] = {}
    dropped: list[str] = []
    for key, value in (properties or {}).items():
        problem = _key_problem(event, str(key), value) if event in SUMMARY_EVENTS else "unknown event"
        if problem:
            dropped.append(problem)
        else:
            kept[str(key)] = value
    return kept, dropped


__all__ = [
    "ACCOUNT_TYPES",
    "DEPLOYMENTS",
    "DOMAIN_SIZE_BANDS",
    "ENGINES",
    "EVENT_CRACK_SUMMARY",
    "EVENT_SPRAY_SUMMARY",
    "EXCLUSION_REASONS",
    "HASH_KINDS",
    "HASH_MODES",
    "CRACK_LEDGER_KEYS",
    "LEDGER_KEYS",
    "SPRAY_LEDGER_KEYS",
    "PASSES",
    "RULESET_IDS",
    "SOURCE_IDS",
    "SPRAY_CATEGORIES",
    "SUMMARY_EVENTS",
    "VERDICTS",
    "WORDLIST_IDS",
    "build_crack_summary",
    "build_spray_summary",
    "coarse_count",
    "context_properties",
    "domain_size_band",
    "enforce_whitelist",
    "hash_mode_id",
    "language_key",
    "ledger_properties",
    "lockout_reserve_band",
    "pass_id",
    "ruleset_id",
    "run_key",
    "source_id",
    "spray_category_id",
    "summary_problems",
    "wordlist_id",
]
