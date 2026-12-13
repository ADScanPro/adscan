"""The engine's record of what was tried against each account's password.

The client-facing derivation lives in :mod:`adscan_core.reporting.credential_testing`;
this module keeps the inputs it needs, in the workspace state
(``domains_data[<domain>]``, persisted with the workspace), and rebuilds the
per-domain ``credential_testing`` block in ``technical_report.json`` after each
crack and each spray run:

* :func:`record_offline_crack_attempt`, called by every crack lane once a pass
  has RUN against a hash file: the accounts in the file, the client pass the run
  belongs to, whether a time budget or a stop cut it short, and whether a rule
  set mutated the list. Never the password, never the candidates.
* :func:`record_spray_hit`, called where a spray hit is sealed: the account and
  the category of the guess that recovered it.
* :func:`record_spray_run_summary`, called at the end of the spray phase: the
  accounts left out by reason, the candidates the run budget did not reach, and
  the lockout margin that applied.
* :func:`record_credential_testing_for_domain`, which rebuilds the block from
  the above plus the crack-pass attribution (``context_crack_attribution``) and
  the spray history's per-account categories (its modes, never its passwords).

It also reads the credential registry for the accounts whose password the
assessment HOLDS and the route each came by
(:func:`_already_recovered_routes`). That is what keeps a finding from calling
an account untested when its password was recovered another way, for instance a
roasted account whose service ticket nothing attacked because its password hash
had already given up the password. Only the route comes from the registry, and
only where the registry settles it; the secret itself is never read.

Rebuilding from state on every call keeps the block idempotent: a crack that
finishes after the spray, or a second spray run, simply produces the current
block.

The cross-scan credential testing ledger
(``adscan_internal.services.credential_ledger_state``) keeps, per password
epoch, what earlier scans of the workspace tried; the block adds an
``origin = earlier_scan`` row for each account whose password is unchanged
since and that this scan did not test again. Best-effort throughout: a failure
here never fails a crack or a spray.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug

#: ``{account key: {"kinds": [...], "passes": {pass: {"status", "rules"}}, "at": iso}}``.
OFFLINE_ATTEMPTS_KEY = "offline_crack_attempts"
#: ``{account key: spray category}`` for every account a spray guess recovered.
SPRAY_HITS_KEY = "spray_hits_by_account"
#: The last spray run's exclusions, unreached candidates and lockout margin.
SPRAY_RUN_KEY = "spray_run_summary"

#: hashcat modes (and engine hash-type names) to the offline kind they test.
_KIND_BY_MODE: dict[str, str] = {
    "13100": "kerberoast",
    "19600": "kerberoast",
    "19700": "kerberoast",
    "18200": "asreproast",
    "32100": "asreproast",
    "32200": "asreproast",
    "5500": "netntlm",
    "5600": "netntlm",
    "1000": "nt",
}


def offline_kind_for(hash_type: object) -> str:
    """The offline kind token of a hash type name or a hashcat mode."""
    text = str(hash_type or "").strip().lower()
    if text in _KIND_BY_MODE:
        return _KIND_BY_MODE[text]
    if "kerberoast" in text or "tgs" in text:
        return "kerberoast"
    if "asrep" in text:
        return "asreproast"
    if "ntlmv" in text or "netntlm" in text:
        return "netntlm"
    if text in {"nt", "ntlm", "nthash", "nt_hash"}:
        return "nt"
    return "other"


def _domain_data(shell: Any, domain: str) -> dict[str, Any] | None:
    domains = getattr(shell, "domains_data", None)
    if not isinstance(domains, dict) or not domain:
        return None
    entry = domains.setdefault(domain, {})
    return entry if isinstance(entry, dict) else None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _scan_id(shell: Any) -> str:
    """This engine run's id (the one the credential testing ledger keys on)."""
    try:
        from adscan_internal.services.credential_ledger_state import scan_id  # noqa: PLC0415

        return scan_id(shell)
    except Exception:  # noqa: BLE001 - an unstamped summary is simply not reported per run
        return ""


def record_offline_crack_attempt(
    shell: Any,
    domain: str,
    *,
    accounts: Iterable[str],
    hash_type: object,
    crack_pass: str,
    truncated: bool,
    rules: bool = False,
    recovered: Iterable[str] = (),
) -> int:
    """Record that one crack pass RAN against the hashes of ``accounts``.

    ``recovered`` names the accounts this run recovered, whichever pass the
    attribution credits (an account's own known password is recovered and
    credited to no pass), so the per-account outcome never reads "held" for a
    password that was in fact resolved.

    A pass recorded once as completed stays completed (a later stopped re-run
    of the same pass never weakens what already ran in full); a truncated pass
    is upgraded by a later completed run of it.

    This store (``offline_crack_attempts``) is a REPORTING view only: it feeds
    the per-account roast reason codes (``offline_outcome_for`` /
    ``roast_reason_code``: "tested in part" vs "held" vs "not tested"). It is NOT
    a de-duplication authority and nothing skips a crack on it — the single
    authority for "was this pass already run against this unchanged password" is
    the account-epoch ledger (``credential_ledger_state``). Keeping it epoch-less
    is deliberate: it records what this scan observed, for the report.

    Returns:
        How many accounts were recorded.
    """
    try:
        from adscan_core.reporting.recovery_passes import normalize_pass, pass_account_key  # noqa: PLC0415

        token = normalize_pass(crack_pass)
        data = _domain_data(shell, domain)
        if not token or data is None:
            return 0
        kind = offline_kind_for(hash_type)
        recovered_keys = {pass_account_key(a) for a in recovered or () if pass_account_key(a)}
        attempts = data.get(OFFLINE_ATTEMPTS_KEY)
        if not isinstance(attempts, dict):
            attempts = {}
        now = _now_iso()
        recorded = 0
        for account in accounts or ():
            key = pass_account_key(account)
            if not key:
                continue
            entry = attempts.setdefault(key, {"kinds": [], "passes": {}})
            if kind not in entry.setdefault("kinds", []):
                entry["kinds"].append(kind)
            passes = entry.setdefault("passes", {})
            previous = passes.get(token) if isinstance(passes.get(token), dict) else None
            status = "truncated" if truncated else "completed"
            if previous and previous.get("status") == "completed":
                status = "completed"
            passes[token] = {"status": status, "rules": bool(rules) or bool((previous or {}).get("rules"))}
            entry["at"] = now
            if key in recovered_keys:
                entry["recovered"] = True
            recorded += 1
        data[OFFLINE_ATTEMPTS_KEY] = attempts
        if recorded:
            print_info_debug(
                f"credential-testing: domain={domain} offline pass={token} kind={kind} "
                f"accounts={recorded} truncated={bool(truncated)}"
            )
        return recorded
    except Exception as exc:  # noqa: BLE001 — recording never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


def mark_offline_recovered(shell: Any, domain: str, accounts: Iterable[str], *, hash_type: object) -> None:
    """Mark ``accounts`` as recovered by an offline crack, whatever pass is credited."""
    try:
        from adscan_core.reporting.recovery_passes import pass_account_key  # noqa: PLC0415

        data = _domain_data(shell, domain)
        if data is None:
            return
        attempts = data.get(OFFLINE_ATTEMPTS_KEY)
        if not isinstance(attempts, dict):
            attempts = {}
        kind = offline_kind_for(hash_type)
        for account in accounts or ():
            key = pass_account_key(account)
            if not key:
                continue
            entry = attempts.setdefault(key, {"kinds": [], "passes": {}})
            if kind not in entry.setdefault("kinds", []):
                entry["kinds"].append(kind)
            entry["recovered"] = True
        data[OFFLINE_ATTEMPTS_KEY] = attempts
    except Exception as exc:  # noqa: BLE001 — recording never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def record_crack_ladder_attempts(
    shell: Any,
    domain: str,
    *,
    accounts: Iterable[str],
    hash_type: object,
    ran_methods: Iterable[str],
    recovered_method_by_account: Mapping[str, str] | None = None,
    stopped: bool = False,
    recovered_accounts: Iterable[str] = (),
) -> int:
    """Record a crack ladder's tiers per account (the background crack job).

    Each ran tier becomes its client pass (``recovery_passes.pass_for_tier``).
    An account recovered at a tier is credited only the tiers up to that one,
    since the later ones no longer attacked its hash. When a stop ended the
    ladder, its last tier is recorded as cut short.

    ``recovered_accounts`` names EVERY account the ladder resolved, including
    the ones it read back from the potfile (recovered by an earlier run, so
    credited to no tier of this one). Such an account is recorded as recovered
    and none of this ladder's tiers is recorded against it: the cracker skips a
    hash its pot already holds, so no tier attacked it, and a stop cannot leave
    it "tested in part". Before this, a pot-carried account read as cut short
    while the hygiene figures counted it recovered.

    Returns:
        How many (account, pass) records were written.
    """
    try:
        from adscan_core.reporting.recovery_passes import pass_account_key, pass_for_tier  # noqa: PLC0415

        accounts = list(accounts or ())
        methods = [str(m) for m in ran_methods or () if str(m or "").strip()]
        recovered_at = {
            pass_account_key(account): str(method)
            for account, method in (recovered_method_by_account or {}).items()
            if pass_account_key(account)
        }
        carried_accounts = [
            str(account)
            for account in recovered_accounts or ()
            if pass_account_key(account) and pass_account_key(account) not in recovered_at
        ]
        carried = {pass_account_key(account) for account in carried_accounts}
        written = 0
        if carried_accounts:
            mark_offline_recovered(shell, domain, carried_accounts, hash_type=hash_type)
            written += len(carried_accounts)
        if not methods:
            return written
        for account in accounts:
            key = pass_account_key(account)
            if not key or key in carried:
                continue
            last = methods.index(recovered_at[key]) if recovered_at.get(key) in methods else len(methods) - 1
            for index, method in enumerate(methods[: last + 1]):
                written += record_offline_crack_attempt(
                    shell,
                    domain,
                    accounts=(account,),
                    hash_type=hash_type,
                    crack_pass=pass_for_tier(method),
                    truncated=bool(stopped) and index == len(methods) - 1 and key not in recovered_at,
                    rules=" + " in method,
                    recovered=(account,) if key in recovered_at and index == last else (),
                )
        return written
    except Exception as exc:  # noqa: BLE001 — recording never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


def record_spray_hit(shell: Any, domain: str, username: str, category: object) -> None:
    """Record the spray category of the guess that recovered ``username``."""
    try:
        from adscan_core.reporting.credential_testing import normalize_spray_category  # noqa: PLC0415
        from adscan_core.reporting.recovery_passes import pass_account_key  # noqa: PLC0415

        key = pass_account_key(username)
        data = _domain_data(shell, domain)
        if not key or data is None:
            return
        hits = data.get(SPRAY_HITS_KEY)
        if not isinstance(hits, dict):
            hits = {}
        hits.setdefault(key, normalize_spray_category(category) or str(category or "").strip().lower())
        data[SPRAY_HITS_KEY] = hits
    except Exception as exc:  # noqa: BLE001 — recording never fails a spray
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def exclusion_counts_from_eligibility(eligibility: Any) -> dict[str, int]:
    """Count the accounts a spray eligibility result left out, by reason token.

    Reads the owned-drop funnel (owned, managed, held hash, cleanup account,
    scope) and the lockout-safety exclusions (locked out, everything else that
    protects the threshold). Counts only.
    """
    from adscan_core.reporting import credential_testing as ct  # noqa: PLC0415

    counts: dict[str, int] = {}

    def _add(reason: str, value: Any) -> None:
        try:
            number = int(value or 0)
        except (TypeError, ValueError):
            return
        if number > 0:
            counts[reason] = counts.get(reason, 0) + number

    drop = getattr(eligibility, "owned_drop", None)
    if drop is not None:
        _add(ct.EXCLUDED_OWNED, getattr(drop, "dropped", 0))
        _add(ct.EXCLUDED_MANAGED_SERVICE, getattr(drop, "managed_service", 0))
        _add(ct.EXCLUDED_CRACKABLE_HASH_HELD, getattr(drop, "crackable_hash_held", 0))
        _add(ct.EXCLUDED_CLEANUP_ACCOUNT, getattr(drop, "cleanup_excluded", 0))
        _add(ct.EXCLUDED_OUT_OF_SCOPE, getattr(drop, "scope_excluded", 0))
    for entry in getattr(eligibility, "excluded_users", None) or ():
        reason = str(getattr(entry, "reason", "") or "").strip().lower()
        _add(ct.EXCLUDED_LOCKED_OUT if reason.startswith("account locked out") else ct.EXCLUDED_LOCKOUT_MARGIN, 1)
    return counts


def record_spray_run_summary(
    shell: Any,
    domain: str,
    *,
    eligibility: Any,
    not_run_by_category: Mapping[str, int] | None,
    ran: bool,
) -> None:
    """Record the last spray run's exclusions, unreached candidates and margin."""
    try:
        data = _domain_data(shell, domain)
        if data is None:
            return
        reserve = getattr(eligibility, "safe_remaining_threshold", None) if eligibility is not None else None
        threshold_ignored = False
        try:
            from adscan_internal.services.spray_policy_service import (  # noqa: PLC0415
                resolve_password_attempt_rules,
            )

            rules = resolve_password_attempt_rules(shell)
            threshold_ignored = bool(getattr(rules, "ignore_threshold", False))
            if reserve is None:
                reserve = getattr(rules, "reserve_margin", None)
        except Exception:  # noqa: BLE001 — the margin is best-effort context
            pass
        data[SPRAY_RUN_KEY] = {
            "ran": bool(ran),
            "excluded_by_reason": exclusion_counts_from_eligibility(eligibility) if eligibility is not None else {},
            "not_run_by_category": {str(k): int(v) for k, v in (not_run_by_category or {}).items() if v},
            "reserve_attempts": reserve,
            "threshold_ignored": threshold_ignored,
            "lockout_enforced": not bool(getattr(eligibility, "no_lockout_enforced", False)),
            "at": _now_iso(),
            # Which engine run wrote it (the credential testing ledger's scan
            # id), so a later session never reports an earlier run's summary
            # as its own.
            "scan": _scan_id(shell),
        }
    except Exception as exc:  # noqa: BLE001 — recording never fails a spray
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def spray_tried_by_account(shell: Any, domain: str) -> tuple[dict[str, list[str]], dict[str, str]]:
    """``({account: [categories]}, {account: last sprayed iso})`` from the spray history.

    Reads the MODES of each history entry, never its keys: a key is the guess
    itself (or its keyed digest once the history is hashed).
    """
    tried: dict[str, list[str]] = {}
    last_at: dict[str, str] = {}
    history = getattr(shell, "password_spraying_history", None)
    domain_history = history.get(domain) if isinstance(history, Mapping) else None
    if not isinstance(domain_history, Mapping):
        return tried, last_at
    for user, entries in domain_history.items():
        if not isinstance(entries, Mapping):
            continue
        modes: list[str] = []
        latest = ""
        for entry in entries.values():
            if not isinstance(entry, Mapping):
                continue
            for mode in entry.get("modes") or ():
                if mode not in modes:
                    modes.append(str(mode))
            stamp = str(entry.get("last_run") or "")
            latest = max(latest, stamp)
        if modes:
            tried[str(user)] = modes
            if latest:
                last_at[str(user)] = latest
    return tried, last_at


def offline_outcome_for(shell: Any, domain: str, account: str) -> str:
    """The offline outcome token recorded so far for one account's hash.

    ``truncated`` when a pass that ran against it stopped at its time budget
    and nothing recovered it, ``resisted`` when every pass that ran completed,
    ``not_tested`` when no pass is on record. The recovery itself is credited
    elsewhere (``context_crack_attribution``), so this never says ``recovered``.
    """
    from adscan_core.reporting.recovery_passes import pass_account_key  # noqa: PLC0415

    data = _domain_data(shell, domain) or {}
    attempts = data.get(OFFLINE_ATTEMPTS_KEY) if isinstance(data.get(OFFLINE_ATTEMPTS_KEY), dict) else {}
    record = attempts.get(pass_account_key(account))
    passes = record.get("passes") if isinstance(record, dict) and isinstance(record.get("passes"), dict) else {}
    if not passes:
        return "not_tested"
    if any(isinstance(p, dict) and p.get("status") == "truncated" for p in passes.values()):
        return "truncated"
    return "resisted"


#: ``{account key: reason code}`` for a captured hash no recovery pass ran
#: against, and why (no engine on the assessment host, the operator skipped it).
#: Cleared for an account when a pass starts against its hash.
CRACK_NOT_RUN_KEY = "crack_not_run"


def record_crack_not_run(shell: Any, domain: str, accounts: Iterable[str], reason_code: str) -> None:
    """Record that no recovery pass ran against these accounts' hashes, and why.

    Called where the crack is NOT started: the engine could not run on the
    assessment host, or the operator chose to skip it. Best-effort.
    """
    try:
        from adscan_core.reporting.recovery_passes import pass_account_key  # noqa: PLC0415

        data = _domain_data(shell, domain)
        if data is None:
            return
        store = data.get(CRACK_NOT_RUN_KEY)
        store = dict(store) if isinstance(store, dict) else {}
        for account in accounts:
            if str(account or "").strip():
                store[pass_account_key(account)] = str(reason_code)
        data[CRACK_NOT_RUN_KEY] = store
    except Exception as exc:  # noqa: BLE001 - coverage never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def clear_crack_not_run(shell: Any, domain: str, accounts: Iterable[str]) -> None:
    """A recovery pass started against these accounts: they are no longer "not run"."""
    try:
        from adscan_core.reporting.recovery_passes import pass_account_key  # noqa: PLC0415

        data = _domain_data(shell, domain)
        store = data.get(CRACK_NOT_RUN_KEY) if data is not None else None
        if not isinstance(store, dict) or not store:
            return
        keys = {pass_account_key(account) for account in accounts if str(account or "").strip()}
        data[CRACK_NOT_RUN_KEY] = {k: v for k, v in store.items() if k not in keys}
    except Exception as exc:  # noqa: BLE001 - coverage never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _crack_not_run_reason(shell: Any, domain: str, account: str) -> str:
    from adscan_core.reporting.recovery_passes import pass_account_key  # noqa: PLC0415

    data = _domain_data(shell, domain) or {}
    store = data.get(CRACK_NOT_RUN_KEY)
    if not isinstance(store, dict):
        return ""
    return str(store.get(pass_account_key(account)) or "")


def roast_reason_code(shell: Any, domain: str, account: str) -> str:
    """The reason code for a roasted account whose password was not recovered.

    Every roasted account whose password was not recovered carries a cause:

    * ``crack_time_capped``: a recovery pass stopped at its time budget, so the
      step reads "tested only in part" rather than "the password held";
    * ``crack_pending``: no pass has finished and one is running in the
      background;
    * ``crack_engine_unavailable`` / ``crack_skipped_by_operator``: no pass ran,
      and the record says why (:func:`record_crack_not_run`);
    * ``crack_failed`` otherwise. A pass whose wordlist has no client name
      leaves no per-account record, so "no record" alone never claims the crack
      did not run.
    """
    from adscan_core.reporting.attack_step_reason_codes import (  # noqa: PLC0415
        ReasonCode,
        normalize_reason_code,
    )

    try:
        outcome = offline_outcome_for(shell, domain, account)
        if outcome == "truncated":
            return ReasonCode.CRACK_TIME_CAPPED.value
        if outcome == "not_tested":
            from adscan_internal.services.cracking.crack_outcome import (  # noqa: PLC0415
                background_crack_pending,
            )

            if background_crack_pending(shell, account):
                return ReasonCode.CRACK_PENDING.value
            recorded = normalize_reason_code(_crack_not_run_reason(shell, domain, account))
            if recorded:
                return recorded
    except Exception as exc:  # noqa: BLE001 — fall back to the generic reason
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return ReasonCode.CRACK_FAILED.value


def not_client_accounts(shell: Any, domain: str) -> set[str]:
    """Accounts whose credential the assessment did not obtain: supplied or ADscan-created.

    The ONE answer every client password figure excludes with: the account the
    assessment runs as (its credential was supplied, never recovered, whatever
    a later dump of it says), ADscan's cleanup account and every account ADscan
    created. Lower-cased bare names.
    """
    out: set[str] = set()
    try:
        from adscan_internal.services.post_compromise_validation import (  # noqa: PLC0415
            assessment_start_accounts,
        )

        out |= set(assessment_start_accounts(shell, domain))
    except Exception as exc:  # noqa: BLE001 - the credential origins below still apply
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    try:
        from adscan_core.credential_origins import (  # noqa: PLC0415
            is_recovered_credential_origin,
            normalize_account_name,
        )
        from adscan_internal.services.session_compromise_state_service import (  # noqa: PLC0415
            adscan_created_accounts_for_shell,
        )

        from adscan_core.credential_origins import is_cleanup_reserved_credential  # noqa: PLC0415

        meta = (_domain_data(shell, domain) or {}).get("credentials_meta")
        for name, row in meta.items() if isinstance(meta, dict) else ():
            origin = row.get("credential_origin") if isinstance(row, dict) else None
            if origin and not is_recovered_credential_origin(origin):
                out.add(normalize_account_name(name))
            # ADscan's cleanup account is its own instrument, never a client password.
            elif is_cleanup_reserved_credential(row if isinstance(row, dict) else None):
                out.add(normalize_account_name(name))
        created = adscan_created_accounts_for_shell(shell)
        out |= set(created.get(str(domain or "").strip().lower()) or ())
        out |= set(created.get("") or ())
    except Exception:  # noqa: BLE001 - an unreadable store excludes nothing
        pass
    return {name for name in out if name}


def client_account_population(shell: Any, domain: str) -> set[str] | None:
    """The client accounts a credential-testing figure may name, or ``None``.

    The domain's account population (``graph_queries.inventories``, the one
    every "N accounts" figure reads) minus the accounts whose credential the
    assessment did not obtain or that are ADscan's own (:func:`not_client_accounts`).
    Keys are :func:`~adscan_core.reporting.recovery_passes.pass_account_key`.
    ``None`` when the population cannot be read (no graph yet), so a caller
    keeps every account rather than dropping all of them. Never raises.
    """
    try:
        from adscan_core.reporting.recovery_passes import pass_account_key  # noqa: PLC0415
        from adscan_internal.services.attack_graph_service import load_attack_graph  # noqa: PLC0415
        from adscan_internal.services.graph_queries.inventories import (  # noqa: PLC0415
            get_account_population,
        )

        population = {
            pass_account_key(props.get("samaccountname"))
            for props in get_account_population(load_attack_graph(shell, domain), domain)
            if str(props.get("samaccountname") or "").strip()
        }
        population.discard("")
        if not population:
            return None
        return population - not_client_accounts(shell, domain)
    except Exception as exc:  # noqa: BLE001 - an unreadable population filters nothing
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _hash_only_origins() -> frozenset[str]:
    """Origins that can only ever yield HASH material, never a plaintext.

    Read from the origin SSOT by import, so a renamed slug cannot drift away
    from this set silently. A plaintext in the store whose provenance is one of
    these was therefore recovered by cracking that hash, which is a route the
    client can be told without guessing at a technique. Everything else, a
    cleartext LSA secret, a vault, host memory, is left unattributed.
    """
    from adscan_internal.services.credentials import credential_origin as co  # noqa: PLC0415

    return frozenset(
        co.normalize_origin_slug(slug)
        for slug in (
            co.ORIGIN_OFFLINE_CRACK,
            co.ORIGIN_DCSYNC,
            co.ORIGIN_NTDS,
            co.ORIGIN_KERBEROAST,
            co.ORIGIN_ASREPROAST,
            co.ORIGIN_TIMEROAST,
            co.ORIGIN_NTLMV1_CAPTURE_CRACK,
            co.ORIGIN_NTLMV2_CAPTURE_CRACK,
            co.ORIGIN_RODC_KEY_LIST,
        )
    )


def _guessed_origins() -> frozenset[str]:
    """Origins of a password a guess recovered (the spray families)."""
    from adscan_internal.services.credentials import credential_origin as co  # noqa: PLC0415

    return frozenset(
        co.normalize_origin_slug(slug)
        for slug in (
            co.ORIGIN_SPRAY,
            co.ORIGIN_PASSWORD_SPRAY,
            co.ORIGIN_USERNAME_AS_PASSWORD,
            co.ORIGIN_BLANK_PASSWORD,
            co.ORIGIN_COMPUTER_PRE2K,
        )
    )


def _already_recovered_routes(shell: Any, domain: str) -> dict[str, str]:
    """``{account: route}`` for every account whose password the assessment holds.

    The credential registry is the only place that knows an account's password
    was recovered by a route that attacked no hash, so this is what keeps a
    finding from calling such an account untested. The route is attributed only
    where the registry settles it (a verified value found in the environment, a
    provenance that can hold nothing but a hash, a spray family); anything else
    is ``other``, never a guess at the technique. Best-effort: an unreadable
    store attributes nothing.
    """
    try:
        from adscan_core.credential_origins import environment_found_origin  # noqa: PLC0415
        from adscan_core.reporting.credential_testing import (  # noqa: PLC0415
            ROUTE_CRACKED_HASH,
            ROUTE_ENVIRONMENT,
            ROUTE_GUESSED,
            ROUTE_OTHER,
        )
        from adscan_internal.services.credentials.credential_origin import (  # noqa: PLC0415
            normalize_origin_slug,
        )
        from adscan_internal.services.recovered_password_finding import (  # noqa: PLC0415
            client_recovered_accounts_from_store,
        )

        recovered, found = client_recovered_accounts_from_store(shell, domain)
        meta = (_domain_data(shell, domain) or {}).get("credentials_meta")
        meta = meta if isinstance(meta, dict) else {}
        hash_only = _hash_only_origins()
        guessed = _guessed_origins()
        routes: dict[str, str] = {}
        for account in sorted(recovered, key=str.casefold):
            if account in found or environment_found_origin(meta.get(account)):
                routes[account] = ROUTE_ENVIRONMENT
                continue
            record = meta.get(account)
            origin = record.get("credential_origin") if isinstance(record, dict) else None
            slug = normalize_origin_slug(origin)
            if slug in hash_only:
                routes[account] = ROUTE_CRACKED_HASH
            elif slug in guessed:
                routes[account] = ROUTE_GUESSED
            else:
                routes[account] = ROUTE_OTHER
        return routes
    except Exception as exc:  # noqa: BLE001 - an unreadable store attributes nothing
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def _environment_found_accounts(shell: Any, domain: str) -> list[str]:
    """Accounts whose password was found in the environment and proven by a sign-in."""
    try:
        from adscan_internal.services.recovered_password_finding import (  # noqa: PLC0415
            client_recovered_accounts_from_store,
        )

        _recovered, found = client_recovered_accounts_from_store(shell, domain)
        return sorted(found, key=str.casefold)
    except Exception as exc:  # noqa: BLE001 - an unreadable store finds nothing
        telemetry.capture_exception(exc)
        return []


def _held_origin_records(shell: Any, domain: str) -> dict[str, list[dict[str, Any]]]:
    """The acquisition records of every client plaintext the store holds (never the secret)."""
    try:
        from adscan_internal.services.recovered_password_finding import (  # noqa: PLC0415
            held_origin_records,
        )

        return held_origin_records(shell, domain)
    except Exception as exc:  # noqa: BLE001 - an unreadable store classifies nothing
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def _held_epochs(shell: Any, domain: str, held_origins: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """``{account: {"pwdlastset", "kvno"}}``: the password epoch a held entry applies to."""
    if not held_origins:
        return {}
    try:
        from adscan_internal.services.credential_ledger_state import account_epochs  # noqa: PLC0415

        epochs = account_epochs(shell, domain)
    except Exception as exc:  # noqa: BLE001 - an epoch is optional to the entry
        telemetry.capture_exception(exc)
        return {}
    out: dict[str, dict[str, Any]] = {}
    for key, epoch in (epochs or {}).items():
        record = {"pwdlastset": getattr(epoch, "pwdlastset", None), "kvno": getattr(epoch, "kvno", None)}
        if any(v is not None for v in record.values()):
            out[key] = record
    return out


def build_credential_testing_for_domain(
    shell: Any, domain: str, *, row_limit: int | None = None
) -> dict[str, Any] | None:
    """The domain's current block, built from the engine state (``None`` if nothing ran).

    ``row_limit`` ``None`` keeps the block's default; the recovered set is read
    from a block built without one (:func:`recovered_account_set`).
    """
    from adscan_core.reporting.credential_testing import build_credential_testing  # noqa: PLC0415
    from adscan_internal.services.context_crack_attribution import (  # noqa: PLC0415
        crack_pass_state,
        crack_source_state,
    )

    data = _domain_data(shell, domain) or {}
    attempts = dict(data.get(OFFLINE_ATTEMPTS_KEY) or {}) if isinstance(data.get(OFFLINE_ATTEMPTS_KEY), dict) else {}
    hits = data.get(SPRAY_HITS_KEY) if isinstance(data.get(SPRAY_HITS_KEY), dict) else {}
    run = data.get(SPRAY_RUN_KEY) if isinstance(data.get(SPRAY_RUN_KEY), dict) else {}
    tried, last_at = spray_tried_by_account(shell, domain)
    from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
        earlier_testing_by_account,
    )

    earlier = earlier_testing_by_account(shell, domain)
    environment_found = _environment_found_accounts(shell, domain)
    already_recovered = _already_recovered_routes(shell, domain)
    held_origins = _held_origin_records(shell, domain)
    if (
        not attempts
        and not tried
        and not hits
        and not run
        and not earlier
        and not environment_found
        and not held_origins
    ):
        return None
    pass_by_account, executed = crack_pass_state(shell, domain)
    source_by_account = crack_source_state(shell, domain)
    # Only the accounts whose hash was attacked carry an offline result; a
    # recovery credited without a recorded attempt (an older lane) still
    # counts as an offline recovery of that account.
    for account, token in pass_by_account.items():
        attempts.setdefault(account, {"kinds": ["other"], "passes": {token: {"status": "completed"}}})
    # The credential the client supplied, and any account ADscan created, are
    # not the client's tested passwords: the same predicate every recovered
    # figure applies (``credential_origins.is_client_recovered_credential``).
    own = not_client_accounts(shell, domain)
    if own:
        from adscan_core.reporting.recovery_passes import pass_account_key  # noqa: PLC0415

        attempts = {k: v for k, v in attempts.items() if pass_account_key(k) not in own}
        tried = {k: v for k, v in tried.items() if pass_account_key(k) not in own}
        hits = {k: v for k, v in hits.items() if pass_account_key(k) not in own}
        pass_by_account = {k: v for k, v in pass_by_account.items() if pass_account_key(k) not in own}
        source_by_account = {k: v for k, v in source_by_account.items() if pass_account_key(k) not in own}
        earlier = {k: v for k, v in earlier.items() if pass_account_key(k) not in own}
        environment_found = [a for a in environment_found if pass_account_key(a) not in own]
        already_recovered = {k: v for k, v in already_recovered.items() if pass_account_key(k) not in own}
        held_origins = {k: v for k, v in held_origins.items() if pass_account_key(k) not in own}
    # Every per-account row and count is a client figure, so it reads the account
    # population: a disabled account (reported in the hygiene report's own
    # disabled-account block), a machine or managed account and ADscan's own
    # accounts never appear as a client's tested or recovered password.
    population = client_account_population(shell, domain)
    if population is not None:
        from adscan_core.reporting.recovery_passes import pass_account_key  # noqa: PLC0415

        attempts = {k: v for k, v in attempts.items() if pass_account_key(k) in population}
        tried = {k: v for k, v in tried.items() if pass_account_key(k) in population}
        hits = {k: v for k, v in hits.items() if pass_account_key(k) in population}
        pass_by_account = {k: v for k, v in pass_by_account.items() if pass_account_key(k) in population}
        source_by_account = {k: v for k, v in source_by_account.items() if pass_account_key(k) in population}
        earlier = {k: v for k, v in earlier.items() if pass_account_key(k) in population}
        environment_found = [a for a in environment_found if pass_account_key(a) in population]
        already_recovered = {k: v for k, v in already_recovered.items() if pass_account_key(k) in population}
        held_origins = {k: v for k, v in held_origins.items() if pass_account_key(k) in population}
    return build_credential_testing(
        offline_attempts=attempts,
        recovered_pass_by_account=pass_by_account,
        recovered_source_by_account=source_by_account,
        spray_tried=tried,
        spray_tested_at=last_at,
        spray_hits=hits,
        spray_run=run,
        executed_passes=executed,
        earlier_by_account=earlier,
        environment_found=environment_found,
        already_recovered_by_account=already_recovered,
        held_origins_by_account=held_origins,
        epoch_by_account=_held_epochs(shell, domain, held_origins),
        **({"row_limit": row_limit} if row_limit is not None else {}),
    )


def recovered_account_set(shell: Any, domain: str) -> dict[str, str]:
    """``{account: pass}``: the accounts the credential-testing rows read as recovered.

    The per-row view (offline recoveries with their pass, the environment as one
    more pass, spray hits, an earlier scan's recoveries), kept for the surfaces
    that speak of a recovered HASH (the poisoning captures). Which passwords are
    held and how is :func:`held_credential_map`.
    """
    from adscan_core.reporting.credential_testing import recovered_accounts  # noqa: PLC0415

    block = build_credential_testing_for_domain(shell, domain, row_limit=10**9)
    return recovered_accounts(block) if block else {}


def held_credential_map(shell: Any, domain: str) -> dict[str, dict[str, Any]]:
    """``{account: held entry}``: THE answer to which passwords the assessment holds, and how.

    ``credential_testing.held_credentials`` over the domain's current block
    (:mod:`adscan_core.reporting.held_credentials`). ``{}`` when nothing ran.
    """
    from adscan_core.reporting.credential_testing import held_credentials  # noqa: PLC0415

    block = build_credential_testing_for_domain(shell, domain)
    return held_credentials(block) if block else {}


def converge_recovered_surfaces(shell: Any, domain: str, held: Mapping[str, Mapping[str, Any]]) -> None:
    """Bring the finding and the hygiene block onto the ONE held classification.

    The finding was a snapshot of the collection and the hygiene block is folded
    as recoveries arrive, so each could hold a different set than the
    credential-testing block. Called wherever that block is rebuilt:

    * the recovered-passwords finding is re-derived over EVERY held cleartext
      password (cracked, guessed or found stored) and the enabled population,
      and retracted when none is left;
    * the hygiene block folds in the weak accounts it does not yet count, moves
      out the accounts held by a route that proves nothing about strength (found
      stored, set by the assessment) into ``held_not_weak``, and re-counts its
      by-pass figures from the weak accounts' passes.

    Best-effort: never raises.
    """
    if not domain or not held:
        return
    from adscan_core.reporting.held_credentials import WEAK_METHODS  # noqa: PLC0415

    weak = [name for name, entry in held.items() if (entry or {}).get("method") in WEAK_METHODS]
    try:
        from adscan_internal.services.recovered_password_finding import (  # noqa: PLC0415
            refresh_recovered_password_finding,
        )

        refresh_recovered_password_finding(shell, domain, held)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    try:
        from adscan_internal.services.password_hygiene_persistence import (  # noqa: PLC0415
            reconcile_password_hygiene_after_recovery,
            refresh_hygiene_held_classification,
        )

        if weak:
            reconcile_password_hygiene_after_recovery(shell, domain=domain, recovered_accounts=weak)
        refresh_hygiene_held_classification(shell, domain, held)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    try:
        from adscan_core.reporting.poisoning_coverage import rebase_poisoning_recovered  # noqa: PLC0415
        from adscan_core.reporting.technical_report import (  # noqa: PLC0415
            read_poisoning_coverage,
            record_poisoning_coverage,
        )

        rebased_poisoning = rebase_poisoning_recovered(
            read_poisoning_coverage(shell, domain), recovered_account_set(shell, domain)
        )
        if rebased_poisoning is not None:
            record_poisoning_coverage(shell, domain, block=rebased_poisoning)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def record_credential_testing_for_domain(shell: Any, domain: str) -> dict[str, Any] | None:
    """Rebuild the domain's block and stamp it in ``technical_report.json``.

    Then brings the recovered-passwords finding and the hygiene block onto the
    same recovered set (:func:`converge_recovered_surfaces`).
    """
    try:
        block = build_credential_testing_for_domain(shell, domain)
        if block is None:
            return None
        from adscan_core.reporting.technical_report import record_credential_testing  # noqa: PLC0415

        record_credential_testing(shell, domain, block=block)
        from adscan_core.reporting.credential_testing import held_credentials  # noqa: PLC0415

        converge_recovered_surfaces(shell, domain, held_credentials(block))
        offline = block.get("offline") if isinstance(block.get("offline"), dict) else {}
        if int(offline.get("accounts_tested") or 0) > 0:
            # The per-hash time cap is a coverage boundary of the crack, so the
            # report-wide cracking statement must not claim full strength while
            # an account's pass was cut short. An explicit 0 clears an earlier
            # cap once a later run of the same pass completed.
            from adscan_internal.services.wordlist_service import (  # noqa: PLC0415
                record_cracking_coverage_for_domain,
            )

            record_cracking_coverage_for_domain(
                shell, domain, time_capped_accounts=int(offline.get("truncated") or 0)
            )
        return block
    except Exception as exc:  # noqa: BLE001 — the block never fails a crack or a spray
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


__all__ = [
    "OFFLINE_ATTEMPTS_KEY",
    "client_account_population",
    "converge_recovered_surfaces",
    "held_credential_map",
    "recovered_account_set",
    "SPRAY_HITS_KEY",
    "SPRAY_RUN_KEY",
    "build_credential_testing_for_domain",
    "exclusion_counts_from_eligibility",
    "mark_offline_recovered",
    "offline_outcome_for",
    "offline_kind_for",
    "record_crack_ladder_attempts",
    "record_credential_testing_for_domain",
    "record_offline_crack_attempt",
    "record_spray_hit",
    "record_spray_run_summary",
    "roast_reason_code",
    "record_crack_not_run",
    "clear_crack_not_run",
    "CRACK_NOT_RUN_KEY",
    "spray_tried_by_account",
]
