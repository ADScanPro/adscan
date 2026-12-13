"""Credit each password a context tier recovered to the class of context it came from.

The context-aware candidate engine (spec 2026-11-18 §11) leads the crack with
words from the client's own directory (its sites, services, organisation, the
account's own name) and culture. The report states which of those classes
recovered passwords, so the client sees what made their passwords guessable.

One helper, :func:`record_context_crack_attribution`, called from every crack
lane once it knows which tier recovered which account: the blocking NT lane and
the John fallback (through the ladder's ``recovered_tiers``), and the foreground
drain of a crack job's result (its ``methods``). It:

* keeps only accounts a CONTEXT tier recovered (``is_context_tier``); a password
  the generic corpus recovered is not credited to the client's context;
* credits each to the class of the longest mined word it contains
  (``attribute_context_password``), reading the password only in memory;
* records ``{account: class}`` under ``domains_data[domain]`` (workspace state,
  no password) so a repeated crack or drain never counts an account twice;
* writes the per-class COUNTS to ``cracking_coverage`` through the one coverage
  writer. The client block carries counts only: no account, no word, no password.

:func:`record_crack_passes` is the coarser sibling every lane also calls: which
client pass (``adscan_core.reporting.recovery_passes``) recovered each account,
context or not, and which passes ran. The password-hygiene block reads it for
its by-pass breakdown.

Best-effort: attribution never fails a crack.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable, Mapping

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug

#: Where the per-account credit is kept, inside ``domains_data[domain]``.
DOMAINS_DATA_KEY = "context_crack_attribution"
#: ``{account key: client pass}`` for EVERY account a crack recovered, the pass
#: being the one that FIRST recovered it (``recovery_passes``). Workspace state:
#: names and pass tokens only, never a password.
CRACK_PASS_KEY = "crack_pass_by_account"
#: The client passes that ran for the domain, so a pass that ran and recovered
#: nothing is told apart from one that never ran.
CRACK_PASSES_RAN_KEY = "crack_passes_ran"
#: ``{account key: source record}`` for every account whose recovered password
#: was traced to the list that held it (``recovery_sources.source_record``:
#: the list tokens, ``exact``/``variant``/``unknown`` and the kinds of change).
#: Tokens only, never a word, a rule or a password. First record wins.
CRACK_SOURCE_KEY = "crack_source_by_account"


def record_crack_sources(
    shell: Any,
    domain: str,
    *,
    sources_by_account: Mapping[str, Mapping[str, Any]] | None = None,
    tier_by_account: Mapping[str, str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Record the published list each recovered account's password came from.

    ``sources_by_account`` are the engine's traces (``CrackResult.recovered_sources``,
    a crack job's ``sources``). An account recovered by the reuse or the
    per-account context tier, with no trace, still gets that tier's one source
    (``word_sources.coarse_source_for_tier``). The FIRST record of an account is
    kept, like the pass. Best-effort: never raises into a crack.
    """
    if not domain or not (sources_by_account or tier_by_account):
        return {}
    try:
        from adscan_core.reporting.recovery_passes import pass_account_key  # noqa: PLC0415
        from adscan_core.reporting.recovery_sources import normalize_source_record  # noqa: PLC0415
        from adscan_internal.services.cracking.word_sources import coarse_source_for_tier  # noqa: PLC0415

        domain_data = (getattr(shell, "domains_data", None) or {}).setdefault(domain, {})
        stored = domain_data.get(CRACK_SOURCE_KEY)
        records: dict[str, dict[str, Any]] = (
            {str(k): dict(v) for k, v in stored.items() if isinstance(v, Mapping)}
            if isinstance(stored, Mapping)
            else {}
        )
        before = len(records)
        for account, raw in (sources_by_account or {}).items():
            key = pass_account_key(account)
            record = normalize_source_record(raw)
            if key and record is not None and key not in records:
                records[key] = record
        for account, tier in (tier_by_account or {}).items():
            key = pass_account_key(account)
            if not key or key in records:
                continue
            record = coarse_source_for_tier(tier)
            if record is not None:
                records[key] = record
        if len(records) != before:
            domain_data[CRACK_SOURCE_KEY] = records
            print_info_debug(f"crack-sources: domain={domain} accounts={len(records)}")
        return records
    except Exception as exc:  # noqa: BLE001 — attribution never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def crack_source_state(shell: Any, domain: str) -> dict[str, dict[str, Any]]:
    """The domain's ``{account key: source record}``, read from the workspace."""
    try:
        domain_data = ((getattr(shell, "domains_data", None) or {}).get(domain)) or {}
        stored = domain_data.get(CRACK_SOURCE_KEY) or {}
        return {str(k): dict(v) for k, v in stored.items() if isinstance(v, Mapping)} if isinstance(
            stored, Mapping
        ) else {}
    except Exception:  # noqa: BLE001 - an unreadable state attributes nothing
        return {}


def record_crack_passes(
    shell: Any,
    domain: str,
    *,
    tier_by_account: Mapping[str, str] | None = None,
    ran_tiers: Iterable[str] = (),
    ran_passes: Iterable[str] = (),
    secrets: Mapping[str, str] | None = None,
    sources_by_account: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, str]:
    """Record which client pass recovered each account, and which passes ran.

    ``sources_by_account`` (the engine's traces) is recorded alongside through
    :func:`record_crack_sources`, so every lane that names the pass also names
    the published list, without a second call to forget.

    A recovery credited to the reuse pass whose password is the account's OWN
    already-known password (the credential the client supplied, a password
    read from its description, an earlier recovery of the same account) is not
    reuse: the list of known passwords merely contained it. It is never
    credited to reuse; the pass that first recovered the password keeps the
    credit, and a password that was known rather than recovered stays
    unattributed. ``secrets`` (``{account: password}``, read in memory only)
    is what lets this be decided.

    Called by every crack lane with what it knows: the ladder's
    ``recovered_tiers`` and ``tiers_ran``, a crack job's ``methods`` and
    ``ran_methods``, the breach lookup (the general-list pass). The FIRST pass
    credited to an account is kept, so a later drain of the same recovery
    never moves it. Names the pass from the tier through the one mapping
    (``recovery_passes.pass_for_tier``), so no lane words a pass itself.

    Best-effort: never raises into a crack.

    Returns:
        The domain's ``{account key: pass}`` map after this call.
    """
    if not domain:
        return {}
    source_records: dict[str, dict[str, Any]] = {}
    if sources_by_account or tier_by_account:
        source_records = record_crack_sources(
            shell, domain, sources_by_account=sources_by_account, tier_by_account=tier_by_account
        )
    try:
        from adscan_core.reporting.recovery_passes import (  # noqa: PLC0415
            PASS_REUSE,
            RECOVERY_PASS_ORDER,
            normalize_pass,
            pass_account_key,
            pass_for_recovery,
            pass_for_tier,
        )

        domain_data = (getattr(shell, "domains_data", None) or {}).setdefault(domain, {})
        passes: dict[str, str] = {
            str(k): str(v) for k, v in (domain_data.get(CRACK_PASS_KEY) or {}).items()
        }
        ran: set[str] = {
            normalize_pass(p) for p in domain_data.get(CRACK_PASSES_RAN_KEY) or () if normalize_pass(p)
        }
        before = (len(passes), len(ran))
        own_known = _own_known_passwords(shell, domain) if secrets else {}
        secret_by_key = {pass_account_key(a): str(v) for a, v in (secrets or {}).items() if v}
        for account, tier in (tier_by_account or {}).items():
            key = pass_account_key(account)
            # The tier's pass, refined by the list the password was traced to:
            # a language pack's word recovered by the targeted list is the
            # language pass (``recovery_passes.pass_for_recovery``).
            token = pass_for_recovery(tier, source_records.get(key))
            if not key or not token or key in passes:
                continue
            if token == PASS_REUSE and secret_by_key.get(key) and secret_by_key[key] in own_known.get(key, ()):
                print_info_debug(f"crack-pass: own known password, not reuse ({key})")
                continue
            passes[key] = token
        ran |= {pass_for_tier(t) for t in ran_tiers or () if pass_for_tier(t)}
        ran |= {normalize_pass(p) for p in ran_passes or () if normalize_pass(p)}
        ran |= set(passes.values())
        if (len(passes), len(ran)) != before:
            domain_data[CRACK_PASS_KEY] = passes
            domain_data[CRACK_PASSES_RAN_KEY] = [p for p in RECOVERY_PASS_ORDER if p in ran]
            print_info_debug(
                f"crack-pass: domain={domain} accounts={len(passes)} "
                f"ran={domain_data[CRACK_PASSES_RAN_KEY]}"
            )
        return passes
    except Exception as exc:  # noqa: BLE001 — attribution never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def record_probe_recoveries(
    shell: Any,
    domain: str,
    *,
    wordlist: str,
    rule_path: str | None,
    recovered: Mapping[str, str],
    sources: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, str]:
    """Credit what the achieved-rate probe recovered to the list it ran.

    The probe is a few seconds of a real crack against the real hashes, so a
    password it recovers is a legitimate recovery of THAT list: the general
    list, the organisation's targeted list, the Kaonashi list. It is credited
    here, with the probe's own trace, before the recovery is copied into the
    crack's pot, so no later pass that reads it back can claim it. The pass is
    named from the list file through the one mapping
    (``recovery_passes.pass_for_wordlist``). Names and tokens only.
    """
    if not domain or not recovered:
        return {}
    try:
        from adscan_core.reporting.recovery_passes import pass_for_wordlist  # noqa: PLC0415

        crack_pass = pass_for_wordlist(wordlist)
        if not crack_pass:
            return {}
        accounts = [str(a) for a, secret in recovered.items() if str(a or "").strip() and secret]
        print_info_debug(
            f"crack-pass: domain={domain} probe recovered={len(accounts)} pass={crack_pass} "
            f"rules={'yes' if rule_path else 'no'}"
        )
        return record_crack_passes(
            shell,
            domain,
            tier_by_account={account: crack_pass for account in accounts},
            ran_passes=(crack_pass,),
            secrets={a: s for a, s in recovered.items() if a in accounts},
            sources_by_account=dict(sources or {}),
        )
    except Exception as exc:  # noqa: BLE001 — attribution never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def _own_known_passwords(shell: Any, domain: str) -> dict[str, set[str]]:
    """``{account key: {password}}`` each account was already known to have.

    The cleartext the credential store holds for the account (supplied, read
    from a description or a share, recovered earlier) and the password a
    description held for it (``description_credentials.json``). Read in memory
    only, to tell an account's own password from a reused one.
    """
    from adscan_core.reporting.recovery_passes import pass_account_key  # noqa: PLC0415

    known: dict[str, set[str]] = {}
    try:
        creds = ((getattr(shell, "domains_data", None) or {}).get(domain) or {}).get("credentials") or {}
        for user, secret in creds.items() if isinstance(creds, Mapping) else ():
            if isinstance(secret, str) and secret.strip():
                known.setdefault(pass_account_key(user), set()).add(secret)
    except Exception:  # noqa: BLE001 - an unreadable store knows nothing
        pass
    try:
        import json  # noqa: PLC0415
        import os  # noqa: PLC0415

        workspace = str(getattr(shell, "current_workspace_dir", "") or "")
        path = os.path.join(workspace, "domains", domain, "description_credentials.json")
        if workspace and os.path.isfile(path):
            with open(path, encoding="utf-8") as handle:
                rows = json.load(handle)
            for row in rows if isinstance(rows, list) else ():
                if isinstance(row, Mapping) and row.get("raw_value"):
                    known.setdefault(pass_account_key(row.get("samaccountname")), set()).add(
                        str(row["raw_value"])
                    )
    except Exception:  # noqa: BLE001 - a missing file knows nothing
        pass
    return known


def crack_pass_state(shell: Any, domain: str) -> tuple[dict[str, str], tuple[str, ...]]:
    """The domain's ``({account key: pass}, passes that ran)``, read from the workspace."""
    try:
        domain_data = ((getattr(shell, "domains_data", None) or {}).get(domain)) or {}
        passes = domain_data.get(CRACK_PASS_KEY) or {}
        ran = domain_data.get(CRACK_PASSES_RAN_KEY) or ()
        return (
            {str(k): str(v) for k, v in passes.items()} if isinstance(passes, Mapping) else {},
            tuple(str(p) for p in ran) if isinstance(ran, (list, tuple)) else (),
        )
    except Exception:  # noqa: BLE001 - an unreadable state attributes nothing
        return {}, ()


def _stored_password(shell: Any, domain: str, account: str) -> str:
    """The password the workspace already stored for ``account`` (``""`` if none)."""
    try:
        creds = ((getattr(shell, "domains_data", None) or {}).get(domain) or {}).get("credentials") or {}
    except Exception:  # noqa: BLE001
        return ""
    if not isinstance(creds, Mapping):
        return ""
    wanted = str(account or "").strip().lower()
    for user, secret in creds.items():
        if str(user or "").strip().lower() == wanted and isinstance(secret, str):
            return secret
    return ""


def stored_account_password(shell: Any, domain: str, account: str) -> str:
    """The password the workspace stored for ``account`` (``""`` if none).

    For a caller that needs to READ a recovered password in memory (the shape
    analyzer), never to persist or print it.
    """
    return _stored_password(shell, domain, account)


def context_attribution_counts(credits: Mapping[str, str]) -> dict[str, int]:
    """Per-class counts of an ``{account: class}`` credit map."""
    from adscan_internal.services.custom_wordlist_service import CONTEXT_CLASSES  # noqa: PLC0415

    counts = Counter(cls for cls in credits.values() if cls in CONTEXT_CLASSES)
    return {cls: counts[cls] for cls in CONTEXT_CLASSES if counts.get(cls)}


def record_context_crack_attribution(
    shell: Any,
    domain: str,
    *,
    tier_by_account: Mapping[str, str],
    secrets: Mapping[str, str] | None = None,
    extra_sources: Iterable[tuple[str, str]] = (),
    sources_by_account: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, int]:
    """Credit the context-tier recoveries of one crack and persist the counts.

    Args:
        shell: The session shell (``domains_data``).
        domain: The domain the hashes belong to.
        tier_by_account: ``{account: tier name or method label}`` for every
            account the crack recovered.
        secrets: ``{account: password}`` when the caller holds them; otherwise
            the password is read from the workspace credential store.
        extra_sources: Further ``(word, provenance)`` pairs a per-account list
            was built from, beyond the targeted list's sidecar.

    Returns:
        The domain's per-class counts after this crack (``{}`` when nothing was
        credited).
    """
    if not domain or not tier_by_account:
        return {}
    # Every recovery is credited to its client pass, context or not: the
    # by-pass breakdown counts the generic list's recoveries too.
    record_crack_passes(
        shell, domain, tier_by_account=tier_by_account, secrets=secrets, sources_by_account=sources_by_account
    )
    try:
        from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
            is_context_tier,
        )
        from adscan_internal.services.custom_wordlist_service import (  # noqa: PLC0415
            attribute_context_password,
            read_targeted_sources,
        )

        domain_data = (getattr(shell, "domains_data", None) or {}).setdefault(domain, {})
        credits: dict[str, str] = dict(domain_data.get(DOMAINS_DATA_KEY) or {})
        sources = (*read_targeted_sources(domain), *tuple(extra_sources or ()))
        added = 0
        for account, tier in tier_by_account.items():
            key = str(account or "").strip().lower()
            if not key or key in credits or not is_context_tier(tier):
                continue
            password = str((secrets or {}).get(account) or "") or _stored_password(shell, domain, account)
            if not password:
                continue
            credits[key] = attribute_context_password(password, sources)
            added += 1
        if not added:
            return context_attribution_counts(credits)
        domain_data[DOMAINS_DATA_KEY] = credits
        counts = context_attribution_counts(credits)
        print_info_debug(
            f"context-attribution: domain={domain} credited={added} classes={counts}"
        )
        from adscan_internal.services.wordlist_service import (  # noqa: PLC0415
            record_cracking_coverage_for_domain,
        )

        record_cracking_coverage_for_domain(shell, domain, context_attribution=counts)
        return counts
    except Exception as exc:  # noqa: BLE001 — attribution never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


__all__ = [
    "CRACK_PASSES_RAN_KEY",
    "CRACK_PASS_KEY",
    "CRACK_SOURCE_KEY",
    "DOMAINS_DATA_KEY",
    "context_attribution_counts",
    "crack_pass_state",
    "crack_source_state",
    "record_context_crack_attribution",
    "record_crack_passes",
    "record_crack_sources",
    "stored_account_password",
]
