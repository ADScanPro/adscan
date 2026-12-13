"""Send the credential recovery summaries once per run and per domain.

The engine half of :mod:`adscan_core.credential_recovery_telemetry`: it reads
what this run did from the stores that already record it, hands plain inputs to
the pure builders, checks the result against the whitelist and sends it.

Inputs, all existing records (nothing is measured again):

* the credential testing ledger, scoped to this engine run by its scan id
  (:func:`credential_ledger_state.scan_activity`): each crack pass with its
  wordlist, rule set and hash mode, the accounts it attacked and whether it was
  cut short; the offline recoveries; the spray guesses by category and the hits;
* the pass that recovered each account (``context_crack_attribution``);
* this run's spray run summary (exclusions by reason, the lockout margin);
* the account type classifier (``adscan_core.account_type``) over the inventory
  records of the accounts tested (bounded by them, never by the estate);
* the password shape analyzer, in memory, over the passwords this run
  recovered: only the verdict and the shape token are counted;
* the cracking coverage block (engine, language packs), the scan policy, the
  effort level and the estate size artefacts.

When: :func:`emit_credential_recovery_telemetry` is called once from the
session's shutdown (``do_exit``), after the background crack jobs are final, so
a crack that finished late and a second spray run are both in the counts. It is
idempotent per process and domain. A process killed before ``do_exit`` sends
nothing.

Gates: nothing is computed when telemetry is off (``ADSCAN_TELEMETRY=0``,
``ADSCAN_OFFLINE``, ``ADSCAN_NO_EXTERNAL``, the operator's opt-out), which is
always the case on the Enterprise appliance. Best-effort throughout.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core import credential_recovery_telemetry as crt
from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug

#: Shell attribute: ``{(domain, event)}`` already sent by this process.
_EMITTED_ATTR = "_credential_recovery_telemetry_emitted"


# --------------------------------------------------------------------------- #
# Context                                                                      #
# --------------------------------------------------------------------------- #


def _policy_context(shell: Any) -> tuple[str, str, str]:
    """``(environment, scan_policy, scan_policy_base)`` of the active policy.

    The environment is the settings SSOT's answer (``policy_environment``), so
    this telemetry label agrees with every other reader, a cleared policy
    included; it labels the events and decides nothing.
    """
    from adscan_core.lab_context import normalize_scan_policy_base  # noqa: PLC0415
    from adscan_core.scan_policy.policy import BUILTIN_IDS  # noqa: PLC0415
    from adscan_core.scan_policy.settings import policy_environment  # noqa: PLC0415

    environment = policy_environment(shell) or "unknown"
    definition = getattr(getattr(shell, "scan_policy", None), "definition", None)
    if definition is None:
        return environment, "none", "none"
    base = normalize_scan_policy_base(getattr(definition, "base", None)) or "none"
    policy_id = str(getattr(getattr(definition, "identity", None), "policy_id", "") or "")
    builtin = policy_id.split(":", 1)[1] if policy_id.startswith("builtin:") else ""
    policy = builtin if builtin in BUILTIN_IDS else "custom"
    return environment, policy, base


def deployment_kind() -> str:
    """Which product this engine runs as: community, PRO by licence edition, or Enterprise."""
    try:
        from adscan_core.tier import is_enterprise_edition, is_pro  # noqa: PLC0415

        if is_enterprise_edition():
            return "enterprise"
        if not is_pro():
            return "community"
        from adscan_core.pro_license.state import ProLicenseStore  # noqa: PLC0415

        licence, _error = ProLicenseStore().load_licence()
        edition = str(getattr(licence, "edition", "") or "") if licence is not None else ""
        return edition if edition in crt.DEPLOYMENTS else "pro_unlicensed"
    except Exception:  # noqa: BLE001 - the context is best-effort
        return "community"


def _user_count(shell: Any, domain: str) -> int | None:
    try:
        from adscan_internal.services.estate_size_telemetry import (  # noqa: PLC0415
            build_estate_size_properties,
        )

        return build_estate_size_properties(shell, domain).get("user_count")
    except Exception:  # noqa: BLE001
        return None


def _coverage(shell: Any, domain: str) -> Mapping[str, Any]:
    try:
        from adscan_core.reporting.technical_report import read_cracking_coverage  # noqa: PLC0415

        return read_cracking_coverage(shell, domain) or {}
    except Exception:  # noqa: BLE001
        return {}


def _engine(shell: Any, domain: str, modes: Iterable[str]) -> str:
    """The cracking engine class: John on CPU, or hashcat on the device it measured."""
    recorded = str(_coverage(shell, domain).get("engine") or "").strip().lower()
    if recorded == "john":
        return "john_cpu"
    try:
        from adscan_internal.services.cracking_benchmark import load_cached_benchmark  # noqa: PLC0415

        rates = load_cached_benchmark() or {}
    except Exception:  # noqa: BLE001
        rates = {}
    for mode in [*modes, *rates.keys()]:
        entry = rates.get(str(mode)) if isinstance(rates, Mapping) else None
        if isinstance(entry, Mapping):
            if entry.get("gpu"):
                return "hashcat_gpu"
            if entry.get("cpu"):
                return "hashcat_cpu"
    return "unknown"


def _effort(shell: Any) -> str:
    try:
        from adscan_internal.services.cracking_wordlist_policy import resolve_effort_or_default  # noqa: PLC0415

        return str(resolve_effort_or_default(shell) or "unknown")
    except Exception:  # noqa: BLE001
        return "unknown"


def _wordlist_profile(shell: Any) -> str:
    try:
        from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
            shell_wordlist_profile,
            wordlist_profile,
        )

        return wordlist_profile(shell_wordlist_profile(shell))
    except Exception:  # noqa: BLE001
        return "unknown"


def _languages(shell: Any, domain: str) -> list[str]:
    packs = _coverage(shell, domain).get("locale_packs")
    return [str(code) for code in packs] if isinstance(packs, (list, tuple)) else []


# --------------------------------------------------------------------------- #
# Per-account inputs (bounded by the accounts tested)                          #
# --------------------------------------------------------------------------- #


def account_types(shell: Any, domain: str, accounts: Iterable[str]) -> dict[str, str]:
    """``{account key: account type}`` for ``accounts``, from their inventory records.

    Streams the inventory once and keeps only the wanted records, so memory is
    bounded by the accounts asked for. An account with no record is ``unknown``.
    """
    from adscan_core.account_type import classify_account_type  # noqa: PLC0415
    from adscan_core.credential_ledger import account_key  # noqa: PLC0415

    wanted = {account_key(a) for a in accounts if account_key(a)}
    types = {key: "unknown" for key in wanted}
    if not wanted:
        return types
    workspace_dir = str(getattr(shell, "current_workspace_dir", "") or "")
    if not workspace_dir:
        return types
    try:
        from adscan_internal.services.custom_wordlist_service import inventory_records  # noqa: PLC0415

        found: set[str] = set()
        for record in inventory_records(workspace_dir, domain):
            name = str(record.get("samaccountname") or "")
            key = account_key(name)
            if key not in wanted or key in found:
                continue
            props = record.get("properties") if isinstance(record.get("properties"), dict) else {}
            types[key] = classify_account_type({**props, "samaccountname": name}).value
            found.add(key)
            if len(found) == len(wanted):
                break
    except Exception as exc:  # noqa: BLE001 - no inventory: the types stay unknown
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return types


def password_shapes(shell: Any, domain: str, accounts: Iterable[str]) -> list[tuple[str, str]]:
    """``(verdict, shape)`` per stored password of ``accounts``, analysed in memory only."""
    from adscan_core.password_patterns import analyze  # noqa: PLC0415
    from adscan_core.password_patterns.shape import shape_class  # noqa: PLC0415
    from adscan_internal.services.context_crack_attribution import stored_account_password  # noqa: PLC0415

    shapes: list[tuple[str, str]] = []
    for account in accounts:
        secret = stored_account_password(shell, domain, account)
        if not secret:
            continue
        try:
            analysis = analyze(secret)
        except Exception:  # noqa: BLE001 - one password never fails the summary
            continue
        shapes.append((analysis.verdict.value, shape_class(analysis)))
    return shapes


# --------------------------------------------------------------------------- #
# Builders over this run's records                                             #
# --------------------------------------------------------------------------- #


def build_domain_summaries(shell: Any, domain: str) -> dict[str, dict[str, Any]]:
    """``{event: properties}`` for one domain (an event is absent when its phase did not run)."""
    from adscan_internal.services.context_crack_attribution import crack_pass_state  # noqa: PLC0415
    from adscan_internal.services.credential_ledger_state import ledger_tally, scan_activity  # noqa: PLC0415
    from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
        SPRAY_RUN_KEY,
        offline_kind_for,
    )

    activity = scan_activity(shell, domain)
    crack_runs = activity.get("crack_runs") or []
    spray_tried = activity.get("spray_tried") or {}
    if not crack_runs and not spray_tried:
        return {}

    environment, policy, base = _policy_context(shell)
    tally = ledger_tally(shell, domain)
    known_earlier = set(activity.get("known_earlier") or ())
    context = crt.context_properties(
        environment=environment,
        scan_policy=policy,
        scan_policy_base=base,
        deployment=deployment_kind(),
        user_count=_user_count(shell, domain),
        languages=_languages(shell, domain),
    )
    out: dict[str, dict[str, Any]] = {}

    if crack_runs:
        runs: list[dict[str, Any]] = []
        kinds: dict[str, str] = {}
        modes: list[str] = []
        for run in crack_runs:
            client_pass = crt.pass_id(run.get("pass"))
            mode = str(run.get("mode") or "")
            accounts = {
                key: bool(cut)
                for key, cut in (run.get("accounts") or {}).items()
                if key not in known_earlier
            }
            if not client_pass or not accounts:
                continue
            if mode and mode not in modes:
                modes.append(mode)
            for key in accounts:
                kinds.setdefault(key, offline_kind_for(mode))
            runs.append(
                {
                    "pass": client_pass,
                    "wordlist": crt.wordlist_id(run.get("wordlist"), client_pass),
                    "ruleset": crt.ruleset_id(run.get("rules")),
                    "mode": crt.hash_mode_id(mode),
                    "accounts": accounts,
                }
            )
        pass_by_account, _ran = crack_pass_state(shell, domain)
        from adscan_internal.services.context_crack_attribution import (  # noqa: PLC0415
            crack_source_state,
        )

        source_by_account = crack_source_state(shell, domain)
        recovered = {
            key: pass_by_account.get(key, "")
            for key in activity.get("offline_recovered") or ()
            if key in kinds
        }
        crack_context = {
            **context,
            **crt.ledger_properties(
                crt.EVENT_CRACK_SUMMARY, {**tally, "crack_known_reverified": len(known_earlier)}
            ),
        }
        props = crt.build_crack_summary(
            runs=runs,
            recovered_pass=recovered,
            account_kind=kinds,
            account_type=account_types(shell, domain, kinds),
            shapes=password_shapes(shell, domain, recovered),
            context=crack_context,
            engine=_engine(shell, domain, modes),
            effort=_effort(shell),
            wordlist_profile=_wordlist_profile(shell),
            recovered_sources={
                key: list((source_by_account.get(key) or {}).get("lists") or ())
                for key in recovered
                if source_by_account.get(key)
            },
        )
        if props:
            out[crt.EVENT_CRACK_SUMMARY] = props

    if spray_tried:
        hits = dict(activity.get("spray_hits") or {})
        domain_data = (getattr(shell, "domains_data", None) or {}).get(domain) or {}
        run_summary = domain_data.get(SPRAY_RUN_KEY) if isinstance(domain_data, Mapping) else None
        from adscan_internal.services.credential_ledger_state import scan_id  # noqa: PLC0415

        if not isinstance(run_summary, Mapping) or run_summary.get("scan") != scan_id(shell):
            run_summary = None
        props = crt.build_spray_summary(
            tried=spray_tried,
            hit_category=hits,
            account_type=account_types(shell, domain, spray_tried),
            shapes=password_shapes(shell, domain, hits),
            context={**context, **crt.ledger_properties(crt.EVENT_SPRAY_SUMMARY, tally)},
            run_summary=run_summary,
        )
        if props:
            out[crt.EVENT_SPRAY_SUMMARY] = props
    return out


def _telemetry_on() -> bool:
    try:
        return bool(telemetry._is_telemetry_enabled())  # noqa: SLF001 - the one enabled predicate
    except Exception:  # noqa: BLE001
        return False


def emit_credential_recovery_telemetry(shell: Any) -> int:
    """Send this run's summaries for every domain, once per process. Returns how many were sent.

    Nothing is read or analysed when telemetry is off. Each payload passes the
    whitelist (:func:`adscan_core.credential_recovery_telemetry.enforce_whitelist`)
    before it leaves; a key outside it is dropped, never sent.
    """
    if not _telemetry_on():
        return 0
    sent = 0
    try:
        emitted = getattr(shell, _EMITTED_ATTR, None)
        if not isinstance(emitted, set):
            emitted = set()
            setattr(shell, _EMITTED_ATTR, emitted)
        domains = getattr(shell, "domains_data", None)
        for domain in list(domains or {}) if isinstance(domains, Mapping) else ():
            try:
                summaries = build_domain_summaries(shell, str(domain))
            except Exception as exc:  # noqa: BLE001 - one domain never stops another
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                continue
            for event, props in summaries.items():
                marker = (str(domain).lower(), event)
                if marker in emitted:
                    continue
                kept, dropped = crt.enforce_whitelist(event, props)
                if dropped:
                    print_info_debug(f"credential-recovery-telemetry: dropped {len(dropped)} key(s) outside the contract")
                telemetry.capture(event, kept)
                emitted.add(marker)
                sent += 1
    except Exception as exc:  # noqa: BLE001 - telemetry never fails a shutdown
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return sent


__all__ = [
    "account_types",
    "build_domain_summaries",
    "deployment_kind",
    "emit_credential_recovery_telemetry",
    "password_shapes",
]
