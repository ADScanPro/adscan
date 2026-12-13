"""The per-account context crack tier (C1), spec 2026-11-18 §11.5/§11.7.

A salted hash (Kerberoast, AS-REP, NetNTLM) is cracked against every candidate
PER DISTINCT HASH, so each account is cracked on its own anyway. C1 leads that
crack with the words the account itself names: the services it runs, its own
name parts, its groups, its site, the organisation's words and its own dates
(``custom_wordlist_service.mine_account_words`` plus the calendar forms of its
years). Each account gets a single-hash file and its own wordlist in a temporary
directory INSIDE the workspace (0600, removed in a ``finally``), so a workspace
delete or the residue purge removes anything left behind.

The tier runs FIRST, before the generic ladder, and ONLY for salted modes
(:func:`mode_is_salted`). Accounts are ordered enabled before disabled, then Tier 0,
then ``adminCount``, then name, and share one wall-clock budget (20 / 90 / 600 s by effort) through
hashcat ``--runtime`` per account; accounts the budget does not reach are a
declared ``cracking_coverage`` gap, never a silent cut-off. The crack dispatches
through :func:`select_crack_engine`, so it runs on hashcat (GPU/Linux) or John
(CPU/Windows) with no per-path command construction, and the wide-character cover
keeps it correct on hashcat 7.1.x as well as 8.0.0.
"""

from __future__ import annotations

import os
import shutil
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug
from adscan_internal.services.cracking_wordlist_policy import RECOVERED_TIER_NAME

#: The C1 tier name. Recognised as a context tier (``is_context_tier``) so a
#: recovery it produces is credited to the client's own context.
CONTEXT_ACCOUNT_TIER_NAME = "context_account"

#: Total wall-clock budget for the whole C1 pass, by effort level. best64 under
#: fast, OneRule under balanced and thorough (§11.7).
_C1_BUDGET_SECONDS: dict[str, int] = {"fast": 20, "balanced": 90, "thorough": 600}

#: The hidden per-scan directory the single-hash files and per-account wordlists
#: live in, under the domain's cracking directory. Inside the workspace, so a
#: workspace delete and the residue purge both remove it.
_C1_SCRATCH_DIRNAME = ".context_c1"

#: The most candidates the recovered-password templates add to one account's
#: list. A template is a known password with its calendar slots rolled to the
#: account's own date, so a handful per account carries the signal; the cap
#: keeps the list bounded by the recoveries, never the estate.
MAX_TEMPLATE_CANDIDATES_PER_ACCOUNT = 64
#: The most distinct pattern templates read from the session's cleartexts.
MAX_PATTERN_TEMPLATES = 512


@dataclass
class ContextAccountCrackResult:
    """What the C1 pass recovered and the coverage it declares."""

    recovered: dict[str, str] = field(default_factory=dict)
    #: ``{account: CONTEXT_ACCOUNT_TIER_NAME}`` for every recovered account, so
    #: the attribution credits it to the client's context.
    tier_by_account: dict[str, str] = field(default_factory=dict)
    #: Accounts the budget did not reach (a declared coverage gap).
    accounts_not_reached: int = 0
    #: The ``(word, provenance)`` pairs the per-account lists were built from,
    #: so :func:`attribute_context_password` can credit a recovery to its class.
    extra_sources: tuple[tuple[str, str], ...] = ()


def _effort_budget(effort: str) -> int:
    return _C1_BUDGET_SECONDS.get(str(effort or "").strip().lower(), _C1_BUDGET_SECONDS["balanced"])


def _rule_for_effort(effort: str) -> Optional[str]:
    """best64 for fast, OneRule otherwise (resolved to its asset path)."""
    from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
        _RULE_BEST64,
        _RULE_ONE_TO_RULE_THEM_STILL,
        _resolve_rule_asset_path,
    )

    name = _RULE_BEST64 if str(effort or "").strip().lower() == "fast" else _RULE_ONE_TO_RULE_THEM_STILL
    return _resolve_rule_asset_path(name)


def _lines_by_account(hash_file: str) -> "dict[str, list[str]]":
    """Group a ``--username``-safe hash file by its leading account field.

    Every ADscan crack hash file is written ``account:rawhash`` by
    ``write_crack_hashfile``, so the leading colon field is the account the hash
    belongs to, mode-independent. Lines with no leading account are dropped (C1
    is per-account; an un-attributed hash is cracked by the generic ladder).
    """
    out: "dict[str, list[str]]" = {}
    try:
        with open(hash_file, "r", encoding="utf-8", errors="ignore") as handle:
            for raw in handle:
                line = raw.rstrip("\n")
                if ":" not in line:
                    continue
                account = line.split(":", 1)[0].strip()
                if account:
                    out.setdefault(account, []).append(line)
    except OSError:
        return {}
    return out


def _records_for_accounts(shell: Any, domain: str, accounts: "set[str]") -> "dict[str, dict]":
    """The inventory record of each wanted account, streamed (memory-bounded).

    Only the accounts in the hash file are kept, so the memory is bounded by the
    hash count, not the estate (CLAUDE.md § Memory must not scale).
    """
    wanted = {a.strip().lower() for a in accounts}
    found: "dict[str, dict]" = {}
    workspace = str(getattr(shell, "current_workspace_dir", "") or "")
    if not workspace or not wanted:
        return found
    try:
        from adscan_internal.services.custom_wordlist_service import (  # noqa: PLC0415
            inventory_records,
        )

        for record in inventory_records(workspace, domain):
            sam = str(record.get("samaccountname") or "").strip().lower()
            if sam in wanted and sam not in found:
                found[sam] = record
                if len(found) >= len(wanted):
                    break
    except Exception as exc:  # noqa: BLE001 — best-effort enrichment
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return found


def _admin_count(record: "dict | None") -> int:
    if not isinstance(record, dict):
        return 0
    props = record.get("properties") if isinstance(record.get("properties"), dict) else {}
    try:
        return int(str(props.get("admincount") or props.get("adminCount") or 0).strip() or 0)
    except (TypeError, ValueError):
        return 0


def _is_disabled(record: "dict | None") -> bool:
    """Whether the inventory record marks the account disabled (unknown is enabled)."""
    if not isinstance(record, dict):
        return False
    from adscan_internal.services.graph_queries.filters import is_enabled  # noqa: PLC0415

    return not is_enabled(record)


def _order_accounts(accounts: "list[str]", records: "dict[str, dict]", tier0: "set[str]") -> "list[str]":
    """Enabled accounts first, then Tier 0, then ``adminCount``, then name.

    The pass shares one wall-clock budget across the accounts, so the ones the
    budget does not reach are the last in this order. A disabled account cannot
    sign in, so its password matters less than any enabled account's and it
    waits behind all of them; its result is still reported when reached.
    """

    def _key(account: str) -> tuple:
        low = account.strip().lower()
        record = records.get(low)
        return (
            1 if _is_disabled(record) else 0,
            0 if low in tier0 else 1,
            0 if _admin_count(record) else 1,
            low,
        )

    return sorted(accounts, key=_key)


def _tier0_accounts(shell: Any, domain: str) -> "set[str]":
    """The accounts the graph grades Tier 0, for ordering (best-effort, empty on miss)."""
    workspace = str(getattr(shell, "current_workspace_dir", "") or "")
    if not workspace:
        return set()
    try:
        from adscan_internal.services.affected_assets_struct import (  # noqa: PLC0415
            load_asset_index,
        )

        index = load_asset_index(workspace, domain)
        out: "set[str]" = set()
        for node in index._by_token.values():  # noqa: SLF001 — read-only tier scan
            sam = str(getattr(node, "samaccountname", "") or "").strip().lower()
            tier = str(getattr(node, "tier", "") or "")
            if sam and tier.startswith("tier0"):
                out.add(sam.rstrip("$"))
        return out
    except Exception as exc:  # noqa: BLE001 — ordering hint only
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return set()


def make_identifier_sink(shell: Any, domain: str) -> Callable[[str, tuple[str, ...]], None]:
    """A per-account sink that keeps an account's own identifiers in memory only.

    The roasting LDAP read hands each account's own personal identifiers here
    (founder, 2026-11-18). They go into a shell attribute, NEVER ``domains_data``
    (so a workspace save never persists them), are read back only by that
    account's own context crack list, and are never logged, sprayed or reported.
    """

    def _sink(account: str, identifiers: tuple[str, ...]) -> None:
        try:
            store = getattr(shell, "_account_identifiers_in_memory", None)
            if store is None:
                store = {}
                setattr(shell, "_account_identifiers_in_memory", store)
            per_domain = store.setdefault(str(domain), {})
            key = str(account or "").strip().lower()
            if key and identifiers:
                per_domain[key] = tuple(identifiers)
        except Exception as exc:  # noqa: BLE001 — the identifier store is best-effort
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    return _sink


def _identifiers_for(shell: Any, domain: str, account: str) -> tuple[str, ...]:
    """The account's own identifiers held in memory for its own crack list only.

    Read from the shell's in-memory store (never ``domains_data``, never
    persisted). Empty when the roasting step did not read them.
    """
    try:
        store = getattr(shell, "_account_identifiers_in_memory", None) or {}
        per_domain = store.get(domain) or {}
        return tuple(per_domain.get(account.strip().lower()) or ())
    except Exception:  # noqa: BLE001
        return ()


def _write_private(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` with 0600 permissions."""
    path.write_text(text, encoding="utf-8")
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _default_engine(shell: Any):
    from adscan_internal.services.cracking.engine_selection import (  # noqa: PLC0415
        select_crack_engine,
    )

    run_command = getattr(shell, "run_command", None)
    if run_command is None:
        return None
    return select_crack_engine(shell=shell, command_executor=run_command)


def run_context_account_crack(
    shell: Any,
    *,
    domain: str,
    hash_file: str,
    mode: str,
    effort: str,
    engine: Any = None,
    current_year: Optional[int] = None,
    stop_check: Optional[Callable[[], bool]] = None,
) -> ContextAccountCrackResult:
    """Run the per-account context crack (C1) for one salted hash file.

    Args:
        shell: The session shell (``current_workspace_dir``, ``domains_data``,
            ``run_command``, the in-memory identifier store).
        domain: The domain the hashes belong to.
        hash_file: The ``--username``-safe hash file the generic ladder also runs.
        mode: The hashcat mode. C1 runs only for a salted mode; an unsalted mode
            returns an empty result (every candidate hits every hash there, so
            the org-wide context list already covers it).
        effort: ``fast`` / ``balanced`` / ``thorough`` — picks the rule and the
            total wall-clock budget.
        engine: Injected cracker (tests); defaults to :func:`select_crack_engine`.
        current_year: Injected year for determinism; defaults to the UTC year.
        stop_check: Optional cooperative-stop predicate polled between accounts.

    Returns:
        A :class:`ContextAccountCrackResult`.
    """
    result = ContextAccountCrackResult()
    try:
        from adscan_internal.services.cracking.achieved_rate_probe import (  # noqa: PLC0415
            mode_is_salted,
        )

        if not mode_is_salted(mode):
            return result
        from adscan_internal.services.cracking.hash_kind import (  # noqa: PLC0415
            resolve_kind_for_mode,
        )

        kind = resolve_kind_for_mode(mode)
        if kind is None:
            return result
        workspace = str(getattr(shell, "current_workspace_dir", "") or "")
        if not workspace or not os.path.exists(hash_file):
            return result

        engine = engine if engine is not None else _default_engine(shell)
        if engine is None:
            return result

        by_account = _lines_by_account(hash_file)
        if not by_account:
            return result
        records = _records_for_accounts(shell, domain, set(by_account))
        tier0 = _tier0_accounts(shell, domain)
        ordered = _order_accounts(list(by_account), records, tier0)

        if current_year is None:
            from datetime import datetime, timezone  # noqa: PLC0415

            current_year = datetime.now(timezone.utc).year

        org_words = _org_words_for_domain(shell, domain, current_year)
        templates = _session_pattern_templates(shell)
        rule_path = _rule_for_effort(effort)
        total_budget = _effort_budget(effort)
        per_account = max(1, total_budget // max(1, len(ordered)))

        scratch = Path(workspace) / "domains" / domain / "cracking" / _C1_SCRATCH_DIRNAME
        try:
            scratch.mkdir(parents=True, exist_ok=True)
            os.chmod(scratch, stat.S_IRWXU)
        except OSError:
            return result

        sources: "dict[str, str]" = {}
        started = time.monotonic()
        reached = 0
        try:
            for account in ordered:
                if (stop_check is not None and stop_check()) or (
                    time.monotonic() - started >= total_budget
                ):
                    break
                reached += 1
                record = records.get(account.strip().lower())
                template_lines = template_candidates_for_account(templates, record)
                recovered = _crack_one_account(
                    engine,
                    scratch=scratch,
                    account=account,
                    hash_lines=by_account[account],
                    record=record,
                    org_words=org_words,
                    identifiers=_identifiers_for(shell, domain, account),
                    current_year=current_year,
                    kind_value=kind.value,
                    rule_path=rule_path,
                    runtime_seconds=per_account,
                    sources=sources,
                    stop_check=stop_check,
                    leading_lines=template_lines,
                )
                from_templates = set(template_lines)
                for user, secret in recovered.items():
                    if secret and user not in result.recovered:
                        result.recovered[user] = secret
                        # A password that is another recovered password's template
                        # rolled to this account is reuse, not the account's own
                        # context: credited to the reuse pass.
                        result.tier_by_account[user] = (
                            RECOVERED_TIER_NAME
                            if secret in from_templates
                            else CONTEXT_ACCOUNT_TIER_NAME
                        )
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

        result.accounts_not_reached = max(0, len(ordered) - reached)
        result.extra_sources = tuple(sources.items())
        print_info_debug(
            f"context-account-crack: domain={domain} mode={mode} accounts={len(ordered)} "
            f"recovered={len(result.recovered)} not_reached={result.accounts_not_reached}"
        )
        return result
    except Exception as exc:  # noqa: BLE001 — C1 never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return result


def _session_pattern_templates(shell: Any, *, extra_cleartexts: Any = ()) -> tuple[Any, ...]:
    """The PATTERN templates of the passwords the session already holds.

    Each cleartext is analysed once, in memory; only a predictable pattern (a
    word with a year or a trailing symbol) is kept, because only its calendar
    slots can be rolled to another account. A random or plain password is
    reused verbatim by the ``recovered`` tier instead. Deduplicated and capped.
    """
    try:
        from adscan_core.password_patterns import PREDICTABLE_VERDICTS, analyze  # noqa: PLC0415
        from adscan_internal.services.session_cleartexts import (  # noqa: PLC0415
            session_cleartext_passwords,
        )

        out: dict[str, Any] = {}
        for password in (*session_cleartext_passwords(shell), *tuple(extra_cleartexts or ())):
            analysis = analyze(str(password))
            if analysis.verdict not in PREDICTABLE_VERDICTS:
                continue
            template = analysis.template
            if not (template.has_year_slot or template.has_calendar_slot):
                continue
            key = template.render_canonical()
            if key not in out:
                out[key] = template
                if len(out) >= MAX_PATTERN_TEMPLATES:
                    break
        return tuple(out.values())
    except Exception as exc:  # noqa: BLE001 - templates are best-effort candidates
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ()


def _account_context_for(record: "dict | None"):
    """The account's ``pwdLastSet`` year and month, as the analyzer's context."""
    from adscan_core.password_patterns import AccountContext  # noqa: PLC0415
    from adscan_core.password_patterns.years import epoch_seconds_to_year_month  # noqa: PLC0415

    props = (record or {}).get("properties") if isinstance(record, dict) else None
    props = props if isinstance(props, dict) else (record or {})
    year_month = None
    try:
        ticks = int(str(props.get("pwdlastset") or "").strip())
        if ticks > 0:
            year_month = epoch_seconds_to_year_month(int(ticks / 10_000_000 - 11_644_473_600))
    except (TypeError, ValueError):
        year_month = None
    if year_month is None:
        return AccountContext()
    return AccountContext(pwdlastset_year=year_month[0], pwdlastset_month=year_month[1])


def template_candidates_for_account(
    templates: "tuple[Any, ...]", record: "dict | None"
) -> tuple[str, ...]:
    """Instantiate each pattern template for one account, capped and deduplicated.

    A template whose slots the account's date cannot fill renders nothing and
    is skipped. Never logged: the candidates are client secret material.
    """
    if not templates:
        return ()
    from adscan_core.password_patterns import instantiate  # noqa: PLC0415

    context = _account_context_for(record)
    out: dict[str, None] = {}
    for template in templates:
        candidate = instantiate(template, context)
        if candidate and candidate not in out:
            out[candidate] = None
            if len(out) >= MAX_TEMPLATE_CANDIDATES_PER_ACCOUNT:
                break
    return tuple(out)


def _org_words_for_domain(shell: Any, domain: str, current_year: int):
    """The org-wide mined words once, shared across every account's list."""
    try:
        from adscan_internal.services.custom_wordlist_service import (  # noqa: PLC0415
            build_context_from_workspace,
            mine_base_words,
        )

        context = build_context_from_workspace(
            workspace_dir=str(getattr(shell, "current_workspace_dir", "") or ""),
            domain=domain,
            domain_data=(getattr(shell, "domains_data", None) or {}).get(domain),
            current_year=current_year,
        )
        return mine_base_words(context).base_words
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ()


def _crack_one_account(
    engine: Any,
    *,
    scratch: Path,
    account: str,
    hash_lines: "list[str]",
    record: "dict | None",
    org_words,
    identifiers: tuple[str, ...],
    current_year: int,
    kind_value: str,
    rule_path: Optional[str],
    runtime_seconds: int,
    sources: "dict[str, str]",
    stop_check: Optional[Callable[[], bool]],
    leading_lines: tuple[str, ...] = (),
) -> "dict[str, str]":
    """Crack one account against its own context list; return ``{user: pass}``.

    ``leading_lines`` (the recovered-password templates rolled to this account)
    lead the list, ahead of the mined context words.
    """
    from adscan_internal.services.custom_wordlist_service import (  # noqa: PLC0415
        account_candidate_lines,
        mine_account_words,
    )
    from adscan_internal.services.cracking_wordlist_policy import EffortTier  # noqa: PLC0415

    word_set = mine_account_words(
        record if isinstance(record, dict) else {"samaccountname": account},
        org_words=org_words,
        current_year=current_year,
        account_identifiers=identifiers,
    )
    for word, provenance in word_set.provenances():
        sources.setdefault(word, provenance)
    mined = account_candidate_lines(word_set)
    lines = list(dict.fromkeys((*leading_lines, *mined)))
    if not lines:
        return {}
    safe = _safe_name(account)
    wordlist = scratch / f"{safe}.words.txt"
    single_hash = scratch / f"{safe}.hash"
    _write_private(wordlist, "\n".join(lines) + "\n")
    _write_private(single_hash, "\n".join(hash_lines) + "\n")
    tier = EffortTier(
        name=CONTEXT_ACCOUNT_TIER_NAME,
        base_path=str(wordlist),
        rule_path=rule_path,
        device_class="unknown",
        rule_rung=None,
    )
    try:
        outcome = engine.run(
            tier,
            str(single_hash),
            hash_kind=kind_value,
            runtime_seconds=runtime_seconds,
            abort_check=stop_check,
        )
        return dict(getattr(outcome, "recovered", {}) or {})
    except Exception as exc:  # noqa: BLE001 — one account never fails the pass
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def _safe_name(account: str) -> str:
    """A filesystem-safe stem for an account's temp files."""
    cleaned = "".join(ch if ch.isalnum() else "_" for ch in str(account or "")).strip("_")
    return cleaned[:48] or "account"


__all__ = [
    "CONTEXT_ACCOUNT_TIER_NAME",
    "ContextAccountCrackResult",
    "MAX_TEMPLATE_CANDIDATES_PER_ACCOUNT",
    "template_candidates_for_account",
    "make_identifier_sink",
    "run_context_account_crack",
]
