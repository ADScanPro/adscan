"""Persisting the password-hygiene block, and keeping it current afterwards.

:mod:`adscan_core.reporting.password_hygiene` owns the DERIVATION (the recovery
rate, the per-tier coverage, the reuse grouping, the absence rule) and the
pure FOLD that moves accounts from the unrecovered side to the recovered one.
This module owns the two session-bound halves neither of those can do: writing
the block as control evidence, and grading a later recovery's accounts by
privilege tier from the live workspace.

WHY A SECOND SEAM EXISTS AT ALL
-------------------------------
The block is derived once, when credential material is extracted. The local
wordlist attack on those same hashes runs as a BACKGROUND job and finishes
afterwards, so the figures written at extraction time can be older than the
recovery picture by the time a client reads them. The error runs in the
direction that reads as "these passwords held", which is the false negative the
Exposure-Validation doctrine forbids: a document stating two of fifty passwords
were resolved, on an engagement where thirty of fifty fell, understates exposure
to the one reader who cannot check it.

So the figures are folded forward at the SAME seam that promotes the attack's
coverage class from "still running" to "completed". That co-location is the
invariant, not a convenience: the coverage statement and the hygiene figures are
two sentences about one event, and the only way they can contradict each other
is if one is updated without the other.

WHAT THIS MODULE REFUSES TO DO
------------------------------
It never creates a block. A domain whose extraction never produced one has no
extracted population on record, and the accounts a later attack recovered are
not that population: using them as the denominator would invent a figure. The
honest outcome there is the absence the client already gets, and the coverage
statement still declares what the attack did.

It never runs from a job thread. The background-job invariant is that a worker
never writes the report; every entry point here is called from the foreground
drain.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, Mapping, Sequence

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug

#: The client-facing title and category the block is filed under. Here rather
#: than at each call site so the extraction-time write and the later fold cannot
#: file the same evidence under two different names.
HYGIENE_TITLE = "Password Hygiene"
HYGIENE_CATEGORY = "Password Hygiene"


def held_classified_hygiene(
    shell: Any,
    domain: str,
    details: Mapping[str, Any],
    held: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """``details`` with the held classification applied: weak passwords only in the figures.

    Reads the ONE held classification (``credential_testing_state.held_credential_map``)
    unless ``held`` is handed in, moves every recovered account it reads as not
    weak (found stored, set by the assessment) out of the figures
    (``password_hygiene.apply_held_classification``) and re-counts the by-pass
    table from the weak accounts' passes. Best-effort: on any failure the block
    is returned as given.
    """
    block = dict(details)
    try:
        if held is None:
            from adscan_internal.services.credential_testing_state import held_credential_map

            held = held_credential_map(shell, domain)
        if not held:
            return block
        from adscan_core.reporting.held_credentials import WEAK_METHODS
        from adscan_core.reporting.password_hygiene import (
            apply_held_classification,
            rebase_recovered_by_pass,
        )
        from adscan_internal.services.context_crack_attribution import stored_account_password

        tier_for, high_value_for = _tier_resolver(shell, domain, list(held))
        classified = apply_held_classification(
            block,
            held,
            tier_for=tier_for,
            high_value_for=high_value_for,
            secret_for=lambda account: stored_account_password(shell, domain, account),
        )
        if classified is not None:
            block = classified
        pass_by_account = {
            name: (
                str(entry.get("pass") or "")
                if entry.get("method") == "cracked"
                else "spray:" + str(entry.get("detail") or "")
            )
            for name, entry in held.items()
            if isinstance(entry, Mapping) and entry.get("method") in WEAK_METHODS
        }
        if pass_by_account:
            rebased = rebase_recovered_by_pass(block, pass_by_account)
            if rebased is not None:
                block = rebased
    except Exception as exc:  # noqa: BLE001 - the figures are written as given
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return block


def refresh_hygiene_held_classification(
    shell: Any, domain: str, held: Mapping[str, Mapping[str, Any]] | None = None
) -> bool:
    """Re-apply the held classification to the stored block; write only when it changed."""
    try:
        from adscan_core.reporting.technical_report import read_password_hygiene_details

        stored = read_password_hygiene_details(shell, domain)
        if not isinstance(stored, dict) or not stored:
            return False
        classified = held_classified_hygiene(shell, domain, stored, held)
        if classified == stored:
            return False
        return persist_password_hygiene_details(shell, domain, classified, classify=False)
    except Exception as exc:  # noqa: BLE001 - evidence is never worth a failure
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def persist_password_hygiene_details(
    shell: Any, domain: str, details: dict[str, Any], *, classify: bool = True
) -> bool:
    """Write ``details`` as this domain's password-hygiene control evidence.

    The ONE writer. Callers decide WHETHER to write (the absence rule lives with
    them, because only they know whether the block carries figures); this
    decides WHERE and under what name, and applies the held classification
    (:func:`held_classified_hygiene`) so every write, whatever produced it,
    counts weak passwords only. ``classify=False`` is for a caller that already
    applied it.

    Returns:
        ``True`` when the write was issued. Best-effort: never raises, because a
        deliverable is never failed over its own evidence record.
    """
    if not domain or not isinstance(details, dict) or not details:
        return False
    if classify:
        details = held_classified_hygiene(shell, domain, details)
    try:
        from adscan_core.reporting.password_hygiene import PASSWORD_HYGIENE_KEY
        from adscan_core.reporting.technical_report import record_control_evidence

        record_control_evidence(
            shell,
            domain,
            key=PASSWORD_HYGIENE_KEY,
            title=HYGIENE_TITLE,
            category=HYGIENE_CATEGORY,
            status="observed",
            details=details,
        )
        return True
    except Exception as exc:  # noqa: BLE001 — evidence is never worth a failure
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def persist_completed_attempt_hygiene(
    shell: Any, domain: str, details: Mapping[str, Any], *, attempt_proven: bool
) -> bool:
    """Write the block that was derived while the local attack was still running.

    ``details`` is the block as it was derived at extraction time, kept in
    memory because it carried no attempt yet. With ``attempt_proven`` (the
    local attack has since run to the end) it is written as an attempted block
    through the shared pure function. Without it, it is written as derived, for
    the fold that follows to credit the recovery that proves the attempt; that
    path is only taken when a recovery exists, so a block without an attempt
    never outlives the call that made it.

    Returns:
        ``True`` when a block was written. Best-effort: never raises.
    """
    try:
        if not domain or not isinstance(details, Mapping) or not details:
            return False
        block: Any = dict(details)
        if attempt_proven:
            from adscan_core.reporting.password_hygiene import raise_hygiene_attempt
            from adscan_internal.services.context_crack_attribution import (
                crack_pass_state,
            )

            _passes, executed = crack_pass_state(shell, domain)
            raised = raise_hygiene_attempt(block, executed_passes=executed)
            if raised is None:
                return False
            block = raised
        return persist_password_hygiene_details(shell, domain, dict(block))
    except Exception as exc:  # noqa: BLE001 - evidence is never worth a failure
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def refresh_hygiene_executed_passes(shell: Any, domain: str) -> bool:
    """Bring the stored block's list of passes that RAN up to date.

    The block's by-pass table says, per pass, how many accounts it recovered
    and whether it ran at all. A background job can run a pass the stages in
    the scan flow never reached and recover nothing with it, which no fold
    records (a fold only runs for a recovery). Without this, that pass would
    read "not run" in a report whose attack did run it. Only an existing,
    attempted block is touched, and only its list of passes: no account moves.

    Returns:
        ``True`` when the stored block was updated. Best-effort: never raises.
    """
    try:
        from adscan_core.reporting.password_hygiene import raise_hygiene_attempt
        from adscan_core.reporting.technical_report import read_password_hygiene_details
        from adscan_internal.services.context_crack_attribution import crack_pass_state

        stored = read_password_hygiene_details(shell, domain)
        if not isinstance(stored, dict) or not stored.get("cracking_attempted"):
            return False
        _passes, executed = crack_pass_state(shell, domain)
        refreshed = raise_hygiene_attempt(stored, executed_passes=executed)
        if refreshed is None:
            return False
        return persist_password_hygiene_details(shell, domain, refreshed)
    except Exception as exc:  # noqa: BLE001 - evidence is never worth a failure
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _tier_resolver(shell: Any, domain: str, accounts: Sequence[str]):
    """Return ``(tier_for, high_value_for)``, resolved once for the whole batch.

    Reuses the grading the extraction-time derivation used, so an account lands
    in the same privilege tier whichever seam credits it. An account the grading
    cannot place resolves to ``ungraded``, which is what
    ``build_password_hygiene`` does with it too: reporting it as Tier 2 would
    state a grade nothing observed supports, and a grading failure must not
    quietly reclassify a domain admin as a standard user.

    The high-value flag is returned separately because it is the other axis.
    """
    from adscan_core.reporting.privilege_tier_labels import TIER_TOKEN_UNGRADED

    by_account: dict[str, str] = {}
    high_value: set[str] = set()
    normalize = None
    try:
        from adscan_internal.services.high_value import (
            classify_users_privilege_tier,
            normalize_samaccountname,
        )

        normalize = normalize_samaccountname
        for username, flags in (
            classify_users_privilege_tier(
                shell, domain=domain, usernames=list(accounts)
            )
            or {}
        ).items():
            key = normalize(str(username))
            tier = str(getattr(flags, "tier", "") or "")
            if tier:
                by_account[key] = tier
            if getattr(flags, "is_high_value", False):
                high_value.add(key)
    except Exception as exc:  # noqa: BLE001 — an ungradable account stays ungraded
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    def _key(account: str) -> str:
        return normalize(str(account)) if normalize else str(account).casefold()

    def _tier_for(account: str) -> str:
        return by_account.get(_key(account), TIER_TOKEN_UNGRADED)

    def _high_value_for(account: str) -> bool:
        return _key(account) in high_value

    return _tier_for, _high_value_for


#: Built-in account RIDs that are not part of the disabled-account report:
#: Guest (501), krbtgt (502), DefaultAccount (503) and WDAGUtilityAccount (504).
#: Disabled by design and never given a password of anyone's choosing, so a
#: "recovered disabled account" sentence about them would be noise. They stay
#: in the outside-population statement, which names them as built-in.
_BUILTIN_DISABLED_RIDS = frozenset({501, 502, 503, 504})

#: Windows FILETIME of the Unix epoch, and the never-set sentinel.
_FILETIME_UNIX_EPOCH = 116444736000000000
_FILETIME_NEVER = 0x7FFFFFFFFFFFFFFF


def _rid_of(value: Any) -> int | None:
    """The trailing RID of a SID string, or ``None``."""
    text = str(value or "").strip()
    if not text.upper().startswith("S-1-"):
        return None
    tail = text.rsplit("-", 1)[-1]
    return int(tail) if tail.isdigit() else None


def _last_logon_detail(filetime: Any, *, now: Any) -> dict[str, Any]:
    """``{last_logon, last_logon_days}`` from a lastLogonTimestamp FILETIME.

    The directory's own stamp, rendered as a calendar date. The age in days is
    taken against the assessment host's clock when the material is extracted;
    the host steps its clock to the domain controller's during the run, and a
    residual offset of hours does not move a figure counted in whole days
    against a one-year threshold. Absent or the never-set sentinel yields an
    empty detail, which states nothing rather than "never signed in".
    """
    from datetime import datetime, timezone  # noqa: PLC0415

    try:
        value = int(filetime)
    except (TypeError, ValueError):
        return {}
    if value <= _FILETIME_UNIX_EPOCH or value >= _FILETIME_NEVER:
        return {}
    moment = datetime.fromtimestamp((value - _FILETIME_UNIX_EPOCH) / 10_000_000, tz=timezone.utc)
    return {
        "last_logon": moment.date().isoformat(),
        "last_logon_days": max((now - moment).days, 0),
    }


def resolve_disabled_extracted_accounts(
    shell: Any,
    domain: str,
    usernames: Iterable[str],
    *,
    enabled_hint: Mapping[str, bool] | None = None,
    rid_hint: Mapping[str, int] | None = None,
) -> dict[str, dict[str, Any]] | None:
    """The extracted accounts the directory reports disabled, with their last sign-in.

    The input the password-hygiene derivation needs to report latent risk in
    disabled accounts. An account is disabled when the replication said so
    (``enabled_hint``, the userAccountControl the domain controller returned
    with the hash) or, without a hint, when its graph node is a live, disabled
    user. krbtgt and the built-in Guest, DefaultAccount and WDAGUtilityAccount
    are left out (:data:`_BUILTIN_DISABLED_RIDS`), and so are the trust and
    managed service accounts, which are not people's passwords.

    Args:
        shell: The active session.
        domain: The domain the accounts were replicated from.
        usernames: The extracted sAMAccountNames.
        enabled_hint: ``{lower(sAMAccountName): enabled}`` from the replication.
        rid_hint: ``{lower(sAMAccountName): RID}`` from the replication.

    Returns:
        ``{sAMAccountName: {last_logon?, last_logon_days?}}``, or ``None`` when
        neither the replication nor the graph could say which accounts are
        disabled, which leaves the disabled-account block out of the hygiene
        record rather than reporting zero. Best-effort: never raises.
    """
    try:
        from datetime import datetime, timezone  # noqa: PLC0415

        from adscan_core.credential_origins import is_directory_key_account
        from adscan_internal.services.attack_graph_service import load_attack_graph
        from adscan_internal.services.graph_queries.filters import (
            domain_matches,
            is_enabled,
            is_live,
        )
        from adscan_internal.services.graph_queries.inventories import (
            _is_machine_or_trust_user,
            is_managed_service_account,
        )

        wanted = {str(name or "").strip().lower(): str(name).strip() for name in usernames or ()}
        wanted.pop("", None)
        if not wanted:
            return None
        hint = {str(k).strip().lower(): bool(v) for k, v in (enabled_hint or {}).items()}
        rids = {str(k).strip().lower(): v for k, v in (rid_hint or {}).items()}

        nodes_by_name: dict[str, dict[str, Any]] = {}
        graph = load_attack_graph(shell, domain)
        nodes = graph.get("nodes") if isinstance(graph, dict) else None
        if isinstance(nodes, dict):
            for node in nodes.values():
                if not isinstance(node, dict) or node.get("kind") != "User":
                    continue
                if not domain_matches(node, domain):
                    continue
                props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
                key = str(props.get("samaccountname") or "").strip().lower()
                if key in wanted and key not in nodes_by_name:
                    nodes_by_name[key] = node
        if not hint and not nodes_by_name:
            return None

        now = datetime.now(timezone.utc)
        out: dict[str, dict[str, Any]] = {}
        for key, name in wanted.items():
            if is_directory_key_account(name) or name.endswith("$"):
                continue
            node = nodes_by_name.get(key)
            props = (node or {}).get("properties") if isinstance((node or {}).get("properties"), dict) else {}
            rid = rids.get(key)
            if rid is None:
                rid = _rid_of(props.get("objectid") or (node or {}).get("objectId"))
            if rid in _BUILTIN_DISABLED_RIDS:
                continue
            if key in hint:
                disabled = not hint[key]
            elif node is not None:
                disabled = is_live(node) and not is_enabled(node)
            else:
                continue
            if not disabled:
                continue
            if node is not None and (
                _is_machine_or_trust_user(props) or is_managed_service_account(props)
            ):
                continue
            out[name] = _last_logon_detail(props.get("lastlogon"), now=now)
        return out
    except Exception as exc:  # noqa: BLE001 — the block is optional to the figures
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _disabled_detail_resolver(shell: Any, domain: str) -> Callable[[str], Mapping[str, Any]]:
    """Resolve one later-recovered disabled account's last sign-in from the graph."""

    def _detail(account: str) -> Mapping[str, Any]:
        resolved = resolve_disabled_extracted_accounts(
            shell, domain, (account,), enabled_hint={str(account).lower(): False}
        )
        return next(iter((resolved or {}).values()), {})

    return _detail


def _pass_and_secret_resolvers(
    shell: Any, domain: str, secrets: Mapping[str, str] | None
) -> tuple[Callable[[str], str], Callable[[str], str], tuple[str, ...]]:
    """``(pass_for, secret_for, executed passes)`` for one domain's fold.

    The pass comes from the per-account record every crack lane writes
    (``context_crack_attribution.record_crack_passes``); the password from the
    drained result when it carried one, else from the credential store. Both
    are read in memory only, for the by-pass count and the shape analyzer.
    """
    from adscan_core.reporting.recovery_passes import pass_account_key
    from adscan_internal.services.context_crack_attribution import (
        crack_pass_state,
        stored_account_password,
    )

    pass_by_account, executed = crack_pass_state(shell, domain)
    held = {
        pass_account_key(account): str(secret or "")
        for account, secret in (secrets or {}).items()
        if pass_account_key(account) and secret
    }

    def _pass_for(account: str) -> str:
        return pass_by_account.get(pass_account_key(account), "")

    def _secret_for(account: str) -> str:
        return held.get(pass_account_key(account)) or stored_account_password(
            shell, domain, account
        )

    return _pass_for, _secret_for, executed


def reconcile_password_hygiene_after_recovery(
    shell: Any,
    *,
    domain: str,
    recovered_accounts: Iterable[str],
    secrets: Mapping[str, str] | None = None,
) -> bool:
    """Fold a later recovery into this domain's persisted hygiene figures.

    Called from the foreground drain, with the accounts a finished background
    attack resolved. Reads the block back from the report (not from whatever the
    extraction path held in memory), folds the named accounts in through the
    shared pure merge, and writes the result only when the fold actually changed
    something.

    Args:
        shell: The active session.
        domain: The domain the recovered accounts belong to. Per-domain, because
            an attack is dispatched per target domain and one domain's
            recoveries say nothing about another's passwords.
        recovered_accounts: ``sAMAccountName`` of each resolved account.
        secrets: ``{account: password}`` when the drained result carried them,
            read IN MEMORY by the shape analyzer for the predictable-pattern
            count and never persisted. Absent, the credential store is read.

    Returns:
        ``True`` when the stored figures were updated. Best-effort: never raises
        into the drain.
    """
    try:
        accounts = [str(name or "").strip() for name in recovered_accounts or ()]
        accounts = [name for name in accounts if name]
        # The client-supplied credential is never "recovered" (the same
        # predicate the extraction-time block and the recovered-password
        # finding apply), even when a later crack resolves its hash.
        from adscan_core.credential_origins import is_recovered_credential_origin

        _meta = ((getattr(shell, "domains_data", None) or {}).get(domain) or {}).get("credentials_meta")
        if isinstance(_meta, dict):
            supplied = {
                str(name or "").strip().casefold()
                for name, meta in _meta.items()
                if isinstance(meta, dict)
                and meta.get("credential_origin")
                and not is_recovered_credential_origin(meta.get("credential_origin"))
            }
            accounts = [name for name in accounts if name.casefold() not in supplied]
        if not domain or not accounts:
            return False

        from adscan_core.reporting.password_hygiene import merge_recovered_into_hygiene
        from adscan_core.reporting.technical_report import (
            read_password_hygiene_details,
        )

        stored = read_password_hygiene_details(shell, domain)
        if not isinstance(stored, dict) or not stored:
            # No extracted population on record, so there is no denominator to
            # fold into. Declared absence, never an invented figure.
            print_info_debug(
                "password-hygiene: no stored block for this domain, so a later "
                f"recovery of {len(accounts)} account(s) has nothing to fold into"
            )
            return False

        tier_for, high_value_for = _tier_resolver(shell, domain, accounts)
        pass_for, secret_for, executed = _pass_and_secret_resolvers(shell, domain, secrets)
        merged = merge_recovered_into_hygiene(
            stored,
            recovered_accounts=accounts,
            tier_for=tier_for,
            high_value_for=high_value_for,
            pass_for=pass_for,
            secret_for=secret_for,
            executed_passes=executed,
            disabled_detail_for=_disabled_detail_resolver(shell, domain),
        )
        if merged is None:
            return False
        if not persist_password_hygiene_details(shell, domain, merged):
            return False
        print_info_debug(
            "password-hygiene: folded a later recovery into the stored figures "
            f"({merged.get('recovered_total')} of {merged.get('extracted_total')} "
            "accounts resolved)"
        )
        return True
    except Exception as exc:  # noqa: BLE001 — the drain must never break on this
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


__all__ = [
    "HYGIENE_CATEGORY",
    "HYGIENE_TITLE",
    "persist_completed_attempt_hygiene",
    "held_classified_hygiene",
    "persist_password_hygiene_details",
    "refresh_hygiene_held_classification",
    "reconcile_password_hygiene_after_recovery",
    "refresh_hygiene_executed_passes",
    "resolve_disabled_extracted_accounts",
]
