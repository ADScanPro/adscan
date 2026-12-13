"""The engine's single writer of the credential testing ledger.

:mod:`adscan_core.credential_ledger` holds the store and the decisions; this
module binds them to a session: where the workspace is, which scan this is,
each account's current password epoch (read from the attack graph the
collector stamped), whether the policy re-runs tests on unchanged passwords,
and the one question ``adscan start`` may ask about it. Every crack lane and
the spray queue go through here, so none of them reads or writes the ledger on
its own.

What the callers get:

* :func:`covered_tier_indexes` (the background crack ladder) and
  :func:`crack_pass_covered_for_hash_file` (the inline lane): which passes
  already ran to completion against every account of a hash file at its
  current password.
* :func:`record_crack_passes`: what ran, per account, after the fact.
* :func:`record_recovered_credential`: called from the credential store seam
  (``add_credential``) for every recovered cleartext of a domain account, so
  a later scan can verify the same password first and report it as known
  since that date.
* :func:`earlier_known_passwords`: the plaintexts earlier scans recovered,
  added to the session's known passwords (``session_cleartexts``), which is
  what the reuse crack tier and the spray's recovered templates try first.
* :func:`filter_tried_spray_candidates` and :func:`record_spray_attempts`:
  the per-account spray queue drops what this password was already sent,
  and records what it is sent now, as keyed fingerprints.

Best-effort throughout: a ledger that cannot be read or written never stops a
crack or a spray; the work simply runs (the safe side).
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

import os
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Mapping, Sequence

from adscan_core import credential_ledger as cl
from adscan_core import telemetry
from adscan_core.credential_ledger import CredentialLedger, CrackPassIdentity, PasswordEpoch
from adscan_core.rich_output import print_exception, print_info_debug

#: Serialises ledger read-modify-write inside one process (threads included).
_LOCK = threading.Lock()

#: Shell attribute: this scan's identifier (one per engine process).
_SCAN_ATTR = "_credential_ledger_scan"
#: Shell attribute: the operator's answer to the "re-run unchanged" question.
_RETEST_ANSWER_ATTR = "_credential_ledger_retest_answer"
#: Shell attribute: the console statement already printed per domain.
_ANNOUNCED_ATTR = "_credential_ledger_announced"
#: Shell attribute: what the ledger spared or saw this process, per domain
#: (counts only), read by the credential recovery telemetry at session end.
_TALLY_ATTR = "_credential_ledger_tally"
#: Shell attribute: the (domain, account, pass) skips already announced.
_SKIPPED_PAIRS_ATTR = "_credential_ledger_skipped_pairs"

#: Ask in ``adscan start`` only when an earlier scan's work would spare at
#: least this many accounts: below it, skipping is not worth a question.
ASK_THRESHOLD_ACCOUNTS = 20

#: A list larger than this is identified by size and a sampled digest (its
#: first and last :data:`_SAMPLE_BYTES`), so a multi-gigabyte audit list is
#: not read whole on every run. A rebuilt list changes size or edges.
_FULL_DIGEST_MAX_BYTES = 64 * 1024 * 1024
_SAMPLE_BYTES = 4 * 1024 * 1024
_DIGEST_CACHE: dict[tuple[str, int, int], str] = {}
_DIGEST_CACHE_MAX = 256


# --------------------------------------------------------------------------- #
# Session binding                                                              #
# --------------------------------------------------------------------------- #


def workspace_root(shell: Any) -> str | None:
    """The workspace the ledger lives in (``None`` without one)."""
    root = getattr(shell, "current_workspace_dir", None)
    return str(root) if root else None


def scan_id(shell: Any) -> str:
    """This scan's identifier: one per engine process (``start``, ``ci``, a platform run)."""
    current = getattr(shell, _SCAN_ATTR, None)
    if isinstance(current, str) and current:
        return current
    current = uuid.uuid4().hex[:12]
    try:
        setattr(shell, _SCAN_ATTR, current)
    except Exception:  # noqa: BLE001 - a frozen shell still gets one id per call site
        pass
    return current


def adopt_scan_id(shell: Any, value: str) -> None:
    """Make this process count as the scan ``value`` in the credential-testing ledger.

    For work that continues a scan after its engine exited (password recovery
    after the scan, ``background_jobs.password_recovery``): the passes that scan
    finished then count as "this scan" and are left out without asking, and the
    passes the continuation runs are recorded as that scan's. Never raises.
    """
    token = str(value or "").strip()
    if not token:
        return
    try:
        setattr(shell, _SCAN_ATTR, token)
    except Exception:  # noqa: BLE001 - a frozen shell keeps its own id
        pass


def retest_unchanged_by_policy(shell: Any) -> bool:
    """Whether the scan policy asks to re-run tests on unchanged passwords."""
    try:
        from adscan_core.scan_policy import settings as policy_settings  # noqa: PLC0415

        return (
            policy_settings.policy_setting(shell, policy_settings.RETEST_UNCHANGED_PASSWORDS)
            == policy_settings.RETEST_UNCHANGED_PASSWORDS_RETEST
        )
    except Exception as exc:  # noqa: BLE001 - an unreadable policy keeps the default (skip)
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def include_earlier(shell: Any) -> bool:
    """Whether work an earlier scan did on an unchanged password counts now."""
    answer = getattr(shell, _RETEST_ANSWER_ATTR, None)
    if answer is not None:
        return not bool(answer)
    return not retest_unchanged_by_policy(shell)


def confirm_skip_earlier_work(shell: Any, *, accounts_spared: int, what: str) -> bool:
    """Whether to skip what earlier scans already tried (asked once in ``adscan start``).

    Unattended runs, and an interactive run under the threshold, follow the
    scan policy without asking. The question's default is No (keep skipping):
    re-running tests whose answer cannot have changed only spends time and,
    for spraying, sign-in attempts.

    Returns:
        ``True`` when earlier work counts (skip it).
    """
    answer = getattr(shell, _RETEST_ANSWER_ATTR, None)
    if answer is not None:
        return not bool(answer)
    if retest_unchanged_by_policy(shell):
        return False
    if accounts_spared < ASK_THRESHOLD_ACCOUNTS:
        return True
    try:
        from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415

        if is_non_interactive(shell):
            return True
        from adscan_core.rich_output import confirm_ask  # noqa: PLC0415

        retest = _prompt_events.ask_as("credential_ledger_state.confirm_skip_earlier_work", confirm_ask)(
            f"{accounts_spared} accounts still have the password an earlier scan already tested "
            f"({what}). Re-run those tests anyway?",
            default=False,
        )
    except Exception as exc:  # noqa: BLE001 - no answer: keep the policy's choice
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return True
    try:
        setattr(shell, _RETEST_ANSWER_ATTR, bool(retest))
    except Exception:  # noqa: BLE001
        pass
    return not retest


@contextmanager
def open_ledger(shell: Any, *, write: bool) -> Iterator[CredentialLedger | None]:
    """The workspace's ledger, saved on exit when ``write`` (``None`` without a workspace)."""
    root = workspace_root(shell)
    if not root:
        yield None
        return
    with _LOCK:
        ledger = CredentialLedger.load(root)
        yield ledger
        if write:
            try:
                ledger.save(root)
            except OSError as exc:
                telemetry.capture_exception(exc)
                print_exception(exception=exc)


def tally(shell: Any, domain: str, **counts: int) -> None:
    """Add to this process's per-domain ledger counters (in memory, counts only).

    The keys are :data:`adscan_core.credential_recovery_telemetry.LEDGER_KEYS`.
    Never raises.
    """
    try:
        store = getattr(shell, _TALLY_ATTR, None)
        if not isinstance(store, dict):
            store = {}
            setattr(shell, _TALLY_ATTR, store)
        bucket = store.setdefault(cl.domain_key(domain), {})
        for name, value in counts.items():
            number = int(value or 0)
            if number > 0:
                bucket[name] = int(bucket.get(name, 0)) + number
    except Exception:  # noqa: BLE001 - a counter never fails the work it counts
        pass


def ledger_tally(shell: Any, domain: str) -> dict[str, int]:
    """This process's ledger counters for ``domain`` (empty when none)."""
    store = getattr(shell, _TALLY_ATTR, None)
    bucket = store.get(cl.domain_key(domain)) if isinstance(store, dict) else None
    return dict(bucket) if isinstance(bucket, dict) else {}


def scan_activity(shell: Any, domain: str) -> dict[str, Any]:
    """What THIS scan did against ``domain``'s passwords (:meth:`CredentialLedger.scan_activity`).

    Empty when the workspace has no ledger or this process tried nothing.
    """
    empty: dict[str, Any] = {
        "crack_runs": [],
        "offline_recovered": [],
        "known_earlier": [],
        "spray_tried": {},
        "spray_hits": {},
    }
    current = getattr(shell, _SCAN_ATTR, None)
    if not isinstance(current, str) or not current:
        # No crack or spray of this process ever asked for a scan id.
        return empty
    try:
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return empty
            return ledger.scan_activity(domain, scan=current)
    except Exception as exc:  # noqa: BLE001 - telemetry input only
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return empty


def account_epochs(shell: Any, domain: str, accounts: Iterable[str] | None = None) -> dict[str, PasswordEpoch]:
    """``{account key: epoch}`` from the domain's User nodes (all of them when ``accounts`` is None).

    An account the graph does not name is absent (its epoch is unknown, so it
    is re-tested).
    """
    wanted = None if accounts is None else {cl.account_key(a) for a in accounts if cl.account_key(a)}
    out: dict[str, PasswordEpoch] = {}
    try:
        from adscan_internal.services.attack_graph_service import load_attack_graph  # noqa: PLC0415

        graph = load_attack_graph(shell, domain) or {}
    except Exception as exc:  # noqa: BLE001 - no graph: every epoch unknown
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return out
    nodes = graph.get("nodes") if isinstance(graph, Mapping) else None
    values = nodes.values() if isinstance(nodes, Mapping) else (nodes or ())
    for node in values:
        if not isinstance(node, Mapping) or node.get("kind") != "User":
            continue
        props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
        key = cl.account_key(props.get("samaccountname") or node.get("samaccountname") or "")
        if not key or (wanted is not None and key not in wanted) or key in out:
            continue
        out[key] = cl.password_epoch(props)
    return out


def _epoch(epochs: Mapping[str, PasswordEpoch], account: str) -> PasswordEpoch:
    return epochs.get(cl.account_key(account)) or PasswordEpoch()


def observe_epochs(shell: Any, domain: str, epochs: Mapping[str, PasswordEpoch], ledger: CredentialLedger) -> None:
    """Record the epochs read for ``epochs``' accounts (first-seen tracking)."""
    for account, epoch in epochs.items():
        ledger.observe_epoch(domain, account, epoch)


# --------------------------------------------------------------------------- #
# Crack passes                                                                 #
# --------------------------------------------------------------------------- #


def content_digest(path: str | None) -> str:
    """The content identity of a wordlist or rule file (``""`` when absent).

    Full SHA-256 up to :data:`_FULL_DIGEST_MAX_BYTES`; above it, the size and a
    digest of the first and last :data:`_SAMPLE_BYTES` (``sampled:`` prefix).
    Cached per (path, size, mtime) for the process.
    """
    if not path:
        return ""
    try:
        stat = os.stat(path)
    except OSError:
        return ""
    cache_key = (str(path), int(stat.st_size), int(stat.st_mtime_ns))
    cached = _DIGEST_CACHE.get(cache_key)
    if cached is not None:
        return cached
    if stat.st_size <= _FULL_DIGEST_MAX_BYTES:
        digest = cl.file_digest(path)
    else:
        import hashlib  # noqa: PLC0415

        hasher = hashlib.sha256(str(stat.st_size).encode("ascii"))
        try:
            with open(path, "rb") as handle:
                hasher.update(handle.read(_SAMPLE_BYTES))
                handle.seek(max(stat.st_size - _SAMPLE_BYTES, 0))
                hasher.update(handle.read(_SAMPLE_BYTES))
            digest = "sampled:" + hasher.hexdigest()
        except OSError:
            digest = ""
    if len(_DIGEST_CACHE) >= _DIGEST_CACHE_MAX:
        _DIGEST_CACHE.clear()
    _DIGEST_CACHE[cache_key] = digest
    return digest


def crack_pass_identity(wordlist: str, rules: str | None, mode: object, effort: str = "") -> CrackPassIdentity:
    """The identity of one crack pass (list and rules by content, and the mode)."""
    from adscan_core.reporting.recovery_passes import pass_for_wordlist  # noqa: PLC0415

    return CrackPassIdentity(
        wordlist=os.path.basename(str(wordlist or "")),
        wordlist_digest=content_digest(wordlist),
        rules=os.path.basename(str(rules or "")),
        rules_digest=content_digest(rules) if rules else "",
        mode=str(mode or ""),
        effort=str(effort or ""),
        client_pass=pass_for_wordlist(wordlist or ""),
    )


def _normalized_runs(
    passes: "Iterable[Sequence[Any]] | None",
) -> list[tuple[str, str | None, bool, int | None]]:
    """``(wordlist, rules, completed, restore point)`` per pass that ran.

    A pass is given as ``(wordlist, rules, completed)`` or, when it was cut
    short and the cracker reported how far it had walked, with that position as
    a fourth item. The position is dropped for a pass that finished.
    """
    runs: list[tuple[str, str | None, bool, int | None]] = []
    for item in passes or ():
        if not isinstance(item, (list, tuple)) or len(item) < 3 or not item[0]:
            continue
        done = bool(item[2])
        reached = item[3] if len(item) > 3 and not done else None
        try:
            reached = int(reached) if reached is not None and int(reached) > 0 else None
        except (TypeError, ValueError):
            reached = None
        runs.append((str(item[0]), (str(item[1]) if item[1] else None), done, reached))
    return runs


def _hash_file_accounts(hash_file: str) -> list[str]:
    try:
        from adscan_internal.cli.cracking import _extract_hash_users  # noqa: PLC0415

        return [u for u in _extract_hash_users(hash_file) if cl.account_key(u)]
    except Exception as exc:  # noqa: BLE001 - unreadable: no account is covered
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return []


#: The hashcat mode of an NT hash. Its lane keys an account's password on a
#: fingerprint of the hash when the directory carries no epoch, so every reader
#: and writer of an NT hash file has to resolve epochs the same way.
_NT_MODE = "1000"


def nt_hash_file_entries(hash_file: str) -> list[tuple[str, str]]:
    """``[(account, hash)]`` of an NT ``<account>:<hash>`` crack input (``[]`` if unreadable)."""
    entries: list[tuple[str, str]] = []
    try:
        with open(hash_file, "r", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                account, sep, hash_text = raw.strip().partition(":")
                hash_text = hash_text.strip().lower()
                if sep and account.strip() and len(hash_text) == 32:
                    entries.append((account.strip(), hash_text))
    except OSError:
        return []
    return entries


def _earlier_work_counts(
    ledger: CredentialLedger,
    known: Mapping[str, Any],
    domain: str,
    account: str,
    epoch: PasswordEpoch,
    *,
    scan: str,
) -> bool:
    """Whether an earlier scan's crack work may spare ``account`` at ``epoch``.

    The one rule every reader of earlier crack work applies. An account an
    earlier scan RECOVERED at this password is spared only while the assessment
    still holds that password: the reuse pass, which always runs first, then
    recovers it in seconds. Once the password is gone (a secrets purge deletes
    ``known_passwords.json`` and keeps the ledger's history, including the
    recovery date), the passes that found it must run again, or the account
    stays held as a hash only. An account never recovered keeps the saving.
    """
    if not ledger.known_since(domain, account, epoch, scan=scan):
        return True
    return bool(cl.known_password_for(known, domain, account, epoch))


def _account_covered(
    ledger: CredentialLedger,
    known: Mapping[str, Any],
    domain: str,
    account: str,
    epoch: PasswordEpoch,
    identity: CrackPassIdentity,
    *,
    scan: str,
    earlier: bool,
) -> bool:
    if not ledger.crack_pass_covered(domain, account, epoch, identity, scan=scan, include_earlier=earlier):
        return False
    if earlier and not ledger.crack_pass_covered(domain, account, epoch, identity, scan=scan, include_earlier=False):
        return _earlier_work_counts(ledger, known, domain, account, epoch, scan=scan)
    return True


def _nt_entry_epochs(
    shell: Any, domain: str, entries: Sequence[tuple[str, str]]
) -> dict[str, PasswordEpoch]:
    """``{account key: epoch}`` for NT-lane entries, with a hash fallback.

    The directory epoch (``kvno`` / ``pwdLastSet``) decides when the graph
    carries one. When it does not, the account's epoch is keyed on a FINGERPRINT
    of the hash (never the hash in clear), so the same unchanged hash is "the
    same password" across routes and scans (skip), while a changed hash is a new
    target (re-test). The fallback also covers an account the graph never named
    (its username field is the hash itself).
    """
    accounts = [a for a, _h in entries if cl.account_key(a)]
    graph_epochs = account_epochs(shell, domain, accounts) if accounts else {}
    root = workspace_root(shell)
    key = cl.ensure_ledger_key(root) if root else None
    out: dict[str, PasswordEpoch] = {}
    for account, hash_value in entries:
        akey = cl.account_key(account)
        if not akey:
            continue
        epoch = graph_epochs.get(akey)
        if epoch is not None and epoch.known:
            out[akey] = epoch
            continue
        fp = cl.secret_fingerprint(key, domain, account, str(hash_value or ""))
        out[akey] = PasswordEpoch(secret_fp=fp) if fp else PasswordEpoch()
    return out


def nt_covered_tier_indexes(
    shell: Any,
    domain: str,
    *,
    entries: Sequence[tuple[str, str]],
    mode: object,
    tiers: Sequence[tuple[str, str | None]],
    effort: str = "",
) -> set[int]:
    """The ladder tiers every NT hash in ``entries`` already ran to completion.

    The NT counterpart of :func:`covered_tier_indexes`: a tier is skipped only
    when EVERY (account, hash) in the batch has a completed run of that exact
    pass at its current password (:func:`_nt_entry_epochs`, hash-fingerprint
    fallback). One unknown target keeps the tier. Decided before the lane runs.
    """
    try:
        pairs = [
            (str(a), str(h).strip().lower())
            for a, h in entries or ()
            if str(a or "").strip() and str(h or "").strip()
        ]
        if not pairs or not tiers:
            return set()
        epochs = _nt_entry_epochs(shell, domain, pairs)
        scan = scan_id(shell)
        root = workspace_root(shell)
        known = cl.load_known_passwords(root) if root else {}
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return set()
            identities = [crack_pass_identity(w, r, mode, effort) for w, r in tiers]
            account_keys = sorted({cl.account_key(a) for a, _h in pairs if cl.account_key(a)})
            earlier_spared = {
                idx
                for idx, identity in enumerate(identities)
                if all(
                    _account_covered(ledger, known, domain, a, _epoch(epochs, a), identity, scan=scan, earlier=True)
                    for a in account_keys
                )
            }
            this_scan = {
                idx
                for idx, identity in enumerate(identities)
                if all(
                    _account_covered(ledger, known, domain, a, _epoch(epochs, a), identity, scan=scan, earlier=False)
                    for a in account_keys
                )
            }
        covered = set(this_scan)
        spared_by_earlier = earlier_spared - this_scan
        if spared_by_earlier and confirm_skip_earlier_work(
            shell, accounts_spared=len(account_keys), what="password cracking passes"
        ):
            covered |= spared_by_earlier
            _announce_crack_skip(shell, domain, accounts=len(account_keys), tiers=len(spared_by_earlier))
            tally(
                shell,
                domain,
                crack_passes_skipped=len(spared_by_earlier),
                crack_accounts_spared=len(account_keys),
            )
        return covered
    except Exception as exc:  # noqa: BLE001 - the ladder runs whole
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return set()


@dataclass(frozen=True)
class PassProgress:
    """Where one crack pass stands for ONE hash.

    Attributes:
        completed: The pass ran to the end of its candidate set against this
            hash (in this scan, or in an earlier one when earlier work counts).
        truncated: A run of the pass was cut short against this hash.
        this_scan: This scan already ran the pass against this hash, in full or
            in part. A hash never spends a blocking budget twice in one scan.
        restore_point: How far the furthest cut-short run had walked the base
            wordlist (``0`` when unknown, or when the pass finished).
    """

    completed: bool = False
    truncated: bool = False
    this_scan: bool = False
    restore_point: int = 0


def nt_pass_progress(
    shell: Any,
    domain: str,
    *,
    entries: Sequence[tuple[str, str]],
    mode: object,
    tiers: Sequence[tuple[str, str | None]],
    effort: str = "",
) -> list[dict[str, PassProgress]]:
    """Per tier, ``{hash: PassProgress}`` for every NT entry.

    The per-HASH reading of the ledger, where :func:`nt_covered_tier_indexes`
    answers for the whole batch. It is what lets work done on a hash inside a
    batch count when that hash arrives alone, and the other way round: the
    ledger was always keyed by account and password, only its readers asked
    about the set. Earlier scans count when the policy lets them
    (:func:`include_earlier`) and, per account, under :func:`_earlier_work_counts`
    (an account recovered earlier whose password is no longer held is cracked
    again); nothing is asked here. Read-only; on any failure
    every hash reads as never tested, so the ladder runs whole.
    """
    blank: list[dict[str, PassProgress]] = [{} for _ in tiers or ()]
    try:
        pairs = [
            (str(a), str(h).strip().lower())
            for a, h in entries or ()
            if str(a or "").strip() and str(h or "").strip()
        ]
        if not pairs or not tiers:
            return blank
        epochs = _nt_entry_epochs(shell, domain, pairs)
        scan = scan_id(shell)
        earlier = include_earlier(shell)
        root = workspace_root(shell)
        known = cl.load_known_passwords(root) if root and earlier else {}
        out: list[dict[str, PassProgress]] = []
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return blank
            earlier_for = {
                akey: earlier
                and _earlier_work_counts(ledger, known, domain, akey, _epoch(epochs, akey), scan=scan)
                for akey in {cl.account_key(a) for a, _h in pairs}
                if akey
            }
            for wordlist, rules in tiers:
                identity = crack_pass_identity(wordlist, rules, mode, effort)
                row: dict[str, PassProgress] = {}
                for account, hash_value in pairs:
                    akey = cl.account_key(account)
                    if not akey:
                        continue
                    status, reached, this_scan = ledger.crack_pass_progress(
                        domain,
                        akey,
                        _epoch(epochs, akey),
                        identity,
                        scan=scan,
                        include_earlier=earlier_for.get(akey, False),
                    )
                    row[hash_value] = PassProgress(
                        completed=status == cl.RUN_COMPLETED,
                        truncated=status == cl.RUN_TRUNCATED,
                        this_scan=this_scan,
                        restore_point=reached,
                    )
                out.append(row)
        return out
    except Exception as exc:  # noqa: BLE001 - the ladder runs whole
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return blank


def announce_earlier_nt_skips(
    shell: Any,
    domain: str,
    *,
    entries: Sequence[tuple[str, str]],
    mode: object,
    tiers: Sequence[tuple[str, str | None]],
    effort: str = "",
) -> tuple[int, int]:
    """Announce and tally the per-hash passes an EARLIER scan already finished.

    :func:`nt_covered_tier_indexes` only speaks when every account of a batch is
    covered; the per-hash skip (:func:`nt_pass_progress`) is what really saves
    the work in a mixed batch and is silent. This counts the (account, pass)
    pairs a pass is left out for because an earlier scan ran it to completion at
    the same password, never counting an account that scan recovered (it is
    re-checked by the reuse pass), and says so once per pair through
    :func:`_announce_crack_skip`. Idempotent per shell. Never raises.

    Returns:
        ``(accounts_spared, passes_skipped)`` newly announced, ``(0, 0)`` when
        nothing new.
    """
    try:
        pairs = [
            (str(a), str(h).strip().lower())
            for a, h in entries or ()
            if str(a or "").strip() and str(h or "").strip()
        ]
        if not pairs or not tiers:
            return 0, 0
        progress = nt_pass_progress(shell, domain, entries=pairs, mode=mode, tiers=tiers, effort=effort)
        epochs = _nt_entry_epochs(shell, domain, pairs)
        scan = scan_id(shell)
        seen = getattr(shell, _SKIPPED_PAIRS_ATTR, None)
        if not isinstance(seen, set):
            seen = set()
            setattr(shell, _SKIPPED_PAIRS_ATTR, seen)
        new_pairs: set[tuple[str, int]] = set()
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return 0, 0
            for index, row in enumerate(progress):
                identity = crack_pass_identity(tiers[index][0], tiers[index][1], mode, effort)
                for account, hash_value in pairs:
                    state = row.get(hash_value)
                    akey = cl.account_key(account)
                    if state is None or not state.completed or state.this_scan or not akey:
                        continue
                    if ledger.known_since(domain, akey, _epoch(epochs, akey), scan=scan):
                        continue
                    token = (cl.domain_key(domain), akey, identity.key)
                    if token in seen:
                        continue
                    seen.add(token)
                    new_pairs.add((akey, index))
        if not new_pairs:
            return 0, 0
        accounts = len({a for a, _i in new_pairs})
        passes = len({i for _a, i in new_pairs})
        _announce_crack_skip(shell, domain, accounts=accounts, tiers=passes)
        tally(shell, domain, crack_passes_skipped=passes, crack_accounts_spared=accounts)
        return accounts, passes
    except Exception as exc:  # noqa: BLE001 - an announcement never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0, 0


def accounts_owing_each_pass(
    shell: Any,
    domain: str,
    *,
    hash_file: str,
    mode: object,
    tiers: Sequence[tuple[str, str | None]],
    effort: str = "",
) -> list[set[str] | None]:
    """Per tier, the account keys of ``hash_file`` that have not finished it.

    The per-account reading :func:`covered_tier_indexes` makes for the whole
    file, so a job that keeps a tier for some accounts runs it only for those:
    a pass an earlier scan (or this one) finished against an unchanged password
    is never run, and recorded, again for that account because another account
    of the same file still needs it. NT files read per hash (:func:`nt_pass_progress`);
    earlier work counts as :func:`include_earlier` and :func:`_earlier_work_counts`
    say. ``None`` for a tier means "every account" (also on any failure, which
    can only cost time). Read-only.
    """
    whole: list[set[str] | None] = [None for _ in tiers or ()]
    try:
        if not tiers:
            return whole
        nt_entries = nt_hash_file_entries(hash_file) if str(mode or "").strip() == _NT_MODE else []
        if nt_entries:
            progress = nt_pass_progress(shell, domain, entries=nt_entries, mode=mode, tiers=tiers, effort=effort)
            if len(progress) != len(tiers):
                return whole
            return [
                {
                    cl.account_key(a)
                    for a, h in nt_entries
                    if cl.account_key(a) and not (row.get(h) is not None and row[h].completed)
                }
                for row in progress
            ]
        accounts = sorted({cl.account_key(a) for a in _hash_file_accounts(hash_file) if cl.account_key(a)})
        if not accounts:
            return whole
        epochs = account_epochs(shell, domain, accounts)
        scan = scan_id(shell)
        earlier = include_earlier(shell)
        root = workspace_root(shell)
        known = cl.load_known_passwords(root) if root and earlier else {}
        out: list[set[str] | None] = []
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return whole
            earlier_for = {
                account: earlier
                and _earlier_work_counts(ledger, known, domain, account, _epoch(epochs, account), scan=scan)
                for account in accounts
            }
            for wordlist, rules in tiers:
                identity = crack_pass_identity(wordlist, rules, mode, effort)
                out.append(
                    {
                        account
                        for account in accounts
                        if ledger.crack_pass_progress(
                            domain,
                            account,
                            _epoch(epochs, account),
                            identity,
                            scan=scan,
                            include_earlier=earlier_for.get(account, False),
                        )[0]
                        != cl.RUN_COMPLETED
                    }
                )
        return out
    except Exception as exc:  # noqa: BLE001 - every tier runs the whole file
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return whole


def resume_points_for_hash_file(
    shell: Any,
    domain: str,
    *,
    hash_file: str,
    mode: object,
    tiers: Sequence[tuple[str, str | None]],
    effort: str = "",
) -> dict[int, int]:
    """``{tier index: words to skip}`` for a job about to crack ``hash_file``.

    A tier resumes only from a position EVERY account of the file has already
    reached with that exact pass at its current password: the lowest position
    of them all, and nothing when one account has none. Skipping further would
    leave candidates untried for the account that had walked less.
    Decided on the foreground thread before a crack job starts. Read-only;
    ``{}`` on any failure (the tier then starts from the beginning).
    """
    try:
        accounts = _hash_file_accounts(hash_file)
        if not accounts or not tiers:
            return {}
        nt_entries = nt_hash_file_entries(hash_file) if str(mode or "").strip() == _NT_MODE else []
        if nt_entries:
            accounts = sorted({cl.account_key(a) for a, _h in nt_entries if cl.account_key(a)})
            epochs = _nt_entry_epochs(shell, domain, nt_entries)
        else:
            epochs = account_epochs(shell, domain, accounts)
        scan = scan_id(shell)
        earlier = include_earlier(shell)
        root = workspace_root(shell)
        known = cl.load_known_passwords(root) if root and earlier else {}
        points: dict[int, int] = {}
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return {}
            earlier_for = {
                account: earlier
                and _earlier_work_counts(ledger, known, domain, account, _epoch(epochs, account), scan=scan)
                for account in accounts
            }
            for index, (wordlist, rules) in enumerate(tiers):
                identity = crack_pass_identity(wordlist, rules, mode, effort)
                lowest: int | None = None
                for account in accounts:
                    status, reached, _this = ledger.crack_pass_progress(
                        domain,
                        account,
                        _epoch(epochs, account),
                        identity,
                        scan=scan,
                        include_earlier=earlier_for.get(account, False),
                    )
                    if status != cl.RUN_TRUNCATED or reached <= 0:
                        lowest = None
                        break
                    lowest = reached if lowest is None else min(lowest, reached)
                if lowest:
                    points[index] = lowest
        return points
    except Exception as exc:  # noqa: BLE001 - the tier starts from the beginning
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def nt_record_crack_passes(
    shell: Any,
    domain: str,
    *,
    entries: Sequence[tuple[str, str]],
    mode: object,
    passes: "Iterable[Sequence[Any]]",
    effort: str = "",
) -> int:
    """Record NT-lane crack passes per (account, hash), with the hash fallback.

    The NT counterpart of :func:`record_crack_passes`: ``passes`` is
    ``(wordlist, rules, completed)`` per pass that ran, ``completed`` False when
    a time budget or a stop cut it short, so a truncated pass is never counted
    as covering the hash. A cut-short pass may carry a fourth item, the
    position the cracker had reached, which a later run resumes from. Returns
    how many (account, pass) records were written.
    """
    try:
        pairs = [
            (str(a), str(h).strip().lower())
            for a, h in entries or ()
            if str(a or "").strip() and str(h or "").strip()
        ]
        runs = _normalized_runs(passes)
        if not pairs or not runs:
            return 0
        epochs = _nt_entry_epochs(shell, domain, pairs)
        scan = scan_id(shell)
        account_keys = sorted({cl.account_key(a) for a, _h in pairs if cl.account_key(a)})
        identities = [
            (crack_pass_identity(w, r, mode, effort), done, reached) for w, r, done, reached in runs
        ]
        written = 0
        with open_ledger(shell, write=True) as ledger:
            if ledger is None:
                return 0
            observe_epochs(shell, domain, {a: _epoch(epochs, a) for a in account_keys}, ledger)
            for account in account_keys:
                epoch = _epoch(epochs, account)
                for identity, done, reached in identities:
                    ledger.record_crack_pass(
                        domain, account, epoch, identity, completed=done, scan=scan, restore_point=reached
                    )
                    written += 1
        print_info_debug(f"credential-ledger: domain={domain} nt crack passes recorded={written}")
        return written
    except Exception as exc:  # noqa: BLE001 - recording never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


def covered_tier_indexes(
    shell: Any,
    domain: str,
    *,
    hash_file: str,
    mode: object,
    tiers: Sequence[tuple[str, str | None]],
    effort: str = "",
) -> set[int]:
    """The ladder tiers every account of ``hash_file`` already ran to completion.

    A tier is skipped only when EVERY account in the file has a completed run of
    that exact pass (same list and rules content, same mode) at its current
    password, from this scan or, unless the policy or the operator asks to
    re-test, from an earlier one. One unknown epoch keeps the tier. Decided in
    the foreground before a crack job starts.
    """
    try:
        if str(mode or "").strip() == _NT_MODE:
            # An NT hash file resolves each account's password the NT lane's
            # way (hash fingerprint when the directory has no epoch), so what
            # the blocking lane recorded counts for the job, and the reverse.
            nt_entries = nt_hash_file_entries(hash_file)
            if nt_entries:
                return nt_covered_tier_indexes(
                    shell, domain, entries=nt_entries, mode=mode, tiers=tiers, effort=effort
                )
        accounts = _hash_file_accounts(hash_file)
        if not accounts or not tiers:
            return set()
        epochs = account_epochs(shell, domain, accounts)
        scan = scan_id(shell)
        root = workspace_root(shell)
        known = cl.load_known_passwords(root) if root else {}
        covered: set[int] = set()
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return set()
            identities = [crack_pass_identity(w, r, mode, effort) for w, r in tiers]
            earlier_spared = {
                idx
                for idx, identity in enumerate(identities)
                if all(
                    _account_covered(ledger, known, domain, a, _epoch(epochs, a), identity, scan=scan, earlier=True)
                    for a in accounts
                )
            }
            this_scan = {
                idx
                for idx, identity in enumerate(identities)
                if all(
                    _account_covered(ledger, known, domain, a, _epoch(epochs, a), identity, scan=scan, earlier=False)
                    for a in accounts
                )
            }
        covered = set(this_scan)
        spared_by_earlier = earlier_spared - this_scan
        if spared_by_earlier and confirm_skip_earlier_work(
            shell, accounts_spared=len(accounts), what="password cracking passes"
        ):
            covered |= spared_by_earlier
            _announce_crack_skip(shell, domain, accounts=len(accounts), tiers=len(spared_by_earlier))
            tally(
                shell,
                domain,
                crack_passes_skipped=len(spared_by_earlier),
                crack_accounts_spared=len(accounts),
            )
        return covered
    except Exception as exc:  # noqa: BLE001 - the ladder runs whole
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return set()


def crack_pass_covered_for_hash_file(
    shell: Any, domain: str, *, hash_file: str, mode: object, wordlist: str, rules: str | None, effort: str = ""
) -> bool:
    """Whether one inline pass already ran to completion for every account of ``hash_file``."""
    return 0 in covered_tier_indexes(
        shell, domain, hash_file=hash_file, mode=mode, tiers=[(wordlist, rules)], effort=effort
    )


def _announce_crack_skip(shell: Any, domain: str, *, accounts: int, tiers: int) -> None:
    from adscan_core.rich_output import print_info  # noqa: PLC0415

    print_info(
        f"Password cracking: {tiers} pass(es) skipped for {accounts} account(s) whose password is "
        "unchanged since an earlier scan ran them to completion."
    )


def record_crack_passes(
    shell: Any,
    domain: str,
    *,
    accounts: Iterable[str],
    mode: object,
    passes: "Iterable[Sequence[Any]]",
    effort: str = "",
) -> int:
    """Record crack passes that ran against ``accounts``' hashes.

    Args:
        passes: ``(wordlist, rules, completed)`` per pass that ran; ``completed``
            is False when a time budget or a stop ended it first. A cut-short
            pass may carry a fourth item, the position the cracker had reached.

    Returns:
        How many (account, pass) records were written.
    """
    try:
        names = [a for a in accounts or () if cl.account_key(a)]
        runs = _normalized_runs(passes)
        if not names or not runs:
            return 0
        epochs = account_epochs(shell, domain, names)
        scan = scan_id(shell)
        identities = [
            (crack_pass_identity(w, r, mode, effort), done, reached) for w, r, done, reached in runs
        ]
        written = 0
        with open_ledger(shell, write=True) as ledger:
            if ledger is None:
                return 0
            observe_epochs(shell, domain, {cl.account_key(a): _epoch(epochs, a) for a in names}, ledger)
            for account in names:
                epoch = _epoch(epochs, account)
                for identity, done, reached in identities:
                    ledger.record_crack_pass(
                        domain, account, epoch, identity, completed=done, scan=scan, restore_point=reached
                    )
                    written += 1
        print_info_debug(f"credential-ledger: domain={domain} crack passes recorded={written}")
        return written
    except Exception as exc:  # noqa: BLE001 - recording never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


def fingerprint_crack_candidates(
    shell: Any,
    domain: str,
    covered: Mapping[str, Sequence[tuple[str, str]]],
) -> dict[str, list[list[str]]]:
    """Turn the candidates an offline crack covered into keyed fingerprints.

    Runs on the crack job's thread, which holds the plaintext candidates: they
    leave it only as workspace-keyed HMAC fingerprints (the job result carries
    those, never a password). The key file is created when absent (exclusive
    create, safe from a thread).

    Args:
        covered: ``{account: [(password, category)]}`` the crack ran in full.

    Returns:
        ``{account: [[fingerprint, category], ...]}``; empty without a workspace
        or a key (nothing is then credited as covered).
    """
    try:
        root = workspace_root(shell)
        key = cl.ensure_ledger_key(root) if root else None
        if not key:
            return {}
        out: dict[str, list[list[str]]] = {}
        for account, pairs in (covered or {}).items():
            rows = [
                [cl.candidate_fingerprint(key, domain, account, password), str(category or "")]
                for password, category in pairs
                if password
            ]
            rows = [r for r in rows if r[0]]
            if rows:
                out[str(account)] = rows
        return out
    except Exception as exc:  # noqa: BLE001 - no fingerprints: nothing credited as covered
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def record_crack_candidates(
    shell: Any,
    domain: str,
    covered: Mapping[str, Sequence[Sequence[str]]],
) -> int:
    """Record, per account and password epoch, the candidates a crack ran in full.

    A spray guess recorded here (``SOURCE_CRACK``) is later dropped for that
    account by :func:`filter_tried_spray_candidates`, the same as a guess an
    earlier spray sent: the offline pass already proved the password is not it.

    Args:
        covered: ``{account: [[fingerprint, category], ...]}`` from
            :func:`fingerprint_crack_candidates`.

    Returns:
        How many fingerprints were recorded.
    """
    try:
        names = [a for a in (covered or {}) if cl.account_key(a)]
        if not names:
            return 0
        epochs = account_epochs(shell, domain, names)
        scan = scan_id(shell)
        written = 0
        with open_ledger(shell, write=True) as ledger:
            if ledger is None:
                return 0
            for account in names:
                pairs = [(str(row[0]), str(row[1])) for row in covered[account] if len(row) >= 2 and row[0]]
                if not pairs:
                    continue
                epoch = _epoch(epochs, account)
                ledger.observe_epoch(domain, account, epoch)
                written += ledger.record_candidates(domain, account, epoch, pairs, source=cl.SOURCE_CRACK, scan=scan)
        print_info_debug(f"credential-ledger: domain={domain} crack-covered candidates recorded={written}")
        return written
    except Exception as exc:  # noqa: BLE001 - recording never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


# --------------------------------------------------------------------------- #
# Recoveries and verify-first                                                  #
# --------------------------------------------------------------------------- #

#: Credential origins that mean a spray guess recovered the password.
_SPRAY_ORIGINS = frozenset({"spray", "password_spray", "passwordspray", "useraspass", "blank_password"})


def record_recovered_credential(
    shell: Any,
    domain: str,
    user: str,
    password: str,
    *,
    origin: str | None = None,
) -> None:
    """Record that ``user``'s current password was recovered (cleartext, domain account).

    The ledger keeps the date and the method; the plaintext goes to the secret
    file only, and only for a known epoch (a password of an unknown epoch can
    never be verified as unchanged).
    """
    try:
        if not password or not cl.account_key(user):
            return
        epoch = _epoch(account_epochs(shell, domain, [user]), user)
        scan = scan_id(shell)
        token = str(origin or "").strip().lower()
        method = cl.RECOVERED_SPRAY if token in _SPRAY_ORIGINS else cl.RECOVERED_OFFLINE
        with open_ledger(shell, write=True) as ledger:
            if ledger is None:
                return
            ledger.observe_epoch(domain, user, epoch)
            ledger.record_recovered(domain, user, epoch, method=method, detail=token, scan=scan)
            root = workspace_root(shell)
            if root and epoch.known:
                known = cl.load_known_passwords(root)
                if cl.remember_known_password(known, domain, user, epoch, password):
                    cl.save_known_passwords(root, known)
    except Exception as exc:  # noqa: BLE001 - recording never fails the credential store
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def earlier_known_passwords(shell: Any) -> tuple[str, ...]:
    """Every plaintext an earlier scan recovered in this workspace (any account, any epoch).

    Fed to the session's known passwords, so the reuse crack tier tries them
    first against every hash (an unchanged password falls in seconds) and the
    spray rolls each one's pattern to the account's own date. In memory only.
    """
    root = workspace_root(shell)
    if not root:
        return ()
    try:
        return tuple(dict.fromkeys(cl.iter_known_passwords(cl.load_known_passwords(root))))
    except Exception as exc:  # noqa: BLE001 - verify-first is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ()


def earlier_testing_by_account(shell: Any, domain: str) -> dict[str, dict[str, Any]]:
    """What earlier scans tested against each account's CURRENT password.

    For the report block (``adscan_core.reporting.credential_testing``,
    ``earlier_by_account``): ``{account: {"at", "kinds", "passes",
    "categories", "recovered"}}``. Only accounts whose epoch is known and
    unchanged; names, tokens and dates only.
    """
    out: dict[str, dict[str, Any]] = {}
    try:
        from adscan_internal.services.credential_testing_state import offline_kind_for  # noqa: PLC0415

        epochs = account_epochs(shell, domain)
        scan = scan_id(shell)
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return out
            for key, entry in ledger.accounts(domain):
                epoch = epochs.get(key)
                if epoch is None or not epoch.known:
                    continue
                info = ledger.earlier_testing(domain, key, epoch, scan=scan)
                if not info:
                    continue
                kinds = sorted({offline_kind_for(m) for m in info.get("modes") or ()}) or []
                out[str(entry.get("account") or key)] = {**info, "kinds": kinds}
    except Exception as exc:  # noqa: BLE001 - the block keeps this scan's rows
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return out


def known_unrotated_passwords(
    shell: Any, domain: str, *, epochs: Mapping[str, PasswordEpoch] | None = None
) -> list[dict[str, str]]:
    """The accounts whose password an earlier scan recovered and that still have it.

    Args:
        epochs: ``{account key: epoch}`` as just collected; read from the attack
            graph when omitted. Only an account whose epoch is known counts:
            without a key version or a password date nothing proves the
            password is the same one.

    Returns:
        ``[{"account", "known_since"}]``, oldest first. Names and dates only.
    """
    out: list[dict[str, str]] = []
    try:
        from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
            not_client_accounts,
        )

        epochs = dict(epochs) if epochs is not None else account_epochs(shell, domain)
        scan = scan_id(shell)
        # The assessment's own accounts are never "recovered earlier": the
        # scan account's password was supplied (a later dump of its hash only
        # re-reads it), and the cleanup and created accounts are ADscan's. The
        # same exclusion every client password figure applies.
        own = {cl.account_key(name) for name in not_client_accounts(shell, domain)}
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return out
            for key, entry in ledger.accounts(domain):
                if key in own:
                    continue
                epoch = epochs.get(key)
                if epoch is None or not epoch.known:
                    continue
                since = ledger.known_since(domain, key, epoch, scan=scan)
                if since:
                    out.append({"account": str(entry.get("account") or key), "known_since": since})
    except Exception as exc:  # noqa: BLE001 - the finding is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    out.sort(key=lambda row: (row["known_since"], row["account"].casefold()))
    return out


def epochs_from_collected_users(nodes: Iterable[Any]) -> dict[str, PasswordEpoch]:
    """``{account key: epoch}`` for the ACTIVE (live and enabled) User nodes of a collection result.

    The collection also returns tombstones as User nodes, carrying the
    ``userAccountControl`` they had at deletion. A deleted account cannot sign
    in, so its password is never "known and not rotated": the population is
    ``is_active``, the one every account figure uses, not the raw enabled flag.
    """
    from adscan_internal.services.graph_queries.filters import is_active  # noqa: PLC0415

    out: dict[str, PasswordEpoch] = {}
    for node in nodes or ():
        kind = str(getattr(getattr(node, "kind", ""), "value", getattr(node, "kind", "")) or "")
        if kind != "User" or not is_active(node):
            continue
        key = cl.account_key(getattr(node, "samaccountname", "") or "")
        if key and key not in out:
            out[key] = cl.password_epoch(getattr(node, "properties", None) or {})
    return out


def observe_collected_epochs(shell: Any, domain: str, epochs: Mapping[str, PasswordEpoch]) -> int:
    """Record the epochs a collection read, for the accounts the ledger already holds.

    Bounded by the ledger (accounts something was tried against), never by the
    estate. This is what dates a password change between two scans. Says once
    on the console how many of those accounts kept their password since the
    last scan that saw them and how many changed it (those are tested again).

    Returns:
        How many accounts were observed.
    """
    try:
        if not epochs:
            return 0
        observed = unchanged = changed = 0
        last_seen = ""
        with open_ledger(shell, write=True) as ledger:
            if ledger is None:
                return 0
            for key, entry in list(ledger.accounts(domain)):
                epoch = epochs.get(key)
                if epoch is None:
                    continue
                seen = entry.get("seen") if isinstance(entry.get("seen"), Mapping) else None
                if seen and epoch.known:
                    if cl.same_password(PasswordEpoch.from_dict(seen.get("epoch")), epoch):
                        unchanged += 1
                        last_seen = max(last_seen, str(seen.get("last_seen") or ""))
                    elif PasswordEpoch.from_dict(seen.get("epoch")).known:
                        changed += 1
                ledger.observe_epoch(domain, key, epoch)
                observed += 1
        tally(shell, domain, epochs_unchanged=unchanged, epochs_changed=changed)
        if unchanged or changed:
            from adscan_core.rich_output import print_info  # noqa: PLC0415

            since = f" since {last_seen[:10]}" if last_seen else ""
            outcome = (
                "so the tests already run against it are not repeated"
                if not retest_unchanged_by_policy(shell)
                else "and the scan policy re-runs every test anyway"
            )
            print_info(
                f"Credential testing record: {unchanged} account(s) kept their password{since}, "
                f"{outcome}; {changed} changed it and are tested again."
            )
        return observed
    except Exception as exc:  # noqa: BLE001 - observation is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


# --------------------------------------------------------------------------- #
# Spraying                                                                     #
# --------------------------------------------------------------------------- #


def ledger_decides_accounts(shell: Any, domain: str, usernames: Iterable[str]) -> set[str]:
    """The casefolded usernames whose spray history the ledger owns.

    An account the ledger has records for AND whose current password epoch is
    known: the ledger then says, per epoch, what was already tried. Everything
    else keeps the older, epoch-less spray history.
    """
    names = [u for u in usernames or () if cl.account_key(u)]
    if not names or not workspace_root(shell):
        return set()
    try:
        epochs = account_epochs(shell, domain, names)
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return set()
            return {
                str(u).casefold()
                for u in names
                if _epoch(epochs, u).known and ledger.has_account(domain, u)
            }
    except Exception as exc:  # noqa: BLE001 - the history decides
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return set()


def filter_tried_spray_candidates(
    shell: Any,
    domain: str,
    queued: Mapping[str, Sequence[Any]],
    *,
    password_of: Any,
) -> tuple[dict[str, list[Any]], dict[str, int]]:
    """Drop, per account, the candidates this password was already sent.

    A candidate counts as tried when it was sent to (or covered offline for) the
    same password in this scan or, unless the policy or the operator asks to
    re-test, in an earlier one. The candidate that recovered the account in an
    earlier scan is never dropped: it is that account's verify-first guess.

    Args:
        queued: ``{username: [candidate, ...]}`` in queue order.
        password_of: ``candidate -> str``, the password a candidate sends.

    Returns:
        ``(kept, counts)``: the candidates left per account, and
        ``{"accounts_spared": n, "candidates_skipped": m}`` for what earlier
        scans spared.
    """
    kept: dict[str, list[Any]] = {u: list(c) for u, c in queued.items()}
    counts = {"accounts_spared": 0, "candidates_skipped": 0}
    root = workspace_root(shell)
    if not root or not queued:
        return kept, counts
    try:
        key = cl.read_ledger_key(root)
        if not key:
            return kept, counts
        epochs = account_epochs(shell, domain, queued.keys())
        scan = scan_id(shell)
        earlier_drop: dict[str, set[int]] = {}
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return kept, counts
            for user, candidates in queued.items():
                epoch = _epoch(epochs, user)
                this_scan: list[Any] = []
                spared: set[int] = set()
                for index, candidate in enumerate(candidates):
                    fp = cl.candidate_fingerprint(key, domain, user, str(password_of(candidate)))
                    if ledger.candidate_tried(domain, user, epoch, fp, scan=scan, include_earlier=False):
                        continue
                    if ledger.candidate_tried(domain, user, epoch, fp, scan=scan, include_earlier=True):
                        spared.add(len(this_scan))
                    this_scan.append(candidate)
                kept[user] = this_scan
                if spared:
                    earlier_drop[user] = spared
        if earlier_drop:
            total = sum(len(v) for v in earlier_drop.values())
            if confirm_skip_earlier_work(shell, accounts_spared=len(earlier_drop), what="password spraying guesses"):
                for user, indexes in earlier_drop.items():
                    kept[user] = [c for i, c in enumerate(kept[user]) if i not in indexes]
                counts = {"accounts_spared": len(earlier_drop), "candidates_skipped": total}
                _announce_spray_skip(shell, domain, counts)
                tally(
                    shell,
                    domain,
                    spray_candidates_skipped=total,
                    spray_accounts_spared=len(earlier_drop),
                )
        return kept, counts
    except Exception as exc:  # noqa: BLE001 - spray the whole queue
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {u: list(c) for u, c in queued.items()}, {"accounts_spared": 0, "candidates_skipped": 0}


def _announce_spray_skip(shell: Any, domain: str, counts: Mapping[str, int]) -> None:
    announced = getattr(shell, _ANNOUNCED_ATTR, None)
    if not isinstance(announced, set):
        announced = set()
        try:
            setattr(shell, _ANNOUNCED_ATTR, announced)
        except Exception:  # noqa: BLE001
            pass
    if domain in announced:
        return
    announced.add(domain)
    from adscan_core.rich_output import print_info  # noqa: PLC0415

    print_info(
        f"Password spraying: {counts['accounts_spared']} account(s) have the password an earlier scan "
        f"already sent {counts['candidates_skipped']} guess(es) to; those guesses are not sent again."
    )


def record_spray_attempts(
    shell: Any,
    domain: str,
    attempts: Iterable[tuple[str, str, str]],
    *,
    hits: Iterable[str] = (),
) -> int:
    """Record spray guesses sent, as keyed fingerprints per (account, password epoch).

    Args:
        attempts: ``(username, password, category)`` per guess sent.
        hits: The usernames a guess recovered in this batch: their winning
            fingerprint stays the account's verify-first guess on later scans.

    Returns:
        How many fingerprints were recorded.
    """
    try:
        rows = [(u, p, c) for u, p, c in attempts or () if cl.account_key(u)]
        root = workspace_root(shell)
        if not rows or not root:
            return 0
        key = cl.ensure_ledger_key(root)
        if not key:
            return 0
        hit_keys = {cl.account_key(h) for h in hits or ()}
        epochs = account_epochs(shell, domain, {u for u, _p, _c in rows})
        scan = scan_id(shell)
        by_user: dict[str, list[tuple[str, str]]] = {}
        winners: dict[str, str] = {}
        for user, password, category in rows:
            fp = cl.candidate_fingerprint(key, domain, user, password)
            by_user.setdefault(user, []).append((fp, str(category or "")))
            if cl.account_key(user) in hit_keys:
                winners[user] = fp
        written = 0
        with open_ledger(shell, write=True) as ledger:
            if ledger is None:
                return 0
            for user, pairs in by_user.items():
                epoch = _epoch(epochs, user)
                ledger.observe_epoch(domain, user, epoch)
                written += ledger.record_candidates(domain, user, epoch, pairs, source=cl.SOURCE_SPRAY, scan=scan)
            for user, fp in winners.items():
                ledger.mark_candidate_hit(domain, user, _epoch(epochs, user), fp, scan=scan)
        return written
    except Exception as exc:  # noqa: BLE001 - recording never fails a spray
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


def held_hash_epoch_current(shell: Any, domain: str, user: str, captured_at: Any) -> bool | None:
    """Whether a hash captured at ``captured_at`` is from ``user``'s current password.

    ``True`` when the current password epoch was already observed at the
    capture, ``False`` when the previous password was still observed at or
    after it, ``None`` when the ledger cannot tell (the caller then keeps its
    own dating rule).
    """
    try:
        if captured_at is None:
            return None
        epoch = _epoch(account_epochs(shell, domain, [user]), user)
        if not epoch.known:
            return None
        from datetime import timezone  # noqa: PLC0415

        stamp = captured_at if captured_at.tzinfo else captured_at.replace(tzinfo=timezone.utc)
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return None
            return ledger.capture_is_current(domain, user, epoch, stamp.astimezone(timezone.utc).isoformat())
    except Exception as exc:  # noqa: BLE001 - fall back to the caller's rule
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def captures_epoch_current(
    shell: Any,
    domain: str,
    captures: Iterable[tuple[str, Any]],
) -> dict[tuple[str, Any], bool | None]:
    """:func:`held_hash_epoch_current` for many ``(user, captured_at)`` pairs at once.

    One graph read and one ledger read for the whole batch, so deciding every
    held account of a large domain costs the same as deciding one.
    """
    pairs = [(str(u), c) for u, c in captures or () if cl.account_key(u) and c is not None]
    out: dict[tuple[str, Any], bool | None] = {pair: None for pair in pairs}
    if not pairs or not workspace_root(shell):
        return out
    try:
        from datetime import timezone  # noqa: PLC0415

        epochs = account_epochs(shell, domain, {u for u, _c in pairs})
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return out
            for user, captured in pairs:
                epoch = _epoch(epochs, user)
                if not epoch.known:
                    continue
                stamp = captured if captured.tzinfo else captured.replace(tzinfo=timezone.utc)
                out[(user, captured)] = ledger.capture_is_current(
                    domain, user, epoch, stamp.astimezone(timezone.utc).isoformat()
                )
        return out
    except Exception as exc:  # noqa: BLE001 - fall back to the caller's rule
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {pair: None for pair in pairs}


def record_offline_checked_candidates(
    shell: Any,
    domain: str,
    checked: Iterable[tuple[str, str]],
    *,
    category: str,
) -> int:
    """Record candidates proven NOT to be an account's current password, offline.

    Each ``(username, password)`` was compared with a credential held for the
    account's current password and did not match. It is recorded as covered
    offline (``SOURCE_CRACK``, never as a guess sent), so
    :func:`filter_tried_spray_candidates` never sends it to that account while
    the password is unchanged.

    Returns:
        How many fingerprints were recorded.
    """
    try:
        rows = [(u, p) for u, p in checked or () if cl.account_key(u) and p]
        root = workspace_root(shell)
        if not rows or not root:
            return 0
        key = cl.ensure_ledger_key(root)
        if not key:
            return 0
        covered: dict[str, list[list[str]]] = {}
        for user, password in rows:
            fp = cl.candidate_fingerprint(key, domain, user, password)
            if fp:
                covered.setdefault(user, []).append([fp, str(category or "")])
        return record_crack_candidates(shell, domain, covered)
    except Exception as exc:  # noqa: BLE001 - recording never fails a check
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


__all__ = [
    "ASK_THRESHOLD_ACCOUNTS",
    "captures_epoch_current",
    "record_offline_checked_candidates",
    "account_epochs",
    "confirm_skip_earlier_work",
    "content_digest",
    "covered_tier_indexes",
    "crack_pass_covered_for_hash_file",
    "announce_earlier_nt_skips",
    "crack_pass_identity",
    "earlier_known_passwords",
    "earlier_testing_by_account",
    "epochs_from_collected_users",
    "observe_collected_epochs",
    "filter_tried_spray_candidates",
    "fingerprint_crack_candidates",
    "held_hash_epoch_current",
    "include_earlier",
    "known_unrotated_passwords",
    "ledger_decides_accounts",
    "ledger_tally",
    "nt_covered_tier_indexes",
    "nt_record_crack_passes",
    "accounts_owing_each_pass",
    "open_ledger",
    "record_crack_candidates",
    "record_crack_passes",
    "record_recovered_credential",
    "record_spray_attempts",
    "retest_unchanged_by_policy",
    "scan_activity",
    "scan_id",
    "tally",
    "workspace_root",
]
