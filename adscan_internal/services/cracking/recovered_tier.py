"""The ``recovered`` crack tier: the passwords this engagement already knows, first.

A password recovered on one account is the best single guess for the next: the
same person, the same team or the same provisioning script set it. So before
any wordlist, every crack lane runs the cleartexts the session holds (random
ones included: offline there is no lockout) against the hashes still unknown,
with best64 at ``fast`` and OneRule otherwise, plus each recovered PATTERN
password rolled to the date of every account in the hash file
(``context_account_crack.template_candidates_for_account``). A recovery it makes
is credited to the ``reuse`` client pass (``recovery_passes``).

ONE implementation for every lane, through :func:`run_recovered_rounds`:

* the engine lanes (the blocking NT ladder, the John fallback, the background
  crack job) hand it :func:`engine_round`, which runs the tier through the
  shared :class:`CrackEngine` (hashcat on Linux and on Windows with a device,
  John on a CPU-only Windows host);
* the inline hashcat lane (``cli/cracking.run_cracking``) hands it a round that
  runs its own one-wordlist pass.

THE LOOP IS BOUNDED. A password the first round recovers is fed to a second
round (it may be shared, or be a template for another account), and the walk
stops after :data:`MAX_RECOVERED_ROUNDS` rounds or when a round recovers
nothing. It is engine-agnostic (a second pass, not hashcat's ``--loopback``), so
John and hashcat 7.1.x and 8 behave alike.

THE WORDLIST IS A SECRET. It is written in a fresh directory under the domain's
cracking folder inside the workspace (0700, the file 0600, created exclusively),
removed in a ``finally`` whatever happens, and any directory a killed run left
behind is swept at the start of the next pass. The workspace delete and the
secret purge both reach it there (``domains/*/cracking/**`` is classified secret
in ``node_link.artifact_classes``). Its content is never logged, printed or sent
to telemetry: only counts are.
"""

from __future__ import annotations

import os
import shutil
import stat
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Optional, Sequence

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug
from adscan_internal.services.cracking_wordlist_policy import RECOVERED_TIER_NAME

#: The file name the tier's wordlist carries. Its basename is what the inline
#: hashcat lane reports as the wordlist, and ``recovery_passes`` maps it to the
#: reuse pass.
RECOVERED_WORDLIST_FILENAME = "recovered_passwords.txt"
#: The per-domain scratch folder (inside the workspace) a pass writes into.
RECOVERED_SCRATCH_DIRNAME = ".recovered_tier"
#: At most this many rounds: the session's passwords, then what the first round
#: recovered.
MAX_RECOVERED_ROUNDS = 2
#: Wall-clock budget for the whole tier, by effort. The list is small (bounded
#: by what the engagement recovered), so this only bites a large salted capture.
RECOVERED_BUDGET_SECONDS: dict[str, int] = {"fast": 30, "balanced": 120, "thorough": 600}

#: A round: given the wordlist path and the seconds it may use, crack and return
#: ``{account: password}`` it read back (empty when nothing). A round that can
#: tell what it found from what the pot already held returns a
#: :class:`RoundRecovery`; a plain mapping is credited whole.
CrackRound = Callable[[str, int], Mapping[str, str]]


class RoundRecovery(dict):
    """A round's ``{account: password}`` plus the accounts it did NOT recover itself.

    ``carried`` (casefolded) were already in the pot when the round began: an
    earlier run on the same workspace or the achieved-rate probe put them there.
    They are harvested and never credited to the reuse pass.
    """

    def __init__(self, recovered: Mapping[str, str], carried: Iterable[str] = ()) -> None:
        super().__init__(recovered)
        self.carried: frozenset[str] = frozenset(str(c).strip().casefold() for c in carried)


@dataclass
class RecoveredPassResult:
    """What the recovered tier did."""

    recovered: dict[str, str] = field(default_factory=dict)
    #: ``{account: RECOVERED_TIER_NAME}`` for every account it recovered.
    tier_by_account: dict[str, str] = field(default_factory=dict)
    #: Whether a round ran (a candidate list existed and was tried).
    ran: bool = False
    rounds: int = 0
    #: Accounts read back from the pot but recovered by no round of this tier
    #: (casefolded). Harvested in ``recovered``, absent from ``tier_by_account``.
    carried: set[str] = field(default_factory=set)
    #: ``{account: [(password, category)]}`` the first round covered in full
    #: against that account's hash: the account's own spray-queue candidates,
    #: only when the round ran to the end with the plain candidate in its
    #: keyspace, and never for an account the round recovered. Secret-bearing:
    #: the job turns it into keyed fingerprints and drops it.
    covered: dict[str, list[tuple[str, str]]] = field(default_factory=dict)


@dataclass
class RoundStatus:
    """How the last engine round ended, filled by :func:`engine_round`.

    ``complete`` is True only when the round ended before its time cap (so it
    ran its whole keyspace, not a part of it) AND that
    keyspace holds each plain candidate as written (the wordlist ran either
    without rules or with a hashcat rule file that carries the identity rule
    ``:``). A truncated, stopped or failed round, a John round (its rule
    sections are not checked for the identity rule) or one that left wide
    characters untried is NOT complete, so nothing it ran is credited as
    covered: a false "covered" would leave a password untested.
    """

    complete: bool = False
    engine: str = ""


def recovered_rule_path(effort: str) -> Optional[str]:
    """best64 at ``fast``, OneRule otherwise: the C1 rule choice, one source."""
    from adscan_internal.services.cracking.context_account_crack import (  # noqa: PLC0415
        _rule_for_effort,
    )

    return _rule_for_effort(effort)


def rules_keep_identity(rule_path: Optional[str]) -> bool:
    """Whether the rule file carries the identity rule ``:`` (the plain candidate is tried).

    ``None`` (no rules) is the bare wordlist, which is the identity. An
    unreadable file is False: a candidate is never credited as covered on a
    guess.
    """
    if not rule_path:
        return True
    try:
        with open(rule_path, "r", encoding="utf-8", errors="replace") as handle:
            return any(line.rstrip("\r\n") == ":" for line in handle)
    except OSError:
        return False


def _budget(effort: str) -> int:
    key = str(effort or "").strip().lower()
    return RECOVERED_BUDGET_SECONDS.get(key, RECOVERED_BUDGET_SECONDS["balanced"])


def recovered_candidates(
    shell: Any,
    domain: str,
    hash_file: str,
    *,
    extra_cleartexts: Iterable[str] = (),
) -> list[str]:
    """The tier's candidates: every session cleartext, then the pattern templates.

    The templates are each recovered PATTERN password rolled to the
    ``pwdLastSet`` date of every account the hash file names, capped per
    account, so the list grows with the recoveries and the hash count, never
    with the estate. In memory only.
    """
    from adscan_internal.services.cracking import context_account_crack as c1  # noqa: PLC0415
    from adscan_internal.services.session_cleartexts import (  # noqa: PLC0415
        session_cleartext_passwords,
    )

    out: dict[str, None] = {}
    for secret in (*session_cleartext_passwords(shell), *tuple(extra_cleartexts or ())):
        if secret:
            out.setdefault(str(secret), None)
    templates = c1._session_pattern_templates(shell, extra_cleartexts=extra_cleartexts)
    if templates:
        accounts = set(c1._lines_by_account(hash_file))
        records = c1._records_for_accounts(shell, domain, accounts)
        for account in sorted(accounts):
            record = records.get(account.strip().lower()) or {"samaccountname": account}
            for line in c1.template_candidates_for_account(templates, record):
                out.setdefault(line, None)
    return list(out)


def _scratch_root(shell: Any, domain: str) -> Optional[Path]:
    workspace = str(getattr(shell, "current_workspace_dir", "") or "")
    if not workspace or not domain:
        return None
    return Path(workspace) / "domains" / domain / "cracking" / RECOVERED_SCRATCH_DIRNAME


def sweep_stale_recovered_scratch(shell: Any, domain: str) -> None:
    """Remove the scratch folders a killed run left behind (its ``finally`` never ran).

    Each pass writes into ``<pid>-<id>``; a folder whose process is gone is a
    leftover. A folder of a live process (a background job cracking alongside
    the foreground) is left alone.
    """
    root = _scratch_root(shell, domain)
    if root is None or not root.is_dir():
        return
    from adscan_core.pal.process import process_is_alive  # noqa: PLC0415

    for child in root.iterdir():
        pid_text = child.name.split("-", 1)[0]
        try:
            pid = int(pid_text)
        except ValueError:
            pid = 0
        if pid == os.getpid():
            continue
        if pid > 0 and process_is_alive(pid):
            continue
        shutil.rmtree(child, ignore_errors=True)


@contextmanager
def recovered_wordlist(shell: Any, domain: str, candidates: Iterable[str]) -> Iterator[Optional[str]]:
    """Write ``candidates`` to a private file inside the workspace; remove it on exit.

    Yields the path, or ``None`` when there is nothing to write or no workspace.
    The folder is 0700 and the file 0600, created exclusively, so no other user
    reads it in the window before the crack; both are removed in a ``finally``.
    """
    lines = [str(c) for c in candidates if c]
    root = _scratch_root(shell, domain)
    if not lines or root is None:
        yield None
        return
    run_dir = root / f"{os.getpid()}-{uuid.uuid4().hex}"
    try:
        run_dir.mkdir(parents=True, exist_ok=False)
        for folder in (root, run_dir):
            try:
                os.chmod(folder, stat.S_IRWXU)
            except OSError:
                pass
        path = run_dir / RECOVERED_WORDLIST_FILENAME
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        yield str(path)
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)
        try:
            root.rmdir()  # only when empty: another pass may still hold its own folder
        except OSError:
            pass


def run_recovered_rounds(
    shell: Any,
    *,
    domain: str,
    hash_file: str,
    effort: str,
    crack_round: CrackRound,
    stop_check: Optional[Callable[[], bool]] = None,
    queue_candidates: Optional[Mapping[str, Sequence[tuple[str, str]]]] = None,
    round_status: Optional[RoundStatus] = None,
) -> RecoveredPassResult:
    """Run the tier in bounded rounds through ``crack_round``.

    Round one tries the session's passwords; round two tries what round one
    recovered (and its templates) and nothing already tried. Stops early when a
    round recovers nothing, the budget is spent or the operator stops. Never
    raises.

    Args:
        queue_candidates: ``{account: [(password, category)]}``, each account's
            own spray-queue candidates (at most a few per account, so the list
            grows with the accounts and not with the estate's wordlists). They
            ride in round one's wordlist; when ``round_status`` says that round
            ran in full they are reported in ``result.covered``, which is how
            the spray later skips them.
        round_status: The :class:`RoundStatus` the ``crack_round`` fills
            (from :func:`engine_round`). Without it nothing is reported covered.
    """
    result = RecoveredPassResult()
    queued_passwords: list[str] = []
    for pairs in (queue_candidates or {}).values():
        queued_passwords.extend(str(p) for p, _c in pairs if p)
    try:
        sweep_stale_recovered_scratch(shell, domain)
        budget = _budget(effort)
        started = time.monotonic()
        tried: set[str] = set()
        fresh: list[str] = []
        for _round in range(MAX_RECOVERED_ROUNDS):
            if stop_check is not None and stop_check():
                break
            left = int(budget - (time.monotonic() - started))
            if left <= 0:
                break
            candidates = [
                c
                for c in dict.fromkeys(
                    (
                        *recovered_candidates(shell, domain, hash_file, extra_cleartexts=fresh),
                        *(queued_passwords if _round == 0 else ()),
                    )
                )
                if c not in tried
            ]
            if not candidates:
                break
            tried.update(candidates)
            if round_status is not None:
                round_status.complete = False
            with recovered_wordlist(shell, domain, candidates) as path:
                if path is None:
                    break
                result.ran = True
                result.rounds += 1
                round_out = crack_round(path, left) or {}
                carried_now = set(getattr(round_out, "carried", ()) or ())
                recovered = dict(round_out)
            if (
                _round == 0
                and queue_candidates
                and round_status is not None
                and round_status.complete
                and not (stop_check is not None and stop_check())
            ):
                done = {str(u).strip().lower() for u in recovered}
                result.covered = {
                    account: [(p, c) for p, c in pairs if p]
                    for account, pairs in queue_candidates.items()
                    if str(account).strip().lower() not in done and any(p for p, _c in pairs)
                }
            new = {
                user: secret
                for user, secret in recovered.items()
                if secret and user not in result.recovered
            }
            found = {u: s for u, s in new.items() if str(u).strip().casefold() not in carried_now}
            print_info_debug(
                f"recovered-tier: domain={domain} round={result.rounds} "
                f"candidates={len(candidates)} recovered={len(found)} "
                f"carried_from_pot={len(new) - len(found)}"
            )
            for user, secret in new.items():
                result.recovered[user] = secret
                if user in found:
                    result.tier_by_account[user] = RECOVERED_TIER_NAME
                else:
                    result.carried.add(str(user).strip().casefold())
            if not found:
                break
            fresh = list(dict.fromkeys(found.values()))
    except Exception as exc:  # noqa: BLE001 - the tier never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return result


def engine_round(
    engine: Any,
    *,
    hash_file: str,
    hash_kind: str,
    effort: str,
    stop_check: Optional[Callable[[], bool]] = None,
    status: Optional[RoundStatus] = None,
) -> CrackRound:
    """A round that runs the tier through the shared crack engine.

    ``status``, when given, is filled after each round (:class:`RoundStatus`).

    The engine owns the hashcat-or-John choice and the per-release details
    (the wide-character cover on hashcat 7.1.x), so this adds no command line.
    """
    from adscan_internal.services.cracking_wordlist_policy import EffortTier  # noqa: PLC0415

    rule_path = recovered_rule_path(effort)

    def _round(path: str, seconds: int) -> Mapping[str, str]:
        tier = EffortTier(
            name=RECOVERED_TIER_NAME,
            base_path=path,
            rule_path=rule_path,
            device_class="unknown",
            rule_rung=None,
        )
        budget = max(1, int(seconds))
        began = time.monotonic()
        outcome = engine.run(
            tier,
            hash_file,
            hash_kind=hash_kind,
            runtime_seconds=budget,
            abort_check=stop_check,
        )
        elapsed = time.monotonic() - began
        if status is not None:
            engine_name = str(getattr(outcome, "engine", "") or "")
            # The engine result does not say a wall-clock cap cut the run (its
            # ``truncated`` reports failures only). A cap-cut run lasts at least
            # the cap, so a round that ended sooner ended by exhausting its keyspace.
            ended_clean = (
                elapsed < budget
                and not getattr(outcome, "truncated", True)
                and not getattr(outcome, "bounded_by", "x")
                and not getattr(outcome, "wide_candidates_untried", "x")
                and not (stop_check is not None and stop_check())
            )
            plain_is_tried = (
                rule_path is None
                or (engine_name == "hashcat" and rules_keep_identity(rule_path))
            )
            status.engine = engine_name
            status.complete = bool(ended_clean and plain_is_tried)
        return RoundRecovery(
            getattr(outcome, "recovered", {}) or {},
            getattr(outcome, "carried_over", ()) or (),
        )

    return _round


def merge_recovered_first(pre: RecoveredPassResult, ladder: Any) -> Any:
    """Fold the tier's recoveries into a ladder ``CrackResult``, the tier first.

    The tier ran before the ladder, so an account it recovered keeps its credit
    and the tier leads ``tiers_ran``. A ladder result is returned unchanged when
    the tier did not run.
    """
    if not pre.ran:
        return ladder
    from dataclasses import replace  # noqa: PLC0415

    from adscan_internal.services.cracking.crack_engine import CrackResult  # noqa: PLC0415

    if ladder is None:
        ladder = CrackResult(recovered={}, engine="", ruleset=None, tier_name="")
    recovered = dict(pre.recovered)
    tiers = dict(pre.tier_by_account)
    ladder_sources = getattr(ladder, "recovered_sources", None) or {}
    ladder_carried = set(getattr(ladder, "carried_over", ()) or ())
    sources: dict[str, dict] = {}
    for user, secret in (getattr(ladder, "recovered", {}) or {}).items():
        if user not in recovered and secret:
            recovered[user] = secret
            if str(user).strip().casefold() in ladder_carried:
                # Read back from the pot, recovered by no stage: unattributed.
                continue
            tier = (getattr(ladder, "recovered_tiers", {}) or {}).get(user) or getattr(
                ladder, "tier_name", ""
            )
            if tier:
                tiers[user] = tier
            if ladder_sources.get(user):
                sources[user] = ladder_sources[user]
    return replace(
        ladder,
        recovered=recovered,
        recovered_tiers=tiers,
        recovered_sources=sources,
        carried_over=frozenset(
            str(u).strip().casefold() for u in recovered if u not in tiers
        ),
        tier_name=(RECOVERED_TIER_NAME if pre.recovered else "") or getattr(ladder, "tier_name", ""),
        tiers_ran=(RECOVERED_TIER_NAME, *tuple(getattr(ladder, "tiers_ran", ()) or ())),
    )


__all__ = [
    "MAX_RECOVERED_ROUNDS",
    "RECOVERED_BUDGET_SECONDS",
    "RECOVERED_SCRATCH_DIRNAME",
    "RECOVERED_WORDLIST_FILENAME",
    "RecoveredPassResult",
    "engine_round",
    "merge_recovered_first",
    "recovered_candidates",
    "recovered_rule_path",
    "recovered_wordlist",
    "run_recovered_rounds",
    "sweep_stale_recovered_scratch",
]
