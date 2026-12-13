"""Where a crack an engine run hands off is recorded, and who runs it.

Spec ``2026-12-09-password-recovery-service.md`` section 5.3. The ONE launch
seam stays ``cracking_enqueue.enqueue_cracking_job``; it calls this module so
that every balanced or thorough crack is written to the workspace's job store
(``adscan_core.password_recovery_store``), one job per account:

* **A service owns recovery** (the run declares it with
  :data:`OWNER_ENV` = :data:`OWNER_SERVICE`; the platform worker sets it on the
  engine invocations it builds): the job is written or joined and no thread is
  started in the scan. The service cracks it and writes the recovery to the
  outbox.
* **No service** (``adscan ci`` from a terminal, ``adscan start``): the crack
  runs in the session as before AND is recorded, so whatever is left when the
  session ends is resumable with ``adscan recover`` (PRO) or ``recover`` in the
  next ``adscan start``.

The store lives in the LOGICAL workspace: a platform run writes its files into
an execution workspace (``.run_<logical>_<scan id>``) that is promoted later,
but the store is read in place by whoever recovers passwords for the workspace.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from adscan_core import password_recovery_store as prs
from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug

#: The environment variable an engine invocation carries when a password
#: recovery SERVICE owns the cracks it hands off (spec 5.3). Forwarded by the
#: launcher's ``ADSCAN_*`` wildcard.
OWNER_ENV = "ADSCAN_PASSWORD_RECOVERY_OWNER"
OWNER_SERVICE = "service"
#: The job id ``enqueue_cracking_job`` returns for a crack handed to the service.
SERVICE_JOB_PREFIX = "store:"

_NT_MODE = "1000"
#: Where the part of a capture no recovery job holds is written for the crack.
NOT_HELD_DIRNAME = "not_held"
_DOCUMENT_ORIGIN = "share_document"


def service_owner_declared() -> bool:
    """Whether this run hands its long cracks to the password recovery service."""
    return os.environ.get(OWNER_ENV, "").strip().lower() == OWNER_SERVICE


def logical_workspace_root(shell: Any) -> str:
    """The logical workspace directory of ``shell`` (``""`` without a workspace).

    A platform run executes in ``.run_<logical>_<scan id>`` beside the logical
    workspace (``appliance/celery`` ``_build_execution_workspace_name``); the
    job store lives in the logical one. Anything else is its own logical
    workspace.
    """
    current = str(getattr(shell, "current_workspace_dir", "") or "")
    if not current:
        return ""
    current = current.rstrip(os.sep)
    # On the sealed appliance only the workspace this process holds has its
    # secret directories in memory: the logical one beside a platform run does
    # not, so the run keeps its store (hash lines, outbox) in its own sealed
    # execution workspace. Carrying it to the logical workspace is the
    # promotion's job (spec 2026-12-09 section 16).
    from adscan_core.workspace_sealing import sealing_required  # noqa: PLC0415

    if sealing_required():
        return current
    name = os.path.basename(current)
    scan_id = os.environ.get("ADSCAN_SCAN_ID", "").strip()
    prefix, suffix = ".run_", f"_{scan_id}"
    if scan_id and name.startswith(prefix) and name.endswith(suffix):
        logical = name[len(prefix) : -len(suffix)]
        candidate = os.path.join(os.path.dirname(current), logical)
        if logical and os.path.isdir(candidate):
            return candidate
    return current


def store_for(shell: Any) -> prs.RecoveryStore | None:
    root = logical_workspace_root(shell)
    return prs.RecoveryStore(root) if root else None


@dataclass(frozen=True)
class AccountFacts:
    """What the directory says about one account: its password epoch and stamped tier."""

    epoch: Mapping[str, Any]
    privilege_tier: str | None = None


def _account_facts(shell: Any, domain: str, accounts: Iterable[str]) -> dict[str, AccountFacts]:
    """``{account casefolded: facts}`` from ONE pass over the domain's User nodes.

    The epoch through the ledger's single reader (``password_epoch``), the tier
    through the stamped SSOT (``node_stamped_privilege_tier``). An account the
    graph does not name is absent: its epoch is unknown.
    """
    from adscan_core import credential_ledger as cl  # noqa: PLC0415
    from adscan_internal.services.attack_graph_service import load_attack_graph  # noqa: PLC0415
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        node_stamped_privilege_tier,
    )

    wanted = {cl.account_key(a) for a in accounts if cl.account_key(a)}
    out: dict[str, AccountFacts] = {}
    graph = load_attack_graph(shell, domain) or {}
    nodes = graph.get("nodes") if isinstance(graph, Mapping) else None
    values = nodes.values() if isinstance(nodes, Mapping) else (nodes or ())
    for node in values:
        if not isinstance(node, Mapping) or node.get("kind") != "User":
            continue
        props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
        key = cl.account_key(props.get("samaccountname") or node.get("samaccountname") or "")
        if not key or key not in wanted or key in out:
            continue
        tier = node_stamped_privilege_tier(node)
        out[key] = AccountFacts(
            epoch=cl.password_epoch(props).to_dict(),
            privilege_tier=getattr(tier, "value", None),
        )
    return out


def _lines_by_account(hash_file: str) -> dict[str, tuple[str, list[str]]]:
    """``{account casefolded: (account, [lines])}`` of a ``user:hash`` crack input."""
    out: dict[str, tuple[str, list[str]]] = {}
    with open(hash_file, encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.strip()
            account, sep, rest = line.partition(":")
            account = account.strip()
            if not sep or not account or not rest.strip():
                continue
            entry = out.setdefault(account.casefold(), (account, []))
            entry[1].append(line)
    return out


def _nt_fingerprint(root: str, domain: str, account: str, line: str) -> str:
    from adscan_core import credential_ledger as cl  # noqa: PLC0415

    nt_hash = line.partition(":")[2].strip().lower()
    return cl.secret_fingerprint(cl.ensure_ledger_key(root), domain, account, nt_hash) or (
        hashlib.sha256(nt_hash.encode("utf-8")).hexdigest()[:16]
    )


def _job_specs(
    shell: Any,
    store: prs.RecoveryStore,
    *,
    domain: str,
    hash_file: str,
    mode: str,
    effort: str,
    capture_origin: str,
    subscriber: str,
) -> list[tuple[prs.JobSpec, list[str]]]:
    """One :class:`JobSpec` per account of ``hash_file``, with that account's lines.

    The single derivation of a job's identity, shared by the writer
    (:func:`record_jobs_for_hash_file`) and the reader that asks whether the
    store already holds the work (:func:`open_jobs_hold_hash_file`), so the two
    always agree on which job a hash belongs to.
    """
    by_account = _lines_by_account(hash_file)
    facts = _account_facts(shell, domain, [name for name, _lines in by_account.values()])
    # The platform keys its report versions and notifications on its own scan id.
    platform_scan = os.environ.get("ADSCAN_SCAN_ID", "").strip()
    specs: list[tuple[prs.JobSpec, list[str]]] = []
    for folded, (account, lines) in by_account.items():
        fact = facts.get(folded) or AccountFacts(epoch={})
        spec = prs.JobSpec(
            domain=domain,
            account=account,
            mode=str(mode),
            epoch=dict(fact.epoch or {}),
            effort=str(effort or ""),
            capture_origin=str(capture_origin or ""),
            privilege_tier=fact.privilege_tier,
            subscriber=subscriber,
            platform_scan=platform_scan,
            nt_fingerprint=(
                _nt_fingerprint(str(store.root), domain, account, lines[0])
                if str(mode) == _NT_MODE
                else ""
            ),
            # A capture of an account with no epoch is its own job: the
            # line itself (a NetNTLM response carries its challenge) is the id.
            capture_id=hashlib.sha256(lines[0].encode("utf-8")).hexdigest()[:16],
        )
        specs.append((spec, lines))
    return specs


def record_jobs_for_hash_file(
    shell: Any,
    *,
    domain: str,
    hash_file: str,
    mode: str,
    effort: str = "",
    capture_origin: str = "",
) -> list[str]:
    """Write or join one store job per account of ``hash_file``. Returns the keys.

    Best-effort: a failure records nothing and never stops the crack (the
    in-session job still runs; only resuming it later is lost).
    """
    try:
        if str(capture_origin or "").strip().lower() == _DOCUMENT_ORIGIN:
            # A protected document is not an account: nothing to key or resume.
            return []
        store = store_for(shell)
        if store is None or not hash_file or not os.path.isfile(hash_file):
            return []
        from adscan_internal.services.credential_ledger_state import scan_id  # noqa: PLC0415

        subscriber = scan_id(shell)
        keys: list[str] = []
        for spec, lines in _job_specs(
            shell,
            store,
            domain=domain,
            hash_file=hash_file,
            mode=mode,
            effort=effort,
            capture_origin=capture_origin,
            subscriber=subscriber,
        ):
            key, created = store.create_or_join(spec, lines)
            keys.append(key)
            print_info_debug(
                f"password-recovery: {'created' if created else 'joined'} job={key} "
                f"kind={spec.hash_kind} epoch={spec.epoch_part.split(':', 1)[0]}"
            )
        return keys
    except Exception as exc:  # noqa: BLE001 - recording never stops a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return []


@dataclass(frozen=True)
class HeldSplit:
    """A hash file split by what the password recovery service already holds.

    ``held_keys`` / ``held_accounts``: the open jobs this scan joined (their
    recoveries reach it). ``remaining_file``: the file to crack, holding only
    the accounts no open job holds; the input file itself when nothing is
    held, ``None`` when everything is.
    """

    held_keys: tuple[str, ...]
    held_accounts: tuple[str, ...]
    remaining_file: str | None


def split_hash_file_by_open_jobs(
    shell: Any,
    *,
    domain: str,
    hash_file: str,
    mode: str,
    capture_origin: str = "",
) -> HeldSplit:
    """Join the open jobs that hold accounts of ``hash_file``; return what is left to crack.

    A scan that captures a hash the password recovery service is still cracking
    (an earlier scan handed it over) must not crack it again: it joins that
    account's open job, so the recovery reaches this scan too, and cracks only
    the other accounts. An account is held when its job at THIS hash's epoch
    and kind is open (queued, running, or paused: a paused job was paused by a
    person and is not restarted behind their back). A new epoch, a finished or
    stopped job, or no job leaves the account to crack.

    Only when a service owns recovery for this run. A protected document
    (``share_document``) is never held: it has no account, so the store never
    keys a job for it (:func:`record_jobs_for_hash_file` refuses it) and there
    is nothing to join. When the check fails, the whole file is cracked (the
    pre-existing behaviour): a duplicate crack is wasted time, a skipped one
    would be a lost recovery. Never raises.
    """
    unchanged = HeldSplit(held_keys=(), held_accounts=(), remaining_file=hash_file)
    try:
        if not service_owner_declared():
            return unchanged
        if str(capture_origin or "").strip().lower() == _DOCUMENT_ORIGIN:
            return unchanged
        store = store_for(shell)
        if store is None or not hash_file or not os.path.isfile(hash_file):
            return unchanged
        from adscan_internal.services.credential_ledger_state import scan_id  # noqa: PLC0415

        specs = _job_specs(
            shell,
            store,
            domain=domain,
            hash_file=hash_file,
            mode=mode,
            effort="",
            capture_origin=capture_origin,
            subscriber=scan_id(shell),
        )
        held: list[tuple[prs.JobSpec, list[str]]] = []
        for spec, lines in specs:
            key = prs.job_key(spec.domain, spec.account, spec.epoch_part, spec.hash_kind)
            job = store.read_job(key)
            if job and job.get("state") in prs.OPEN_STATES:
                held.append((spec, lines))
        if not held:
            return unchanged
        keys: list[str] = []
        for spec, lines in held:
            key, _created = store.create_or_join(spec, lines)
            keys.append(key)
            print_info_debug(f"password-recovery: joined open job={key} instead of cracking again")
        # Every other line stays, a line that names no account included: only
        # what a job holds is taken out.
        held_names = {spec.account.casefold() for spec, _lines in held}
        with open(hash_file, encoding="utf-8", errors="replace") as handle:
            remaining = [
                line
                for line in (raw.strip() for raw in handle)
                if line and line.partition(":")[0].strip().casefold() not in held_names
            ]
        remaining_file: str | None = None
        if remaining:
            # The crack input of the accounts no job holds, in a subdirectory of
            # the capture's own (the workspace's sealed cracking files on the
            # appliance), so readers that list captures by filename never see it.
            directory = os.path.join(os.path.dirname(hash_file), NOT_HELD_DIRNAME)
            os.makedirs(directory, mode=0o700, exist_ok=True)
            remaining_file = os.path.join(directory, os.path.basename(hash_file))
            fd = os.open(remaining_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write("".join(f"{line}\n" for line in remaining))
        return HeldSplit(
            held_keys=tuple(keys),
            held_accounts=tuple(spec.account for spec, _lines in held),
            remaining_file=remaining_file,
        )
    except Exception as exc:  # noqa: BLE001 - a failed check cracks the whole file
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return unchanged


def open_job_for_account(shell: Any, account: str) -> bool:
    """Whether the workspace store holds an open job for ``account``. Never raises."""
    try:
        store = store_for(shell)
        if store is None:
            return False
        target = str(account or "").strip().casefold()
        return any(
            str(job.get("account") or "").casefold() == target for job in store.open_jobs()
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


__all__ = [
    "AccountFacts",
    "OWNER_ENV",
    "OWNER_SERVICE",
    "SERVICE_JOB_PREFIX",
    "logical_workspace_root",
    "open_job_for_account",
    "HeldSplit",
    "NOT_HELD_DIRNAME",
    "split_hash_file_by_open_jobs",
    "record_jobs_for_hash_file",
    "service_owner_declared",
    "store_for",
]
