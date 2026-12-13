"""Documents the share review copied but could not read: found, kept and declared.

The credential scanner reads Office, OpenDocument and PDF files through its
document mode, and for three kinds of document it returns nothing and raises
nothing: a document protected with a password, a damaged or incomplete one (a
copy cut short, a file the server holds broken), and one far larger than the
review reads. Measured on fabricated fixtures (2026-12-10,
``docs/superpowers/specs/2026-12-10-share-doc-extraction-choice.md`` section 3):
no record, no error, no warning. So those documents read as "reviewed, nothing
found", which is the one statement the assessment cannot make about them.

This module does not detect anything itself. The one detector is
:func:`adscan_internal.services.office_artifact_service.classify_document_container`
(protected or damaged, from the container's structure only); this module walks
the copies a review phase left, adds the documents the listing skipped for being
above the phase's size cap (:func:`oversize_entry`), and:

* hands each protected Office document to the background cracking job: the
  phase reads the hash in-process and cracks it at the policy's effort
  (:func:`recover_protected_documents`, :func:`office_recovery_hooks`), then moves
  on. The job cracks it like any other hash (hashcat on Linux, John as the
  Windows CPU fallback, bounded by the policy's cracking effort), and its outcome
  reaches the record through the crack-outcome seam at the drain
  (:func:`apply_document_crack_outcome`). OpenDocument, PDF and XOR-obfuscated
  Office files have no hash to extract yet and are recorded as such;
* keeps every protected copy as evidence and records it, with its protection type
  and recovery outcome, in :data:`PROTECTED_DOCUMENTS_FILENAME`;
* declares what stayed unread as a coverage gap. A document whose password was
  recovered still counts: the recovered password feeds the credential checks,
  but the document is not opened with it yet, so its contents were not reviewed.

The client statement is derived once, by the resource-coverage SSOT
(:func:`adscan_core.reporting.resource_coverage.unread_documents_statement`,
stage ``share_document_reading``). Memory is bounded: each file is read only in
its header and directory, and the kept list of paths is capped
(:data:`MAX_LISTED_DOCUMENTS`) while the counts stay exact.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from adscan_core import telemetry
from adscan_core.reporting.resource_coverage import (
    REASON_DOCUMENTS_UNREADABLE,
    STAGE_SHARE_DOCUMENT_READING,
    UNREAD_DOCUMENTS_KEY,
    build_resource_coverage,
)
from adscan_core.rich_output import (
    mark_sensitive,
    print_exception,
    print_info_debug,
    print_warning,
)
from adscan_internal.services.office_artifact_service import (
    CONTAINER_DAMAGED,
    CONTAINER_PROTECTED,
    CRACKABLE_PROTECTIONS,
    DOCUMENT_SUFFIXES,
    classify_document_container,
)

#: Why a document was not read. One value per kind the client sentence names.
UNREAD_PROTECTED = CONTAINER_PROTECTED
UNREAD_DAMAGED = CONTAINER_DAMAGED
UNREAD_TOO_LARGE = "too_large"

#: What password recovery did for one protected document. The share phase only
#: reads the hash in-process and cracks it at the policy's effort (``fast``
#: inline, deeper tiers a background job whose outcome reaches the record at the
#: drain);
#: (:func:`apply_document_crack_outcome`). Whatever the outcome, the document's
#: contents stay unreviewed: a recovered password feeds the credential checks,
#: and opening the document with it is not built yet.
RECOVERY_QUEUED = "queued"
RECOVERY_PASSWORD_RECOVERED = "password_recovered"
RECOVERY_PASSWORD_NOT_RECOVERED = "password_not_recovered"
RECOVERY_FORMAT_NOT_SUPPORTED = "format_not_supported"
RECOVERY_HASH_NOT_EXTRACTED = "hash_not_extracted"
RECOVERY_NOT_ATTEMPTED = "not_attempted"

#: Protected documents whose hash is extracted per review phase. Extraction is a
#: local converter run of a second or two each; the rest are recorded as not
#: attempted, never dropped. The cracking itself is bounded by the background
#: job (the policy's cracking effort and the crack-time calibration).
MAX_HASH_EXTRACTIONS_PER_PHASE = 200

#: Where the share review writes the hash files it hands to the cracking job,
#: under the domain's ``cracking`` folder (sealed on the appliance).
DOCUMENT_HASH_SUBDIR = ("cracking", "share_documents")

#: Paths kept per outcome for the operator line and the protected-document
#: record. Counts are always exact; only the listed paths are capped.
MAX_LISTED_DOCUMENTS = 1000

#: The record of protected documents, beside the review's other state files in
#: the domain's SMB folder. Read by a later hash-extraction step.
PROTECTED_DOCUMENTS_FILENAME = "protected_documents.json"
#: The per-phase state the domain's declared gap is derived from.
DOCUMENT_READING_STATE_FILENAME = "share_document_reading_state.json"

#: What the gap counts.
DOCUMENT_UNIT = "documents"


@dataclass(frozen=True)
class UnreadDocument:
    """One document the review could not read, and why."""

    path: str
    reason: str
    format: str
    protection: str = ""
    size: int = 0
    host: str = ""
    share: str = ""
    remote_path: str = ""
    #: For a protected document: what password recovery did (one of the
    #: ``RECOVERY_*`` values), empty otherwise.
    recovery: str = ""
    #: The document's label in the cracking job's hash file; the job's result
    #: names the document by it.
    crack_label: str = ""


@dataclass
class DocumentReadability:
    """What one review phase found about the documents it had in front of it."""

    documents: int = 0
    unread: list[UnreadDocument] = field(default_factory=list)
    counts: dict[str, int] = field(
        default_factory=lambda: {UNREAD_PROTECTED: 0, UNREAD_DAMAGED: 0, UNREAD_TOO_LARGE: 0}
    )

    recovery: dict[str, int] = field(default_factory=dict)
    #: Crack outcomes of documents cracked INLINE in this phase (a ``fast``
    #: effort). Settled through the crack-outcome seam once the phase has written
    #: its protected-document record (:func:`settle_inline_document_cracks`).
    #: In memory only: never written to a file.
    inline_outcomes: list[Any] = field(default_factory=list)

    def add(self, item: UnreadDocument) -> None:
        self.counts[item.reason] = self.counts.get(item.reason, 0) + 1
        if len(self.unread) < MAX_LISTED_DOCUMENTS * 3:
            self.unread.append(item)

    @property
    def unread_total(self) -> int:
        return sum(self.counts.values())

    def paths(self, reason: str) -> list[str]:
        return [item.path for item in self.unread if item.reason == reason and item.path]


# --- Classification -------------------------------------------------------------------


def _suffix(path: str) -> str:
    return os.path.splitext(str(path))[1].casefold()


def classify_document(path: str | os.PathLike[str]) -> UnreadDocument | None:
    """A copied document the review cannot read, from the one container detector.

    Delegates to :func:`~adscan_internal.services.office_artifact_service.classify_document_container`
    (never a second detector). Returns ``None`` when the document is readable or
    its type cannot be placed.
    """
    verdict = classify_document_container(path)
    if verdict is None:
        return None
    return UnreadDocument(
        path=os.fspath(path),
        reason=verdict.state,
        format=verdict.format,
        protection=verdict.protection,
        size=verdict.size,
    )


def _share_origin(path: str, loot_dir: str) -> tuple[str, str, str]:
    """``(host, share, remote path)`` of a copy laid out ``<loot>/<host>/<share>/<path>``."""
    try:
        parts = Path(os.path.relpath(path, loot_dir)).parts
    except ValueError:
        return "", "", ""
    if len(parts) < 3 or parts[0] == "..":
        return "", "", ""
    return parts[0], parts[1], "/".join(parts[2:])


def assess_copied_documents(
    loot_dir: str,
    *,
    oversize: Iterable[Mapping[str, Any]] = (),
    oversize_unnamed: int = 0,
    read_in_memory: int = 0,
) -> DocumentReadability:
    """Classify every document under ``loot_dir`` and add the oversize listing.

    ``read_in_memory`` counts the documents an in-memory share review read and did
    not keep (readable, nothing found): they are part of the total, never of the
    unread.

    Streams the tree (``os.walk``) and reads each document's header and directory
    only, so memory stays flat whatever the client's shares hold. ``oversize``
    are the listing's entries for documents above the size cap that were never
    copied (:func:`oversize_entry`); ``oversize_unnamed`` counts more of them the
    listing did not name (past its bound): counted and declared, not listed.
    Never raises.
    """
    result = DocumentReadability()
    result.documents += max(0, int(read_in_memory or 0))
    unnamed = max(0, int(oversize_unnamed or 0))
    if unnamed:
        result.documents += unnamed
        result.counts[UNREAD_TOO_LARGE] = result.counts.get(UNREAD_TOO_LARGE, 0) + unnamed
    try:
        if loot_dir and os.path.isdir(loot_dir):
            for root, _dirs, files in os.walk(loot_dir):
                for name in files:
                    if _suffix(name) not in DOCUMENT_SUFFIXES:
                        continue
                    full = os.path.join(root, name)
                    result.documents += 1
                    item = classify_document(full)
                    if item is None:
                        continue
                    host, share, remote = _share_origin(full, loot_dir)
                    result.add(
                        UnreadDocument(
                            path=item.path,
                            reason=item.reason,
                            format=item.format,
                            protection=item.protection,
                            size=item.size,
                            host=host,
                            share=share,
                            remote_path=remote,
                        )
                    )
        for entry in oversize or ():
            if not isinstance(entry, Mapping):
                continue
            result.documents += 1
            result.add(
                UnreadDocument(
                    path="",
                    reason=UNREAD_TOO_LARGE,
                    format=_suffix(str(entry.get("remote_path") or "")).lstrip("."),
                    size=int(entry.get("size") or 0),
                    host=str(entry.get("host") or ""),
                    share=str(entry.get("share") or ""),
                    remote_path=str(entry.get("remote_path") or ""),
                )
            )
    except Exception as exc:  # noqa: BLE001 - the assessment of a finished review never breaks it
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return result


def document_crack_label(path: str) -> str:
    """The stable label a document carries in a cracking hash file."""
    digest = hashlib.sha256(os.fspath(path).encode("utf-8", "surrogatepass")).hexdigest()
    return f"doc-{digest[:16]}"


@dataclass(frozen=True)
class CrackHandOff:
    """What happened to one group of document hashes handed to cracking.

    ``queued``: a background job owns the crack (a ``balanced`` or ``thorough``
    effort). ``outcome``: the crack ran inline (a ``fast`` effort, or a hand-off
    that was declined) and this is its :class:`CrackOutcome`. Neither: nothing ran.
    """

    queued: bool = False
    outcome: Any = None


def recover_protected_documents(
    result: DocumentReadability,
    *,
    extract: Callable[[UnreadDocument], str | None] | None,
    enqueue: Callable[[str, list[str]], CrackHandOff | bool] | None,
    should_stop: Callable[[], bool] | None = None,
    max_extractions: int = MAX_HASH_EXTRACTIONS_PER_PHASE,
) -> None:
    """Hand each protected Office document's hash to cracking, at the policy's effort.

    ``extract`` returns a document's hash line, read in-process
    (:mod:`~adscan_internal.services.cracking.artifact_hash_extract`). The lines
    are grouped by hashcat mode
    (:mod:`~adscan_internal.services.cracking.office_hash_shapes`) and each group
    goes to ``enqueue(mode, lines)``, which follows the one foreground/background
    rule of every crack (``cli/cracking.dispatch_cracking_effort``): a deeper
    effort starts a background job the phase does not wait for; ``fast`` cracks
    inline, bounded, and returns its outcome. Formats without a crackable hash
    (OpenDocument, PDF, XOR obfuscation) are recorded as not supported. Records
    each outcome on the document and counts them in ``result.recovery``. Never
    raises.
    """
    from adscan_internal.services.cracking.office_hash_shapes import (  # noqa: PLC0415
        office_job_line,
    )

    outcomes: dict[int, str] = {}
    groups: dict[str, list[tuple[int, str]]] = {}
    extractions = 0
    for index, item in enumerate(result.unread):
        if item.reason != UNREAD_PROTECTED:
            continue
        if item.protection not in CRACKABLE_PROTECTIONS:
            outcomes[index] = RECOVERY_FORMAT_NOT_SUPPORTED
            continue
        if (
            extract is None
            or enqueue is None
            or not item.path
            or extractions >= max_extractions
            or (should_stop is not None and should_stop())
        ):
            outcomes[index] = RECOVERY_NOT_ATTEMPTED
            continue
        extractions += 1
        label = document_crack_label(item.path)
        result.unread[index] = replace(item, crack_label=label)
        try:
            raw = extract(result.unread[index])
        except Exception as exc:  # noqa: BLE001 - one document never stops the review
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            raw = None
        job_line = office_job_line(label, raw or "")
        if job_line is None:
            outcomes[index] = RECOVERY_HASH_NOT_EXTRACTED
            continue
        mode, line = job_line
        groups.setdefault(mode, []).append((index, line))
    for mode, entries in sorted(groups.items()):
        try:
            hand_off = enqueue(mode, [line for _i, line in entries])
        except Exception as exc:  # noqa: BLE001 - a job that cannot start is declared
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            hand_off = None
        if not isinstance(hand_off, CrackHandOff):
            hand_off = CrackHandOff(queued=bool(hand_off))
        crack = hand_off.outcome
        if crack is not None:
            result.inline_outcomes.append(crack)
        recovered = set(getattr(crack, "recovered", {}) or {})
        for index, _line in entries:
            if hand_off.queued:
                outcomes[index] = RECOVERY_QUEUED
            elif crack is None:
                outcomes[index] = RECOVERY_NOT_ATTEMPTED
            elif result.unread[index].crack_label in recovered:
                outcomes[index] = RECOVERY_PASSWORD_RECOVERED
            elif getattr(crack, "held_settled", False):
                outcomes[index] = RECOVERY_PASSWORD_NOT_RECOVERED
            else:
                outcomes[index] = RECOVERY_NOT_ATTEMPTED
    for index, outcome in outcomes.items():
        result.unread[index] = replace(result.unread[index], recovery=outcome)
        result.recovery[outcome] = result.recovery.get(outcome, 0) + 1
    # Protected documents past the listed cap were never in the list.
    unlisted = result.counts.get(UNREAD_PROTECTED, 0) - sum(result.recovery.values())
    if unlisted > 0:
        result.recovery[RECOVERY_NOT_ATTEMPTED] = (
            result.recovery.get(RECOVERY_NOT_ATTEMPTED, 0) + unlisted
        )


def office_recovery_hooks(
    shell: Any, *, domain: str, phase: str
) -> tuple[
    Callable[[UnreadDocument], str | None] | None,
    Callable[[str, list[str]], CrackHandOff] | None,
]:
    """The shell-bound ``(extract, enqueue)`` pair for :func:`recover_protected_documents`.

    ``extract`` reads the document's hash in-process
    (:func:`~adscan_internal.services.cracking.artifact_hash_extract.extract_office_hash`);
    no converter script runs. ``enqueue`` writes the group's hash file under the
    domain's cracking folder and routes it through the shared effort rule
    (``cli/cracking.dispatch_cracking_effort``) at the policy's cracking effort,
    with the ``share_document`` capture origin: a background job for
    ``balanced`` / ``thorough``, an inline bounded crack for ``fast`` (or when
    the hand-off is declined). ``(None, None)`` when the workspace cannot be
    resolved.
    """
    try:
        workspace = str(shell._get_workspace_cwd())
        hash_dir = Path(
            workspace, getattr(shell, "domains_dir", "domains"), domain, *DOCUMENT_HASH_SUBDIR
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None, None

    def _extract(item: UnreadDocument) -> str | None:
        from adscan_internal.services.cracking.artifact_hash_extract import (  # noqa: PLC0415
            extract_office_hash,
        )

        hashed = extract_office_hash(item.path)
        return hashed.line if hashed is not None else None

    def _enqueue(mode: str, lines: list[str]) -> CrackHandOff:
        from adscan_internal.cli.cracking import dispatch_cracking_effort  # noqa: PLC0415
        from adscan_internal.services.background_jobs.cracking_enqueue import (  # noqa: PLC0415
            _wordlists_dir,
        )
        from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
            resolve_effort_or_default,
        )
        from adscan_internal.services.credential_harvest_record import (  # noqa: PLC0415
            CAPTURE_SHARE_DOCUMENT,
        )

        body = "\n".join(sorted(lines)) + "\n"
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()[:12]
        hash_dir.mkdir(parents=True, exist_ok=True)
        hash_file = hash_dir / f"{phase}_m{mode}_{digest}.hash"
        hash_file.write_text(body, encoding="utf-8")
        dispatch = dispatch_cracking_effort(
            shell,
            hash_type="protected Office documents",
            hashcat_mode=mode,
            domain=domain,
            hash_file=str(hash_file),
            wordlists_dir=_wordlists_dir(shell),
            capture_origin=CAPTURE_SHARE_DOCUMENT,
            level=resolve_effort_or_default(shell),
            user=f"share-documents-{digest}",
        )
        if dispatch.dispatched_background:
            print_info_debug(
                f"share documents: {len(lines)} hash(es) of mode {mode} handed to a background job"
            )
            return CrackHandOff(queued=True)
        labels = [line.split(":", 1)[0] for line in lines]
        return CrackHandOff(
            outcome=crack_documents_inline(
                shell,
                domain=domain,
                mode=mode,
                hash_file=str(hash_file),
                labels=labels,
                wordlist=dispatch.wordlist,
                rules_path=dispatch.rules_path,
                runtime_seconds=dispatch.runtime_seconds,
            )
        )

    return _extract, _enqueue


def crack_documents_inline(
    shell: Any,
    *,
    domain: str,
    mode: str,
    hash_file: str,
    labels: list[str],
    wordlist: str | None,
    rules_path: str | None = None,
    runtime_seconds: int | None = None,
) -> Any:
    """Crack a group of document hashes in the flow, bounded; its :class:`CrackOutcome` or ``None``.

    The inline lane of the effort rule: the engine this host has (hashcat, or
    John on a Windows host without a compute device) runs the one tier the
    effort resolved, under ``runtime_seconds`` and a scan-control step the
    operator can stop. ``None`` when nothing could run (no wordlist, no engine,
    an unknown mode); an outcome whose ``held_settled`` is False when the run was
    cut short, so the documents it did not recover stay "not attempted".
    """
    from adscan_core.scan_control import scan_control  # noqa: PLC0415
    from adscan_internal.services.cracking.crack_outcome import CrackOutcome  # noqa: PLC0415
    from adscan_internal.services.cracking.engine_selection import (  # noqa: PLC0415
        select_crack_engine,
    )
    from adscan_internal.services.cracking.hash_kind import (  # noqa: PLC0415
        resolve_kind_for_mode,
    )
    from adscan_internal.services.cracking_wordlist_policy import EffortTier  # noqa: PLC0415
    from adscan_internal.services.credential_harvest_record import (  # noqa: PLC0415
        CAPTURE_SHARE_DOCUMENT,
    )

    kind = resolve_kind_for_mode(mode)
    run_command = getattr(shell, "run_command", None)
    if kind is None or not wordlist or run_command is None:
        return None
    try:
        engine = select_crack_engine(shell=shell, command_executor=run_command)
        if engine is None:
            return None
        tier = EffortTier(
            name=os.path.basename(wordlist),
            base_path=wordlist,
            rule_path=rules_path,
            device_class="gpu" if getattr(engine, "name", "") == "hashcat" else "cpu",
        )
        with scan_control().step(
            "share_document_crack",
            label="Cracking protected documents",
            long=True,
            unit="documents",
            total=len(labels),
            domain=domain,
            record_gap=False,
        ) as step:
            result = engine.run(
                tier,
                hash_file,
                hash_kind=kind.value,
                runtime_seconds=runtime_seconds,
                abort_check=step.should_stop,
            )
            stopped = step.should_stop()
    except Exception as exc:  # noqa: BLE001 - one group never stops the review
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    wanted = set(labels)
    recovered = {
        str(label): str(secret)
        for label, secret in dict(getattr(result, "recovered", {}) or {}).items()
        if str(label) in wanted and secret
    }
    return CrackOutcome(
        domain=domain,
        mode=str(mode),
        capture_origin=CAPTURE_SHARE_DOCUMENT,
        accounts=tuple(labels),
        recovered=recovered,
        held_settled=not (getattr(result, "truncated", False) or stopped),
        wordlist=tier.name,
    )


def settle_inline_document_cracks(shell: Any, result: DocumentReadability) -> None:
    """Settle the phase's inline document cracks once its record is written.

    Each outcome goes through the crack-outcome seam the drain uses for a
    background job's result (the shell's ``_settle_document_crack_outcome``), so
    an inline and a background crack land the same way: the protected-document
    record, then the credential checks for each recovered password. Never raises.
    """
    settle = getattr(shell, "_settle_document_crack_outcome", None)
    if not callable(settle):
        return
    for outcome in list(result.inline_outcomes):
        try:
            settle(outcome, feed_candidates=True)
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    result.inline_outcomes.clear()


def record_protected_document(
    shell: Any,
    *,
    domain: str,
    item: UnreadDocument,
    phase: str,
    reviewed_by: str = "",
) -> None:
    """Add or replace one protected document in the record, outside a document phase.

    For a protected Office file met by the artifact phases (an archive's
    contents, a manual review): the record is how a background crack's outcome
    finds its document again. Replaces an entry for the same copy. Never raises.
    """
    try:
        path = Path(
            str(shell._get_workspace_cwd()),
            getattr(shell, "domains_dir", "domains"),
            domain,
            getattr(shell, "smb_dir", "smb"),
            PROTECTED_DOCUMENTS_FILENAME,
        )
        record = _read_json(path)
        documents = [
            doc
            for doc in record.get("documents") or []
            if isinstance(doc, dict) and doc.get("path") != item.path
        ]
        documents.append({**asdict(item), "phase": str(phase), "reviewed_by": str(reviewed_by or "")})
        record["documents"] = documents[-MAX_LISTED_DOCUMENTS:]
        record["total"] = len(documents)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    except Exception as exc:  # noqa: BLE001 - a record write never breaks a review
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def apply_document_crack_outcome(shell: Any, outcome: Any) -> list[dict[str, Any]]:
    """Record a drained document crack on the protected document record.

    Called by the crack-outcome seam (``apply_crack_outcome``) on the foreground
    thread. ``outcome.accounts`` are the documents' labels. Each document the
    job settled gets ``password_recovered`` or, when the job tested its hash,
    ``password_not_recovered``; the password itself is never written to the
    record. Returns, for each recovered document, its record entry plus
    ``secret``, so the drain can hand the password to the credential checks.
    """
    domain = str(getattr(outcome, "domain", "") or "")
    labels = {str(a) for a in getattr(outcome, "accounts", ()) or ()}
    recovered = {str(k): str(v) for k, v in dict(getattr(outcome, "recovered", {}) or {}).items()}
    labels |= set(recovered)
    if not domain or not labels:
        return []
    path = Path(
        str(shell._get_workspace_cwd()),
        getattr(shell, "domains_dir", "domains"),
        domain,
        getattr(shell, "smb_dir", "smb"),
        PROTECTED_DOCUMENTS_FILENAME,
    )
    record = _read_json(path)
    documents = record.get("documents") if isinstance(record.get("documents"), list) else []
    found: list[dict[str, Any]] = []
    changed = False
    for doc in documents:
        if not isinstance(doc, dict):
            continue
        label = str(doc.get("crack_label") or "")
        if label not in labels:
            continue
        if recovered.get(label):
            doc["recovery"] = RECOVERY_PASSWORD_RECOVERED
            found.append({**doc, "secret": recovered[label]})
            changed = True
        elif getattr(outcome, "held_settled", False):
            doc["recovery"] = RECOVERY_PASSWORD_NOT_RECOVERED
            changed = True
    if changed:
        path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return found


def oversize_entry(*, host: str, share: str, remote_path: str, size: int) -> dict[str, Any]:
    """One listing entry for a document above the phase's size cap."""
    return {"host": host, "share": share, "remote_path": remote_path, "size": int(size)}


# --- Operator line, record and declared gap --------------------------------------------


def announce_unread_documents(result: DocumentReadability, *, phase_label: str) -> None:
    """Tell the operator which documents were not read, protected ones by path."""
    if not result.unread_total:
        return
    counts = result.counts
    print_warning(
        f"Share review ({mark_sensitive(phase_label, 'text')}): {result.unread_total:,} of "
        f"{result.documents:,} documents could not be read by the credential scan "
        f"({counts.get(UNREAD_PROTECTED, 0):,} password-protected, "
        f"{counts.get(UNREAD_DAMAGED, 0):,} damaged or incomplete, "
        f"{counts.get(UNREAD_TOO_LARGE, 0):,} above the document size cap). "
        "The report states this as a coverage gap."
    )
    if counts.get(UNREAD_PROTECTED, 0) and result.recovery:
        rec = result.recovery
        print_warning(
            "  Password recovery on the protected documents: "
            f"{rec.get(RECOVERY_QUEUED, 0):,} handed to the background cracking job, "
            f"{rec.get(RECOVERY_FORMAT_NOT_SUPPORTED, 0):,} in a format ADscan cannot recover yet, "
            f"{rec.get(RECOVERY_HASH_NOT_EXTRACTED, 0):,} whose hash could not be extracted, "
            f"{rec.get(RECOVERY_NOT_ATTEMPTED, 0):,} not attempted. "
            "Their contents were not reviewed."
        )
    protected = [item for item in result.unread if item.reason == UNREAD_PROTECTED]
    for item in protected[:20]:
        origin = (
            f"\\\\{item.host}\\{item.share}\\{item.remote_path.replace('/', chr(92))}"
            if item.host and item.share
            else item.path
        )
        print_warning(
            f"  Password-protected {item.format} ({item.protection}"
            f"{', ' + item.recovery.replace('_', ' ') if item.recovery else ''}): "
            f"{mark_sensitive(origin, 'path')}; copy kept at {mark_sensitive(item.path, 'path')}"
        )
    if len(protected) > 20:
        print_warning(
            f"  ... and {counts.get(UNREAD_PROTECTED, 0) - 20:,} more, listed in "
            f"{PROTECTED_DOCUMENTS_FILENAME}."
        )


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def document_reading_coverage_block(state: Mapping[str, Any]) -> dict[str, Any] | None:
    """The ``share_document_reading`` block for a domain, from every phase's record.

    ``None`` when every document every phase had in front of it was read.
    """
    phases = state.get("phases") if isinstance(state, Mapping) else None
    if not isinstance(phases, Mapping):
        return None
    documents = 0
    counts = {UNREAD_PROTECTED: 0, UNREAD_DAMAGED: 0, UNREAD_TOO_LARGE: 0}
    for entry in phases.values():
        if not isinstance(entry, Mapping):
            continue
        try:
            documents += max(0, int(entry.get("documents") or 0))
            raw = entry.get("unread") if isinstance(entry.get("unread"), Mapping) else {}
            for kind in counts:
                counts[kind] += max(0, int(raw.get(kind) or 0))
        except (TypeError, ValueError):
            continue
    unread = sum(counts.values())
    if not unread:
        return None
    return build_resource_coverage(
        stage=STAGE_SHARE_DOCUMENT_READING,
        unit=DOCUMENT_UNIT,
        examined=max(0, documents - unread),
        total=max(documents, unread),
        reason=REASON_DOCUMENTS_UNREADABLE,
        details={UNREAD_DOCUMENTS_KEY: counts},
    )


def record_unread_documents(
    shell: Any,
    *,
    domain: str,
    state_dir: str | os.PathLike[str] | None,
    phase: str,
    result: DocumentReadability,
    reviewed_by: str = "",
) -> dict[str, Any] | None:
    """Record one phase's unread documents and refresh the domain's declared gap.

    The phase's record replaces its earlier one, so a later review that reads
    every document clears its own part of the gap. The protected documents are
    written, with their protection type, to :data:`PROTECTED_DOCUMENTS_FILENAME`
    for a later hash-extraction step. Never raises.

    Returns:
        The coverage block now declared for the domain, or ``None``.
    """
    try:
        state: dict[str, Any] = {"phases": {}}
        state_path = Path(state_dir) / DOCUMENT_READING_STATE_FILENAME if state_dir else None
        protected_path = Path(state_dir) / PROTECTED_DOCUMENTS_FILENAME if state_dir else None
        if state_path is not None:
            state = _read_json(state_path) or {"phases": {}}
            if not isinstance(state.get("phases"), dict):
                state["phases"] = {}
        state["phases"][str(phase)] = {
            "documents": int(result.documents),
            "unread": dict(result.counts),
        }
        if state_path is not None and protected_path is not None:
            state_path.parent.mkdir(parents=True, exist_ok=True)
            state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
            protected = _read_json(protected_path)
            documents = [
                doc
                for doc in protected.get("documents") or []
                if isinstance(doc, dict) and doc.get("phase") != str(phase)
            ]
            # ``reviewed_by`` is the account the review read the share as: a
            # password the background job recovers later reaches the credential
            # checks with the same provenance a share finding has.
            documents.extend(
                {**asdict(item), "phase": str(phase), "reviewed_by": str(reviewed_by or "")}
                for item in result.unread
                if item.reason == UNREAD_PROTECTED
            )
            protected_path.write_text(
                json.dumps(
                    {
                        "note": (
                            "Documents the share review found protected with a password. "
                            "Each copy is kept as evidence. For the Office formats, "
                            "the hash is read in-process and cracking runs at the policy effort "
                            "job recovers it (recovery is updated when the job ends); "
                            "a recovered password feeds the credential checks, but the "
                            "document is not yet opened with it, so its contents stay "
                            "unreviewed."
                        ),
                        "documents": documents[:MAX_LISTED_DOCUMENTS],
                        "total": len(documents),
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        from adscan_internal.services.resource_coverage_recorder import (  # noqa: PLC0415
            clear_stage_coverage,
            record_stage_coverage,
        )

        coverage = document_reading_coverage_block(state)
        if coverage is None:
            clear_stage_coverage(shell, domain, STAGE_SHARE_DOCUMENT_READING)
        else:
            record_stage_coverage(
                shell, domain, coverage, replace_stage=STAGE_SHARE_DOCUMENT_READING
            )
        print_info_debug(
            f"Share document reading recorded: phase={phase} documents={result.documents} "
            f"unread={result.unread_total}"
        )
        return coverage
    except Exception as exc:  # noqa: BLE001 - declaring a gap never breaks the review
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


__all__ = (
    "DOCUMENT_READING_STATE_FILENAME",
    "DOCUMENT_SUFFIXES",
    "DocumentReadability",
    "MAX_LISTED_DOCUMENTS",
    "PROTECTED_DOCUMENTS_FILENAME",
    "UNREAD_DAMAGED",
    "UNREAD_PROTECTED",
    "UNREAD_TOO_LARGE",
    "UnreadDocument",
    "DOCUMENT_HASH_SUBDIR",
    "MAX_HASH_EXTRACTIONS_PER_PHASE",
    "RECOVERY_FORMAT_NOT_SUPPORTED",
    "RECOVERY_HASH_NOT_EXTRACTED",
    "RECOVERY_NOT_ATTEMPTED",
    "RECOVERY_PASSWORD_NOT_RECOVERED",
    "RECOVERY_PASSWORD_RECOVERED",
    "RECOVERY_QUEUED",
    "apply_document_crack_outcome",
    "document_crack_label",
    "office_recovery_hooks",
    "announce_unread_documents",
    "assess_copied_documents",
    "classify_document",
    "document_reading_coverage_block",
    "oversize_entry",
    "record_protected_document",
    "record_unread_documents",
    "recover_protected_documents",
    "CrackHandOff",
    "crack_documents_inline",
    "settle_inline_document_cracks",
)
