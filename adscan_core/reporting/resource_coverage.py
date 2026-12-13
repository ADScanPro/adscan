"""Resource-bounded coverage: the client-facing statement, derived once.

A stage that runs out of memory and stops part-way leaves a result that LOOKS
complete: fewer edges, fewer routes, fewer rows, and nothing to say so. For a
product whose claim is "validated, not estimated", a silently smaller answer is
worse than a crash, because the crash at least told the truth. Under the
Exposure-Validation doctrine a stage that had to stop is a **data gap** in the
same family as ``unsupported``: the deliverable states where the assessment
stopped, and never turns ADscan's own limit into a finding about the client.

This module is the SSOT for that declaration, for every stage that can be bounded
by a resource (collection, graph construction, attack-path discovery, report
rendering, platform ingestion, live computation):

* :func:`build_resource_coverage` turns one stage's stop into the block persisted
  per domain (one entry per stopped stage, see :func:`merge_stage_coverage`);
* :func:`resource_coverage_view` turns that persisted block back into the
  render-ready shape the PDF report and the paid web platform both consume, so
  the two surfaces cannot word the same gap differently; and
* :func:`merge_resource_coverage` folds every domain's block into one
  report-wide view.

Two audiences, two strings, never mixed. The OPERATOR gets the real cause on the
terminal (that is :mod:`adscan_core.memory_guard`'s job). The CLIENT gets the
boundary: which part of the assessment stopped, how far it got, and what that
leaves unproven. The client statement never names the internal reason (memory,
a limit, a host) and never draws a conclusion about the client's directory.

The shape mirrors :mod:`adscan_core.reporting.cracking_coverage`. Pure logic: no
IO, no console, no network. Safe to import from ``adscan_core``, the LITE
runtime, the PRO report renderer and the web backend alike.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core.reporting.i18n.formatting import format_int, format_list
from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE
from adscan_core.reporting.i18n.runtime import (
    active_report_language,
    gettext,
    gettext_noop,
    ngettext,
    pgettext,
    pgettext_noop,
    report_language_scope,
    tr,
    trn,
)
from adscan_core.reporting.i18n.formatting import join_sentences

#: Per-domain key this block is stamped under, in ``technical_report.json`` and
#: in the renderer's ``report_data``. One name, so the writer, the PDF and the web
#: platform cannot drift apart on where the record lives.
RESOURCE_COVERAGE_KEY = "resource_coverage"

#: Machine-readable reason recorded on a stage entry. Never rendered to a client:
#: the reason is an operator diagnosis, the client reads only the boundary.
REASON_MEMORY = "memory"

#: Reason of a stage that stopped at a fixed bound on how much it lists (the
#: file review on a database server or on a host over Windows Remote Management:
#: a listing is read in bounded replies and stops at a total). Like every reason, recorded for a machine consumer only.
REASON_LISTING_LIMIT = "listing_limit"

#: Reason of a file listing that ended before the tree was read whole (the
#: listing of a network share ran out of its time budget or ended on an error).
REASON_LISTING_INCOMPLETE = "listing_incomplete"

#: Reason of a stage that needed the host's one cracking device while another
#: attempt held it, so its bounded wait for it expired. Like every reason,
#: recorded for a machine consumer only: the client reads the boundary, never
#: that ADscan was competing with itself for a GPU.
REASON_DEVICE_BUSY = "device_busy"

#: Reason of a review that stopped copying files once the copies it may hold on
#: the assessing machine at one time reached their bound (the review of file
#: contents on network shares), or that could not keep every file flagged for a
#: manual look. Like every reason, recorded for a machine consumer only.
REASON_DISK_LIMIT = "disk_limit"
#: Password recovery handed to the platform at the end of the scan: it keeps
#: running after this report was written and a new report version states the
#: result (spec 2026-11-20 section 10). Counted in accounts.
REASON_CONTINUES_AFTER_SCAN = "continues_after_scan"
#: The continuation of password recovery after the scan was stopped (an
#: operator stop, or a new assessment of the same workspace) before every
#: wordlist tier ran for every account. Counted in accounts.
REASON_CONTINUATION_STOPPED = "continuation_stopped"
#: The continuation of password recovery after the scan ended before every
#: wordlist tier ran for every account, and nobody stopped it: either its engine
#: recorded that end itself (a tier the cracker could not run, a hash list no
#: longer in the workspace), or the engine never recorded how far it got (it
#: failed to start, or failed) and the worker settled the scan's "continues
#: after the assessment" entry to this reason through
#: :func:`settle_continued_recovery_coverage`. Counted in accounts; the sentence
#: names the accounts left (``total - examined``).
REASON_CONTINUATION_ENDED_EARLY = "continuation_ended_early"

#: Reason of a document review that could not read some of the documents it
#: had in front of it: protected with a password, damaged or incomplete, or
#: larger than the size the review reads. Counted in documents; the entry
#: carries the breakdown under :data:`UNREAD_DOCUMENTS_KEY`.
REASON_DOCUMENTS_UNREADABLE = "documents_unreadable"

#: Key of a :data:`REASON_DOCUMENTS_UNREADABLE` entry holding the breakdown
#: ``{"protected": n, "damaged": n, "too_large": n}`` (since
#: ``technical_report.json`` 2.51), so the sentence is derived in the report
#: language from the fields, never read back from stored English.
UNREAD_DOCUMENTS_KEY = "unread_documents"

#: The kinds of unread document, in the order the sentence names them.
UNREAD_DOCUMENT_KINDS: tuple[str, ...] = ("protected", "damaged", "too_large")

#: Key of a stage entry naming the run that recorded the stop (since
#: ``technical_report.json`` 2.7). A stop of the graph build is not retried by the
#: SAME run (each attempt would climb to the ceiling again); a later run builds
#: normally and clears it. Absent on entries written before 2.7 and when the stop
#: was recorded without a run identity.
RUN_ID_KEY = "run_id"

# --- Stage identifiers --------------------------------------------------------
#
# One id per pipeline stage that can be resource-bounded (spec 2026-11-12 §15.7).
# A caller passes one of these to ``memory_bounded``; an unknown id still renders,
# under the generic label, so a new stage can never produce an empty sentence.

STAGE_COLLECTION = "collection"
STAGE_GRAPH_BUILD = "graph_build"
STAGE_GRAPH_EXPORT = "graph_export"
STAGE_ATTACK_PATHS = "attack_paths"
STAGE_CHOKEPOINT_ANALYSIS = "chokepoint_analysis"
STAGE_REPORT = "report"
STAGE_WEB_INGESTION = "web_ingestion"
STAGE_WEB_LIVE_COMPUTE = "web_live_compute"
#: The work done on a database server after signing in to it (privilege review,
#: command execution, file review), counted in steps.
STAGE_MSSQL_POST_AUTH = "mssql_post_auth"
#: The file review on a database server, counted in files listed.
STAGE_MSSQL_FILE_REVIEW = "mssql_file_review"
#: The file search on a host reached over Windows Remote Management after
#: signing in to it (listing, fetching and reading files), counted in steps.
STAGE_WINRM_POST_AUTH = "winrm_post_auth"
#: The file listing on a host reached over Windows Remote Management, counted
#: in files listed.
STAGE_WINRM_FILE_REVIEW = "winrm_file_review"
#: The review of file CONTENTS on a host reached over Windows Remote Management
#: (fetch the candidate files, read them, keep only what yields evidence),
#: counted in hosts: recorded when a host was read only in part because the
#: copies the review may hold at one time reached their bound, or when files
#: flagged for a manual look could not all be kept.
STAGE_WINRM_CONTENT_REVIEW = "winrm_content_review"
#: The review of file CONTENTS on a database server (fetch the candidate files,
#: read them, keep only what yields evidence), counted in database servers:
#: recorded on the same disk bound as :data:`STAGE_WINRM_CONTENT_REVIEW`.
STAGE_MSSQL_CONTENT_REVIEW = "mssql_content_review"
#: The file review of network shares as a whole (list every share, keep the
#: files worth reading), counted in shares. Recorded when it stopped for memory.
STAGE_SHARE_MAPPING = "share_mapping"
#: The file listing of single network shares, counted in shares: recorded when
#: the listing of some shares was cut short (its bound on kept files, its time
#: budget, an error part-way) while the review as a whole went on.
STAGE_SHARE_FILE_LISTING = "share_file_listing"
#: The review of file contents on network shares (copy the candidate files,
#: read them, keep only what yields evidence), counted in shares: recorded when
#: some shares were read only in part because the copies the review may hold at
#: one time reached their bound, or when files flagged for a manual look could
#: not all be kept.
STAGE_SHARE_CONTENT_REVIEW = "share_content_review"
#: The analysis of the files the review of network shares copied (the
#: credential scan of each file and the parsing of archives and dumps), counted
#: in files: recorded when it stopped within the available memory, with what it
#: found until then kept. Since ``technical_report.json`` 2.50.
STAGE_SHARE_CONTENT_ANALYSIS = "share_content_analysis"
#: The offline recovery of passwords from the hashes the assessment collected,
#: counted in accounts. The host has ONE cracking device, so this stage can be
#: bounded by another attempt holding it (``REASON_DEVICE_BUSY``) rather than by
#: memory or a listing cap.
STAGE_PASSWORD_RECOVERY = "password_recovery"
#: Naming the accounts that can read a share file where two groups overlap
#: only in part, counted in accounts: recorded when more accounts read the
#: file than are named one by one (``share_effective_readers``).
STAGE_SHARE_FILE_READERS = "share_file_readers"
#: The reading of the DOCUMENTS the review of network shares copied (Office,
#: OpenDocument, PDF), counted in documents: recorded when some could not be read
#: because they are protected with a password, damaged or incomplete, or larger
#: than the size the review reads. The credential scanner returns nothing for
#: those, so without this entry they read as reviewed with nothing found. Since
#: ``technical_report.json`` 2.51.
STAGE_SHARE_DOCUMENT_READING = "share_document_reading"
#: The remediation planner's own memory stage (``remediation_plan``): the plan a
#: client generates on demand, and the scan-end pass that surfaces the routes the
#: configure view offers. Neither declares a gap here: a generated plan states
#: its own bound in its result document, and a scan no longer measures remediation
#: (decision 2026-11-28, addendum 2). An entry an older scan recorded under this
#: id renders nothing (:data:`STAGES_WITHOUT_CLIENT_GAP`).
STAGE_REMEDIATION_PLAN = "remediation_plan"

#: The stage the memory sentinel records when it stopped the process outside
#: any memory-bounded stage. It has its own sentence: there is no stage to name.
STAGE_UNKNOWN = "unknown"

# --- Hunting-stage assessment-integrity phase ids (R35) -----------------------
#
# A post-authentication filesystem hunting stage runs under whichever scan phase
# launched it, so its MEMORY stop names no phase of its own. These ids give each
# such stop a scan-phase identity, read by
# ``scan_progress.ASSESSMENT_INTEGRITY_PHASE_IDS`` so ``adscan ci`` exits 3 when
# a stage stopped at the memory ceiling. ONLY a memory stop maps here: a routine
# file-count or disk cap (a bounded listing, a content review that filled its
# disk bound) is a declared coverage gap but keeps the run at exit 0, so its
# stage id is deliberately absent from ``resource_coverage_recorder._STAGE_PHASES``.

#: The database-server review after sign-in (``STAGE_MSSQL_POST_AUTH``).
PHASE_MSSQL_POST_AUTH = "exploitation.mssql_post_auth"
#: The host file search over Windows Remote Management (``STAGE_WINRM_POST_AUTH``).
PHASE_WINRM_POST_AUTH = "exploitation.winrm_post_auth"
#: The file review of network shares as a whole (``STAGE_SHARE_MAPPING``).
PHASE_SHARE_MAPPING = "exploitation.share_mapping"

#: Client-facing name for each stage, written as the subject of a sentence.
_STAGE_LABELS: dict[str, str] = {
    STAGE_COLLECTION: gettext_noop("Directory collection"),
    STAGE_GRAPH_BUILD: gettext_noop("Building the relationship graph"),
    STAGE_GRAPH_EXPORT: gettext_noop("Exporting the relationship graph"),
    STAGE_ATTACK_PATHS: gettext_noop("Attack-path discovery"),
    STAGE_CHOKEPOINT_ANALYSIS: gettext_noop("Choke-point analysis"),
    STAGE_REPORT: gettext_noop("Rendering this report"),
    STAGE_WEB_INGESTION: gettext_noop("Loading the assessment into the platform"),
    STAGE_WEB_LIVE_COMPUTE: gettext_noop("Live attack-path computation"),
    STAGE_MSSQL_POST_AUTH: gettext_noop("The review of a database server after sign-in"),
    STAGE_MSSQL_FILE_REVIEW: gettext_noop("The file review on a database server"),
    STAGE_WINRM_POST_AUTH: gettext_noop(
        "The file search on a host over Windows Remote Management after sign-in"
    ),
    STAGE_WINRM_FILE_REVIEW: gettext_noop("The file review on a host over Windows Remote Management"),
    STAGE_WINRM_CONTENT_REVIEW: gettext_noop(
        "The review of file contents on a host over Windows Remote Management"
    ),
    STAGE_MSSQL_CONTENT_REVIEW: gettext_noop("The review of file contents on a database server"),
    STAGE_SHARE_MAPPING: gettext_noop("The file review of network shares"),
    STAGE_SHARE_FILE_LISTING: gettext_noop("The file listing of network shares"),
    STAGE_SHARE_CONTENT_REVIEW: gettext_noop("The review of file contents on network shares"),
    STAGE_SHARE_CONTENT_ANALYSIS: gettext_noop("The analysis of files copied from network shares"),
    STAGE_SHARE_DOCUMENT_READING: gettext_noop("The reading of documents copied from network shares"),
    STAGE_PASSWORD_RECOVERY: gettext_noop("Offline password recovery"),
    STAGE_SHARE_FILE_READERS: gettext_noop("Naming the accounts that can read a share file"),
    STAGE_REMEDIATION_PLAN: gettext_noop("Measuring the impact of each remediation"),
}

#: Stages whose stop leaves nothing a client reads short, so it is never
#: declared. The choke-point analysis (the dominator cut of
#: ``chokepoint_cardinality``) feeds no surface: the attack paths, the exposure
#: figures, the Tier 2 ratio and the most exposed accounts are all derived
#: without it, and its own ranking is shown nowhere since remediation became a
#: plan generated on demand. A stop of it is the operator's to read on the
#: terminal; a block an older run recorded for it renders nothing. The same holds
#: for the remediation stage: a scan used to measure each fix and declared
#: "Remediation impact partly measured" when that measurement was bounded; the
#: measurement now lives only in a plan generated on demand, so an entry an
#: older scan recorded is no gap of the assessment and renders nothing.
STAGES_WITHOUT_CLIENT_GAP: frozenset[str] = frozenset(
    {STAGE_CHOKEPOINT_ANALYSIS, STAGE_REMEDIATION_PLAN}
)

#: ``scope`` value of a stage in the view (every declared stage leaves the
#: assessment short; the field is kept for the readers of the view).
SCOPE_ASSESSMENT = "assessment"

#: The headline over the declaration.
HEADLINE_ASSESSMENT = gettext_noop("Assessment not completed")
#: The headline when the only stage cut short is password recovery: the rest of
#: the assessment completed, and a headline naming the whole assessment read as
#: if every phase had stopped (15.1.0 release candidate, LITE page 12).
HEADLINE_PASSWORD_RECOVERY = gettext_noop("Password recovery not completed")

#: Label for a stage id this module does not know.
_GENERIC_STAGE_LABEL = gettext_noop("One part of this assessment")

#: The unit a domain collection's DIRECTORY READ counts in. A collection stop
#: in this unit means the directory itself was not read (nothing of the run was
#: committed), so no graph of the domain exists for this run. A collection stop
#: in any other unit (the per-host sweep, ``"hosts"``) leaves the directory read
#: whole: the graph exists and only the host enrichment is declared short.
DIRECTORY_READ_UNIT = "directory objects"

#: The units the bounded stages count in, singular and plural, marked so a count
#: reads in the report language (``pgettext("coverage unit", ...)``). A unit not
#: listed here reads as recorded, and a non-English render records the gap.
_UNIT_FORMS: tuple[tuple[str, str], ...] = (
    (pgettext_noop("coverage unit", "graph element"), pgettext_noop("coverage unit", "graph elements")),
    (pgettext_noop("coverage unit", "share"), pgettext_noop("coverage unit", "shares")),
    (pgettext_noop("coverage unit", "document"), pgettext_noop("coverage unit", "documents")),
    (pgettext_noop("coverage unit", "report document"), pgettext_noop("coverage unit", "report documents")),
    (pgettext_noop("coverage unit", "graph file"), pgettext_noop("coverage unit", "graph files")),
    (pgettext_noop("coverage unit", "file"), pgettext_noop("coverage unit", "files")),
    (pgettext_noop("coverage unit", "step"), pgettext_noop("coverage unit", "steps")),
    (pgettext_noop("coverage unit", "directory analysis"), pgettext_noop("coverage unit", "directory analyses")),
    (pgettext_noop("coverage unit", "collected relationship"), pgettext_noop("coverage unit", "collected relationships")),
    (pgettext_noop("coverage unit", "relationship"), pgettext_noop("coverage unit", "relationships")),
    (pgettext_noop("coverage unit", "directory object"), pgettext_noop("coverage unit", "directory objects")),
    (pgettext_noop("coverage unit", "object"), pgettext_noop("coverage unit", "objects")),
    (pgettext_noop("coverage unit", "host"), pgettext_noop("coverage unit", "hosts")),
    (pgettext_noop("coverage unit", "edge"), pgettext_noop("coverage unit", "edges")),
    (pgettext_noop("coverage unit", "route"), pgettext_noop("coverage unit", "routes")),
    (pgettext_noop("coverage unit", "candidate route"), pgettext_noop("coverage unit", "candidate routes")),
    (pgettext_noop("coverage unit", "candidate action"), pgettext_noop("coverage unit", "candidate actions")),
    (pgettext_noop("coverage unit", "database server"), pgettext_noop("coverage unit", "database servers")),
    (pgettext_noop("coverage unit", "item"), pgettext_noop("coverage unit", "items")),
    (pgettext_noop("coverage unit", "account"), pgettext_noop("coverage unit", "accounts")),
)

#: Root key a reader's graph carries when the build of the domain's graph
#: stopped at the memory ceiling in this session (``graph_runtime``): the graph
#: handed out is empty and is not the domain's graph.
GRAPH_BUILD_STOPPED_FLAG = "build_stopped"

#: Root key of ``attack_graph.json`` stating whether the file is the export of
#: the run that wrote it (``graph_build.export.mark_export_incomplete``).
GRAPH_EXPORT_STATE_KEY = "export_state"


def stage_label(stage: Any) -> str:
    """Return the client-facing name of a stage, never empty.

    Args:
        stage: A ``STAGE_*`` id. An unknown or empty id yields a generic label, so
            a stage added later still renders a complete sentence.
    """

    return gettext(_STAGE_LABELS.get(str(stage or "").strip().lower(), _GENERIC_STAGE_LABEL))


def _non_negative_int(value: Any) -> int | None:
    """Coerce a count to a non-negative int, or ``None`` when absent/unreadable."""

    if value is None or isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return max(number, 0)


def _clean_unit(unit: Any) -> str:
    """Normalize the plural unit noun the stage counts in (``"edges"``)."""

    text = str(unit or "").strip()
    return text or "items"


def _singular(noun: str) -> str:
    """Best-effort singular of a plural unit noun (``edges`` -> ``edge``)."""
    if noun.endswith("ies") and len(noun) > 3:
        return noun[:-3] + "y"
    if noun.endswith("s") and not noun.endswith("ss"):
        return noun[:-1]
    return noun


def _count(number: int, noun: str) -> str:
    """``1 host`` / ``12,000 hosts``, in the report language.

    A listed unit takes its declared singular (``directory analyses`` reads
    ``directory analysis``); any other unit is singularised by rule.
    """
    declared = {plural: singular for singular, plural in _UNIT_FORMS}
    form = (declared.get(noun) or _singular(noun)) if number == 1 else noun
    return f"{format_int(number)} {pgettext('coverage unit', form)}"


def stage_statement(*, stage: Any, unit: Any, examined: Any, total: Any = None) -> str:
    """Render the client sentence for one stopped stage.

    States how far the stage got and what that leaves unproven. Names no cause
    and draws no conclusion about the client's environment.

    Args:
        stage: The ``STAGE_*`` id.
        unit: Plural noun for what the stage counts (``"edges"``, ``"hosts"``).
        examined: How many units the stage finished before it stopped, or
            ``None`` when its progress is not known (the memory sentinel stopped
            a stage that does not count its units).
        total: How many units it had in front of it, when known.
    """

    if str(stage or "").strip().lower() in STAGES_WITHOUT_CLIENT_GAP:
        return ""
    if str(stage or "").strip().lower() == STAGE_UNKNOWN:
        return gettext(
            "The assessment stopped before it finished. Anything it had not "
            "reached was not evaluated, so these results do not show whether it "
            "holds further exposure."
        )
    label = stage_label(stage)
    noun = _clean_unit(unit)
    done = _non_negative_int(examined)
    if done is None:
        return tr(
            "{label} stopped before it finished. Anything it had not reached was "
            "not evaluated, so this assessment does not show whether it holds "
            "further exposure.",
            label=label,
        )
    whole = _non_negative_int(total)
    if whole is not None and whole < done:
        whole = done
    if done == 0:
        return tr(
            "{label} stopped before it could start, so nothing it covers was "
            "evaluated in this assessment.",
            label=label,
        )
    if whole is not None and whole > done:
        rest = whole - done
        if rest == 1:
            remainder = gettext(
                "The last one was not evaluated, so this assessment does not show "
                "whether it holds further exposure."
            )
        else:
            remainder = tr(
                "The other {rest} were not evaluated, so this assessment does "
                "not show whether they hold further exposure.",
                rest=format_int(rest),
            )
        return tr(
            "{label} stopped after {done} of {count}. {remainder}",
            label=label,
            done=format_int(done),
            count=_count(whole, noun),
            remainder=remainder,
        )
    return tr(
        "{label} stopped after {count}. Anything beyond that point was "
        "not evaluated, so this assessment does not show whether it holds further "
        "exposure.",
        label=label,
        count=_count(done, noun),
    )


def stage_scope(stage: Any) -> str:  # noqa: ARG001 - one scope since 2026-12-03
    """What a stopped ``stage`` leaves short: always the assessment.

    Kept as a function (and the view keeps its ``scope`` field) so readers of the
    view need no change. The only "measurement" stage was the scan-end
    remediation measurement, removed on 2026-12-03.
    """
    return SCOPE_ASSESSMENT


def coverage_headline(stages: Iterable[Any]) -> str:
    """The headline over the stopped stages' declaration, in the report language.

    Names what was cut short: password recovery when it is the only stage
    declared, the assessment otherwise.
    """
    names = {str(stage or "").strip().lower() for stage in stages}
    if names == {STAGE_PASSWORD_RECOVERY}:
        return gettext(HEADLINE_PASSWORD_RECOVERY)
    return gettext(HEADLINE_ASSESSMENT)


def _view_summary(stages: list[dict[str, Any]]) -> dict[str, Any]:
    """The view fields every surface reads beside the per-stage list."""
    statements: list[str] = []
    for item in stages:
        if item["statement"] not in statements:
            statements.append(item["statement"])
    return {
        "has_gap": True,
        "statement": join_sentences(statements),
        "headline": coverage_headline(item.get("stage") for item in stages),
        "assessment_incomplete": True,
        "stages": stages,
    }


def unread_documents_counts(entry: Any) -> dict[str, int]:
    """The ``{"protected", "damaged", "too_large"}`` counts an entry carries (zeros when absent)."""
    raw = entry.get(UNREAD_DOCUMENTS_KEY) if isinstance(entry, Mapping) else None
    raw = raw if isinstance(raw, Mapping) else {}
    return {kind: _non_negative_int(raw.get(kind)) or 0 for kind in UNREAD_DOCUMENT_KINDS}


def unread_documents_statement(
    *, protected: int, damaged: int, too_large: int, total: int | None = None
) -> str:
    """The client sentence for documents the share review could not read.

    Names how many and why, never a document, a host or ADscan's own limit as a
    finding: a protected document was not shown to hold nothing, only not read.
    """
    parts: list[str] = []
    if protected > 0:
        parts.append(trn("{n} protected with a password", "{n} protected with a password", protected))
    if damaged > 0:
        parts.append(trn("{n} damaged or incomplete", "{n} damaged or incomplete", damaged))
    if too_large > 0:
        parts.append(
            trn(
                "{n} larger than the size the review reads",
                "{n} larger than the size the review reads",
                too_large,
            )
        )
    unread = max(0, protected) + max(0, damaged) + max(0, too_large)
    if not parts:
        return ""
    whole = _non_negative_int(total)
    if whole is not None and whole > unread:
        lead = trn(
            "The review of file contents on network shares could not read {n} of {total} documents: {kinds}.",
            "The review of file contents on network shares could not read {n} of {total} documents: {kinds}.",
            unread,
            total=format_int(whole),
            kinds=format_list(parts),
        )
    else:
        lead = trn(
            "The review of file contents on network shares could not read {n} document: {kinds}.",
            "The review of file contents on network shares could not read {n} documents: {kinds}.",
            unread,
            kinds=format_list(parts),
        )
    tail = ngettext(
        "Its contents were not evaluated, so this assessment does not show whether it holds further exposure.",
        "Their contents were not evaluated, so this assessment does not show whether they hold further exposure.",
        unread,
    )
    return join_sentences([lead, tail])


def _reason_statement(
    stage: Any,
    reason: Any,
    examined: int | None,
    total: int | None,
    entry: Mapping[str, Any] | None = None,
) -> str:
    """The sentence a stage entry derives from its REASON, or ``""`` when none applies.

    Password recovery that continues after the scan states its own boundary:
    the stage did not stop for a resource, it was handed over or stopped by a
    person. Neither sentence calls a password strong; a password not yet
    recovered is only not shown weak.
    """
    token = str(reason or "").strip().lower()
    if (
        str(stage or "").strip().lower() == STAGE_SHARE_DOCUMENT_READING
        and token == REASON_DOCUMENTS_UNREADABLE
    ):
        counts = unread_documents_counts(entry)
        return unread_documents_statement(**counts, total=total)
    if str(stage or "").strip().lower() != STAGE_PASSWORD_RECOVERY:
        return ""
    accounts = _non_negative_int(total)
    if accounts is None:
        accounts = _non_negative_int(examined) or 0
    if token == REASON_CONTINUES_AFTER_SCAN:
        return trn(
            "Password recovery for {n} account was still running when this report was "
            "written and continues after the assessment. A new version of this report "
            "states what it recovers.",
            "Password recovery for {n} accounts was still running when this report was "
            "written and continues after the assessment. A new version of this report "
            "states what it recovers.",
            accounts,
        )
    if token == REASON_CONTINUATION_ENDED_EARLY:
        # Counted in the accounts LEFT: an entry settled by the worker carries
        # examined 0 (every account), one the engine recorded carries how many
        # accounts it did try with every tier.
        accounts = max(0, accounts - (_non_negative_int(examined) or 0))
        if accounts <= 0:
            return ""
        return trn(
            "Password recovery for {n} account was to continue after the assessment, "
            "but it ended before it could try the remaining wordlist tiers. Its password "
            "was not shown to be strong, only not recovered by the tiers this assessment ran.",
            "Password recovery for {n} accounts was to continue after the assessment, "
            "but it ended before it could try the remaining wordlist tiers. Their passwords "
            "were not shown to be strong, only not recovered by the tiers this assessment ran.",
            accounts,
        )
    if token == REASON_CONTINUATION_STOPPED:
        not_finished = accounts - (_non_negative_int(examined) or 0)
        if not_finished <= 0:
            return ""
        return trn(
            "Password recovery after the assessment was stopped before every wordlist "
            "tier was tried for {n} account. Its password was not shown to be strong, "
            "only not recovered by the tiers that ran.",
            "Password recovery after the assessment was stopped before every wordlist "
            "tier was tried for {n} accounts. Their passwords were not shown to be "
            "strong, only not recovered by the tiers that ran.",
            not_finished,
        )
    return ""


def _recorded_statement(entry: Mapping[str, Any], examined: int | None, total: int | None) -> str:
    """A stage entry's recorded sentence, read in the report language.

    The scan recorded the English this module derived (or a sentence the stage
    wrote itself). An English render keeps the recorded text. Another language
    re-derives it when the recorded text is exactly the English derivation of
    the same fields; a sentence the stage authored itself is kept as recorded.
    """
    recorded = str(entry.get("statement") or "").strip()
    stage = str(entry.get("stage") or "").strip().lower()
    unit = entry.get("unit")
    reason = entry.get("reason")
    if _reason_statement(stage, reason, examined, total, entry):
        if active_report_language() == SOURCE_LANGUAGE:
            return recorded or _reason_statement(stage, reason, examined, total, entry)
        with report_language_scope(SOURCE_LANGUAGE):
            english = _reason_statement(stage, reason, examined, total, entry)
        if recorded and recorded != english:
            return recorded
        return _reason_statement(stage, reason, examined, total, entry)
    if not recorded:
        return stage_statement(stage=stage, unit=unit, examined=examined, total=total)
    if active_report_language() == SOURCE_LANGUAGE:
        return recorded
    with report_language_scope(SOURCE_LANGUAGE):
        english = stage_statement(stage=stage, unit=unit, examined=examined, total=total)
    if recorded != english:
        return recorded
    return stage_statement(stage=stage, unit=unit, examined=examined, total=total)


def _stage_entry(
    *,
    stage: Any,
    unit: Any,
    examined: Any,
    total: Any,
    reason: Any,
    statement: Any = None,
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build one normalized stage entry, statement included.

    ``examined`` is kept as ``None`` when the stage's progress is unknown.
    ``details`` are extra fields a reason's sentence is derived from
    (:data:`UNREAD_DOCUMENTS_KEY`); they never replace a normalized field.
    """

    done = _non_negative_int(examined)
    whole = _non_negative_int(total)
    if whole is not None and done is not None and whole < done:
        whole = done
    extra = {
        str(key): value
        for key, value in dict(details or {}).items()
        if str(key) not in {"stage", "unit", "examined", "total", "reason", "statement"}
    }
    text = (
        str(statement or "").strip()
        or _reason_statement(stage, reason, done, whole, extra)
        or stage_statement(stage=stage, unit=unit, examined=done, total=whole)
    )
    return {
        "stage": str(stage or "").strip().lower(),
        "unit": _clean_unit(unit),
        "examined": done,
        "total": whole,
        "reason": str(reason or REASON_MEMORY).strip().lower() or REASON_MEMORY,
        "statement": text,
        **extra,
    }


def build_resource_coverage(
    *,
    stage: Any,
    unit: Any,
    examined: Any,
    total: Any = None,
    reason: Any = REASON_MEMORY,
    statement: Any = None,
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the ``resource_coverage`` block for one stage that stopped.

    Args:
        stage: The ``STAGE_*`` id of the stage that stopped.
        unit: Plural noun for what it counts (``"edges"``, ``"routes"``).
        examined: Units finished before the stop, or ``None`` when unknown.
        total: Units it had in front of it, when known.
        reason: Machine-readable reason (default :data:`REASON_MEMORY`). Recorded
            for a machine consumer, never rendered to the client.
        statement: The client sentence, when the stage already words its own gap
            (attack-path discovery carries the ``attack_path_coverage`` sentence
            here, so one gap is never stated twice in two ways). Default: the
            sentence :func:`stage_statement` derives.
        details: Extra fields recorded on the entry, from which a reason derives
            its sentence (the unread-document breakdown).

    Returns:
        ``{"complete": False, "stages": [<entry>]}``. Each entry carries the
        statement recorded at scan time, so a later change to the wording here
        never rewrites what an already-delivered report said. Fold further stops
        into it with :func:`merge_stage_coverage`.
    """

    return {
        "complete": False,
        "stages": [
            _stage_entry(
                stage=stage,
                unit=unit,
                examined=examined,
                total=total,
                reason=reason,
                statement=statement,
                details=details,
            )
        ],
    }


def settle_continued_recovery_coverage(report: Any) -> bool:
    """Settle a "continues after the assessment" entry its continuation never replaced.

    The scan records, per domain, that password recovery continues after the
    report (:data:`REASON_CONTINUES_AFTER_SCAN`); the continuation's engine
    replaces that entry when it ends. When the continuation ended without its
    engine recording anything (it could not start, or it failed), the sentence
    would keep telling the client recovery continued. The worker calls this once
    the continuation has ended: every such entry becomes
    :data:`REASON_CONTINUATION_ENDED_EARLY`, its sentence derived from the same
    fields. Mutates ``report`` (a ``technical_report.json`` document); returns
    whether anything changed. Pure, never raises.
    """
    changed = False
    try:
        domains = report.get("domains") if isinstance(report, Mapping) else None
        if not isinstance(domains, Mapping):
            return False
        for entry in domains.values():
            block = entry.get(RESOURCE_COVERAGE_KEY) if isinstance(entry, Mapping) else None
            stages = block.get("stages") if isinstance(block, Mapping) else None
            if not isinstance(stages, list):
                continue
            for index, stage in enumerate(stages):
                if not isinstance(stage, Mapping):
                    continue
                if str(stage.get("stage") or "").strip().lower() != STAGE_PASSWORD_RECOVERY:
                    continue
                if str(stage.get("reason") or "").strip().lower() != REASON_CONTINUES_AFTER_SCAN:
                    continue
                stages[index] = _stage_entry(
                    stage=STAGE_PASSWORD_RECOVERY,
                    unit=stage.get("unit"),
                    examined=stage.get("examined"),
                    total=stage.get("total"),
                    reason=REASON_CONTINUATION_ENDED_EARLY,
                )
                for key, value in stage.items():
                    stages[index].setdefault(key, value)
                changed = True
    except Exception:  # noqa: BLE001 - settling a sentence never breaks the caller
        return changed
    return changed


def _iter_stage_entries(block: Any) -> Iterable[Mapping[str, Any]]:
    """Yield the well-formed stage entries of a persisted block."""

    if not isinstance(block, Mapping):
        return ()
    stages = block.get("stages")
    if not isinstance(stages, (list, tuple)):
        return ()
    return tuple(
        entry
        for entry in stages
        if isinstance(entry, Mapping) and str(entry.get("stage") or "").strip()
    )


def merge_stage_coverage(existing: Any, new: Any) -> dict[str, Any]:
    """Fold a newly stopped stage into a domain's persisted block.

    One entry per stage id. When the same stage stopped twice (a re-run, a
    retried batch), the entry that examined LESS wins: the declaration must
    report the weakest coverage the result actually rests on, never the best.

    Args:
        existing: The block already recorded for the domain, or ``None``.
        new: A block from :func:`build_resource_coverage`.

    Returns:
        A new block; neither input is mutated.
    """

    by_stage: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for block in (existing, new):
        for entry in _iter_stage_entries(block):
            key = str(entry.get("stage") or "").strip().lower()
            candidate = dict(entry)
            current = by_stage.get(key)
            if current is None:
                by_stage[key] = candidate
                order.append(key)
                continue
            if (
                candidate.get(RUN_ID_KEY)
                and current.get(RUN_ID_KEY)
                and candidate.get(RUN_ID_KEY) != current.get(RUN_ID_KEY)
            ):
                # A stop of a later run describes what this result rests on now.
                by_stage[key] = candidate
                continue
            if (_non_negative_int(candidate.get("examined")) or 0) < (
                _non_negative_int(current.get("examined")) or 0
            ):
                by_stage[key] = candidate
    if not order:
        return {"complete": True, "stages": []}
    return {"complete": False, "stages": [by_stage[key] for key in order]}


def replace_stage_coverage(existing: Any, stage: Any, new: Any = None) -> dict[str, Any]:
    """Set (or clear) ONE stage's entry in a domain's block, keeping the others.

    For a stage whose declaration describes its LATEST computation rather than
    the weakest of several (attack-path discovery: a later canonical run that
    completed, or that recovered into a sampled result, replaces a provisional
    stop). :func:`merge_stage_coverage` is the rule for every other stage.

    Args:
        existing: The block already recorded for the domain, or ``None``.
        stage: The ``STAGE_*`` id to set or clear.
        new: A block from :func:`build_resource_coverage` for that stage, or
            ``None`` to remove the stage's entry.

    Returns:
        A new block; ``{"complete": True, "stages": []}`` when nothing remains.
    """

    key = str(stage or "").strip().lower()
    kept = [
        dict(entry)
        for entry in _iter_stage_entries(existing)
        if str(entry.get("stage") or "").strip().lower() != key
    ]
    added = [
        dict(entry)
        for entry in _iter_stage_entries(new)
        if str(entry.get("stage") or "").strip().lower() == key
    ][:1]
    stages = kept + added
    if not stages:
        return {"complete": True, "stages": []}
    return {"complete": False, "stages": stages}


#: Stages whose gap a surface already states through the stage's OWN block, so
#: a renderer that also prints that block leaves them out of the resource
#: coverage note and the gap reads once. Attack-path discovery declares itself
#: through ``attack_path_coverage``; its entry here carries the same sentence for
#: a machine consumer of ``technical_report.json``.
STAGES_DECLARED_ELSEWHERE: frozenset[str] = frozenset({STAGE_ATTACK_PATHS})


def _keep(entry: Mapping[str, Any], exclude_stages: Iterable[str]) -> bool:
    stage = str(entry.get("stage") or "").strip().lower()
    return stage not in exclude_stages and stage not in STAGES_WITHOUT_CLIENT_GAP


def _empty_view() -> dict[str, Any]:
    return {
        "has_gap": False,
        "statement": "",
        "headline": "",
        "assessment_incomplete": False,
        "stages": [],
    }


def resource_coverage_view(
    coverage: Any, *, exclude_stages: Iterable[str] = ()
) -> dict[str, Any]:
    """Return the render-ready view of a persisted ``resource_coverage`` block.

    The one shape the PDF report and the web platform both read.

    Returns a mapping with:
      * ``has_gap`` — whether to surface the declaration at all;
      * ``statement`` — every stopped stage's sentence, in pipeline order;
      * ``headline`` — the title over the declaration (:func:`coverage_headline`):
        "Assessment not completed" unless every stopped stage is a measurement
        over the finished assessment, which the headline then names;
      * ``assessment_incomplete`` — whether any stage leaves the collection, the
        attack paths or the findings short;
      * ``stages`` — one dict per stopped stage (``stage``, ``label``, ``unit``,
        ``examined``, ``total``, ``statement``, ``scope``) for a surface that
        lists them.

    An absent or unreadable block yields ``has_gap=False``: a scan predating this
    record must render exactly as it did, never grow a gap nobody observed.

    ``exclude_stages`` leaves out the stages the surface states through their own
    block (pass :data:`STAGES_DECLARED_ELSEWHERE`), so one gap reads once.
    """

    excluded = frozenset(str(s).strip().lower() for s in exclude_stages)
    entries = [e for e in _iter_stage_entries(coverage) if _keep(e, excluded)]
    if not entries:
        return _empty_view()
    rank = {stage: index for index, stage in enumerate(_STAGE_LABELS)}
    entries.sort(
        key=lambda e: rank.get(str(e.get("stage") or "").strip().lower(), len(rank))
    )
    stages: list[dict[str, Any]] = []
    for entry in entries:
        stage = str(entry.get("stage") or "").strip().lower()
        examined = _non_negative_int(entry.get("examined"))
        total = _non_negative_int(entry.get("total"))
        statement = _recorded_statement(entry, examined, total)
        stages.append(
            {
                "stage": stage,
                "label": stage_label(stage),
                "unit": _clean_unit(entry.get("unit")),
                "examined": examined,
                "total": total,
                "statement": statement,
                "scope": stage_scope(stage),
            }
        )
    return _view_summary(stages)


def merge_resource_coverage(
    domain_entries: Any, *, exclude_stages: Iterable[str] = ()
) -> dict[str, Any]:
    """Fold every domain's recorded block into one report-wide view.

    ``domain_entries`` is either a mapping of domain name to per-domain data (the
    renderer's ``report_data``) or any iterable of per-domain mappings
    (``report_data.values()``). Non-mapping entries and reserved non-domain blocks
    are skipped. Stage entries keep their recorded statements. When more than one
    domain recorded a stop and the domain names are known, each statement names
    its domain, so two figures for the same stage never read as one. No record
    anywhere yields the empty view, so a report without a bounded stage renders
    unchanged.
    """

    excluded = frozenset(str(s).strip().lower() for s in exclude_stages)
    if isinstance(domain_entries, Mapping):
        pairs = [(str(name), data) for name, data in domain_entries.items()]
    else:
        pairs = [("", data) for data in (domain_entries or ())]
    per_domain: list[tuple[str, list[Mapping[str, Any]]]] = []
    for name, data in pairs:
        if not isinstance(data, Mapping):
            continue
        entries = [
            e
            for e in _iter_stage_entries(data.get(RESOURCE_COVERAGE_KEY))
            if _keep(e, excluded)
        ]
        if entries:
            per_domain.append((name, entries))
    if not per_domain:
        return _empty_view()
    name_them = len(per_domain) > 1 and all(name for name, _ in per_domain)
    stages: list[dict[str, Any]] = []
    for name, entries in per_domain:
        view = resource_coverage_view({"complete": False, "stages": entries})
        for item in view["stages"]:
            item = dict(item)
            item["domain"] = name
            if name_them:
                text = item["statement"]
                item["statement"] = tr("In {domain}, {statement}", domain=name, statement=f"{text[:1].lower()}{text[1:]}")
            stages.append(item)
    return _view_summary(stages)


# --- "This domain's graph is not available" ------------------------------------
#
# The ONE predicate every reader of a domain's graph consults before it computes
# a figure from it. A build stopped at the memory ceiling leaves no graph, and a
# directory read stopped at the ceiling leaves no inventory of this run to build
# one from. A reader that went ahead would compute over an empty (or earlier)
# graph and state "0 routes" or a clean score: a stop read as a complete result.
# What the reader does instead is declare its own stage not evaluated, naming the
# upstream stage, through :func:`not_evaluated_statement`.


def stamp_stop_run(block: Any, run_id: Any) -> Any:
    """``block`` with every stage entry naming ``run_id`` (a new block; ``block``
    is returned unchanged when ``run_id`` is empty or the block is unreadable)."""
    run = str(run_id or "").strip()
    if not run or not isinstance(block, Mapping):
        return block
    stamped = dict(block)
    stamped["stages"] = [
        {**dict(entry), RUN_ID_KEY: run} for entry in _iter_stage_entries(block)
    ]
    return stamped


def stopped_in_run(coverage: Any, stage: Any, run_id: Any) -> bool:
    """Whether ``coverage`` holds a stop of ``stage`` recorded by run ``run_id``."""
    run = str(run_id or "").strip()
    key = str(stage or "").strip().lower()
    if not run:
        return False
    return any(
        str(entry.get("stage") or "").strip().lower() == key
        and str(entry.get(RUN_ID_KEY) or "") == run
        for entry in _iter_stage_entries(coverage)
    )


def graph_unavailable_stage(coverage: Any = None, *, graph: Any = None) -> str:
    """The upstream stage that left a domain without a graph, or ``""``.

    Args:
        coverage: The domain's persisted ``resource_coverage`` block (from the
            session's ``domains_data`` or ``technical_report.json``).
        graph: The graph a reader was handed, when it has one: the empty graph a
            stopped build hands out carries :data:`GRAPH_BUILD_STOPPED_FLAG`, and
            a file another run left behind carries ``export_state.current`` false.

    Returns:
        :data:`STAGE_GRAPH_BUILD` when the build stopped (or the graph handed out
        says so; a file marked not current names the stage recorded on it),
        :data:`STAGE_COLLECTION` when the directory read stopped, else
        ``""`` (the graph is available). A host-sweep stop is not a missing graph:
        the directory was read whole and the sweep's gap is declared on its own.
    """
    if isinstance(graph, Mapping):
        if graph.get(GRAPH_BUILD_STOPPED_FLAG):
            return STAGE_GRAPH_BUILD
        state = graph.get(GRAPH_EXPORT_STATE_KEY)
        if isinstance(state, Mapping) and state.get("current") is False:
            stage = str(state.get("stage") or "").strip().lower()
            known = {STAGE_COLLECTION, STAGE_GRAPH_BUILD, STAGE_GRAPH_EXPORT}
            return stage if stage in known else STAGE_GRAPH_BUILD
    found = ""
    for entry in _iter_stage_entries(coverage):
        stage = str(entry.get("stage") or "").strip().lower()
        if stage == STAGE_GRAPH_BUILD:
            return STAGE_GRAPH_BUILD
        if stage == STAGE_COLLECTION and _clean_unit(entry.get("unit")) == DIRECTORY_READ_UNIT:
            found = STAGE_COLLECTION
    return found


#: What each downstream stage would have shown, for the not-evaluated sentence.
_STAGE_SUBJECT: dict[str, str] = {
    STAGE_ATTACK_PATHS: gettext_noop("attack paths"),
    STAGE_WEB_LIVE_COMPUTE: gettext_noop("attack paths"),
}


def not_evaluated_statement(stage: Any, upstream: Any) -> str:
    """The client sentence for a stage that did not run because ``upstream`` stopped.

    Names the boundary, never the cause, and never reads as a result: "0 routes"
    is a measurement, this is the absence of one.

    Args:
        stage: The ``STAGE_*`` id that did not run (``attack_paths``).
        upstream: The ``STAGE_*`` id whose stop left it without input.
    """
    label = stage_label(stage)
    before = stage_label(upstream)
    before = before[:1].lower() + before[1:]
    subject = gettext(_STAGE_SUBJECT.get(str(stage or "").strip().lower(), gettext_noop("further exposure")))
    return tr(
        "{label} did not run, because {before} stopped before it finished. "
        "This assessment therefore does not show whether the domain holds {subject}.",
        label=label,
        before=before,
        subject=subject,
    )


__all__ = [
    "DIRECTORY_READ_UNIT",
    "RUN_ID_KEY",
    "stamp_stop_run",
    "stopped_in_run",
    "GRAPH_BUILD_STOPPED_FLAG",
    "GRAPH_EXPORT_STATE_KEY",
    "graph_unavailable_stage",
    "not_evaluated_statement",
    "REASON_CONTINUATION_ENDED_EARLY",
    "REASON_CONTINUATION_STOPPED",
    "REASON_CONTINUES_AFTER_SCAN",
    "REASON_DISK_LIMIT",
    "REASON_DOCUMENTS_UNREADABLE",
    "UNREAD_DOCUMENTS_KEY",
    "UNREAD_DOCUMENT_KINDS",
    "unread_documents_counts",
    "unread_documents_statement",
    "REASON_LISTING_INCOMPLETE",
    "REASON_LISTING_LIMIT",
    "REASON_MEMORY",
    "RESOURCE_COVERAGE_KEY",
    "STAGE_ATTACK_PATHS",
    "STAGE_CHOKEPOINT_ANALYSIS",
    "STAGE_MSSQL_CONTENT_REVIEW",
    "STAGE_MSSQL_FILE_REVIEW",
    "STAGE_MSSQL_POST_AUTH",
    "STAGE_SHARE_CONTENT_ANALYSIS",
    "STAGE_SHARE_CONTENT_REVIEW",
    "STAGE_SHARE_DOCUMENT_READING",
    "STAGE_SHARE_FILE_LISTING",
    "STAGE_SHARE_MAPPING",
    "STAGE_COLLECTION",
    "STAGE_GRAPH_BUILD",
    "STAGE_GRAPH_EXPORT",
    "STAGE_REPORT",
    "STAGE_WINRM_CONTENT_REVIEW",
    "STAGE_WINRM_FILE_REVIEW",
    "STAGE_WINRM_POST_AUTH",
    "STAGE_UNKNOWN",
    "STAGE_WEB_INGESTION",
    "STAGE_WEB_LIVE_COMPUTE",
    "STAGES_DECLARED_ELSEWHERE",
    "STAGES_WITHOUT_CLIENT_GAP",
    "SCOPE_ASSESSMENT",
    "HEADLINE_ASSESSMENT",
    "coverage_headline",
    "stage_scope",
    "build_resource_coverage",
    "merge_resource_coverage",
    "merge_stage_coverage",
    "replace_stage_coverage",
    "settle_continued_recovery_coverage",
    "resource_coverage_view",
    "stage_label",
    "stage_statement",
]
