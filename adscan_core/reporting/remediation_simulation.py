"""The remediation simulation contract the engine, the worker and the web share.

Spec ``docs/superpowers/specs/2026-11-28-remediation-planning-by-graph-cut-design.md``
§ 10 (the planner contract). A client selects remediation actions (by the
``actions[].id`` of the stamped ``remediation_plan`` block) and asks what their
directory would look like with those changes made. The engine answers by
rebuilding the attack graph under the selection and recomputing the canonical
domain listing (``adscan_internal.pro.services.remediation_planner``); this module is
the part every layer needs without importing the engine:

* the request document (:func:`normalize_request`) and its digest
  (:func:`request_digest`), keyed on the workspace's scan record and on the
  attack graph that scan left (:func:`basis_fingerprint`), so a simulation of
  an older scan, or of this scan before password recovery changed its graph, is
  never served as the current one; :func:`basis_change` says which of the two
  happened, so the client is told the right reason;
* where the request and the result live INSIDE the logical workspace
  (:func:`result_relpath`, :func:`request_relpath`), under ``deliverables/``,
  which every scan keeps (``adscan_core.workspace_retention``);
* the job record the web backend and the host worker exchange through Redis
  (:func:`job_key`, the ``JOB_*`` statuses) and the worker task name.

The result document is ``adscan.remediation_simulation/1``
(``adscan_core/engagement/schemas/remediation_simulation.v1.json``); its one
writer is ``adscan_internal.pro.cli.remediation_simulate``.

Stdlib only: the web backend and the host Celery worker import it.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from adscan_core.workspace_locks import WORKSPACE_IN_USE_TITLE as _WORKSPACE_IN_USE_TITLE

#: The request document's schema tag (also what the CLI's ``--plan`` file carries).
REQUEST_SCHEMA = "adscan.remediation_simulation_request/1"

#: The result document's schema tag (``contract.schema_tag("remediation_simulation")``).
RESULT_SCHEMA = "adscan.remediation_simulation/1"

#: The on-demand PLAN result's schema tag (spec § 2.5). Distinct from a single
#: what-if (``RESULT_SCHEMA``): the complete verified curve under a profile. The
#: JSON schema (``remediation_plan_result.v1.json``) and its version lock are the
#: output-contract owner's; this is the shared tag the writer and the web read.
RESULT_PLAN_SCHEMA = "adscan.remediation_plan_result/1"

#: The bars a simulation can be asked about (spec § 4.4): the domain object, or
#: every stamped Tier 0 target.
BAR_DOMAIN = "domain"
BAR_TIER0 = "tier0"
BARS: tuple[str, ...] = (BAR_DOMAIN, BAR_TIER0)

#: What a request may ask for besides the projection itself. ``WANT_PLAN`` is the
#: complete, unbudgeted remediation curve under a constraints profile (spec § 3.1):
#: the on-demand plan job, distinct from the single what-if a bare projection is.
WANT_PROJECTION = "projection"
WANT_NEXT_BEST = "next_best"
WANT_MINIMUM_SET = "minimum_set"
WANT_PLAN = "plan"
WANTS: tuple[str, ...] = (WANT_PROJECTION, WANT_NEXT_BEST, WANT_MINIMUM_SET, WANT_PLAN)

#: Result statuses (spec § 10.3). ``stopped``: the projection was not finished
#: (a stop or the memory boundary); it then carries no projection and no claim.
STATUS_DONE = "done"
STATUS_STOPPED = "stopped"

#: Why a selected action was refused (``refused[].reason``).
REFUSED_INHERENT = "inherent"
REFUSED_NOT_REMEDIABLE = "not_remediable"
REFUSED_CANNOT_CHANGE = "cannot_change"
REFUSED_NOT_OFFERED = "not_offered"

#: Most residual and revealed routes a result lists (each list also carries its
#: full count, so the cap is visible).
ROUTE_LIST_CAP = 25

#: Bounds the request validator enforces, so a request cannot ask the worker
#: for an unbounded amount of work.
MAX_SELECTED_ACTIONS = 200
MAX_ACTION_ID_LENGTH = 2048

#: ``deliverables/remediation_simulations/`` inside the LOGICAL workspace: kept
#: by every scan and every promotion (``workspace_retention.DELIVERABLES_DIRNAME``),
#: removed with the workspace.
SIMULATIONS_DIR = ("deliverables", "remediation_simulations")
REQUESTS_SUBDIR = "requests"

#: ``deliverables/remediation_plans/`` inside the LOGICAL workspace: where the
#: on-demand plan result lives (same retention guarantee as a simulation result).
PLANS_DIR = ("deliverables", "remediation_plans")

#: The technical report: a workspace without one has no scan to plan against.
TECHNICAL_REPORT_FILENAME = "technical_report.json"
#: The scan-end record (one writer, ``write_scan_summary``, at the end of a
#: scan): what identifies the scan record a basis belongs to.
SCAN_SUMMARY_FILENAME = "scan_summary.json"
#: Per-domain exports a plan is computed from (the attack graph and its
#: memberships sidecar). Their content, not their file stat, is the basis.
BASIS_DOMAIN_EXPORTS: tuple[str, ...] = ("attack_graph.json", "memberships.json")
#: Root keys of an export that change on every write without changing what it
#: describes (the build clock, the run that stamped coverage). A rewrite that
#: changes only these is the same graph, so it never invalidates a plan.
BASIS_VOLATILE_EXPORT_KEYS: tuple[str, ...] = ("generated_at", "coverage_run_id")
#: The basis of a workspace with no report yet.
BASIS_NONE = "none"
#: :func:`basis_change` verdicts.
BASIS_SAME = "same"
BASIS_NEW_SCAN = "new_scan"
BASIS_UPDATED = "updated"

#: The two things a job can be asked for, each with its own verb, result document
#: and directory. ``plan``: the complete verified plan the engine chooses
#: (``adscan remediation plan`` -> ``remediation_plan_result/1``). ``simulation``:
#: the what-if of exactly the changes the client selected (``adscan remediation
#: simulate`` -> ``remediation_simulation/1``). A request is a plan request when
#: its ``want`` holds ``plan``; nothing else decides it.
JOB_KIND_PLAN = "plan"
JOB_KIND_SIMULATION = "simulation"
JOB_KINDS: tuple[str, ...] = (JOB_KIND_PLAN, JOB_KIND_SIMULATION)

#: The host worker task that runs one queued simulation.
TASK_NAME = "adscan.remediation_simulation.run"

#: Job statuses of the record the backend writes and the worker advances.
JOB_QUEUED = "queued"
JOB_RUNNING = "running"
JOB_DONE = "done"
JOB_STOPPED = "stopped"
JOB_FAILED = "failed"
JOB_STATUSES: tuple[str, ...] = (JOB_QUEUED, JOB_RUNNING, JOB_DONE, JOB_STOPPED, JOB_FAILED)
JOB_TERMINAL: frozenset[str] = frozenset({JOB_DONE, JOB_STOPPED, JOB_FAILED})

#: Why a job failed (``job.error_code``), worded by the surface that shows it.
#: ``stale_basis``: a NEWER SCAN replaced the record the request was made for.
JOB_ERROR_STALE = "stale_basis"
#: ``basis_updated``: the same scan, whose attack graph changed after the request
#: (password recovery recovered a password, a route was re-run). Never worded as
#: a newer scan: there is none.
JOB_ERROR_UPDATED = "basis_updated"
JOB_ERROR_ENGINE = "engine_failed"
JOB_ERROR_NO_RESULT = "no_result"
JOB_ERROR_QUEUE = "not_queued"
#: Another ADscan run held the workspace's exclusive lock. A plan or simulation
#: no longer takes that lock (``adscan_core.cli_catalog.WORKSPACE_READER_COMMANDS``),
#: so this means an engine image older than that change, or a writer-only step.
JOB_ERROR_WORKSPACE_BUSY = "workspace_busy"
#: The engine ran past the worker's time limit for one plan or simulation.
JOB_ERROR_TIMEOUT = "timed_out"

#: The launcher's "workspace held by another run" panel title, read by the
#: worker in the captured output (SSOT in ``adscan_core.workspace_locks``).
WORKSPACE_IN_USE_TITLE = _WORKSPACE_IN_USE_TITLE

#: How long a job record lives in Redis. The result itself lives in the workspace.
JOB_TTL_SECONDS = 24 * 3600

#: Engine exit code for a request made for an older scan of the workspace.
EXIT_STALE_BASIS = 4
#: Engine exit code for a request whose scan is current but whose attack graph
#: changed after it was made (or while the plan ran).
EXIT_BASIS_UPDATED = 5

_JOB_KEY_PREFIX = "adscan:remediation_simulation:job:"


class SimulationRequestError(ValueError):
    """A request document the engine refuses (wrong shape, unknown bar, too large)."""


def _string_list(value: Any, *, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise SimulationRequestError(f"{field} must be a list")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise SimulationRequestError(f"{field} holds a value that is not an action id")
        text = item.strip()
        if len(text) > MAX_ACTION_ID_LENGTH:
            raise SimulationRequestError(f"{field} holds an action id that is too long")
        out.append(text)
    return sorted(set(out))


def normalize_request(raw: Mapping[str, Any]) -> dict[str, Any]:
    """The canonical form of a simulation request (spec § 10.2).

    Sorted, de-duplicated action ids, a known bar, ``want`` always holding
    ``projection``. Two requests that differ only in order or duplicates
    normalize to the same document, so they share a digest and a cached result.

    ``accepted_risk`` is echoed for the digest (spec § 10.2) and not applied: an
    accepted-risk record is a platform record, read from there in a later phase.

    Raises:
        SimulationRequestError: The request is malformed.
    """
    if not isinstance(raw, Mapping):
        raise SimulationRequestError("the request must be a JSON object")
    domain = str(raw.get("domain") or "").strip().lower()
    if not domain:
        raise SimulationRequestError("domain is required")
    bar = str(raw.get("bar") or BAR_DOMAIN).strip().lower()
    if bar not in BARS:
        raise SimulationRequestError(f"bar must be one of {', '.join(BARS)}")
    selected = _string_list(raw.get("selected_action_ids"), field="selected_action_ids")
    cannot_change = _string_list(raw.get("cannot_change"), field="cannot_change")
    applicable = _string_list(raw.get("applicable_action_ids"), field="applicable_action_ids")
    mitigations = _string_list(raw.get("mitigation_action_ids"), field="mitigation_action_ids")
    kept_instances = _string_list(raw.get("kept_instance_keys"), field="kept_instance_keys")
    if (
        len(selected) > MAX_SELECTED_ACTIONS
        or len(cannot_change) > MAX_SELECTED_ACTIONS
        or len(applicable) > MAX_SELECTED_ACTIONS
        or len(mitigations) > MAX_SELECTED_ACTIONS
        or len(kept_instances) > MAX_SELECTED_ACTIONS
    ):
        raise SimulationRequestError(f"at most {MAX_SELECTED_ACTIONS} actions per list")
    accepted = raw.get("accepted_risk") or []
    if not isinstance(accepted, list) or not all(isinstance(a, Mapping) for a in accepted):
        raise SimulationRequestError("accepted_risk must be a list of objects")
    if len(accepted) > MAX_ACCEPTED_RISK_RECORDS:
        raise SimulationRequestError(f"at most {MAX_ACCEPTED_RISK_RECORDS} accepted-risk records")
    accepted_norm = sorted(
        (_accepted_record(a) for a in accepted),
        key=lambda a: (a["scope"], a["id"], a.get("finding_key", "")),
    )
    want_raw = raw.get("want") or [WANT_PROJECTION]
    if not isinstance(want_raw, (list, tuple)):
        raise SimulationRequestError("want must be a list")
    want = {str(w).strip().lower() for w in want_raw}
    unknown = want - set(WANTS)
    if unknown:
        raise SimulationRequestError(f"want holds an unknown value: {sorted(unknown)[0]}")
    want.add(WANT_PROJECTION)
    basis = str(raw.get("basis") or "")
    normalized = {
        "schema": REQUEST_SCHEMA,
        "domain": domain,
        "bar": bar,
        "selected_action_ids": selected,
        "cannot_change": cannot_change,
        "accepted_risk": accepted_norm,
        "want": [w for w in WANTS if w in want],
        "basis": basis,
    }
    # The constraints PROFILE behind a plan request, by digest: the resolved
    # ``cannot_change`` ids already drive the engine, so this only keys the plan to
    # its profile (two plans under different profiles get different digests).
    # Echoed only when present, so an existing simulation request is byte-identical
    # and keeps its cached result.
    profile_digest = str(raw.get("profile_digest") or "").strip()
    if profile_digest:
        normalized["profile_digest"] = profile_digest
    # A PLAN request's chosen methods: for each step the client configured, the
    # change they marked as the one they can make (the other methods of that step
    # travel in ``cannot_change``, as their decision). The engine reads these only
    # to notice a chosen method it does not offer for this scan, in which case it
    # lifts that step's exclusions and says so, so a stale choice never leaves a
    # route open under the client's name. Echoed only when present (the same
    # digest rule as ``profile_digest``).
    if applicable:
        normalized["applicable_action_ids"] = applicable
    # The MITIGATIONS the client ticked (hardening that raises the bar and closes
    # nothing): never a candidate of the plan, never in ``cannot_change``. The
    # plan reports them as applied, with the finding still open. Echoed only
    # when present (the same digest rule).
    if mitigations:
        normalized["mitigation_action_ids"] = mitigations
    # The instances the client marked "must stay" inside a change (a delegation
    # target that has to remain). Their actions already travel in
    # ``cannot_change``; this records the decision so the plan can echo it.
    # Echoed only when present (the same digest rule).
    if kept_instances:
        normalized["kept_instance_keys"] = kept_instances
    return normalized


#: The longest note a client can leave on an object they keep as accepted risk,
#: and the most records one request carries.
MAX_ACCEPTED_REASON_LENGTH = 300
MAX_ACCEPTED_RISK_RECORDS = 2000


def _accepted_record(raw: Mapping[str, Any]) -> dict[str, Any]:
    """One accepted-risk record of a request, in canonical form.

    ``scope`` and ``id`` as always. A plan request may also say which object the
    client kept (``label``, ``finding_key``), the changes that decision excludes
    (``action_ids``) and the client's own one-line ``reason``, which the plan
    repeats beside every route that decision leaves open. Each is echoed only
    when present, so a request without them keeps its digest.
    """
    record: dict[str, Any] = {"scope": str(raw.get("scope") or ""), "id": str(raw.get("id") or "")}
    for name in ("finding_key", "label"):
        text = str(raw.get(name) or "").strip()
        if text:
            record[name] = text[:MAX_ACTION_ID_LENGTH]
    reason = " ".join(str(raw.get("reason") or "").split())
    if reason:
        record["reason"] = reason[:MAX_ACCEPTED_REASON_LENGTH]
    action_ids = _string_list(raw.get("action_ids"), field="accepted_risk.action_ids")
    if action_ids:
        record["action_ids"] = action_ids
    return record


def request_kind(request: Mapping[str, Any]) -> str:
    """``plan`` when the request asks for the complete plan, else ``simulation``."""
    want = request.get("want") if isinstance(request, Mapping) else None
    if isinstance(want, (list, tuple)) and WANT_PLAN in {str(w).strip().lower() for w in want}:
        return JOB_KIND_PLAN
    return JOB_KIND_SIMULATION


def result_relpath_for(kind: str, digest: str) -> str:
    """Workspace-relative path of the result document of a job of ``kind``."""
    return plan_result_relpath(digest) if kind == JOB_KIND_PLAN else result_relpath(digest)


def _canonical_hash(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _scan_token(workspace: Path) -> str:
    """Which scan record the workspace holds: from its scan-end record.

    ``scan_summary.json`` is written once, when a scan ends (a continuation, a
    kit render and a plan never write it), so its identity changes with a new
    scan and with nothing else: the platform scan id when the scan ran on the
    platform, and the moment the scan ended. A workspace without it (scanned
    before the record existed, or an interrupted run) has the token ``noscan``.
    """
    try:
        summary = json.loads((workspace / SCAN_SUMMARY_FILENAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "noscan"
    if not isinstance(summary, Mapping):
        return "noscan"
    origin = summary.get("scan_origin")
    scan_id = origin.get("scan_id") if isinstance(origin, Mapping) else None
    identity = {"scan_id": scan_id or None, "scanned_at": summary.get("scanned_at") or None}
    if not any(identity.values()):
        return "noscan"
    return _canonical_hash(identity)[:16]


#: Content digest of one export, memoised on the file's identity (device, inode,
#: modification time, size): a backend that asks for the basis on every poll
#: re-reads a file only when it was rewritten. Bounded: a workspace has a few.
_EXPORT_DIGEST_CACHE: dict[str, tuple[tuple[int, int, int, int], str]] = {}
_EXPORT_DIGEST_CACHE_MAX = 512


def _export_digest(path: Path) -> str:
    """What one export describes, ignoring the keys that change on every write.

    The exports are streamed one root key, one node and one edge per line
    (``graph_build.export``), so the digest is taken line by line in constant
    memory, skipping the lines of the volatile root keys. A file written in
    another layout (an older build's ``json.dump``) is hashed whole: correct,
    only less forgiving of a rewrite.
    """
    try:
        st = path.stat()
    except OSError:
        return "-"
    key = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
    cached = _EXPORT_DIGEST_CACHE.get(str(path))
    if cached is not None and cached[0] == key:
        return cached[1]
    volatile = tuple(f'"{name}":'.encode("utf-8") for name in BASIS_VOLATILE_EXPORT_KEYS)
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for line in handle:
                if line.lstrip().startswith(volatile):
                    continue
                digest.update(line)
    except OSError:
        return "-"
    value = digest.hexdigest()
    if len(_EXPORT_DIGEST_CACHE) >= _EXPORT_DIGEST_CACHE_MAX:
        _EXPORT_DIGEST_CACHE.clear()
    _EXPORT_DIGEST_CACHE[str(path)] = (key, value)
    return value


def _graph_token(workspace: Path) -> str:
    """The attack graphs the scan left, per domain, as one digest."""
    parts: list[list[str]] = []
    domains = workspace / "domains"
    try:
        entries = sorted(p for p in domains.iterdir() if p.is_dir() and not p.is_symlink())
    except OSError:
        entries = []
    for directory in entries:
        digests = [name + "=" + _export_digest(directory / name) for name in BASIS_DOMAIN_EXPORTS
                   if (directory / name).is_file()]
        if digests:
            parts.append([directory.name.lower(), *digests])
    return _canonical_hash(parts)[:16]


def basis_fingerprint(workspace_dir: str | os.PathLike[str]) -> str:
    """Which scan record, and which state of it, a simulation is keyed on.

    ``<scan>.<graph>``: the scan the workspace holds (its scan-end record) and
    the content of the attack graph that scan left (each domain's
    ``attack_graph.json`` and ``memberships.json``, without the keys that change
    on every write). What a plan is computed from is that graph, so:

    * a new scan changes the first part (and :func:`basis_change` says
      ``new_scan``);
    * password recovery that recovered a password, or a route run after the
      scan, changes the graph and only the second part (``updated``);
    * a rewrite that leaves the graph as it was (the deliverable kit restamping
      ``technical_report.json``, recovery declaring how far it got, a re-export
      of the same graph) changes nothing, so a plan made meanwhile stays valid.

    The file stat of ``technical_report.json`` was the key until 15.1.0, and
    every one of those rewrites discarded a valid plan as if a newer scan had
    replaced it. ``none`` when the workspace has no report yet.
    """
    workspace = Path(workspace_dir)
    if not (workspace / TECHNICAL_REPORT_FILENAME).is_file():
        return BASIS_NONE
    return f"{_scan_token(workspace)}.{_graph_token(workspace)}"


def basis_change(previous: str, current: str) -> str:
    """How the workspace moved from the basis ``previous`` to ``current``.

    :data:`BASIS_SAME`, :data:`BASIS_NEW_SCAN` (another scan record) or
    :data:`BASIS_UPDATED` (the same scan, its graph changed). A basis written in
    an older format (the report stat) cannot say which, so it reads as
    ``updated``: never a claim that a newer scan exists.
    """
    old, new = str(previous or ""), str(current or "")
    if old == new:
        return BASIS_SAME
    old_scan, _, old_graph = old.partition(".")
    new_scan, _, new_graph = new.partition(".")
    if not old_graph or not new_graph or BASIS_NONE in (old, new):
        return BASIS_UPDATED
    return BASIS_UPDATED if old_scan == new_scan else BASIS_NEW_SCAN


def stale_error_code(previous: str, current: str) -> str:
    """The job ``error_code`` for a basis that moved (see :func:`basis_change`)."""
    return JOB_ERROR_STALE if basis_change(previous, current) == BASIS_NEW_SCAN else JOB_ERROR_UPDATED


def stale_exit_code(previous: str, current: str) -> int:
    """The engine exit code for a basis that moved (see :func:`basis_change`)."""
    return EXIT_STALE_BASIS if basis_change(previous, current) == BASIS_NEW_SCAN else EXIT_BASIS_UPDATED


def request_digest(request: Mapping[str, Any], basis: str) -> str:
    """The digest naming a request's result file: request (normalized) plus basis."""
    canonical = dict(request)
    canonical["basis"] = str(basis)
    text = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def _validated_digest(digest: str) -> str:
    text = str(digest or "")
    if len(text) != 32 or any(c not in "0123456789abcdef" for c in text):
        raise ValueError("not a simulation digest")
    return text


def result_relpath(digest: str) -> str:
    """Workspace-relative path of the result document for ``digest``."""
    return "/".join((*SIMULATIONS_DIR, f"{_validated_digest(digest)}.json"))


def request_relpath(digest: str) -> str:
    """Workspace-relative path of the request document for ``digest``."""
    return "/".join((*SIMULATIONS_DIR, REQUESTS_SUBDIR, f"{_validated_digest(digest)}.json"))


def plan_result_relpath(digest: str) -> str:
    """Workspace-relative path of the on-demand plan result for ``digest`` (spec § 2.5)."""
    return "/".join((*PLANS_DIR, f"{_validated_digest(digest)}.json"))


def plan_progress_relpath(digest: str) -> str:
    """Workspace-relative path of a RUNNING plan's progress note for ``digest``.

    A few bytes the engine rewrites as the plan advances (``{"phase", "done",
    "total", "at"}``) and removes when it writes the result. It lives beside the
    result, inside the workspace, because that is the one place the engine (in
    its container) and the backend both see; the job record in Redis is written
    by the worker, which only learns the outcome.
    """
    return "/".join((*PLANS_DIR, f"{_validated_digest(digest)}.progress.json"))


#: The phases of a plan job, in order (``plan_progress_relpath``'s ``phase``).
PLAN_PHASES: tuple[str, ...] = ("solving", "measuring", "ordering")

_LATEST_PLAN_KEY_PREFIX = "adscan:remediation_simulation:latest_plan:"


def latest_plan_key(workspace: str, domain: str) -> str:
    """The Redis key naming the latest plan job of one workspace and domain.

    Written when a plan is queued, so a client who leaves the page finds the job
    (running or finished) when they come back. The finished plan itself is read
    from the workspace, where it outlives the job record.
    """
    ws = str(workspace or "").strip()
    dom = str(domain or "").strip().lower()
    if not ws or not dom or any(c in ws + dom for c in "\n\r "):
        raise ValueError("not a workspace and domain")
    return f"{_LATEST_PLAN_KEY_PREFIX}{ws}:{dom}"


#: The order remediation jobs (plans and selections) wait in: a sorted set,
#: score = when the job was queued, member = job id. A job leaves it when the
#: worker starts it, so a queued job's rank is how many wait ahead of it.
REMEDIATION_QUEUE_KEY = "adscan:remediation_simulation:queue"
_SIMULATION_BATCH_PREFIX = "adscan:remediation_simulation:batch:"
_SIMULATION_JOBS_PREFIX = "adscan:remediation_simulation:jobs:"
_SIMULATION_INFLIGHT_PREFIX = "adscan:remediation_simulation:inflight:"
#: Matches every workspace and domain's selection list (the bell's source scans it).
SIMULATION_JOBS_KEY_PATTERN = f"{_SIMULATION_JOBS_PREFIX}*"


def _workspace_part(workspace: str) -> str:
    ws = str(workspace or "").strip()
    if not ws or any(c in ws for c in "\n\r "):
        raise ValueError("not a workspace")
    return ws


def simulation_batch_key(workspace: str) -> str:
    """The Redis list of a workspace's selections waiting for one engine run.

    The backend pushes each queued selection's job id; the worker that starts
    one claims every id in the list and runs them in ONE engine invocation
    (``adscan remediation simulate --plan a --plan b``).
    """
    return f"{_SIMULATION_BATCH_PREFIX}{_workspace_part(workspace)}"


def simulation_jobs_key(workspace: str, domain: str) -> str:
    """The Redis list of the selections asked for one workspace and domain (most recent first)."""
    dom = str(domain or "").strip().lower()
    if not dom or any(c in dom for c in "\n\r "):
        raise ValueError("not a domain")
    return f"{_SIMULATION_JOBS_PREFIX}{_workspace_part(workspace)}:{dom}"


def simulation_inflight_key(workspace: str, digest: str) -> str:
    """The Redis key naming the job already computing one selection (its digest)."""
    return f"{_SIMULATION_INFLIGHT_PREFIX}{_workspace_part(workspace)}:{_validated_digest(digest)}"


def _route_edge_keys(route: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    keys: list[tuple[str, str, str]] = []
    for step in route.get("steps") or ():
        if not isinstance(step, Mapping):
            continue
        from_id, to_id = str(step.get("from_id") or ""), str(step.get("to_id") or "")
        if from_id and to_id:
            keys.append((from_id, str(step.get("action") or "").strip().lower(), to_id))
    return keys


def selection_edge_states(
    today: Sequence[Mapping[str, Any]], open_routes: Sequence[Mapping[str, Any]]
) -> list[dict[str, str]]:
    """What a selection does to each edge of the routes to the domain, by graph node id.

    ``open``: a route open under the selection walks it; ``closed``: only
    today's routes did; ``new``: only a route that comes into view under the
    selection walks it. The simulation screen applies the same rule to the
    routes it draws (``lib/remediation-simulate.ts``, ``selectionEdgeStates``);
    a shared fixture locks both. A route step without node ids is skipped.
    """
    today_keys = {k for route in today for k in _route_edge_keys(route)}
    open_keys = {k for route in open_routes for k in _route_edge_keys(route)}
    states = [
        {"from_id": f, "relation": r, "to_id": t, "state": "open" if (f, r, t) in open_keys else "closed"}
        for (f, r, t) in sorted(today_keys)
    ]
    states.extend(
        {"from_id": f, "relation": r, "to_id": t, "state": "new"} for (f, r, t) in sorted(open_keys - today_keys)
    )
    return states


def plan_selection_changes(result: Mapping[str, Any]) -> list[str]:
    """The changes a simulation lists for a plan, in its order: the plan's, then its optional ones.

    The order a selection's URL value (``?s=0.1.4``) indexes into; mirrors
    ``simulationChanges`` in ``lib/remediation-simulate.ts``.
    """
    known = {
        str(c.get("action_id") or "")
        for c in result.get("contributions") or ()
        if isinstance(c, Mapping)
    }
    plan = [
        str((step.get("action_ids") or [""])[0])
        for step in result.get("curve") or ()
        if isinstance(step, Mapping) and str((step.get("action_ids") or [""])[0]) in known
    ]
    optional = [
        str(q.get("action_id") or "") for q in result.get("quick_reductions") or () if isinstance(q, Mapping)
    ]
    return [*plan, *optional]


def selection_from_param(value: str, result: Mapping[str, Any]) -> list[str] | None:
    """The changes a selection's URL value names (``none`` or dot-separated positions), or ``None``."""
    text = str(value or "").strip()
    if text == "none":
        return []
    changes = plan_selection_changes(result)
    picked: list[str] = []
    for part in text.split("."):
        if not part.isdigit() or int(part) >= len(changes):
            return None
        if changes[int(part)] not in picked:
            picked.append(changes[int(part)])
    return picked


def job_key(job_id: str) -> str:
    """The Redis key of one simulation job record."""
    text = str(job_id or "")
    if not text or len(text) > 64 or not all(c.isalnum() or c == "-" for c in text):
        raise ValueError("not a simulation job id")
    return f"{_JOB_KEY_PREFIX}{text}"


def strongest_recheck_depth(depths: Iterable[str]) -> str:
    """The deepest ``adscan recheck`` depth a set of actions needs to be confirmed."""
    order = ("observe", "exercise", "walk")
    best = 0
    for depth in depths:
        if depth in order:
            best = max(best, order.index(depth))
    return order[best]


__all__ = (
    "BARS",
    "BAR_DOMAIN",
    "BAR_TIER0",
    "BASIS_NEW_SCAN",
    "BASIS_NONE",
    "BASIS_SAME",
    "BASIS_UPDATED",
    "EXIT_BASIS_UPDATED",
    "EXIT_STALE_BASIS",
    "JOB_DONE",
    "JOB_ERROR_ENGINE",
    "JOB_ERROR_NO_RESULT",
    "JOB_ERROR_QUEUE",
    "JOB_ERROR_TIMEOUT",
    "JOB_ERROR_WORKSPACE_BUSY",
    "JOB_ERROR_STALE",
    "JOB_ERROR_UPDATED",
    "JOB_FAILED",
    "JOB_KINDS",
    "JOB_KIND_PLAN",
    "JOB_KIND_SIMULATION",
    "JOB_QUEUED",
    "JOB_RUNNING",
    "JOB_STATUSES",
    "JOB_STOPPED",
    "JOB_TERMINAL",
    "JOB_TTL_SECONDS",
    "MAX_ACCEPTED_REASON_LENGTH",
    "REFUSED_CANNOT_CHANGE",
    "REFUSED_INHERENT",
    "REFUSED_NOT_OFFERED",
    "REFUSED_NOT_REMEDIABLE",
    "PLANS_DIR",
    "REQUEST_SCHEMA",
    "RESULT_PLAN_SCHEMA",
    "RESULT_SCHEMA",
    "ROUTE_LIST_CAP",
    "STATUS_DONE",
    "STATUS_STOPPED",
    "SimulationRequestError",
    "TASK_NAME",
    "WANTS",
    "WANT_MINIMUM_SET",
    "WANT_NEXT_BEST",
    "WANT_PLAN",
    "WANT_PROJECTION",
    "WORKSPACE_IN_USE_TITLE",
    "basis_change",
    "basis_fingerprint",
    "stale_error_code",
    "stale_exit_code",
    "PLAN_PHASES",
    "job_key",
    "latest_plan_key",
    "REMEDIATION_QUEUE_KEY",
    "SIMULATION_JOBS_KEY_PATTERN",
    "simulation_batch_key",
    "simulation_inflight_key",
    "simulation_jobs_key",
    "plan_selection_changes",
    "selection_edge_states",
    "selection_from_param",
    "normalize_request",
    "plan_progress_relpath",
    "plan_result_relpath",
    "request_digest",
    "request_kind",
    "request_relpath",
    "result_relpath_for",
    "result_relpath",
    "strongest_recheck_depth",
)
