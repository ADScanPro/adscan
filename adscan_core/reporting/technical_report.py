"""LITE-safe write primitives for ``technical_report.json``.

This module is the **single source of truth** for the write side of the
technical report: the on-disk JSON shape, the path resolution, and the three
recorders (:func:`record_technical_finding`, :func:`record_technical_event`,
:func:`record_control_evidence`).

It lives under ``adscan_core`` on purpose. The PRO report service
(``adscan_internal/pro/services/report_service.py`` and its shim
``adscan_internal/services/report_service.py``) is physically stripped from
the LITE image — it is listed in ``scripts/sync_public_repo.exclude`` and the
build forbidden-list. ``adscan_core`` ships whole in LITE
(``Dockerfile.runtime`` ``COPY adscan_core``), so relocating these primitives
here is what makes ``technical_report.json`` actually get populated in LITE
instead of silently no-op'ing through an ``ImportError``.

Hard constraints (the reason the recorder used to no-op in LITE):
- This module must NOT import anything from ``adscan_internal.pro``,
  ``adscan_internal.reporting``, ``docx``, ``adscan_internal.template`` or the
  full ``VULN_CATALOG``. Any of those module-level imports drags the PRO
  reporting tree into the import graph and breaks under the LITE strip.
- The finding catalog (title/severity/category lookup) is built from the
  LITE-safe :data:`~adscan_core.reporting.vuln_catalog_meta.VULN_CATALOG_META`
  slice. That slice is drift-locked against the PRO ``VULN_CATALOG`` (title +
  severity match byte-for-byte; see ``tests/unit/test_vuln_catalog_meta_drift``)
  but carries no ``category`` — the recorder defaults to ``"General"`` when a
  category is absent, which the Navigator reader never consumes.

The emitted on-disk shape is::

    {
      "schema_version": "2.0",
      "generated_at": "<iso>",
      "domains": {
        "<fqdn>": {
          "findings": [...],
          "control_evidence": [...],
          "events": [...],
          "attack_paths": [...]
        }
      }
    }

The ``domains`` wrapper and the per-finding ``key`` field are part of the
contract that the MITRE Navigator reader depends on — do not change them.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional, Protocol

from adscan_core import telemetry
from adscan_core.reporting.client_secret_redaction import redact_report_secrets
from adscan_core.cvss.calculator import (
    baseline_score_for_band,
    compute_finding_severity,
    extract_context_from_details,
)
from adscan_core.reporting.adscan_severity import (
    ADSCAN_BASELINE_SCORE_FIELD,
    ADSCAN_PRIORITY_SCORE_FIELD,
    ADSCAN_SEVERITY_BANDS,
    ADSCAN_SEVERITY_ELEVATED_FIELD,
    ADSCAN_SEVERITY_FIELD,
    ADSCAN_SEVERITY_FIELDS,  # noqa: F401  (re-exported for existing importers)
    ADSCAN_SEVERITY_METHOD_FIELD,
    ADSCAN_SEVERITY_SCORE_FIELD,
    ADSCAN_SEVERITY_REACH_FIELD,
    ADSCAN_SEVERITY_VECTOR_FIELD,
    ADSCAN_SEVERITY_TABLES_FIELD,
    INSTANCE_SEVERITY_FIELDS,
    SEVERITY_METHOD_INSTANCE_MODEL,
    SEVERITY_METHOD_POSTURE_RULE,
    SEVERITY_METHOD_PRE_MODEL,
    ADSCAN_SEVERITY_PREVIOUS_FIELD,
    reported_finding_severity,
)
from adscan_core.severity_model.finding import SEVERITY_INSTANCES_DETAIL_KEY
from adscan_core.reporting.engagement_timeline import ENGAGEMENT_TIMELINE_KEY
from adscan_core.reporting.finding_enablement import stamp_finding_enablement
from adscan_core.reporting.finding_confidence import (
    SEVERITY_ONCE_CONFIRMED_FIELD,
    confirmation_pending_grade,
    finding_requires_client_confirmation,
)
from adscan_core.reporting.finding_aliases import (
    collapse_finding_aliases,
    normalize_technical_report,
)
from adscan_core.reporting.finding_vuln_map import is_reportable_finding
from adscan_core.reporting.vuln_catalog_meta import VULN_CATALOG_META
from adscan_core.engagement.output_formats import SCHEMA_VERSION_KEY, output_marker
from adscan_core.reporting.i18n.runtime import active_report_language, persists_in_source_language
from adscan_core.rich_output import (
    print_error,
    print_exception,
    print_info_debug,
    print_warning,
)

#: The file's version marker, owned by the output contract
#: (``adscan_core/engagement/output_formats.py``, schema ``technical_report.v2.json``).
TECHNICAL_REPORT_SCHEMA_VERSION = output_marker("technical_report")
TECHNICAL_REPORT_FILENAME = "technical_report.json"


class ReportShell(Protocol):
    """Protocol for report management methods on the legacy shell."""

    domains: list[str]
    report_file: str
    report: dict[str, Any]
    technical_report_file: str
    technical_report: dict[str, Any]
    domains_data: dict[str, dict[str, Any]]


# --- Finding catalog injection seam -----------------------------------------
#
# WHY this seam exists: the LITE path builds the title/severity/category lookup
# from ``VULN_CATALOG_META`` (LITE-safe, no ``category``), but the PRO path
# historically derived a richer catalog from the full ``VULN_CATALOG`` —
# including a real ``category`` per finding. ``VULN_CATALOG_META`` is
# drift-locked to ``VULN_CATALOG`` on title/severity, so the only PRO-unique
# field is ``category``. To keep PRO byte-identical without importing the PRO
# catalog into this LITE-safe module, the PRO report service installs its
# richer catalog provider here at import time via
# :func:`set_finding_catalog_provider`. In LITE (PRO stripped) the provider is
# never set and the default ``VULN_CATALOG_META`` builder is used.
_FINDING_CATALOG_PROVIDER: Optional[Callable[[], dict[str, dict[str, Any]]]] = None

# Memoized result of the active provider. Building the catalog is NOT cheap in
# PRO — the provider walks the whole ``VULN_CATALOG`` computing a CVSS base and
# a knowledge block per key — and every recorder call plus every attack-graph
# finding needs a lookup, so rebuilding it per lookup turned an O(1) read into
# an O(catalog) rebuild.
#
# The snapshot records WHICH provider produced it and is only reused while that
# provider is still the installed one. Keying it this way is what makes the memo
# correct by construction rather than by every writer remembering to invalidate:
# a snapshot is a derived value, so tying its validity to the thing it derives
# from is the invariant, and ``set_finding_catalog_provider`` dropping it eagerly
# is then an optimisation (it frees the old catalog) rather than the only defence.
# Before this, a caller that rebound ``_FINDING_CATALOG_PROVIDER`` directly left
# a snapshot built under the OLD provider serving every later lookup in the
# process — the LITE meta catalog carries no ``knowledge`` and no ``cvss_base``,
# so findings recorded afterwards silently lost both.
_FINDING_CATALOG_SNAPSHOT: Optional[dict[str, dict[str, Any]]] = None
_FINDING_CATALOG_SNAPSHOT_PROVIDER: Optional[
    Callable[[], dict[str, dict[str, Any]]]
] = None

# Per-thread "the provider is building right now" flag. The PRO provider builds
# the catalog by asking the CVSS calculator for each key's base, and the
# calculator reads the authored band back through ``finding_catalog()``. Before
# the snapshot exists, that nested lookup re-entered the provider, which asked
# the calculator again, down to the interpreter's recursion limit: one lookup
# cost 356 provider builds and ran the stack to 993 of 1000 frames, the
# calculator's broad ``except`` swallowed the ``RecursionError``, and a garbage
# collection triggered at that depth printed "Exception ignored in __del__ ...
# RecursionError" for unrelated objects (release gate 14.0.0, build 11). The
# flag is thread-local so a concurrent first lookup on another thread still
# builds normally instead of being served the meta slice.
_FINDING_CATALOG_BUILD_STATE = threading.local()

# The LITE-safe meta catalog, built once: ``VULN_CATALOG_META`` is static.
_META_FINDING_CATALOG: Optional[dict[str, dict[str, Any]]] = None


def _build_technical_finding_catalog_from_meta() -> dict[str, dict[str, Any]]:
    """Build the LITE-safe finding catalog from the meta slice.

    ``VULN_CATALOG_META`` carries ``title`` + ``severity`` for every key but no
    ``category``; the recorder defaults ``category`` to ``"General"`` (the
    Navigator reader never consumes it). The LITE slice has no rich
    ``knowledge`` sub-object — the PRO provider supplies that when installed.
    """
    catalog: dict[str, dict[str, Any]] = {}
    for key, entry in VULN_CATALOG_META.items():
        catalog[key] = {
            "title": str(entry.get("title") or key.replace("_", " ").title()),
            "severity": str(entry.get("severity") or "medium"),
            "category": str(entry.get("category") or "General"),
        }
    return catalog


def _meta_finding_catalog() -> dict[str, dict[str, Any]]:
    """Return the memoized LITE-safe meta catalog (read-only, shared)."""
    global _META_FINDING_CATALOG
    if _META_FINDING_CATALOG is None:
        _META_FINDING_CATALOG = _build_technical_finding_catalog_from_meta()
    return _META_FINDING_CATALOG


def set_finding_catalog_provider(
    provider: Optional[Callable[[], dict[str, dict[str, Any]]]],
) -> None:
    """Install a richer finding-catalog provider (PRO-only injection seam).

    The PRO build installs a ``VULN_CATALOG``-derived catalog that also carries
    ``category``, a formal CVSS base and the rich knowledge block. LITE never
    calls it and falls back to the ``VULN_CATALOG_META`` builder. Pass ``None``
    to reset to the LITE default (used by tests).

    Installing a provider drops the memoized snapshot, so the next lookup
    rebuilds from the new provider. The lookup also verifies the snapshot came
    from the installed provider, so rebinding the module global some other way
    is equally safe.
    """
    global _FINDING_CATALOG_PROVIDER, _FINDING_CATALOG_SNAPSHOT
    global _FINDING_CATALOG_SNAPSHOT_PROVIDER
    _FINDING_CATALOG_PROVIDER = provider
    _FINDING_CATALOG_SNAPSHOT = None
    _FINDING_CATALOG_SNAPSHOT_PROVIDER = None


def finding_catalog() -> dict[str, dict[str, Any]]:
    """Return the active finding catalog (PRO-injected if present, else meta).

    Built at most once per installed provider. Treat the returned mapping and
    every value inside it as READ-ONLY — it is shared by every caller. A
    consumer that needs to personalise an entry (the attack-graph finding
    derivation weaving per-instance specifics into ``knowledge``) must copy
    first; the specifics weaver already returns a new dict for exactly this
    reason.

    The memo is keyed on the provider that produced it, so a provider swap is
    always observed on the next lookup however the swap was made.
    """
    global _FINDING_CATALOG_SNAPSHOT, _FINDING_CATALOG_SNAPSHOT_PROVIDER
    if (
        _FINDING_CATALOG_SNAPSHOT is not None
        and _FINDING_CATALOG_SNAPSHOT_PROVIDER is _FINDING_CATALOG_PROVIDER
    ):
        return _FINDING_CATALOG_SNAPSHOT
    if getattr(_FINDING_CATALOG_BUILD_STATE, "building", False):
        # A lookup made WHILE this thread's provider is building the catalog
        # (the PRO provider computes each key's CVSS base through the
        # calculator, which reads the authored band from here). Re-entering the
        # provider would recurse to the interpreter's limit. The band is all
        # such a caller reads, and the meta slice carries it drift-locked to
        # the PRO catalog, so answer with that slice and do not memoize it.
        return _meta_finding_catalog()
    catalog: dict[str, dict[str, Any]] | None = None
    if _FINDING_CATALOG_PROVIDER is not None:
        _FINDING_CATALOG_BUILD_STATE.building = True
        try:
            catalog = _FINDING_CATALOG_PROVIDER()
        except Exception as exc:  # noqa: BLE001 - fall back to LITE-safe default
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            catalog = None
        finally:
            _FINDING_CATALOG_BUILD_STATE.building = False
    if not isinstance(catalog, dict):
        catalog = _build_technical_finding_catalog_from_meta()
    _FINDING_CATALOG_SNAPSHOT = catalog
    _FINDING_CATALOG_SNAPSHOT_PROVIDER = _FINDING_CATALOG_PROVIDER
    return catalog


#: Historical private alias kept so existing internal call sites keep resolving.
_finding_catalog = finding_catalog


def _coerce_positive_cvss(raw: Any) -> float | None:
    """Return ``raw`` as a positive CVSS base score, or ``None``.

    The finding catalog carries a formal CVSS base per key. A missing key (LITE
    meta catalog) or a non-positive value (0.0 == "no catalog base for this
    key") yields ``None`` so the recorder omits ``cvss_base`` cleanly rather
    than emitting a meaningless 0.0 the web would treat as an unresolved base.

    Args:
        raw: The catalog's ``cvss_base`` value (float/int/str or absent).

    Returns:
        A positive float score, or ``None`` when absent / non-positive.
    """
    if raw is None:
        return None
    try:
        score = float(raw)
    except (TypeError, ValueError):
        return None
    return score if score > 0.0 else None


def _utc_now_iso() -> str:
    """Return current UTC time in ISO 8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _resolve_report_path(report_file: str) -> Path:
    """Resolve a report path relative to the current working directory."""
    path = Path(report_file)
    if path.is_absolute():
        return path
    return Path.cwd() / path


def _get_technical_report_path(shell: ReportShell) -> Path:
    """Return the path to the technical report JSON file."""
    technical_name = getattr(shell, "technical_report_file", TECHNICAL_REPORT_FILENAME)
    technical_path = Path(str(technical_name))
    if technical_path.is_absolute():
        return technical_path

    base_dir: Path | None = None
    report_file = getattr(shell, "report_file", None)
    if isinstance(report_file, str) and report_file:
        base_dir = _resolve_report_path(report_file).parent
    else:
        workspace_dir = getattr(shell, "current_workspace_dir", None)
        if isinstance(workspace_dir, str) and workspace_dir:
            base_dir = Path(workspace_dir)

    if base_dir is None:
        base_dir = Path.cwd()

    return base_dir / technical_path


def _init_technical_report() -> dict[str, Any]:
    """Return a new technical report structure."""
    return {
        "schema_version": TECHNICAL_REPORT_SCHEMA_VERSION,
        "generated_at": _utc_now_iso(),
        "domains": {},
    }


def initialize_technical_report(shell: ReportShell) -> None:
    """Initialize (or reset) `technical_report.json` for the current workspace.

    The technical report is the source of truth for:
    - technical findings (vulnerabilities/misconfigurations)
    - technical events
    - attack paths

    Args:
        shell: The current CLI shell (workspace context).
    """
    report = _init_technical_report()
    domains = getattr(shell, "domains", [])
    if isinstance(domains, list):
        for domain in domains:
            if isinstance(domain, str) and domain:
                _ensure_technical_domain(report, domain)
    _save_technical_report(shell, report)


def _load_technical_report(shell: ReportShell) -> dict[str, Any]:
    """Load the technical report JSON or initialize a new one.

    Alias-family duplicates are collapsed on the way in (see
    :mod:`adscan_core.reporting.finding_aliases`), so every consumer that reads
    the artifact through this loader — the recorders, the recap, and the whole
    PRO report service — sees one finding per weakness. The collapse is applied
    on load rather than on record because a workspace written by an earlier
    build already holds both keys, and only a merge brings them back together.
    The repaired shape reaches disk on the next save, which any recorder call
    and the affected-asset stamping seam both perform.
    """
    report_path = _get_technical_report_path(shell)
    if report_path.exists():
        refused = _refuse_a_report_that_does_not_fit(report_path)
        if refused is not None:
            return refused
        try:
            with report_path.open("r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                normalize_technical_report(data)
                return data
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_warning("Failed to load technical report; creating a new one.")
            print_exception(show_locals=False, exception=exc)
    return _init_technical_report()


#: Key of the placeholder :func:`_load_technical_report` returns when the file
#: does not fit in memory. :func:`_save_technical_report` refuses to write such
#: a placeholder, so a recorder never replaces the real file with it.
_LOAD_REFUSED_KEY = "__adscan_load_refused__"

#: Below this size the report is always read: its whole load costs a few tens
#: of megabytes at most, and refusing it would also refuse the small writes that
#: record a stop while memory is still being released (the last-resort sentinel
#: covers that margin). The refusal exists for the partner-sized document
#: (tens of megabytes on disk, three times that while loading).
_REFUSAL_MIN_BYTES = 16 * 1024 * 1024

#: Stages whose work IS the report: a report they cannot read stops them (their
#: boundary declares it). Any other stage gets the placeholder.
_REPORT_READING_STAGES = frozenset({"report", "web_ingestion"})

#: Report files this process already told the operator it could not load.
_REFUSED_WARNED: set[str] = set()
_REFUSED_WARNED_LOCK = threading.Lock()


def _refuse_a_report_that_does_not_fit(report_path: Path) -> dict[str, Any] | None:
    """``None`` when the whole report fits in memory, else a placeholder.

    The report is read whole (one ``json.load``, which no guard can interrupt),
    so the read is refused up front when it would not fit, the way a 14.0.x
    graph file is (``memory_guard.refuse_whole_load``). Inside the report render
    or the platform ingestion (stages whose work IS the report) the refusal is
    that stage's stop, declared by its boundary. Anywhere else the operator is
    told once and the caller gets an empty placeholder that is never saved:
    readers see no record, writers write nothing, and the file on disk stays
    whole for a larger machine. A report under :data:`_REFUSAL_MIN_BYTES` is
    always read.
    """
    try:
        from adscan_core.memory_guard import (  # noqa: PLC0415
            MemoryCeilingReached,
            current_guard,
            refuse_whole_load,
        )
        from adscan_core.reporting.resource_coverage import STAGE_REPORT  # noqa: PLC0415

        size = report_path.stat().st_size
    except (ImportError, OSError):
        return None
    if size < _REFUSAL_MIN_BYTES:
        return None
    try:
        refuse_whole_load(size, stage=STAGE_REPORT)
        return None
    except MemoryCeilingReached:
        guard = current_guard()
        if guard is not None and guard.stage in _REPORT_READING_STAGES:
            raise
    key = str(report_path)
    with _REFUSED_WARNED_LOCK:
        first = key not in _REFUSED_WARNED
        _REFUSED_WARNED.add(key)
    if first:
        print_warning(
            f"The technical report ({size / (1024 * 1024):,.0f} MB) does not fit in the "
            "memory available here, so it was not read and nothing will be written to "
            "it in this session. Run on a machine with more memory to update it."
        )
    placeholder = _init_technical_report()
    placeholder[_LOAD_REFUSED_KEY] = True
    return placeholder


# ---------------------------------------------------------------------------
# ADscan severity — computed ONCE, persisted onto the record
# ---------------------------------------------------------------------------
#
# ADscan rates a finding with its own severity, in two layers: a BASELINE band
# (authored per key in the finding catalog and recorded as ``severity``) and a
# CONTEXTUAL overlay (``adscan_core.cvss``) that raises the rating when the
# finding instance touches a Tier-0 asset, a Domain Controller, or a confirmed
# exploitation.
#
# The overlay used to be re-derived independently by every surface that printed
# it, and the failure mode was always the same: the SAME scan produced a
# different critical count in each document of one kit, because one page applied
# the contextual lift and the next printed the baseline it is built on. The fix
# is not a convention about which layer to read; it is to compute the contextual
# band ONCE, at the artifact, and have every surface read the authored value.
#
# These fields are that authored value. They are ADSCAN'S OWN severity and are
# never CVSS: a client surface does not print a CVSS score (the Base score is
# emitted separately as ``cvss_base`` + ``cvss_base_vector``, as a reproducible
# pair, and only for the keys that carry a vector).
#
# The field NAMES and the READER that resolves them live in
# ``adscan_core.reporting.adscan_severity``, beside the rule about which layer a
# client surface counts on; they are re-exported here because this module is the
# one the writers and the web ingestion already import.


def _baseline_score_for_band(key: str, band: str) -> float:
    """Return the numeric baseline for a finding whose authored band is *band*.

    The BAND is authoritative and the baseline is its floor, through the one
    helper every surface uses (:func:`adscan_core.cvss.calculator.baseline_score_for_band`).

    It used to take the catalog's ``cvss`` scalar instead whenever that number
    fell inside the band. That scalar is CVSS-shaped (most keys carry it with no
    vector, and most of those that have one contradict it), and it only resolves
    where the PRO catalog is loaded, so the same finding stamped ``7.0`` in one
    process and ``8.8`` in another, and the paid report printed catalog CVSS
    numbers under the label "ADscan Priority". A client surface prints no CVSS,
    so the scalar never reaches a priority.

    Args:
        key: The finding's catalog key (kept for call-site stability).
        band: The finding's recorded severity band (already lower-cased and
            known to be a published band).

    Returns:
        A numeric baseline whose band equals *band*.
    """
    del key
    return baseline_score_for_band(band)


def stamp_adscan_severity(finding: dict[str, Any]) -> bool:
    """Compute and persist one finding's contextual ADscan severity.

    Reads only the finding's OWN record — its ``key``, its recorded ``severity``
    band and its ``details`` — so it produces the same answer from whichever
    writer runs it, and recomputes rather than caches, so a finding whose context
    changed between passes (the attack-graph reconciler stamps its Tier-0 / DC /
    exploitation keys long after the detector first recorded it) can never be
    left holding the band an earlier, thinner context implied.

    Composing ``extract_context_from_details`` + ``compute_finding_severity``
    here, rather than calling ``finding_severity_for_record``, is deliberate and
    is the one place it is correct: this needs the baseline override that keeps
    the rating honest in a tier with no catalog, and the composition now happens
    ONCE for the whole product instead of once per surface, which is what the
    "route surfaces through the SSOT" guidance is protecting.

    Degrades to NOT RATED rather than guessing: a finding with no key, no
    recognised baseline band, or whose computation raises is left exactly as it
    was, with none of :data:`ADSCAN_SEVERITY_FIELDS` present. So a consumer
    distinguishes "not rated" (the field is absent) from "rated Informational"
    (the field is present and reads ``info``) by the field's presence alone, and
    must never substitute a default for an absent one.

    Args:
        finding: One finding record from ``technical_report.json``.

    Returns:
        ``True`` when the record changed (a value was written or refreshed).
    """
    key = str(finding.get("key") or "").strip()
    band = str(finding.get("severity") or "").strip().lower()
    if not key or band not in ADSCAN_SEVERITY_BANDS:
        return False

    details = finding.get("details")
    recorded_rows_added = _derive_recorded_disclosure_instances(finding, key, details)
    details = finding.get("details")
    grade_changed, band, ceiling = _apply_confirmation_pending_grade(
        finding, key, band, details
    )
    grade_changed = grade_changed or recorded_rows_added

    try:
        baseline = _baseline_score_for_band(key, band)
        context = extract_context_from_details(
            key, dict(details) if isinstance(details, dict) else None
        )
        result = compute_finding_severity(key, context, catalog_base_score=baseline)
    except Exception as exc:  # noqa: BLE001
        # An unresolvable overlay leaves the finding unrated. Persisting a band
        # we could not compute would be worse than persisting none: the next
        # surface cannot tell a fabricated rating from a real one.
        telemetry.capture_exception(exc)
        print_exception(show_locals=False, exception=exc)
        return grade_changed

    score = float(result.adscan.score)
    contextual_band = result.adscan.severity
    elevated = bool(result.adscan.is_elevated)
    if ceiling and _BAND_WORST_FIRST.index(contextual_band) <= _BAND_WORST_FIRST.index(ceiling):
        # A pending finding is never lifted past the grade its evidence supports:
        # the context raising it further is exactly what "once confirmed" names.
        # It sits at the floor of that band, so an inferred finding never scores
        # above a proven one of the same band (fourth review, item 6).
        contextual_band = ceiling
        score = _band_floor_score(ceiling)
        elevated = score > float(baseline)
    stamped: dict[str, Any] = {
        ADSCAN_SEVERITY_FIELD: contextual_band,
        ADSCAN_PRIORITY_SCORE_FIELD: round(score, 1),
        ADSCAN_BASELINE_SCORE_FIELD: round(float(baseline), 1),
        ADSCAN_SEVERITY_ELEVATED_FIELD: elevated,
        ADSCAN_SEVERITY_SCORE_FIELD: int(round(score * 10)),
    }
    stamped[ADSCAN_SEVERITY_METHOD_FIELD] = SEVERITY_METHOD_POSTURE_RULE
    if (
        finding.get(ADSCAN_SEVERITY_FIELD)
        and ADSCAN_SEVERITY_METHOD_FIELD not in finding
        and ADSCAN_SEVERITY_PREVIOUS_FIELD not in finding
    ):
        # A grade with no method stamp was written by an engine older than the
        # per-instance model: keep it once, so a report can say a band moved
        # because the method changed, and only when one did (auditor review 3).
        stamped[ADSCAN_SEVERITY_PREVIOUS_FIELD] = {
            "band": str(finding.get(ADSCAN_SEVERITY_FIELD)).strip().lower(),
            "method": SEVERITY_METHOD_PRE_MODEL,
        }
    instance_grade = _instance_finding_grade(details)
    if instance_grade is not None:
        # Per-instance model (spec 2026-12-07, second review B1): a finding the
        # model grades takes the model's band, never the worse of the model and
        # the per-finding (posture) rule, so the printed band is the one its
        # vector recomputes to. The posture rule grades only the findings the
        # model does not grade at all (no graded instance).
        instance_stamp = instance_grade.stamp()
        band_now = str(instance_stamp[ADSCAN_SEVERITY_FIELD])
        score100 = float(instance_grade.score)
        method = SEVERITY_METHOD_INSTANCE_MODEL
        band_now, score100, once_changed = _hold_pending_model_grade(
            finding, key, details, band_now, score100
        )
        grade_changed = grade_changed or once_changed
        stamped.update(instance_stamp)
        stamped[ADSCAN_SEVERITY_FIELD] = band_now
        stamped[ADSCAN_SEVERITY_SCORE_FIELD] = int(round(score100))
        stamped[ADSCAN_PRIORITY_SCORE_FIELD] = round(score100 / 10.0, 1)
        stamped[ADSCAN_SEVERITY_ELEVATED_FIELD] = score100 / 10.0 > float(baseline)
        stamped[ADSCAN_SEVERITY_METHOD_FIELD] = method
        # The tables fingerprint beside the version, so a printed vector
        # recomputes later at a pinned model (review item B6).
        stamped[ADSCAN_SEVERITY_TABLES_FIELD] = _severity_tables_digest()
        # The worst instance's reach and route-start count, as the client reads
        # them (review items B4 / B5), copied from its severity_instances row.
        if method == SEVERITY_METHOD_INSTANCE_MODEL:
            reach = _worst_instance_reach(details, stamped.get(ADSCAN_SEVERITY_VECTOR_FIELD))
            if reach is not None:
                stamped[ADSCAN_SEVERITY_REACH_FIELD] = reach
    _cap_disclosure_grade(key, stamped)
    stale = [
        name for name in INSTANCE_SEVERITY_FIELDS if name not in stamped and name in finding
    ]
    if not stale and all(finding.get(name) == value for name, value in stamped.items()):
        return grade_changed
    for name in stale:
        finding.pop(name, None)
    finding.update(stamped)
    return True


def _worst_instance_reach(details: Any, vector: Any) -> dict[str, Any] | None:
    """The reach numbers of the ``severity_instances`` row matching ``vector``."""
    if not isinstance(details, dict) or not vector:
        return None
    rows = details.get(SEVERITY_INSTANCES_DETAIL_KEY)
    if not isinstance(rows, list):
        return None
    for row in rows:
        if isinstance(row, dict) and row.get("vector") == vector:
            return {
                "n": int(row.get("reach_n") or 0),
                "population": int(row.get("reach_population") or 0),
                "reachers": list(row.get("reachers") or []),
                "overflow": int(row.get("reachers_overflow") or 0),
                "unauthenticated": bool(row.get("unauthenticated")),
                "routes_to_domain": int(row.get("routes_to_domain") or 0),
                "account_routes": int(row.get("account_routes") or 0),
            }
    return None


def _severity_tables_digest() -> str:
    """The first 12 hex of the severity-model tables fingerprint (memoised)."""
    from adscan_core.severity_model.tables import tables_digest  # noqa: PLC0415

    return tables_digest()[:12]


def _instance_finding_grade(details: Any) -> Any:
    """Grade a step finding from its stamped instance vectors.

    Returns the model's finding grade, or ``None`` when no instance vector is
    readable (an instance the model refuses or a vector of an earlier major is
    skipped, never guessed). The vectors are written by the engine
    (``instance_severity_facts``) on the finding's ``details``.
    """
    if not isinstance(details, dict):
        return None
    rows = details.get(SEVERITY_INSTANCES_DETAIL_KEY)
    if not isinstance(rows, list) or not rows:
        return None
    from adscan_core.severity_model import (  # noqa: PLC0415
        InstanceGrade,
        VectorError,
        decode,
        grade_finding,
        grade_instance,
    )

    grades = []
    for row in rows:
        vector = row.get("vector") if isinstance(row, dict) else None
        try:
            grade = grade_instance(decode(str(vector or "")))
        except VectorError:
            continue
        if isinstance(grade, InstanceGrade):
            grades.append(grade)
    return grade_finding(grades) if grades else None


def _hold_pending_model_grade(
    finding: dict[str, Any], key: str, details: Any, band: str, score100: float
) -> tuple[str, float, bool]:
    """Hold a model-graded finding that rests on an inference at its evidence grade.

    One rule for every confirmation-pending finding the model grades (auditor
    review 3, N2; CLAUDE.md "Grading a condition that is indistinguishable from
    benign"): while the client's fact is pending, the band is held at
    :data:`~adscan_core.reporting.finding_confidence.PENDING_MODEL_EVIDENCE_BAND`
    and the model's own band, when worse, is recorded as the grade once
    confirmed. A model band at or under the hold is printed as is, and the
    once-confirmed field is removed (confirmation would not raise it).

    Returns:
        ``(band, score100, changed)``: the band and 0-100 score to print, and
        whether the once-confirmed field changed.
    """
    from adscan_core.reporting.finding_confidence import (  # noqa: PLC0415
        PENDING_MODEL_EVIDENCE_BAND,
    )

    if not finding_requires_client_confirmation(key, details):
        return band, score100, False
    hold = PENDING_MODEL_EVIDENCE_BAND
    floor100 = _band_floor_score(hold) * 10
    changed = False
    if _BAND_WORST_FIRST.index(band) < _BAND_WORST_FIRST.index(hold):
        if finding.get(SEVERITY_ONCE_CONFIRMED_FIELD) != band:
            finding[SEVERITY_ONCE_CONFIRMED_FIELD] = band
            changed = True
        # Held at the floor of the hold band: an inferred finding never scores
        # above a proven finding of that band (fourth review, item 6).
        return hold, floor100, changed
    if SEVERITY_ONCE_CONFIRMED_FIELD in finding:
        finding.pop(SEVERITY_ONCE_CONFIRMED_FIELD, None)
        changed = True
    if band == hold:
        score100 = min(score100, floor100)
    return band, score100, changed


#: Severity bands, worst first, for the confirmation-pending cap.
_BAND_WORST_FIRST = ("critical", "high", "medium", "low", "info")


def _band_ceiling_score(band: str) -> float:
    """Return the highest score that still reads as *band* (one step under the next band)."""
    index = _BAND_WORST_FIRST.index(band)
    if index == 0:
        return 10.0
    return round(baseline_score_for_band(_BAND_WORST_FIRST[index - 1]) - 0.1, 1)


def _band_floor_score(band: str) -> float:
    """Return the lowest score that reads as *band* (its published floor)."""
    return round(baseline_score_for_band(band), 1)


def _derive_recorded_disclosure_instances(finding: dict[str, Any], key: str, details: Any) -> bool:
    """Give an older disclosure record the instance its details already name.

    SSOT: :func:`adscan_core.severity_model.disclosure.recorded_disclosure_instance_rows`.
    The rows are written into the record's details, as the current writer
    does, so the printed vector and the stored instances agree.
    """
    from adscan_core.severity_model.disclosure import (  # noqa: PLC0415
        recorded_disclosure_instance_rows,
    )

    rows = recorded_disclosure_instance_rows(key, details)
    if not rows or not isinstance(details, dict):
        return False
    details["severity_instances"] = rows
    return True


def _cap_disclosure_grade(key: str, stamped: dict[str, Any]) -> None:
    """Hold every finding of the disclosure class at Medium or under.

    Information read without a credential is never graded above Medium, on the
    model's path or on the per-finding rule's (fourth review, item 1). The model
    already caps its disclosure instances; this keeps a finding of the class that
    reached the stamp with no instance (an older workspace, a writer that only
    recorded the flag) inside the same cap, so no surface prints it higher.
    """
    from adscan_core.severity_model.tables import (  # noqa: PLC0415
        DISCLOSURE_BAND_CAP,
        disclosure_finding_keys,
    )

    if key not in disclosure_finding_keys():
        return
    cap = DISCLOSURE_BAND_CAP.value
    band = str(stamped.get(ADSCAN_SEVERITY_FIELD) or "")
    if band not in _BAND_WORST_FIRST or _BAND_WORST_FIRST.index(band) >= _BAND_WORST_FIRST.index(cap):
        return
    ceiling = _band_ceiling_score(cap)
    stamped[ADSCAN_SEVERITY_FIELD] = cap
    stamped[ADSCAN_PRIORITY_SCORE_FIELD] = ceiling
    stamped[ADSCAN_SEVERITY_SCORE_FIELD] = int(round(ceiling * 10))
    stamped[ADSCAN_SEVERITY_ELEVATED_FIELD] = ceiling > float(
        stamped.get(ADSCAN_BASELINE_SCORE_FIELD) or 0.0
    )


def _apply_confirmation_pending_grade(
    finding: dict[str, Any], key: str, band: str, details: Any
) -> tuple[bool, str, str]:
    """Hold a confirmation-pending finding at the grade its evidence supports.

    SSOT: :func:`adscan_core.reporting.finding_confidence.confirmation_pending_grade`.
    While the instance awaits the client's fact, the recorded band is capped at
    the evidence grade and the grade it takes once confirmed is recorded beside
    it (``severity_once_confirmed``), so every surface states the escalation
    from the record instead of asserting the confirmed grade as fact. When a
    later pass resolves the instance, the confirmed grade is restored and the
    field removed.

    Returns:
        ``(changed, band_to_rate, ceiling)``: whether the record changed, the
        band the overlay builds on, and the band the contextual rating may not
        exceed (``""`` when uncapped).
    """
    grade = confirmation_pending_grade(key, details)
    changed = False
    if grade is not None:
        evidence, confirmed = grade
        if _BAND_WORST_FIRST.index(band) < _BAND_WORST_FIRST.index(evidence):
            # ``band`` is the recorded band the stamper was handed; hold it at
            # the grade the evidence supports.
            band = evidence
            finding["severity"] = band
            changed = True
        if finding.get(SEVERITY_ONCE_CONFIRMED_FIELD) != confirmed:
            finding[SEVERITY_ONCE_CONFIRMED_FIELD] = confirmed
            changed = True
        return changed, band, evidence
    once = str(finding.get(SEVERITY_ONCE_CONFIRMED_FIELD) or "").strip().lower()
    if once:
        finding.pop(SEVERITY_ONCE_CONFIRMED_FIELD, None)
        changed = True
        if once in ADSCAN_SEVERITY_BANDS and (
            _BAND_WORST_FIRST.index(once) < _BAND_WORST_FIRST.index(band)
        ):
            band = once
            finding["severity"] = band
    return changed, band, ""


def stamp_adscan_severity_report(report: dict[str, Any]) -> bool:
    """Stamp every finding in a technical report with its ADscan severity.

    Applied at the single save seam below, which is the one choke point EVERY
    writer of the artifact passes through — the recorders in this module, the
    attack-graph finding reconciler, the affected-assets resolver, the
    choke-point stamper and the PRO report service. Deriving the rating there
    means the persisted band always agrees with the persisted details it was
    derived from, whichever writer wrote them last; there is no seam at which a
    later mutation can strand it.

    Args:
        report: A ``technical_report.json``-shaped payload.

    Returns:
        ``True`` when any finding's rating changed.
    """
    domains = report.get("domains")
    if not isinstance(domains, dict):
        return False
    changed = False
    for domain_entry in domains.values():
        if not isinstance(domain_entry, dict):
            continue
        findings = domain_entry.get("findings")
        if not isinstance(findings, list):
            continue
        # A cross-finding fact the per-finding overlay cannot see: which
        # findings are the precondition of another one in this domain.
        if stamp_finding_enablement(findings):
            changed = True
        for finding in findings:
            if isinstance(finding, dict) and stamp_adscan_severity(finding):
                changed = True
    return changed


def _stamp_coverage_run_id(shell: Any, doc: dict[str, Any]) -> None:
    """Record which recorded run wrote ``doc`` (or clear a stale id).

    The run's ``coverage.json`` is only trusted for an artifact carrying its run
    id (``adscan_core.engagement.coverage_io``). Outside a recorded run the id is
    REMOVED, so a later rewrite cannot re-bind an old coverage record to new
    content.

    The run is resolved from the WORKSPACE, not only from the writer's object:
    the report's last writer in a scan is a render-time enrichment pass that
    takes a workspace directory and builds a stub shell for the report IO, so a
    writer-object lookup cleared the id on the final write and the run could
    judge nothing. The shell's own recorder still wins when it has one (read
    duck-typed; this module must not import the engine).
    """
    from adscan_core.engagement.coverage_io import (
        active_run_id_for_workspace,
        stamp_artifact_run_id,
    )

    recorder = getattr(shell, "_coverage_recorder", None)
    run_id = str(getattr(recorder, "run_id", "") or "") or active_run_id_for_workspace(
        getattr(shell, "current_workspace_dir", "")
    )
    stamp_artifact_run_id(doc, run_id)


def _save_technical_report(shell: ReportShell, report: dict[str, Any]) -> None:
    """Persist the technical report JSON to disk atomically.

    The write goes to a sibling temp file first, then is promoted with
    ``os.replace`` (a POSIX-atomic same-filesystem rename). A concurrent reader
    therefore always sees a COMPLETE old or new ``technical_report.json`` and
    NEVER a half-written file. This matters because the report is regenerated
    during the Reporting phase while the web live-ingestion tick reads it: a
    non-atomic write let the reader observe a partial file, raising
    ``json.JSONDecodeError`` and (downstream) driving false finding remediation.
    Mirrors the ``.tmp.docx`` + replace pattern the PRO report service already
    uses for the DOCX.

    Every finding's ADscan severity is (re)derived here, immediately before the
    bytes are written, so the rating that reaches disk is always the one the
    details on disk imply — see :func:`stamp_adscan_severity_report`.
    """
    report_path = _get_technical_report_path(shell)
    from adscan_core.workspace_freeze import write_blocked

    if write_blocked(report_path):
        # A frozen workspace (a recheck) keeps the scan's report byte-identical.
        return
    if report.get(_LOAD_REFUSED_KEY):
        # The file did not fit in memory and was never read: writing the
        # placeholder would replace every finding with nothing.
        return
    if not persists_in_source_language():
        # A translated render recomputes report-time blocks in its own language
        # for the document it is drawing. Those values are not the contract:
        # the file is read by the web platform and integrators in English, and
        # every render translates it on read. The same derivation is persisted
        # by a source-language pass (``ensure_report_attack_paths``, the LITE
        # stamp phase), so refusing here loses nothing.
        print_info_debug(
            "[technical_report] save refused inside a translated render scope "
            f"(language={active_report_language()})"
        )
        return
    _stamp_coverage_run_id(shell, report)
    # The writer states the format it writes: a report an earlier build created
    # and this one re-saves is in this build's format now.
    report[SCHEMA_VERSION_KEY] = TECHNICAL_REPORT_SCHEMA_VERSION
    # A licensed run names the licence that produced it (issued identifiers,
    # never a secret), so a leaked report traces back to its grant.
    from adscan_core.pro_license.traceability import licence_trace

    trace = licence_trace()
    if trace:
        report["licence"] = trace
    # The artifact feeds the deliverable kit and the web platform, so no
    # recovered secret value is ever written into it: the credential store
    # holds the values, the report holds a reference (account + kind).
    redact_report_secrets(report)
    try:
        stamp_adscan_severity_report(report)
    except Exception as exc:  # noqa: BLE001  (rating never blocks the write)
        telemetry.capture_exception(exc)
        print_exception(show_locals=False, exception=exc)
    try:
        _write_report_atomically(report_path, report)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_error("Error saving technical report.")
        print_exception(show_locals=False, exception=exc)


def _write_report_atomically(report_path: Path, report: dict[str, Any]) -> None:
    """Write *report* to *report_path* via a UNIQUE sibling temp file + ``os.replace``.

    The temp name is unique per write (``mkstemp``), never a fixed
    ``technical_report.json.tmp``: two processes write the logical workspace's
    report after a scan (password recovery, the deliverable kit), and with one
    shared temp name the second ``open("w")`` truncated the first one's file
    mid-write, so the first ``os.replace`` published a half-written report that a
    reader then failed to parse. Each writer now replaces the report with its
    own complete file; the last one wins, and no reader sees a partial one.
    """
    report_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{report_path.name}.", suffix=".tmp", dir=str(report_path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        # mkstemp creates the file 0600: keep the report's existing mode (the
        # web backend and the worker read it as another user on the appliance).
        try:
            mode = report_path.stat().st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, report_path)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


#: Where :func:`scrub_technical_report_secrets` keeps the original bytes of a
#: report an older build wrote with inline secret values. The name carries
#: ``secret`` so the node-link egress classes it ``secret`` (never leaves the
#: node), the same retention shape as ``attack_graph.json.pre_migration``.
PRE_REDACTION_BACKUP_SUFFIX = ".pre_secret_redaction"


def scrub_technical_report_secrets(shell: ReportShell) -> bool:
    """Remove recovered secret values from the on-disk report, once, in place.

    The pre-render backstop for a report an older build wrote: every renderer of
    the kit and the LITE report reads ``technical_report.json`` after this runs,
    so none of them can be handed a value regardless of how it reads the file.
    The original bytes are retained beside it (mode 0600, egress class
    ``secret``), never discarded. Writes nothing when the file is already clean.
    Best-effort: never raises.

    Returns:
        ``True`` when the file held a value and was rewritten without it.
    """
    try:
        report_path = _get_technical_report_path(shell)
        if not report_path.is_file():
            return False
        raw = report_path.read_bytes()
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or not redact_report_secrets(data):
            return False
        backup = report_path.with_name(report_path.name + PRE_REDACTION_BACKUP_SUFFIX)
        if not backup.exists():
            fd = os.open(str(backup), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
        _write_report_atomically(report_path, data)
        return True
    except Exception as exc:  # noqa: BLE001 - a render must never break on this
        telemetry.capture_exception(exc)
        print_exception(show_locals=False, exception=exc)
        return False


def _ensure_technical_domain(report: dict[str, Any], domain: str) -> dict[str, Any]:
    """Ensure a domain entry exists in the technical report."""
    domains = report.setdefault("domains", {})
    domain_entry = domains.get(domain)
    if not isinstance(domain_entry, dict):
        domain_entry = {}
    domain_entry.setdefault("findings", [])
    domain_entry.setdefault("control_evidence", [])
    domain_entry.setdefault("events", [])
    domain_entry.setdefault("attack_paths", [])
    domains[domain] = domain_entry
    return domain_entry


def _append_unique(target: list[dict[str, Any]], entry: dict[str, Any]) -> None:
    """Append entry to list if not already present."""
    if entry not in target:
        target.append(entry)


def _summarize_value(value: Any) -> dict[str, Any]:
    """Build a safe summary for a value to store in technical report."""
    if isinstance(value, bool):
        return {"status": value}
    if isinstance(value, list):
        sample = value[:10]
        return {"count": len(value), "sample": sample}
    if isinstance(value, dict):
        summary: dict[str, Any] = {}
        for key, entry in value.items():
            if entry in (None, "NS", False, [], {}):
                continue
            summary[key] = entry
        return summary or {"status": "present"}
    if value is None:
        return {}
    return {"value": value}


def _is_positive_value(value: Any) -> bool:
    """Return True when a producer's value says the condition was FOUND.

    Booleans and containers speak for themselves. A NUMBER is read as a count —
    non-zero is a hit, zero is clear — because several producers state their
    verdict as ``{"count": N}``; without the numeric rule that shape read as
    negative and only survived the confirmation gate below by way of the
    attached evidence, which is exactly the crutch that gate no longer offers.
    The numeric rule matches ``_is_positive_report_metric`` in ``adscan.py``;
    unlike that helper a dict is inspected RECURSIVELY, so an all-empty host
    summary such as ``{"dcs": None, "non_dcs": None}`` still reads as clear.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, list):
        return len(value) > 0
    if isinstance(value, dict):
        return any(_is_positive_value(v) for v in value.values())
    return False


def record_technical_finding(
    shell: ReportShell,
    domain: str,
    *,
    key: str,
    status: str = "confirmed",
    value: Any | None = None,
    details: dict[str, Any] | None = None,
    evidence: list[dict[str, Any]] | None = None,
    from_attack_graph: bool | None = None,
    severity: str | None = None,
) -> None:
    """Record or update a technical finding for a domain.

    Args:
        shell: Shell object with report paths.
        domain: Domain name.
        key: Finding key (matches legacy vulnerability keys).
        status: Status label (e.g., confirmed).
        value: Raw value to summarize for details.
        details: Additional structured details to merge.
        evidence: Optional evidence entries.
        from_attack_graph: Whether the finding originated from the attack graph.
        severity: The band a MEASURED grade gives this instance (e.g. the
            privileged-population model's concentration band), replacing the
            catalog's baseline band. ``None`` keeps the catalog band.
    """
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    # S7: a detection the scan policy excluded was not evaluated by this run,
    # so it is never recorded as a finding. The scope section lists it as
    # excluded, which is how its absence reads as a boundary and not as clean.
    if _finding_excluded_by_scan_policy(shell, domain_entry, key):
        return
    findings = domain_entry["findings"]

    finding = next((item for item in findings if item.get("key") == key), None)
    now = _utc_now_iso()
    catalog = finding_catalog().get(key, {})
    summary = _summarize_value(value) if value is not None else {}

    # Rich knowledge sub-object (description, impact, remediation, references,
    # summary, recommended, applicable_tabs) supplied by the PRO catalog
    # provider. Self-describing so the web (Phase 2) and report (Phase 3)
    # consume the full per-finding knowledge directly from the artifact. LITE
    # (meta-only catalog) yields no ``knowledge`` key — omitted cleanly.
    knowledge = catalog.get("knowledge") if isinstance(catalog, dict) else None

    # Formal CVSS base score supplied by the PRO catalog provider. Emitted onto
    # the finding so the web CTEM ingests the base straight from the artifact —
    # the appliance backend ships only the cli_stubs + adscan_core, so it cannot
    # re-resolve the PRO vuln catalog and would otherwise collapse the base to
    # 0.0, hiding the base→contextual CVSS transparency. LITE's meta-only catalog
    # carries no base (yields None) → the key is omitted cleanly, exactly like
    # ``knowledge``. Only a positive score is emitted (0.0 == "no catalog base").
    cvss_base = _coerce_positive_cvss(catalog.get("cvss_base")) if isinstance(catalog, dict) else None
    # The vector is emitted with the score or not at all. A consumer holding a
    # Base score and no vector cannot reproduce it, and that is exactly the
    # number no client surface prints; keeping the pair together means any
    # consumer that does print it has the evidence beside it.
    cvss_base_vector = ""
    if cvss_base is not None and isinstance(catalog, dict):
        raw_vector = catalog.get("cvss_base_vector")
        cvss_base_vector = raw_vector.strip() if isinstance(raw_vector, str) else ""
    if not cvss_base_vector:
        cvss_base = None

    if finding is None:
        # SSOT confirmation gate: only materialize a NEW finding when the probe
        # actually confirmed the condition. A producer that ran the check and
        # passed an explicit NEGATIVE value proved the condition ABSENT
        # ("verified clear" coverage) and must NOT fabricate a false-positive
        # finding. Branches that keep the finding:
        #   - value is None      -> details-only producer (runs only on a hit)
        #   - _is_positive_value -> the producer's verdict says FOUND
        #
        # ``evidence`` is deliberately NOT a confirmation signal. What producers
        # attach there is PROVENANCE — a pointer to the artifact log the probe
        # writes on every run, hit or miss — not proof of the condition. Reading
        # it as confirmation overrode the producer's own negative verdict and
        # shipped clean controls to the client as open findings: an SMBv1 audit
        # that reported "No SMBv1 exposure detected" still recorded a confirmed
        # "SMBv1 Protocol Enabled" finding, and the same held for obsolete
        # operating systems, stale enabled accounts, SMB relay targets and the
        # LDAP signing posture. An explicit verdict always wins.
        confirmed = (value is None) or _is_positive_value(value)
        if not confirmed:
            # The probe RAN and proved the condition absent. That is real
            # positive-assurance evidence and the AD Control Coverage Report
            # exists to render it, so route it there instead of discarding it.
            # Dropping it silently was why an authenticated engagement shipped
            # a two-page empty coverage document: every clear result on a
            # CATALOG key (LDAP anonymous bind refused, SMBv1 off, no secrets
            # in reachable shares…) landed here and vanished, leaving only the
            # handful of NON-catalog metrics that the unauthenticated phase
            # writes — and an authenticated-only scan never runs that phase.
            # No ``title=``: the catalog title names the WEAKNESS ("LDAP
            # Anonymous Bind Enabled"), which reads backwards on a record whose
            # whole meaning is that the weakness is absent. The coverage report
            # renders its own control-area names anyway.
            record_control_evidence(
                shell,
                domain,
                key=key,
                category="Coverage",
                status="verified_clear",
                details={"value": value, "checked_clear": True},
            )
            return
        resolved_from_attack_graph = (
            bool(from_attack_graph) if from_attack_graph is not None else False
        )
        finding = {
            "id": uuid.uuid4().hex,
            "key": key,
            "title": catalog.get("title", key.replace("_", " ").title()),
            "severity": catalog.get("severity", "medium"),
            "category": catalog.get("category", "General"),
            "status": status,
            "from_attack_graph": resolved_from_attack_graph,
            "details": {},
            "evidence": [],
            "discovered_at": now,
            "first_seen": now,
            "last_seen": now,
        }
        if isinstance(knowledge, dict) and knowledge:
            finding["knowledge"] = knowledge
        if cvss_base is not None:
            finding["cvss_base"] = cvss_base
            finding["cvss_base_vector"] = cvss_base_vector
        findings.append(finding)
    else:
        finding["status"] = status
        finding["last_seen"] = now
        if "discovered_at" not in finding:
            finding["discovered_at"] = finding.get("first_seen") or now
        if from_attack_graph is not None:
            finding["from_attack_graph"] = bool(from_attack_graph)
        elif "from_attack_graph" not in finding:
            finding["from_attack_graph"] = False
        # Refresh knowledge on existing findings so a catalog change reaches
        # already-recorded findings on the next scan/replay.
        if isinstance(knowledge, dict) and knowledge:
            finding["knowledge"] = knowledge
        # Refresh the CVSS base too (a catalog re-score reaches prior findings).
        if cvss_base is not None:
            finding["cvss_base"] = cvss_base
            finding["cvss_base_vector"] = cvss_base_vector

    measured = str(severity or "").strip().lower()
    if measured in ADSCAN_SEVERITY_BANDS:
        finding["severity"] = measured
    if summary:
        finding["details"].update(summary)
    if details:
        finding["details"].update(details)
    if evidence:
        for entry in evidence:
            _append_unique(finding["evidence"], entry)

    _save_technical_report(shell, report)


def retract_technical_finding(
    shell: ReportShell,
    domain: str,
    *,
    key: str,
) -> bool:
    """Remove a previously recorded finding for a domain.

    The counterpart to :func:`record_technical_finding`, for a RECONCILED
    finding whose producing evidence no longer holds. ``technical_report.json``
    persists across re-scans of the same workspace, so a finding derived from a
    verdict that has since changed would otherwise outlive it: a client-facing
    critical nobody can reproduce. Keeping retraction in the recorder SSOT is
    what stops each reconciler from splicing the findings list by hand.

    Use it only for a finding the caller OWNS and re-derives on every pass. A
    finding a detector observed once is historical evidence and must not be
    retracted because a later pass did not re-observe it.

    Args:
        shell: Shell object with report paths.
        domain: Domain the finding was recorded under.
        key: Finding key to remove.

    Returns:
        ``True`` when a finding was removed, ``False`` when there was none.
    """
    report = _load_technical_report(shell)
    domains = report.get("domains")
    if not isinstance(domains, dict):
        return False
    domain_entry = domains.get(domain)
    if not isinstance(domain_entry, dict):
        return False
    findings = domain_entry.get("findings")
    if not isinstance(findings, list):
        return False
    remaining = [
        item
        for item in findings
        if not (isinstance(item, dict) and item.get("key") == key)
    ]
    if len(remaining) == len(findings):
        return False
    domain_entry["findings"] = remaining
    _save_technical_report(shell, report)
    return True


def record_technical_event(
    shell: ReportShell,
    domain: str,
    *,
    event_type: str,
    message: str,
    details: dict[str, Any] | None = None,
) -> None:
    """Record a technical event in the report."""
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    event = {
        "id": uuid.uuid4().hex,
        "type": event_type,
        "message": message,
        "details": details or {},
        "timestamp": _utc_now_iso(),
    }
    domain_entry["events"].append(event)
    if event_type in _REPLICATION_STAMP_EVENT_TYPES:
        # The verdict's "replication not run" reason is read from these events;
        # restamp it now so a KPI block stamped earlier never keeps a stale one.
        _stamp_phase_gaps(domain_entry)
    _save_technical_report(shell, report)


#: Event types the ``replication_not_run`` KPI stamp derives from
#: (``compromise_verdict.COMPROMISE_EVENT_TYPE`` / ``REPLICATION_EVENT_TYPE``).
_REPLICATION_STAMP_EVENT_TYPES = frozenset({"domain_compromise", "credential_replication"})


#: Callables told about every control-evidence write, as
#: ``(shell, domain, key, status, details)``. The engine registers one at run
#: start so its per-run observation record (``adscan_core.engagement``) learns
#: every positive the run records, whichever producer wrote it. Injected rather
#: than imported: this module is shared by every tier and the web backend.
ControlEvidenceObserver = Callable[[Any, str, str, str, dict[str, Any]], None]
_CONTROL_EVIDENCE_OBSERVERS: list[ControlEvidenceObserver] = []


def register_control_evidence_observer(observer: ControlEvidenceObserver) -> None:
    """Register ``observer`` for every later :func:`record_control_evidence` call (once)."""
    if observer not in _CONTROL_EVIDENCE_OBSERVERS:
        _CONTROL_EVIDENCE_OBSERVERS.append(observer)


def _notify_control_evidence(
    shell: Any, domain: str, key: str, status: str, details: dict[str, Any]
) -> None:
    for observer in list(_CONTROL_EVIDENCE_OBSERVERS):
        try:
            observer(shell, domain, key, status, dict(details))
        except Exception as exc:  # noqa: BLE001 - an observer never breaks a write
            telemetry.capture_exception(exc)


def record_control_evidence(
    shell: ReportShell,
    domain: str,
    *,
    key: str,
    title: str | None = None,
    category: str = "Control Evidence",
    status: str = "observed",
    details: dict[str, Any] | None = None,
    evidence: list[dict[str, Any]] | None = None,
) -> None:
    """Record or update positive or neutral control evidence for one domain.

    This store is intentionally separate from technical findings so controls
    that represent favorable posture or heuristic operational evidence do not
    appear as negative findings in reports.
    """
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    control_evidence = domain_entry["control_evidence"]

    entry = next((item for item in control_evidence if item.get("key") == key), None)
    now = _utc_now_iso()
    if entry is None:
        entry = {
            "id": uuid.uuid4().hex,
            "key": key,
            "title": title or key.replace("_", " ").title(),
            "category": category,
            "status": status,
            "details": {},
            "evidence": [],
            "discovered_at": now,
            "first_seen": now,
            "last_seen": now,
        }
        control_evidence.append(entry)
    else:
        entry["status"] = status
        entry["last_seen"] = now
        if title:
            entry["title"] = title
        if category:
            entry["category"] = category
        if "discovered_at" not in entry:
            entry["discovered_at"] = entry.get("first_seen") or now

    if details:
        entry["details"].update(details)
    if evidence:
        for item in evidence:
            _append_unique(entry["evidence"], item)

    _save_technical_report(shell, report)
    _notify_control_evidence(shell, domain, key, status, details or {})


def record_collection_coverage(
    shell: ReportShell,
    domain: str,
    *,
    coverage: dict[str, Any],
) -> None:
    """Persist the collection-coverage statement for *domain*.

    Write-side single source of truth for the audit-defensible coverage statement
    when the operator stops the per-host SMB enrichment sweep early (CLI Ctrl+C or
    the platform button). The identity graph is always complete; this records the
    host-enrichment X-of-Y so the PDF report AND ``adscan_web`` render the SAME
    transparent statement (the scan continued with partial host data — the rest
    were queued, not silently dropped).

    ``coverage`` carries ``identity_graph_complete`` (bool), ``hosts_swept``,
    ``hosts_total``, ``hosts_remaining``, ``ordering``, ``stopped_by`` and a
    rendered ``statement``. Mirrors :func:`record_exposure_score`: stamps the
    value onto ``domains[<domain>]["collection_coverage"]`` so the JSON export
    carries it and downstream consumers read it instead of recomputing. Best-
    effort: ignores a missing/invalid payload and never raises into the caller.
    """
    if not domain or not isinstance(coverage, dict) or "statement" not in coverage:
        return
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry["collection_coverage"] = coverage
    _save_technical_report(shell, report)


def record_tier_overrides(
    shell: ReportShell,
    domain: str,
    *,
    block: dict[str, Any] | None,
) -> None:
    """Persist (or clear) the client's tier corrections for *domain*.

    ``block`` is the attack graph's root ``tier_overrides`` block, written by
    the tier-finalisation step (``adscan_internal.services.tier_finalization``):
    ``applied`` / ``refused`` / ``unmatched``, each entry naming the object, the
    tier the client assigned, the engine's own verdict and who set it, when and
    why. Stamped onto ``domains[<domain>]["tier_overrides"]`` so the PDF report
    and ``adscan_web`` show the same provenance. ``None`` or an empty block
    removes it (the client cleared every override). Writes only on a change;
    best-effort, never raises into the caller.
    """
    if not domain:
        return
    payload = block if isinstance(block, dict) and any(block.get(k) for k in ("applied", "refused", "unmatched")) else None
    report = _load_technical_report(shell)
    domains = report.get("domains") if isinstance(report.get("domains"), dict) else {}
    current = (domains.get(domain) or {}).get("tier_overrides") if isinstance(domains.get(domain), dict) else None
    if current == payload:
        return
    domain_entry = _ensure_technical_domain(report, domain)
    if payload is None:
        domain_entry.pop("tier_overrides", None)
    else:
        domain_entry["tier_overrides"] = payload
    _save_technical_report(shell, report)


def record_cracking_coverage(
    shell: ReportShell,
    domain: str,
    *,
    coverage: dict[str, Any],
) -> None:
    """Persist the password-cracking coverage statement for *domain*.

    Write-side single source of truth for the honest answer to "why does the
    cracking section look like that". A report whose recovered-credential
    section is empty because the audit corpus was absent from the image is
    indistinguishable, to a reader, from one where every password held. Under
    the Exposure-Validation doctrine that is a DATA GAP — the same family as
    ``unsupported`` — and it must never read as "no weak passwords found".

    ``coverage`` carries ``complete`` (bool), ``missing_wordlists`` (list of
    names), ``base_wordlist`` (the corpus actually used, when known) and a
    rendered client-safe ``statement``. Mirrors
    :func:`record_collection_coverage`: stamps the value onto
    ``domains[<domain>]["cracking_coverage"]`` so the JSON export carries it and
    the PDF report AND ``adscan_web`` render the SAME statement rather than each
    recomputing one. Best-effort: ignores a missing/invalid payload and never
    raises into the caller.
    """
    if not domain or not isinstance(coverage, dict) or "statement" not in coverage:
        return
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry["cracking_coverage"] = coverage
    _save_technical_report(shell, report)


def record_password_recovery(
    shell: ReportShell,
    domain: str,
    *,
    block: dict[str, Any],
) -> None:
    """Persist the password recovery figures of *domain* for this assessment.

    Write-side single source of truth for how the domain's weak passwords moved
    since earlier assessments (recovered now, still weak from an earlier one,
    changed and not recovered again, recovery still in progress). Built by
    :func:`adscan_core.reporting.password_recovery_figures.build_password_recovery_figures`
    and stamped on ``domains[<domain>]["password_recovery"]``; the platform's
    History and the Executive Progress Report read it per assessment through
    ``adscan_core.reporting.assessment_progress``. Best-effort: ignores an
    invalid payload and never raises into the caller.
    """
    from adscan_core.reporting.password_recovery_figures import (  # noqa: PLC0415
        PASSWORD_RECOVERY_KEY,
        PASSWORD_RECOVERY_SCHEMA_VERSION,
    )

    if (
        not domain
        or not isinstance(block, dict)
        or block.get("schema_version") != PASSWORD_RECOVERY_SCHEMA_VERSION
    ):
        return
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry[PASSWORD_RECOVERY_KEY] = block
    _save_technical_report(shell, report)


def record_credential_testing(
    shell: ReportShell,
    domain: str,
    *,
    block: dict[str, Any],
) -> None:
    """Persist the credential-testing block for *domain*.

    Write-side single source of truth for what ADscan tried against the
    domain's passwords and did NOT get: per account, the offline crack passes
    that ran (and whether a time budget cut one short) and the spray categories
    sent, plus the accounts the spray left out by reason. Built by
    :func:`adscan_core.reporting.credential_testing.build_credential_testing`,
    which owns the wording rules and never carries a password, a candidate or
    a hash. Stamped on ``domains[<domain>]["credential_testing"]`` so the PDF
    report and ``adscan_web`` read the SAME block. The engine rebuilds it from
    its own state after each crack and spray, so the last write is current.

    Best-effort: ignores a missing or invalid payload and never raises into the
    caller. Mirrors :func:`record_cracking_coverage`.
    """
    if not domain or not isinstance(block, dict) or "accounts" not in block:
        return
    from adscan_core.reporting.credential_testing import CREDENTIAL_TESTING_KEY  # noqa: PLC0415

    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry[CREDENTIAL_TESTING_KEY] = block
    _save_technical_report(shell, report)


def record_endpoint_defense(
    shell: ReportShell,
    domain: str,
    *,
    block: dict[str, Any],
) -> None:
    """Persist the endpoint-defense coverage and efficacy block for *domain*.

    Write-side single source of truth for two statements a client cannot get
    anywhere else: which of their hosts ADscan actually examined for antivirus
    and endpoint detection, and what the techniques ADscan ran did on the hosts
    where a product was confirmed active.

    The block is built by
    :func:`adscan_core.reporting.endpoint_defense.build_endpoint_defense`,
    which owns the honesty rules: it reports counts and never an estate
    coverage rate (ADscan examines the hosts it touches, not the estate, so
    both obvious percentages are false), and it never credits a product with
    blocking anything. Stamping it here means the PDF report, the LITE report
    and ``adscan_web`` render the SAME statement rather than each deriving one.

    Best-effort: ignores a missing or invalid payload and never raises into the
    caller. Mirrors :func:`record_cracking_coverage`.
    """
    if not domain or not isinstance(block, dict) or "statement" not in block:
        return
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry["endpoint_defense"] = block
    _save_technical_report(shell, report)


def record_attack_path_coverage(
    shell: ReportShell,
    domain: str,
    *,
    coverage: dict[str, Any],
) -> None:
    """Persist the attack-path discovery coverage statement for *domain*.

    Write-side single source of truth for the honest answer to "did discovery
    evaluate every route". When discovery has to stop under a memory ceiling the
    reported route set is not exhaustive, and a bounded run must never read as a
    complete one — that is a DATA GAP in the family of ``unsupported`` (see
    :mod:`adscan_core.reporting.attack_path_memory_gate`), the resource-limit
    corollary of the cracking-coverage gap.

    ``coverage`` carries ``complete`` (bool), ``examined_routes`` (int) and a
    rendered client-safe ``statement``. Mirrors :func:`record_cracking_coverage`:
    stamps the value onto ``domains[<domain>]["attack_path_coverage"]`` so the JSON
    export carries it and the PDF report AND ``adscan_web`` render the SAME
    statement rather than each recomputing one. Best-effort: ignores a
    missing/invalid payload and never raises into the caller.
    """
    if not domain or not isinstance(coverage, dict) or "statement" not in coverage:
        return
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry["attack_path_coverage"] = coverage
    _save_technical_report(shell, report)


def record_resource_coverage(
    shell: ReportShell,
    domain: str,
    *,
    coverage: dict[str, Any],
    replace_stage: str | None = None,
) -> dict[str, Any] | None:
    """Persist a stage that stopped at its resource ceiling for *domain*.

    Write-side single source of truth for the honest answer to "did every stage
    of the pipeline finish". A stage stopped by the memory guard
    (:mod:`adscan_core.memory_guard`) left a result that is not exhaustive; that
    is a DATA GAP (see :mod:`adscan_core.reporting.resource_coverage`). The
    block is folded into ``domains[<domain>]["resource_coverage"]``: one entry
    per stage, the weakest coverage wins (:func:`merge_stage_coverage`), so a
    later, better run of the same stage never hides an earlier stop the result
    still rests on. ``replace_stage`` sets or clears that one stage's entry
    instead (a stage whose declaration describes its latest computation, such as
    attack-path discovery); ``coverage`` may then be an empty block to clear it.

    Returns the domain's block as persisted, or ``None`` when nothing was
    written. Best-effort: never raises into the caller.
    """
    if not domain or not isinstance(coverage, dict):
        return None
    try:
        from adscan_core.reporting.resource_coverage import (  # noqa: PLC0415
            RESOURCE_COVERAGE_KEY,
            merge_stage_coverage,
            replace_stage_coverage,
        )

        report = _load_technical_report(shell)
        domain_entry = _ensure_technical_domain(report, domain)
        current = domain_entry.get(RESOURCE_COVERAGE_KEY)
        if replace_stage:
            merged = replace_stage_coverage(current, replace_stage, coverage)
        else:
            merged = merge_stage_coverage(current, coverage)
        if not merged.get("stages"):
            if RESOURCE_COVERAGE_KEY not in domain_entry:
                return merged
            domain_entry.pop(RESOURCE_COVERAGE_KEY, None)
        else:
            domain_entry[RESOURCE_COVERAGE_KEY] = merged
        _save_technical_report(shell, report)
        return merged
    except Exception as exc:  # noqa: BLE001 - a coverage write is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def read_resource_coverage(
    shell: ReportShell,
    domain: str,
) -> dict[str, Any] | None:
    """Return the PERSISTED ``resource_coverage`` block for *domain*, or ``None``."""
    if not domain:
        return None
    try:
        from adscan_core.reporting.resource_coverage import (  # noqa: PLC0415
            RESOURCE_COVERAGE_KEY,
        )

        report = _load_technical_report(shell)
        domains = report.get("domains")
        if not isinstance(domains, dict):
            return None
        entry = domains.get(domain)
        if not isinstance(entry, dict):
            return None
        block = entry.get(RESOURCE_COVERAGE_KEY)
        return block if isinstance(block, dict) else None
    except Exception as exc:  # noqa: BLE001 - a coverage read is best-effort
        telemetry.capture_exception(exc)
        return None


def record_poisoning_coverage(
    shell: ReportShell,
    domain: str,
    *,
    block: dict[str, Any],
) -> None:
    """Persist the broadcast-poisoning coverage block for *domain*.

    Where poisoning listened, for how long, which hosts broadcast and which
    names they looked up, where each capture came from, and the segments with
    AD assets it did not run on (``adscan_core.reporting.poisoning_coverage``).
    Stamped under ``domains[<domain>]["poisoning_coverage"]`` so the PDF reports
    and ``adscan_web`` render one statement. Best-effort; never raises.
    """
    if not domain or not isinstance(block, dict):
        return
    from adscan_core.reporting.poisoning_coverage import POISONING_COVERAGE_KEY

    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry[POISONING_COVERAGE_KEY] = block
    _save_technical_report(shell, report)


def read_poisoning_coverage(
    shell: ReportShell,
    domain: str,
) -> dict[str, Any] | None:
    """Return the PERSISTED broadcast-poisoning coverage block for *domain*, or ``None``.

    The read-side twin of :func:`record_poisoning_coverage`, for a later fold of
    passwords recovered after the block was stamped. Best-effort.
    """
    if not domain:
        return None
    try:
        from adscan_core.reporting.poisoning_coverage import POISONING_COVERAGE_KEY

        report = _load_technical_report(shell)
        domains = report.get("domains")
        entry = domains.get(domain) if isinstance(domains, dict) else None
        block = entry.get(POISONING_COVERAGE_KEY) if isinstance(entry, dict) else None
        return block if isinstance(block, dict) else None
    except Exception as exc:  # noqa: BLE001 - a coverage read is best-effort
        telemetry.capture_exception(exc)
        return None


def read_cracking_coverage(
    shell: ReportShell,
    domain: str,
) -> dict[str, Any] | None:
    """Return the PERSISTED cracking-coverage block for *domain*, or ``None``.

    The read-side twin of :func:`record_cracking_coverage`, and the reason it
    exists: password recovery declares its coverage from SEVERAL seams that each
    know one class of the answer. The breach-corpus lookup knows how many hashes
    it checked; the local wordlist attack knows how many it attacked and, later,
    what it recovered. The recorder overwrites the whole block, so a seam that
    rebuilt it from only its own class would silently drop the other's and the
    report-wide note would revert to claiming full strength. Reading the current
    block first is what lets each seam carry the other's declaration through.

    Best-effort: ``None`` when the report, the domain entry or the block is
    absent or unreadable, so a caller degrades to "nothing recorded yet" rather
    than failing a scan over its own coverage note.
    """
    if not domain:
        return None
    try:
        # Lazy, mirroring read_attack_path_coverage: the key is read from its
        # SSOT instead of re-spelled, without adding a module-level import edge.
        from adscan_core.reporting.cracking_coverage import CRACKING_COVERAGE_KEY

        report = _load_technical_report(shell)
        domains = report.get("domains")
        if not isinstance(domains, dict):
            return None
        entry = domains.get(domain)
        if not isinstance(entry, dict):
            return None
        block = entry.get(CRACKING_COVERAGE_KEY)
        return block if isinstance(block, dict) else None
    except Exception as exc:  # noqa: BLE001 - a coverage read is best-effort
        telemetry.capture_exception(exc)
        return None


def read_attack_path_coverage(
    shell: ReportShell,
    domain: str,
) -> dict[str, Any] | None:
    """Return the PERSISTED attack-path coverage block for *domain*, or ``None``.

    The read-side twin of :func:`record_attack_path_coverage`, and the reason it
    exists: the coverage block is written by the attack-path COMPUTE (which knows
    whether it walked the whole graph) while it is read by the report / KPI stamp,
    and those two hold DIFFERENT dicts. The stamp works from an in-memory report
    entry it loaded BEFORE the compute ran, so reading coverage off that entry
    yields the PREVIOUS run's declaration and a freshly-completed computation
    still renders as sampled. Reading through here gets the declaration of the
    computation that actually produced the paths.

    Best-effort: ``None`` when the report, the domain entry or the block is
    absent or unreadable, so a caller falls back to whatever it already holds
    rather than losing a declaration.
    """
    if not domain:
        return None
    try:
        # Lazy: keeps this module free of an import edge to the memory gate while
        # still reading the key from its SSOT rather than re-spelling the literal.
        from adscan_core.reporting.attack_path_memory_gate import (
            ATTACK_PATH_COVERAGE_KEY,
        )

        report = _load_technical_report(shell)
        domains = report.get("domains")
        if not isinstance(domains, dict):
            return None
        entry = domains.get(domain)
        if not isinstance(entry, dict):
            return None
        block = entry.get(ATTACK_PATH_COVERAGE_KEY)
        return block if isinstance(block, dict) else None
    except Exception as exc:  # noqa: BLE001 - a coverage read is best-effort
        telemetry.capture_exception(exc)
        return None


def read_password_hygiene_details(
    shell: ReportShell,
    domain: str,
) -> dict[str, Any] | None:
    """Return the PERSISTED password-hygiene block for *domain*, or ``None``.

    The read-side twin of the hygiene write in the credential-dump path, and the
    reason it exists: the block is derived when the credential material is
    extracted, while a local password-recovery attack on those same hashes
    finishes later and has to fold its result into what is already on record
    (see ``adscan_core.reporting.password_hygiene.merge_recovered_into_hygiene``).
    A fold needs the stored block, not the in-memory one the dump happened to
    hold, so it is read back through here.

    Unlike the coverage blocks above, hygiene lives in ``control_evidence``: it
    is an observation about the environment rather than a finding. This returns
    the raw ``details`` payload, not the consumer-facing view, because a fold
    writes a block back and the renderers have their own extractor for reading
    one.

    Best-effort: ``None`` when the report, the domain entry or the block is
    absent or unreadable, so a caller degrades to "nothing on record yet" rather
    than failing a scan over its own evidence.
    """
    if not domain:
        return None
    try:
        # Lazy, mirroring the coverage readers: the key is read from its SSOT
        # instead of re-spelled, without adding a module-level import edge.
        from adscan_core.reporting.password_hygiene import PASSWORD_HYGIENE_KEY

        report = _load_technical_report(shell)
        domains = report.get("domains")
        if not isinstance(domains, dict):
            return None
        entry = domains.get(domain)
        if not isinstance(entry, dict):
            return None
        for item in entry.get("control_evidence") or ():
            if not isinstance(item, dict):
                continue
            if str(item.get("key") or "").strip() != PASSWORD_HYGIENE_KEY:
                continue
            details = item.get("details")
            return details if isinstance(details, dict) else None
        return None
    except Exception as exc:  # noqa: BLE001 - an evidence read is best-effort
        telemetry.capture_exception(exc)
        return None


def read_technical_finding_details(
    shell: ReportShell,
    domain: str,
    key: str,
) -> dict[str, Any]:
    """The persisted ``details`` of the *key* finding for *domain* (``{}`` when none).

    :func:`record_technical_finding` MERGES a call's details into the finding by
    replacing each key, so a producer that records the same finding from
    several batches (one per share-content review batch, say) and carries a
    LIST in its details must read what is on record and merge it, or the last
    batch's list silently replaces every earlier one. Best-effort.
    """
    if not domain or not key:
        return {}
    try:
        report = _load_technical_report(shell)
        entry = (report.get("domains") or {}).get(domain)
        if not isinstance(entry, dict):
            return {}
        for item in entry.get("findings") or ():
            if isinstance(item, dict) and item.get("key") == key:
                details = item.get("details")
                return dict(details) if isinstance(details, dict) else {}
        return {}
    except Exception as exc:  # noqa: BLE001 - a finding read is best-effort
        telemetry.capture_exception(exc)
        return {}


def record_host_enrichment_coverage(
    shell: ReportShell,
    domain: str,
    *,
    coverage: dict[str, Any],
) -> None:
    """Persist the SMB host-enrichment coverage statement for *domain*.

    Write-side single source of truth for the honest answer to "were every
    host's sessions, local admins and shares evaluated". The identity graph is
    always 100%, but the SMB host-enrichment sweep may be bounded on a large
    directory (a scale-gate cap, a skip, or an operator early stop). A capped
    sweep must never read as an exhaustive one — that is a DATA GAP in the family
    of ``unsupported`` (see
    :mod:`adscan_core.reporting.host_enrichment_coverage`), the same family as
    the cracking-coverage and attack-path-memory gaps.

    ``coverage`` carries ``complete`` (bool), ``reason`` (str), ``hosts_swept`` /
    ``hosts_total`` / ``hosts_remaining`` (int) and a rendered client-safe
    ``statement``. Mirrors :func:`record_attack_path_coverage`: stamps the value
    onto ``domains[<domain>]["host_enrichment_coverage"]`` so the JSON export
    carries it and the PDF report, the LITE report AND ``adscan_web`` render the
    SAME statement rather than each recomputing one. Best-effort: ignores a
    missing/invalid payload and never raises into the caller.
    """
    if not domain or not isinstance(coverage, dict) or "statement" not in coverage:
        return
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry["host_enrichment_coverage"] = coverage
    _save_technical_report(shell, report)


def record_operator_stop(
    shell: ReportShell,
    domain: str,
    *,
    entry: dict[str, Any],
) -> None:
    """Persist one operator stop (a skipped step, phase or scan) for *domain*.

    Write-side SSOT for the honest answer to "did every step of this assessment
    run to the end". A step the operator stopped, a phase skipped or a scan
    stopped early is a DATA GAP (see
    :mod:`adscan_core.reporting.operator_stop_coverage`), the same family as the
    host-enrichment and attack-path coverage gaps. Appends the entry to
    ``domains[<domain>]["operator_stop_coverage"]["stops"]`` so the JSON export
    carries it and the PDF report, the LITE report AND ``adscan_web`` render the
    SAME statement. Best-effort: ignores an invalid payload, never raises.
    """
    if not domain or not isinstance(entry, dict) or "statement" not in entry:
        return
    from adscan_core.reporting.operator_stop_coverage import (  # noqa: PLC0415
        OPERATOR_STOP_COVERAGE_KEY,
        append_operator_stop,
    )

    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry[OPERATOR_STOP_COVERAGE_KEY] = append_operator_stop(
        domain_entry.get(OPERATOR_STOP_COVERAGE_KEY), entry
    )
    _stamp_phase_gaps(domain_entry)
    _save_technical_report(shell, report)


def record_guest_access_coverage(
    shell: ReportShell,
    domain: str,
    *,
    coverage: dict[str, Any],
) -> None:
    """Persist the guest-access coverage statement for *domain*.

    Write-side SSOT for "on which hosts was guest SMB access never asked". The
    block (:mod:`adscan_core.reporting.guest_access_coverage`) REPLACES any
    earlier one: it carries the latest count. Stamped onto
    ``domains[<domain>]["guest_access_coverage"]`` so the PDF report, the LITE
    report and ``adscan_web`` render the SAME statement. Best-effort.
    """
    if not domain or not isinstance(coverage, dict) or "statement" not in coverage:
        return
    from adscan_core.reporting.guest_access_coverage import GUEST_ACCESS_COVERAGE_KEY

    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry[GUEST_ACCESS_COVERAGE_KEY] = coverage
    _save_technical_report(shell, report)


def record_mssql_rce_coverage(
    shell: ReportShell,
    domain: str,
    *,
    coverage: dict[str, Any],
) -> None:
    """Persist which SQL Server accounts were not checked for OS-command execution.

    Write-side SSOT for the gap of :mod:`adscan_core.reporting.mssql_rce_coverage`:
    an account whose ``xp_cmdshell`` permissions the assessment could not read is
    neither a route nor a verified control, and the deliverable says so. The block
    is derived from the MSSQL stage's STORED units (the richest view per
    instance), so it REPLACES any earlier one, and an EMPTY block REMOVES it: a
    later pass that could read every account (the post-compromise collection as a
    held sysadmin) must not leave a stale gap behind. Stamped onto
    ``domains[<domain>]["mssql_rce_coverage"]`` so the PDF report, the LITE report
    and ``adscan_web`` render the same statement. Best-effort.
    """
    if not domain or not isinstance(coverage, dict):
        return
    from adscan_core.reporting.mssql_rce_coverage import MSSQL_RCE_COVERAGE_KEY

    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    if coverage.get("statement"):
        domain_entry[MSSQL_RCE_COVERAGE_KEY] = coverage
    elif MSSQL_RCE_COVERAGE_KEY in domain_entry:
        del domain_entry[MSSQL_RCE_COVERAGE_KEY]
    else:
        return
    _save_technical_report(shell, report)


def record_host_reach_coverage(
    shell: ReportShell,
    domain: str,
    *,
    coverage: dict[str, Any],
) -> None:
    """Persist the network-reach coverage statement for *domain*.

    Write-side single source of truth for the honest answer to "which enabled
    computers did the assessment actually reach over the network". A computer
    the scanning host could not reach is absent from every host-level section,
    and an absent computer must never read as a clean one: that is a DATA GAP in
    the family of ``unsupported`` (see
    :mod:`adscan_core.reporting.host_reach_coverage`).

    The block is built by ``build_host_reach_coverage`` from the engine's own
    reachability measurement and REPLACES any earlier block for the domain (each
    stamp re-derives from the latest measurement, so a pivot that widened reach
    is reflected rather than merged with the narrower view). Stamped onto
    ``domains[<domain>]["host_reach_coverage"]`` so the PDF report, the LITE
    report AND ``adscan_web`` render the SAME statement. Best-effort: ignores a
    missing/invalid payload.
    """
    if not domain or not isinstance(coverage, dict) or "statement" not in coverage:
        return
    from adscan_core.reporting.host_reach_coverage import HOST_REACH_COVERAGE_KEY

    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry[HOST_REACH_COVERAGE_KEY] = coverage
    _save_technical_report(shell, report)


def record_asset_scope_coverage(
    shell: ReportShell,
    domain: str,
    *,
    coverage: dict[str, Any],
) -> None:
    """Persist the asset-scope coverage block for *domain*.

    Write-side single source of truth for "which hosts and accounts did the
    client exclude from this assessment, and what did that leave unassessed".
    An excluded object is a coverage gap the client asked for: it was never
    contacted or acted on, so it must never read as checked and clean. The block
    is built by
    :func:`adscan_core.reporting.engagement_scope.build_asset_scope_coverage`
    and REPLACES any earlier one for the domain (each stamp re-derives from the
    latest scope record and verdicts). The PDF report, the LITE report and
    ``adscan_web`` render it through ``asset_scope_coverage_view``. Best-effort:
    ignores a missing/invalid payload and never raises into the caller.
    """
    if not domain or not isinstance(coverage, dict) or "statement" not in coverage:
        return
    from adscan_core.reporting.engagement_scope import ASSET_SCOPE_COVERAGE_KEY

    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry[ASSET_SCOPE_COVERAGE_KEY] = coverage
    _save_technical_report(shell, report)


def record_asset_scope_summary(
    shell: ReportShell,
    *,
    summary: dict[str, Any] | None,
) -> None:
    """Persist (or clear) the run-level asset-scope summary.

    ``technical_report.json`` ``asset_scope``: the scope revision and digest the
    run ended under, who decided it and the run-wide counts, built by
    :func:`adscan_core.reporting.engagement_scope.build_asset_scope_summary`.
    ``None`` removes a stale summary (the scope was cleared). Best-effort.
    """
    from adscan_core.reporting.engagement_scope import ASSET_SCOPE_SUMMARY_KEY

    report = _load_technical_report(shell)
    if isinstance(summary, dict) and summary:
        report[ASSET_SCOPE_SUMMARY_KEY] = summary
    elif ASSET_SCOPE_SUMMARY_KEY in report:
        report.pop(ASSET_SCOPE_SUMMARY_KEY, None)
    else:
        return
    _save_technical_report(shell, report)


def record_vantage_coverage(
    shell: ReportShell,
    domain: str,
    *,
    coverage: dict[str, Any],
) -> None:
    """Persist the unexercised-privilege coverage statement for *domain*.

    Write-side single source of truth for the honest answer to "ADscan proved
    this privilege exists, so why is there no result from using it". When the
    protocol the privilege is exercised over needs ports the assessment's
    network position could not reach, the attempt is a DATA GAP in the family of
    ``unsupported`` (see :mod:`adscan_core.reporting.vantage_coverage`), the
    same family as the cracking-coverage, attack-path-memory and
    host-enrichment gaps. It is emphatically NOT a configuration close: ADscan
    observed its own reach, not the domain controller's filtering policy, so
    crediting a control here would be the false negative the
    Exposure-Validation doctrine forbids.

    ``coverage`` carries ``complete`` (bool), ``entries`` (list of per-privilege
    records) and a rendered client-safe ``statement``. Mirrors
    :func:`record_host_enrichment_coverage`: stamps the value onto
    ``domains[<domain>]["vantage_coverage"]`` so the JSON export carries it and
    the PDF report AND ``adscan_web`` render the SAME statement rather than each
    recomputing one. Best-effort: ignores a missing/invalid payload and never
    raises into the caller.
    """
    if not domain or not isinstance(coverage, dict) or "statement" not in coverage:
        return
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry["vantage_coverage"] = coverage
    _save_technical_report(shell, report)


def read_vantage_coverage(
    shell: ReportShell,
    domain: str,
) -> dict[str, Any] | None:
    """Return the PERSISTED vantage-coverage block for *domain*, or ``None``.

    The read-side twin of :func:`record_vantage_coverage`, and the reason it
    exists: the block is a UNION of records, and each is observed at a different
    seam (one per privilege ADscan tried to exercise). A seam that rebuilt the
    block from only its own record would silently drop every other, so each one
    reads the current block first and carries the rest through.

    Best-effort: ``None`` when the report, the domain entry or the block is
    absent or unreadable, so a caller degrades to "nothing recorded yet" rather
    than failing a scan over its own coverage note.
    """
    if not domain:
        return None
    try:
        from adscan_core.reporting.vantage_coverage import VANTAGE_COVERAGE_KEY

        report = _load_technical_report(shell)
        domains = report.get("domains")
        if not isinstance(domains, dict):
            return None
        entry = domains.get(domain)
        if not isinstance(entry, dict):
            return None
        block = entry.get(VANTAGE_COVERAGE_KEY)
        return block if isinstance(block, dict) else None
    except Exception as exc:  # noqa: BLE001 - a coverage read is best-effort
        telemetry.capture_exception(exc)
        return None


def record_forest_dns_name(
    shell: ReportShell,
    domain: str,
    *,
    forest: str,
) -> None:
    """Persist the forest root of *domain* (``domains[<d>]["forest_dns_name"]``).

    The scope block every deliverable prints names the forest of each assessed
    domain (``adscan_core.reporting.assessment_scope_block``). The value comes
    from the engine's forest SSOT (``forest_topology.known_forest_root``:
    recorded CLDAP answer or WITHIN_FOREST trusts, never guessed from a name);
    an unknown forest is not written, so a reader states "not recorded".
    Best-effort; never raises into the caller.
    """
    value = str(forest or "").strip().rstrip(".").lower()
    if not domain or not value:
        return
    try:
        report = _load_technical_report(shell)
        domain_entry = _ensure_technical_domain(report, domain)
        if domain_entry.get("forest_dns_name") == value:
            return
        domain_entry["forest_dns_name"] = value
        _save_technical_report(shell, report)
    except Exception as exc:  # noqa: BLE001 - a scope fact never breaks the scan
        telemetry.capture_exception(exc)


def record_scan_policy_coverage(
    shell: ReportShell,
    domain: str,
    *,
    block: dict[str, Any],
) -> None:
    """Persist the scan-policy coverage block for *domain*.

    Write-side single source of truth for "which checks did this assessment's
    policy leave out". A check the policy excluded did not run, so the area it
    covers is a boundary of the assessment and must never read as clean. The
    block is built by
    :func:`adscan_core.scan_policy.coverage.build_scan_policy_coverage` and is
    the same for every domain of the run; the PDF report, the LITE report and
    ``adscan_web`` render it through ``scan_policy_coverage_view``. It is also
    what keeps an excluded detection out of the findings (see
    :func:`record_technical_finding`) when the writer holds no live policy.

    Best-effort: ignores a missing/invalid payload and never raises into the
    caller. Mirrors :func:`record_cracking_coverage`.
    """
    if not domain or not isinstance(block, dict) or "statement" not in block:
        return
    from adscan_core.scan_policy.coverage import SCAN_POLICY_COVERAGE_KEY

    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry[SCAN_POLICY_COVERAGE_KEY] = block
    _save_technical_report(shell, report)


def read_scan_policy_coverage(shell: ReportShell, domain: str) -> dict[str, Any] | None:
    """Return the PERSISTED scan-policy coverage block for *domain*, or ``None``.

    The read-side twin of :func:`record_scan_policy_coverage`. A process that
    runs after the scan (a post-scan continuation) reads the scan's own record
    through it instead of re-resolving the policy in a context the scan did not
    run in. Best-effort: ``None`` when the report, the domain or the block is
    absent or unreadable.
    """
    if not domain:
        return None
    try:
        from adscan_core.scan_policy.coverage import SCAN_POLICY_COVERAGE_KEY

        domains = _load_technical_report(shell).get("domains")
        entry = domains.get(domain) if isinstance(domains, dict) else None
        block = entry.get(SCAN_POLICY_COVERAGE_KEY) if isinstance(entry, dict) else None
        return block if isinstance(block, dict) and "statement" in block else None
    except Exception as exc:  # noqa: BLE001 - a coverage read is best-effort
        telemetry.capture_exception(exc)
        return None


def record_scan_pacing(
    shell: ReportShell,
    domain: str,
    *,
    block: dict[str, Any],
) -> None:
    """Persist the assessment-pace disclosure block for *domain*.

    Written at scan end so the strain safeguard's slowdowns and paused servers
    are included. Built by
    :func:`adscan_core.reporting.scan_pacing_disclosure.build_scan_pacing_disclosure`
    and rendered through ``scan_pacing_disclosure_view`` by the PDF report, the
    LITE report and ``adscan_web``. Best-effort; mirrors
    :func:`record_cracking_coverage`.
    """
    if not domain or not isinstance(block, dict) or "statement" not in block:
        return
    from adscan_core.reporting.scan_pacing_disclosure import SCAN_PACING_KEY

    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry[SCAN_PACING_KEY] = block
    _save_technical_report(shell, report)


def _finding_excluded_by_scan_policy(
    shell: ReportShell, domain_entry: dict[str, Any], key: str
) -> bool:
    """S7: True when the run's scan policy excluded the detection behind *key*.

    The live policy on the shell answers first (a scan in progress). A writer
    with no live policy (a report-time pass over a workspace directory) reads the
    persisted coverage block instead, so the same detection cannot reappear just
    because the writer is a stub. Fails open only when neither is present, which
    is today's behaviour for a run without a policy.
    """
    try:
        from adscan_core.scan_policy import gate

        if gate.active_policy(shell) is not None:
            return not gate.finding_allowed(shell, key)
        from adscan_core.scan_policy.coverage import SCAN_POLICY_COVERAGE_KEY

        block = domain_entry.get(SCAN_POLICY_COVERAGE_KEY)
        if isinstance(block, dict):
            excluded = block.get("excluded_finding_keys") or ()
            return str(key) in {str(k) for k in excluded}
    except Exception as exc:  # noqa: BLE001 - the gate itself fails closed above
        telemetry.capture_exception(exc)
    return False


def finding_excluded_by_scan_policy(
    shell: ReportShell, domain_entry: dict[str, Any], key: str
) -> bool:
    """Public name of the S7 gate, for every writer of a finding.

    The attack-graph finding derivation records findings without going through
    :func:`record_technical_finding`, so it asks this gate itself; a policy that
    leaves a weakness unchecked must leave it unreported on every path. Under the
    two-group model a paired detection whose attack step is switched off is still
    mapped, so this returns False for it and it is reported.
    """
    return _finding_excluded_by_scan_policy(shell, domain_entry, key)


def record_domain_assessment(
    shell: ReportShell,
    domain: str,
    *,
    enumerated: bool,
    basis: str = "",
) -> None:
    """Record whether *domain* was actually enumerated by this engagement.

    A domain entry appears in the technical report the moment any producer names
    the domain — including a domain ADscan only learned about by reading a trust
    off another domain and never touched. Without this marker the reports counted
    the two identically and the cover claimed coverage the body could not back
    (see :mod:`adscan_core.reporting.domain_scope`).

    Stamps ``domains[<domain>]["assessment"]`` so the recorded fact travels with
    the artifact: the PDF headline, the LITE report and ``adscan_web`` all read it
    instead of guessing from the absence of findings, which a genuinely clean
    assessed domain would also produce. ``basis`` names what the decision rested
    on (e.g. ``attack_graph``, ``report_evidence``) so it stays auditable.
    Best-effort: never raises into the caller.
    """
    if not domain:
        return
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    marker: dict[str, Any] = {
        "enumerated": bool(enumerated),
        "recorded_at": _utc_now_iso(),
    }
    if basis:
        marker["basis"] = str(basis)
    previous = domain_entry.get("assessment")
    if isinstance(previous, dict):
        # The integrity verdict has its own writer (record_assessment_integrity);
        # re-recording the enumeration fact must not erase it.
        for key in _ASSESSMENT_INTEGRITY_KEYS:
            if key in previous:
                marker[key] = previous[key]
    domain_entry["assessment"] = marker
    _save_technical_report(shell, report)


#: Keys of the ``assessment`` block written by :func:`record_assessment_integrity`.
_ASSESSMENT_INTEGRITY_KEYS = ("complete", "incomplete_phases")


def record_assessment_integrity(
    shell: ReportShell,
    domain: str,
    *,
    incomplete_phases: list[dict[str, Any]],
) -> None:
    """Record which scan phases of *domain* ran but did not finish their work.

    The JSON half of the run's completeness verdict: the console, ``adscan ci``'s
    exit status and ``coverage.json`` read the same record
    (``scan_progress.mark_phase_incomplete``). Each entry carries ``phase_id``,
    ``title``, ``reasons`` and ``detail``. With entries the block reads
    ``complete: false``; with none, both keys are removed (absence means no gap
    was recorded, never a claim the phase was checked). Stamped inside
    ``domains[<domain>]["assessment"]`` so a deliverable rendered later from this
    file knows the assessment was incomplete. Best-effort, never raises.
    """
    if not domain:
        return
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    previous = domain_entry.get("assessment")
    marker: dict[str, Any] = dict(previous) if isinstance(previous, dict) else {}
    rows = [dict(row) for row in incomplete_phases or () if isinstance(row, dict) and row.get("phase_id")]
    if rows:
        marker["complete"] = False
        marker["incomplete_phases"] = rows
    else:
        for key in _ASSESSMENT_INTEGRITY_KEYS:
            marker.pop(key, None)
    if marker == previous or (not marker and previous is None):
        return
    domain_entry["assessment"] = marker
    _stamp_phase_gaps(domain_entry)
    _save_technical_report(shell, report)


def _stamp_phase_gaps(domain_entry: dict[str, Any]) -> None:
    """Carry the incomplete core phases into the stamped figure blocks.

    The web reads ``exposure_kpis`` and ``exposure_score`` verbatim, without the
    ``assessment`` block beside them, so each carries what it rests on:
    ``exposure_kpis["incomplete_core_phases"]`` (read by
    ``compromise_verdict.verdict_from_kpis``, so a domain the scan stopped short
    of reads "cannot say whether it held") and ``exposure_score["partial"]``
    with the sentence (the figure is stated as partial, never as complete).
    Re-run by every writer of those blocks and of the assessment record, so
    the stamps cannot fall out of step. In place, never raises.
    """
    try:
        from adscan_core.reporting.compromise_verdict import (  # noqa: PLC0415
            INCOMPLETE_CORE_PHASES_KEY,
            REPLICATION_NOT_RUN_KEY,
            replication_not_run_from_events,
        )
        from adscan_core.reporting.phase_section_coverage import (  # noqa: PLC0415
            SECTION_EXPOSURE_SCORE,
            section_gap,
            verdict_missing_phases,
        )

        missing = list(verdict_missing_phases(domain_entry))
        kpis = domain_entry.get("exposure_kpis")
        if isinstance(kpis, dict):
            if missing:
                kpis[INCOMPLETE_CORE_PHASES_KEY] = missing
            else:
                kpis.pop(INCOMPLETE_CORE_PHASES_KEY, None)
            # Why a domain proven compromised was not replicated, from its own
            # events, so the web (which reads this block verbatim) words it too.
            replication_not_run = replication_not_run_from_events(domain_entry.get("events"))
            if replication_not_run:
                kpis[REPLICATION_NOT_RUN_KEY] = replication_not_run
            else:
                kpis.pop(REPLICATION_NOT_RUN_KEY, None)
        score = domain_entry.get("exposure_score")
        if isinstance(score, dict):
            gap = section_gap(domain_entry, SECTION_EXPOSURE_SCORE)
            if gap is not None or missing:
                score["partial"] = True
                score["partial_statement"] = (
                    gap["statement"] if gap is not None else ""
                )
            else:
                score.pop("partial", None)
                score.pop("partial_statement", None)
    except Exception:  # noqa: BLE001 - a stamp never breaks the report write
        return


def record_exposure_score(
    shell: ReportShell,
    domain: str,
    *,
    exposure: dict[str, Any],
) -> None:
    """Persist the AD Exposure Score for *domain* into ``technical_report.json``.

    Write-side single source of truth for the headline metric so the JSON export
    carries it (spec §8c) and downstream consumers — notably ``adscan_web``,
    which ingests ``domains[<domain>]["exposure_score"]`` — read the engine value
    instead of recomputing it. ``exposure`` is ``ExposureScore.to_dict()``
    (``overall_pct``, ``proven_pct``, ``by_class``, ``reachable_tier0``,
    ``total_tier0``, ``top_contributors``, ``explanation``, …). Best-effort:
    ignores a missing/invalid payload and never raises into the caller.
    """
    if not domain or not isinstance(exposure, dict) or "overall_pct" not in exposure:
        return
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry["exposure_score"] = exposure
    _stamp_phase_gaps(domain_entry)
    _save_technical_report(shell, report)


def record_remediation_plan(
    shell: ReportShell,
    domain: str,
    *,
    block: dict[str, Any],
) -> None:
    """Persist the measured remediation plan for *domain* into ``technical_report.json``.

    Write-side single source of truth for ``domains[<domain>]["remediation_plan"]``
    (spec § 9.1): the per-action measured impact and the domain minimum set, basis
    ``graph_recompute``, so the deliverables and ``adscan_web`` read the engine's
    graph-recomputed figures instead of static attribution. ``block`` is the dict
    ``remediation_plan.build_remediation_plan_block`` returns. Best-effort: ignores
    a missing/invalid payload and never raises into the caller.
    """
    if not domain or not isinstance(block, dict) or "basis" not in block:
        return
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry["remediation_plan"] = block
    _save_technical_report(shell, report)


#: The per-domain blocks derived from the domain's attack-path listing. When
#: the domain's graph is not available they describe nothing this run measured,
#: so they are removed rather than left from an earlier run or recomputed over an
#: empty graph (where they would read as a clean domain).
ROUTE_DERIVED_DOMAIN_BLOCKS: tuple[str, ...] = (
    "exposure_score",
    "exposure_kpis",
    "chokepoint_cardinality",
    "remediation_plan",
)


def clear_route_derived_blocks(shell: ReportShell, domain: str) -> list[str]:
    """Remove *domain*'s route-derived blocks (:data:`ROUTE_DERIVED_DOMAIN_BLOCKS`).

    Writes only when a block was present. Returns the keys removed. Best-effort:
    never raises into the caller.
    """
    if not domain:
        return []
    try:
        report = _load_technical_report(shell)
        domains = report.get("domains")
        entry = domains.get(domain) if isinstance(domains, dict) else None
        if not isinstance(entry, dict):
            return []
        removed = [key for key in ROUTE_DERIVED_DOMAIN_BLOCKS if key in entry]
        if not removed:
            return []
        for key in removed:
            entry.pop(key, None)
        _save_technical_report(shell, report)
        return removed
    except Exception as exc:  # noqa: BLE001 - clearing a block is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return []


def record_attack_fanout_rollup(
    shell: ReportShell,
    *,
    rollup: list[dict[str, Any]],
) -> None:
    """Persist the outbound fan-out ("privilege blast radius") rollup.

    Write-side single source of truth for the collapsed capability nodes so the
    JSON export carries them and downstream consumers — the PDF report and
    ``adscan_web`` (Slice 3) — read the engine value instead of recomputing it.
    Unlike the exposure blocks this is a WORKSPACE-scoped, non-domain TOP-LEVEL
    key (``report["attack_fanout_rollup"]``): a flat array of already-serialized
    :func:`adscan_internal.services.attack_fanout_rollup.fanout_step_to_dict`
    dicts, in collapsed (most-severe-first) order. ``adscan_core`` never imports
    the engine, so the caller serializes the steps and hands the plain list here.
    Best-effort: ignores a non-list payload and never raises into the caller.
    An empty list is still written so a re-render clears a stale rollup.

    Args:
        shell: Shell object with report paths.
        rollup: The serialized collapsed fan-out steps (may be empty).
    """
    if not isinstance(rollup, list):
        return
    report = _load_technical_report(shell)
    report["attack_fanout_rollup"] = rollup
    _save_technical_report(shell, report)


#: Top-level key carrying the operator's compliance-framework decision.
COMPLIANCE_DECISION_KEY = "compliance_decision"

#: ``compliance_decision.decision`` when frameworks were selected.
COMPLIANCE_DECISION_FRAMEWORKS = "frameworks"

#: ``compliance_decision.decision`` when the assessor decided none applies.
COMPLIANCE_DECISION_NONE = "none"


def record_compliance_decision(
    shell: ReportShell,
    *,
    frameworks: Any = (),
    none_declared: bool = False,
) -> None:
    """Persist the compliance-framework decision the scan or render ran with.

    Write-side single source of truth for the TOP-LEVEL ``compliance_decision``
    block: ``{"decision": "frameworks", "frameworks": [...]}`` when the operator
    selected frameworks, ``{"decision": "none", "frameworks": []}`` when they
    decided that no compliance framework applies to the organisation. With
    neither (nothing chosen, a lab render) the block is REMOVED, so the file
    never carries a decision the current data was not rendered under; a missing
    block means "no decision recorded", never "none applies".

    The renderers read the "none" decision from here to word the report's
    no-mapping notice as the assessor's decision, and integrators read it to
    tell "no framework applies" from "nobody chose". Best-effort: never raises.

    Args:
        shell: Shell object with report paths.
        frameworks: Canonical framework keys selected (iterable of strings).
        none_declared: The operator answered "none". Ignored when frameworks
            are also given (a contradiction the parsers refuse upstream).
    """
    try:
        keys = [
            str(key).strip().lower()
            for key in (frameworks or ())
            if str(key).strip() and str(key).strip().lower() != COMPLIANCE_DECISION_NONE
        ]
        report = _load_technical_report(shell)
        if keys:
            block: dict[str, Any] | None = {
                "decision": COMPLIANCE_DECISION_FRAMEWORKS,
                "frameworks": list(dict.fromkeys(keys)),
            }
        elif none_declared:
            block = {"decision": COMPLIANCE_DECISION_NONE, "frameworks": []}
        else:
            block = None
        if block is None:
            if report.pop(COMPLIANCE_DECISION_KEY, None) is None:
                return
        elif report.get(COMPLIANCE_DECISION_KEY) == block:
            return
        else:
            report[COMPLIANCE_DECISION_KEY] = block
        _save_technical_report(shell, report)
    except Exception as exc:  # noqa: BLE001 - a decision record never breaks a run
        telemetry.capture_exception(exc)
        print_exception(show_locals=False, exception=exc)


def compliance_decision_from_report(report: Any) -> Any:
    """Read the recorded compliance decision out of a loaded technical report.

    Returns:
        A :class:`adscan_core.compliance_frameworks.FrameworkSelection` (its
        ``none_declared`` set for the "none" decision), or ``None`` when the
        report records no decision. Never raises.
    """
    from adscan_core.compliance_frameworks import (  # noqa: PLC0415
        FrameworkSelection,
        parse_framework_selection,
    )

    block = report.get(COMPLIANCE_DECISION_KEY) if isinstance(report, dict) else None
    if not isinstance(block, dict):
        return None
    decision = str(block.get("decision") or "").strip().lower()
    if decision == COMPLIANCE_DECISION_NONE:
        return FrameworkSelection(none_declared=True)
    if decision == COMPLIANCE_DECISION_FRAMEWORKS:
        raw = block.get("frameworks")
        tokens = [str(item) for item in raw] if isinstance(raw, list) else []
        selection = parse_framework_selection(tokens)
        return FrameworkSelection(keys=selection.keys) if selection.keys else None
    return None


def load_compliance_decision(workspace_dir: Any) -> Any:
    """Read the recorded compliance decision of a workspace, or ``None``.

    The renderer-side reader: a report built from a workspace calls this once
    rather than threading the decision through every render hop. Never raises.
    """
    if not workspace_dir:
        return None
    try:
        path = Path(str(workspace_dir)) / "technical_report.json"
        if not path.is_file():
            return None
        return compliance_decision_from_report(
            json.loads(path.read_text(encoding="utf-8"))
        )
    except Exception:  # noqa: BLE001 - an unreadable report records no decision
        return None


def method_changed_in_report(report: Any, workspace_dir: Any = None) -> int:
    """How many findings of a report show a band moved by the grading method.

    Reads the given ``technical_report.json`` payload, or the workspace's file
    when the payload carries no per-domain findings. Never raises: an
    unreadable report counts zero, so the method-change notice is omitted rather
    than printed without cause.
    """
    from adscan_core.reporting.adscan_severity import method_changed_findings  # noqa: PLC0415

    def _findings(payload: Any) -> list[Any]:
        domains = payload.get("domains") if isinstance(payload, dict) else None
        if not isinstance(domains, dict):
            return []
        out: list[Any] = []
        for entry in domains.values():
            rows = entry.get("findings") if isinstance(entry, dict) else None
            if isinstance(rows, list):
                out.extend(rows)
        return out

    try:
        findings = _findings(report)
        if not findings and workspace_dir:
            path = Path(str(workspace_dir)) / "technical_report.json"
            if path.is_file():
                findings = _findings(json.loads(path.read_text(encoding="utf-8")))
        return method_changed_findings(findings)
    except Exception:  # noqa: BLE001 - wording only, never blocks a render
        return 0


def no_framework_decision_recorded(workspace_dir: Any) -> bool:
    """Whether the workspace records the assessor's "no framework applies" answer."""
    decision = load_compliance_decision(workspace_dir)
    return bool(decision is not None and decision.none_declared)


def record_workspace_remediation(
    shell: ReportShell,
    *,
    block: dict[str, Any],
) -> None:
    """Persist the workspace-wide "Start here" remediation block.

    A WORKSPACE-scoped TOP-LEVEL key
    (``report[remediation_scope_view.WORKSPACE_REMEDIATION_KEY]``), like
    ``attack_fanout_rollup``: the Security Assessment Report ranks the remediation
    once across every assessed domain, so the paid web CTEM needs that one ranking
    stamped by the scan, not a per-domain block it would have to combine. Built by
    ``scan_headline_blocks.stamp_workspace_remediation``. A block whose model is
    ``None`` is still written, so a re-run clears a stale ranking and an empty
    workspace reads as the honest "nothing to rank". Best-effort: ignores a
    payload that is not a mapping and never raises into the caller.

    Args:
        shell: Shell object with report paths.
        block: ``{schema_version, domains, attack_paths_considered,
            remediation_start_here, user_exposure}``.
    """
    from adscan_core.reporting.remediation_scope_view import (  # noqa: PLC0415
        WORKSPACE_REMEDIATION_KEY,
    )

    if not isinstance(block, dict):
        return
    report = _load_technical_report(shell)
    report[WORKSPACE_REMEDIATION_KEY] = block
    _save_technical_report(shell, report)


def record_engagement_timeline(
    shell: ReportShell,
    *,
    timeline: dict[str, Any],
) -> None:
    """Persist the engagement timeline: what the assessment did, and when.

    Write-side single source of truth for the record a regulated client needs in
    order to reconcile its own alerts against the assessment and to show a
    supervisor that the privileged-logon spike was the authorised test. Built by
    :func:`adscan_core.reporting.engagement_timeline.build_engagement_timeline`,
    whose own docstring carries the three honesty rules the content obeys.

    Like ``attack_fanout_rollup`` this is a WORKSPACE-scoped TOP-LEVEL key
    (``report[\"engagement_timeline\"]``), not a per-domain one: one engagement
    ran once, from one host, inside one window, even when it crossed three
    domains. Persisting it is what lets a LATER process render it, which matters
    here more than for most blocks, because the clock each instant came from is
    resolved from in-scan state the renderer no longer has.

    Best-effort: ignores a payload that is not a mapping and never raises into
    the caller. A block with no entries and no window is still written, so a
    re-render clears a stale record rather than showing the previous scan's.

    Args:
        shell: Shell object with report paths.
        timeline: The built block (may be empty).
    """
    if not isinstance(timeline, dict):
        return
    report = _load_technical_report(shell)
    report[ENGAGEMENT_TIMELINE_KEY] = timeline
    _save_technical_report(shell, report)


def record_exposure_kpis(
    shell: ReportShell,
    domain: str,
    *,
    kpis: dict[str, Any],
) -> None:
    """Persist the exposure KPI block for *domain* into ``technical_report.json``.

    Write-side single source of truth for the path-axis + user-axis blast-radius
    KPIs (``exposure_score_service.compute_exposure_kpis``). Mirrors
    :func:`record_exposure_score`: stamps the engine value so the JSON export
    carries it and downstream consumers - the PDF report and ``adscan_web`` -
    read ``domains[<domain>]["exposure_kpis"]`` instead of recomputing it.
    Best-effort: ignores a missing/invalid payload and never raises.
    """
    if not domain or not isinstance(kpis, dict) or "path_axis" not in kpis:
        return
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry["exposure_kpis"] = kpis
    _stamp_phase_gaps(domain_entry)
    _save_technical_report(shell, report)


def record_compliance(
    shell: ReportShell,
    domain: str,
    *,
    compliance: dict[str, Any],
) -> None:
    """Persist the per-framework compliance coverage for *domain*.

    Write-side single source of truth for the compliance block
    (``compliance_artifact.build_compliance_artifact``). Mirrors
    :func:`record_exposure_score`: stamps the engine value so the JSON export
    carries it and ``adscan_web`` ingests ``domains[<domain>]["compliance"]``
    verbatim instead of recomputing coverage from a forked catalog. The block
    carries ``schema_version`` and a ``frameworks`` map keyed by the canonical
    framework keys the engagement selected. Best-effort: ignores a
    missing/invalid payload and never raises.
    """
    if not domain or not isinstance(compliance, dict) or "frameworks" not in compliance:
        return
    report = _load_technical_report(shell)
    domain_entry = _ensure_technical_domain(report, domain)
    domain_entry["compliance"] = compliance
    _save_technical_report(shell, report)


def clear_compliance(shell: ReportShell, domains: list[str] | None = None) -> bool:
    """Drop the compliance block of *domains* (every domain when ``None``).

    The scan's finalization seam calls this when the scan selected no framework
    (or the tier carries no compliance engine). A block an earlier run or an
    earlier render left behind maps findings this scan no longer reports, so
    keeping it would show the web a conformance verdict nobody scoped for this
    data. Absent is the honest state: the web renders "no framework selected".
    Writes only when a block was actually removed. Best-effort: never raises.

    Returns:
        ``True`` when a block was removed.
    """
    try:
        report = _load_technical_report(shell)
        entries = report.get("domains") if isinstance(report, dict) else None
        if not isinstance(entries, dict):
            return False
        wanted = set(domains) if domains is not None else None
        removed = False
        for name, entry in entries.items():
            if wanted is not None and name not in wanted:
                continue
            if isinstance(entry, dict) and entry.pop("compliance", None) is not None:
                removed = True
        if removed:
            _save_technical_report(shell, report)
        return removed
    except Exception as exc:  # noqa: BLE001 - a stale-block sweep never breaks a scan
        telemetry.capture_exception(exc)
        print_exception(show_locals=False, exception=exc)
        return False


# --- Read-side findings bucket (LITE-safe) ----------------------------------
#
# The write side above records findings into ``technical_report.json``; this is
# the reader-side helper the end-of-scan recap consumes to bucket those findings
# by severity. It lives here (not in ``adscan_internal``) for the same reason
# the write side does: ``adscan_core`` ships whole in LITE, so the recap can read
# real finding counts instead of falling back to placeholder dashes.

_SEVERITY_RANK: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True)
class FindingRow:
    """A single finding row for the recap top-list."""

    title: str
    severity: str  # critical | high | medium | low (lowercased)


@dataclass(frozen=True)
class FindingsSummary:
    """Severity counts + a small top-list read from ``technical_report.json``.

    ``critical``/``high``/``medium``/``low`` count only findings whose severity
    is one of those four canonical levels (there is no ``info`` severity on the
    write side). ``top`` is up to ``top_n`` findings ordered
    critical > high > medium > low, then by title.

    The counts are the ones the client-facing reports render, because they come
    from the same two shared gates both tiers apply: alias-family collapse and
    :func:`~adscan_core.reporting.finding_vuln_map.is_reportable_finding`.
    """

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    top: tuple[FindingRow, ...] = field(default_factory=tuple)

    @property
    def total(self) -> int:
        """Return the total count across the four canonical severities."""
        return self.critical + self.high + self.medium + self.low


def summarize_findings(
    shell: ReportShell,
    *,
    domain: str | None = None,
    top_n: int = 3,
) -> FindingsSummary:
    """Read ``technical_report.json`` and bucket findings by severity.

    Reuses :func:`_load_technical_report`. When ``domain`` is ``None`` the counts
    union every domain in the report. Severities are lowercased; unknown
    severities are ignored for the counts but still eligible for the ``top`` list
    at the lowest rank. Best-effort: returns an empty :class:`FindingsSummary` on
    any read error (never raises).

    Applies the SAME two shared gates the client reports apply, so this histogram
    and the one a client reads cannot disagree: an alias family collapses to one
    finding (``collapse_finding_aliases``), and legacy metric residue such as a
    ``*_count`` counter is dropped (``is_reportable_finding``). Before that, a
    recap counting raw records could report a weakness twice, once per producer
    spelling, and count a coverage counter as a finding.

    Buckets on the band the scan AUTHORED (``reported_finding_severity``), which
    is the contextual rating every client surface counts on, degrading to the
    recorded baseline for an artifact that carries no rating. A recap that
    totalled the baseline while the report totalled the contextual band told the
    operator a different number from the document they were about to hand over.

    Args:
        shell: Shell object carrying the technical-report path.
        domain: Restrict to a single domain, or ``None`` to union all.
        top_n: Maximum number of findings in the ``top`` list.

    Returns:
        A :class:`FindingsSummary` with per-severity counts and a top-list.
    """
    try:
        report = _load_technical_report(shell)
        domains = report.get("domains")
        if not isinstance(domains, dict):
            return FindingsSummary()

        counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        rows: list[FindingRow] = []
        for dname, dentry in domains.items():
            if domain is not None and dname != domain:
                continue
            if not isinstance(dentry, dict):
                continue
            findings = dentry.get("findings")
            if not isinstance(findings, list):
                continue
            for finding in collapse_finding_aliases(findings):
                if not isinstance(finding, dict):
                    continue
                if not is_reportable_finding(finding):
                    continue
                severity = reported_finding_severity(finding)
                title = str(finding.get("title") or "").strip()
                if severity in counts:
                    counts[severity] += 1
                if title:
                    rows.append(FindingRow(title=title, severity=severity))

        rows.sort(key=lambda row: (_SEVERITY_RANK.get(row.severity, 99), row.title))
        top = tuple(rows[: max(0, int(top_n))])
        return FindingsSummary(
            critical=counts["critical"],
            high=counts["high"],
            medium=counts["medium"],
            low=counts["low"],
            top=top,
        )
    except Exception as exc:  # noqa: BLE001 - best-effort reader, never breaks exit
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return FindingsSummary()


def domain_user_count(shell: ReportShell, domain: str) -> int | None:
    """The account population the report states for ``domain``, or ``None``.

    The stamped ``exposure_kpis.domain_user_count`` (the account-population
    SSOT's figure), read so another surface quotes the SAME number and never
    counts accounts itself. ``None`` when the scan stamped none.
    """
    try:
        domains = _load_technical_report(shell).get("domains")
        entry = domains.get(domain) if isinstance(domains, dict) else None
        kpis = entry.get("exposure_kpis") if isinstance(entry, dict) else None
        value = kpis.get("domain_user_count") if isinstance(kpis, dict) else None
        return (
            int(value)
            if isinstance(value, int) and not isinstance(value, bool)
            else None
        )
    except Exception as exc:  # noqa: BLE001 - best-effort reader
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def open_finding_keys(shell: ReportShell, domain: str) -> list[str]:
    """The catalog keys of the findings ``domain`` carries in the report, each once.

    The set a client surface counts as the domain's findings, through the same two
    gates as :func:`summarize_findings` (an alias family is one finding, legacy
    metric residue is none). Best-effort: ``[]`` on a read error, never raises.
    """
    try:
        domains = _load_technical_report(shell).get("domains")
        entry = domains.get(domain) if isinstance(domains, dict) else None
        findings = entry.get("findings") if isinstance(entry, dict) else None
        if not isinstance(findings, list):
            return []
        keys: list[str] = []
        for finding in collapse_finding_aliases(findings):
            if not isinstance(finding, dict) or not is_reportable_finding(finding):
                continue
            key = str(finding.get("key") or "").strip()
            if key and key not in keys:
                keys.append(key)
        return keys
    except Exception as exc:  # noqa: BLE001 - best-effort reader
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return []
