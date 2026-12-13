"""Attack-path discovery memory gate: projection, decision, and coverage.

Attack-path discovery on a large domain can drive the process past its memory
ceiling and get it ``SIGKILL``ed — no traceback, no report, just a dead run and
an operator with no idea why. This module is the pure-logic core of a two-stage
gate that turns that OOM into a clean stop: it projects the peak resident memory
the compute will need, compares it against the *real* ceiling (the cgroup limit
inside a container, never host RAM — see :mod:`adscan_core.memory_probe`), and
decides whether to proceed, warn, or abort before the memory-heavy final stages.

The projection starts from what is measurable. When the process's resident
memory can be read (it can on Linux, and through psutil on Windows), the graph
is already loaded at both seams, so the projection is that measured figure plus
only what the compute will ADD (re-fitted 2026-11-13, see the coefficients):

    stage A (pre-DFS)   = resident + ENGINE_FIXED_BYTES
                                   + ENGINE_BYTES_PER_ELEMENT * (nodes + edges)
    stage B (post-DFS)  = resident + max(affected_aware_term, graph_density_term)

No coefficient then depends on how the graph is held in memory (loaded from a
file, built from the store, or compact), and the process floor is never a
guess. When it cannot be read, a modelled whole-process figure stands in:

    graph_term          = FLOOR + ENGINE_FIXED_BYTES
                        + GRAPH_BYTES_PER_ELEMENT * (nodes + edges)
    stage B             = graph_term + max(affected_aware_term, graph_density_term)

with, in both forms,

    affected_aware_term = raw_paths * (PATH_BASE_BYTES_PER_RAWPATH
                                       + PATH_BYTES_PER_RAWPATH_AFFECTED
                                       * affected_count)

    graph_density_term  = DENSITY_BYTES_PER_RAWPATH_BRANCH
                          * raw_paths * (edges / nodes)

The history below explains the two path regimes; it was measured (2026-08)
against the whole-process model, before the engine stopped holding a second
copy of the graph.

**Regime 1 — the affected-aware path term.** The path term is two-dimensional:
each surviving path stores its blast-radius (``meta.affected_users``) list, so
the marginal cost per raw path grows with how many principals that path affects.
That list is a copy of REFERENCES into the shared group-member index — an
8-byte-pointer-per-element cost, not a full re-materialisation — so the true
marginal is a small pointer-sized slope, NOT the full ``raw × affected`` cartesian
residency an earlier fit assumed. Re-derived 2026-08 against the peak RSS of THREE
graphs actually run to completion with the gate disabled under a 7 GB cap
(``/proc/self/statm`` sampler, the annotate stage isolated):

    | graph    | nodes+edges | raw_paths | affected_est | real peak | slope needed |
    |----------|------------:|----------:|-------------:|----------:|-------------:|
    | AffC     |      20,772 |     8,000 |        2,001 |    667 MB |    23.8 B    |
    | AffHeavy |      33,912 |    12,000 |        3,001 |  1,599 MB |    33.5 B    |
    | L15k     |      36,112 |    15,000 |        2,501 |  1,156 MB |    18.9 B    |

The real slope needed to COVER these peaks is 19–34 B per (raw·affected); the gate
uses ``0.0625 KB = 64 B`` — roughly 2x the worst observed slope, conservative in
the safe (over-projecting) direction without the ~11x blow-up the old
``0.35 KB (358 B)`` slope caused. That old slope assumed all ~2,516 affected
principals of every one of 15,000 paths were resident at peak simultaneously
(→12.9 GB), whereas the annotate stage's real growth on L15k is only +479 MB. The
concrete customer consequence of the old coefficient: L15k domain/all projected
13,289 MB and needed a container ≥ ~15.6 GB just to NOT abort to zero paths — a
silent false negative ("no attack paths") on a directory that HAS them and fits in
1.16 GB. At 64 B the same run projects ~2.77 GB, so any container ≥ ~4 GB completes
it and returns its ~15,000 real paths.

**The affected_count is NOT known when Stage B projects** (see below), so the
gate ESTIMATES it with a conservative upper bound and over-projects rather than
under. See :func:`project_peak_bytes`.

**Regime 2 — the graph-density guard.** ``raw_paths`` is the POST-minimisation
count, but the DFS transiently holds every PRE-minimisation simple path. A small,
high-branching graph with heavy minimisation peaks far above what its reported
raw_paths predicts: the Forest anchor measured 890 MB at raw_paths=11,080,
affected=18, where the affected-aware term predicts only 191 MB — a 5x
under-prediction, because its 11,080 post-minimisation paths came from a 96,320
pre-minimisation transient. The transient scales with ``raw_paths × branching``
(branching = ``edges / nodes``, the per-node fan-out that multiplies paths), so
the density term is anchored on Forest's measured point
(``928 elements, branching 2.30, 890 MB``) and catches a Forest-shaped graph even
though its post-minimisation raw_paths looks modest. Taking the ``max`` of the two
regimes means whichever regime dominates a given graph is the one that fires.

Both terms depend on ``raw_paths``, known only AFTER the DFS. That forces two
stages:

* **Stage A** (pre-DFS): project the graph term only. It is the only signal
  available before an hour of DFS, so a graph so large it crosses the ceiling on
  its own is surfaced at phase entry, when the fix is still "resize and re-run".
* **Stage B** (post-DFS, pre-decoration): project the full peak now that
  ``raw_paths`` is known, and abort before the decoration/ordering stages spike
  memory — saving both the wasted CPU and the fatal allocation.

When the gate has to abort, the bounded result is a **data gap** in the family of
``unsupported`` (CLAUDE.md § "A bounded computation is a data gap"): the client
deliverable states the coverage boundary, never the internal reason and never a
verdict about the client's directory. The coverage block here mirrors
:mod:`adscan_core.reporting.cracking_coverage` so the PDF and the web platform
word the same gap identically.

Pure logic: no IO, no console, no network. Safe to import from ``adscan_core``,
the LITE runtime, the PRO report renderer and the web backend alike.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from adscan_core.memory_guard import STOP_FRACTION, MemoryGuard
from adscan_core.reporting.i18n import _, format_int, gettext, gettext_noop, report_language_scope, trn
from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE
from adscan_core.reporting.i18n.stored import localized_stored_text
from adscan_core.reporting.i18n.formatting import join_sentences

# --- The measured coefficients ------------------------------------------------
#
# Re-fitted 2026-11-13 (15.0.0, package R2) after the engine stopped holding a
# second copy of the graph. Every figure below is a measured peak RSS
# (``/proc/self/statm`` sampled every 50 ms, one process per run, the gate's own
# seams instrumented), not an estimate. The projection now starts from what is
# already resident when that can be read, so the graph's in-memory
# representation (file-loaded, store-built, or the compact form) and the process
# floor are measured, never modelled; only what the compute will ADD is.

#: Fixed baseline resident memory of the process before attack-path discovery
#: allocates anything (interpreter, loaded modules, the workspace already read).
#: Used ONLY when the process's resident memory cannot be read (see
#: :func:`project_graph_term_bytes`); measured 75 MB for a bare process with the
#: engine imported.
FLOOR_BYTES = 70 * 1024 * 1024

#: Fixed working set the compute adds on top of the resident graph, independent of
#: its size: the membership snapshot and its closure, the label index, the
#: identity-risk snapshot. Measured 2026-11-13 from the pre-DFS seam to the
#: path-free peak: 54 MB on a 29,442-element synthetic directory, 46 MB on a
#: 36,112-element one; 60 MB covers both.
ENGINE_FIXED_BYTES = 60 * 1024 * 1024

#: Working set the compute adds per graph element (one node OR one edge) on top
#: of the resident graph: adjacency, reachability sets, the expanded terminal
#: memberships of a graph that does not persist them, the DFS frontier. Measured
#: 2026-11-13 from the pre-DFS seam to the path-free peak:
#:
#:     | graph                        | nodes+edges | resident at seam | peak     | added   |
#:     |------------------------------|------------:|-----------------:|---------:|--------:|
#:     | real-shaped, file-loaded     |     309,993 |           613 MB |   697 MB |   84 MB |
#:     | partner shape, store-built   |     573,741 |         1,359 MB | 1,393 MB |   34 MB |
#:     | Scale-Heavy (synthetic)      |      29,442 |           144 MB |   198 MB |   54 MB |
#:     | L15k (synthetic)             |      36,112 |           163 MB |   203 MB |   40 MB |
#:
#: The real-shaped run sets the slope: (84 - 54) MB over the 280,551 elements
#: between the first and third rows is 112 B per element. 128 B leaves ~15 %:
#: that row projects 711 MB against its 697 MB peak, and the partner shape
#: 1,489 MB against 1,393 MB. (Resident memory there was read after the store
#: build's freed memory was returned to the system; without that the build's
#: high-water mark hides the compute's growth entirely.)
ENGINE_BYTES_PER_ELEMENT = 128

#: Peak memory per graph element (one node OR one edge) INCLUDING the graph
#: itself, for the fallback projection used when the process's resident memory
#: cannot be read. Measured 2026-11-13 over the path-free peak minus
#: :data:`FLOOR_BYTES` and :data:`ENGINE_FIXED_BYTES`: 1.87 KB on the 275,714-edge
#: real-shaped graph loaded from its file (2,051 B per edge resident), 2.25 KB
#: on the store-built partner shape, 2.44 KB on Scale-Heavy. 2.5 KB covers all
#: of them; the large graphs are over-projected by 10 % (partner) to 27 % (the
#: file-loaded one). The previous 10 KB, measured while the engine held a
#: second copy of the graph, projected 5.7 GB for the partner shape against a
#: 1.4 GB peak and stopped it on a 4 GB machine (measured: the run aborted and
#: its bounded re-run returned no route, where the full run finds one). This figure
#: depends on how the graph is held in memory; the resident-aware projection
#: does not, which is why it is the one used whenever RSS can be read.
GRAPH_BYTES_PER_ELEMENT = int(2.5 * 1024)

#: Base marginal peak memory per RAW DFS path, independent of blast radius — the
#: fixed cost of holding one path's node/edge list resident. Measured ~4 KB
#: (2026-08, the intercept of the per-raw curve at affected→0). This is the ONE
#: coefficient a future engine-aware selector will swap (rustworkx retains ~8x less
#: per path than the Python DFS), so it is kept as a single clean scalar,
#: deliberately NOT entangled with the affected-slope term above — a later
#: selector can pass an engine-specific base without re-deriving the blast-radius
#: slope. Final for the Python engine.
PATH_BASE_BYTES_PER_RAWPATH = 4 * 1024

#: Marginal peak memory per (RAW DFS path × affected principal) — the cost of each
#: surviving path storing its blast-radius ``meta.affected_users`` list, which is a
#: list of REFERENCES into the shared group-member index (an 8-byte pointer per
#: element, not a full copy). Re-measured 2026-11-13 as the growth from the
#: post-DFS seam (Stage B) to the peak, less the 4 KB base per raw path:
#:
#:     | graph    | raw    | affected (gate estimate) | RSS at seam | peak     | slope   |
#:     |----------|-------:|-------------------------:|------------:|---------:|--------:|
#:     | AffC     |  8,000 |                    2,001 |      171 MB |   591 MB | 25.5 B  |
#:     | AffHeavy | 12,000 |                    3,001 |      232 MB | 1,463 MB | 34.5 B  |
#:     | L15k     | 15,000 |                    2,501 |      267 MB | 1,027 MB | 19.6 B  |
#:
#: 40 B covers the steepest (AffHeavy projects 1,652 MB, +13 %). The spread
#: between the three is the affected estimate, an upper bound the gate must use
#: because the real blast radius is resolved after it: L15k's paths affect fewer
#: principals than its enabled-user count, so it projects 1,757 MB (+71 %), and
#: no slope can tighten that without under-projecting AffHeavy.
#:
#: A projection that comes out low no longer risks a kill or a lost route: the
#: projection only chooses between the full compute and the bounded mode (see
#: :data:`FALLBACK_PROJECTION_RATIO`), the live guard stops a full compute that
#: does not fit, and the bounded mode then runs once the stopped attempt's
#: memory is released (:func:`fallback_may_start`). An undershoot costs a late
#: stop, which is why the fit is used as measured. (64 B before 15.0.0.)
PATH_BYTES_PER_RAWPATH_AFFECTED = 40

#: Second-regime density coefficient: marginal peak per (raw_path × branching),
#: where branching = ``edges / nodes``. The DFS transiently holds every
#: PRE-minimisation simple path; ``raw_paths`` is the POST-minimisation count, so
#: a small high-branching graph with heavy minimisation peaks far above what its
#: reported raw_paths predicts. Anchored on the Forest measurement (2026-08:
#: 281 nodes + 647 edges, branching 2.30, raw_paths 11,080, 96,320-path DFS
#: transient, 890 MB peak) — where the affected-aware term alone predicts only
#: 191 MB, a 5x under-prediction. ~33 KB reproduces Forest's peak and is the safe
#: (over-projecting) direction on a denser graph (e.g. CHM3 at branching 3.64
#: projects ~2.25x its measured peak — conservative, never optimistic).
DENSITY_BYTES_PER_RAWPATH_BRANCH = 33 * 1024

#: Back-compat alias: the single scalar the earlier gate exposed, now the base
#: per-raw-path term. Kept so any external reference resolves; the live model
#: uses the two-dimensional path term plus the density regime above.
PATH_BYTES_PER_RAWPATH = PATH_BASE_BYTES_PER_RAWPATH

#: The projection's three bands, as a ratio of the projected peak to the guard's
#: STOP LINE (``SAFETY_FRACTION`` of the ceiling), so the prediction and the live
#: guard share one reference. Under :data:`TIGHT_PROJECTION_RATIO` the compute
#: runs under the guard; from there up to :data:`FALLBACK_PROJECTION_RATIO` the
#: FULL compute still runs under the guard, and the bounded mode is taken only if
#: the guard actually trips; at or above it the compute goes straight to the
#: bounded mode, which runs under the guard too and declares its coverage.
#:
#: The projection never decides coverage on its own below 2x because it is
#: never accurate enough to: the worst over-projection measured on the battery
#: (2026-11-13) is +71 % (L15k domain/all, 1,757 MB projected for a 1,027 MB
#: peak, because the affected-user estimate is an upper bound). A compute that
#: really fits projects under 1.71x its line, under 2x. Re-derive both ratios
#: when the battery or the path terms change.
TIGHT_PROJECTION_RATIO = 0.7
FALLBACK_PROJECTION_RATIO = 2.0

#: Band names (:attr:`MemoryProjection.band`).
BAND_FITS = "fits"
BAND_TIGHT = "tight"
BAND_OVER = "over"

#: After a full attempt is stopped and its memory released, the bounded mode
#: starts only if the measured memory is back under this fraction of the stop
#: line. The loaded graph stays resident and shared, so the check accounts for
#: it: when the graph alone holds most of the line, the bounded mode would stop
#: too, and the run declares the stop with what was examined instead.
FALLBACK_RESUME_FRACTION = 0.6

#: Fraction of the ceiling the projected peak may reach before the gate acts.
#: The projection is a model with error bars and the SIGKILL is unrecoverable, so
#: the gate leaves headroom rather than aiming for the exact limit — crossing the
#: SIGKILL boundary is far worse than a slightly early stop. The ONE stop fraction
#: of the product lives in :mod:`adscan_core.memory_guard`; this is that value.
SAFETY_FRACTION = STOP_FRACTION

#: Per-domain key the coverage block is stamped under, in ``technical_report.json``
#: and in the renderer's ``report_data``. One name so the writer, the PDF and the
#: web platform cannot drift on where the record lives.
ATTACK_PATH_COVERAGE_KEY = "attack_path_coverage"

# --- In-DFS runaway bound (Option C) ------------------------------------------
#
# The two-stage gate above runs OUTSIDE the DFS — Stage A before it and Stage B
# after the raw path list exists. Neither runs INSIDE the recursion, so on a wide,
# densely-connected directory the DFS intermediate-state fan-out can exhaust memory
# MID-recursion, before ``max_paths`` (which caps COMPLETED output paths, not states
# explored) and before Stage B — and the kernel ``SIGKILL``s the process with no
# report. The in-DFS bound below closes that hole by converting the runaway into the
# SAME declared ``_AttackPathMemoryBudgetExceeded`` the outer gate raises, so the
# coverage-bounded declaration fires unchanged.
#
# Two mechanisms raise the SAME exception, but they are NOT co-equal: RSS is the
# authoritative bound whenever it can read, and the absolute count cap is a strict
# FALLBACK that only governs when RSS sampling is unavailable.
#
#   1. PRIMARY — RSS vs the real ceiling. Every ``_RSS_SAMPLE_STRIDE`` DFS
#      invocations (cheap: the sample is amortised ~1/4096), take one reading from
#      the product's single memory sampler, :class:`adscan_core.memory_guard.MemoryGuard`
#      (the cgroup limit inside a container, read once; RSS plus the host's
#      available memory without one; never host RAM inside a cgroup). When RSS
#      crosses ``_RSS_STOP_FRACTION`` of that ceiling — the point where the kernel is
#      about to kill — stop cleanly. (Until 15.0.0 the DFS compared RSS against
#      the memory still AVAILABLE, which already excludes the process's own RSS,
#      so it stopped at roughly half the real ceiling: a false bound on exactly
#      the small machines the founder wants to serve.) A domain that FITS in RAM never crosses the
#      fraction, so the bound never fires and coverage is byte-identical: only the
#      pathological case that OOMs today is touched. This is the zero-coverage-loss
#      guarantee. Once this reader has produced ONE usable reading (both a process
#      RSS and a positive available ceiling), RSS is the SOLE abort authority for
#      the rest of the compute and the mechanism-2 cap below is switched off.
#
#   2. SECONDARY (FALLBACK ONLY) — an absolute DFS-state cap for environments where
#      RSS sampling is unavailable/unreliable (no ``/proc``, no cgroup, a platform
#      whose RSS reader returns ``None`` or a partial reading). It fires ONLY when
#      RSS sampling has NEVER produced a usable reading; the instant RSS reads
#      successfully it stops being an abort authority. This restores the documented
#      intent (Task 6g, 2026-09): the fixed count cap previously fired
#      UNCONDITIONALLY at ``_DEFAULT_MAX_DFS_STATES`` even on a host with ample free
#      RAM whose RSS reader worked fine, aborting a large-but-fitting all-principals
#      materialisation to a SAMPLED result with a spurious "raise your memory"
#      message when the COMPLETE result would have fit — a false positive that
#      contradicted both this module's own "RSS is primary" comment and the product
#      doctrine (coverage first; bound only by REAL memory pressure). Deriving the
#      cap from a memory reading was considered and REJECTED as self-contradictory:
#      if you can read memory to size the cap you can read RSS live, which IS
#      mechanism 1 — so the cap stays a pure count needing no memory reader at all,
#      its whole reason to exist. Set high enough that no NORMAL domain reaches it
#      even in the RSS-unavailable case: a real enterprise reporter proved a
#      ~100k-state ceiling stops the runaway they hit on 24 GB, and the largest
#      healthy real/synthetic baseline (Forest ``domain/all`` ≈ 96k pre-minimisation
#      transient states) sits just under that, so the default has headroom above the
#      worst healthy case. Configurable via ``ADSCAN_ATTACK_PATHS_MAX_DFS_STATES``
#      (which only matters on the RSS-unavailable path).
#
#   Why RSS-when-available is SUFFICIENT — no OOM exposure from disabling the count
#   cap: attack-path enumeration grows resident state INCREMENTALLY. Each path is
#   bounded and the DFS is cycle-free via the visited set, so there is no sudden
#   large allocation between two stride samples that the RSS check could jump over.
#   The ~4096-tick sample catches a runaway long before the kill boundary, so when
#   RSS is live the count cap adds nothing but false positives.

#: How many ``dfs()`` invocations between RSS samples. A sample reads ``/proc`` and
#: a cgroup file; at one every few thousand recursive calls the cost is negligible
#: while still catching a runaway long before the kill boundary. A power of two so
#: the modulo is a cheap mask.
_RSS_SAMPLE_STRIDE = 4096

#: Fraction of the AVAILABLE memory ceiling the live process RSS may reach inside
#: the DFS before the bound stops it. Matches :data:`SAFETY_FRACTION` — the kill is
#: unrecoverable, so the bound leaves the same headroom the projection gate does.
_RSS_STOP_FRACTION = SAFETY_FRACTION

#: Default absolute DFS-state ceiling (the secondary net, RSS-UNAVAILABLE path
#: only). Above the worst HEALTHY baseline (Forest ``domain/all`` ≈ 96k transient
#: states) with headroom, so even a run with no RSS reader never reaches it on a
#: normal domain; when RSS sampling works it is the authoritative bound and this cap
#: never fires. Operators can RAISE it (or effectively disable it with a very high
#: value) via ``ADSCAN_ATTACK_PATHS_MAX_DFS_STATES``; it protects the RSS-unavailable
#: case only.
_DEFAULT_MAX_DFS_STATES = 2_000_000

#: Env var name that overrides the absolute DFS-state ceiling. Forwarded to the
#: container by the launcher's ``ADSCAN_*`` wildcard (11.3.0), so no launcher change
#: is needed to expose it.
_MAX_DFS_STATES_ENV = "ADSCAN_ATTACK_PATHS_MAX_DFS_STATES"


def _read_max_dfs_states() -> int:
    """Return the absolute DFS-state ceiling from the env override, best-effort.

    This ceiling governs ONLY the RSS-unavailable fallback path (see
    :class:`DfsMemoryBudget`): when RSS sampling produces a usable reading the count
    cap never fires, so this value is inert on any host with a working memory reader.

    Falls back to :data:`_DEFAULT_MAX_DFS_STATES` on an unset/invalid value. A
    non-positive override is treated as "disable the absolute net" by returning a
    very large sentinel, so the RSS check remains the only active bound (an operator
    who sets ``0`` wants no state cap, not an instant abort).
    """
    raw = os.getenv(_MAX_DFS_STATES_ENV)
    if raw is None:
        return _DEFAULT_MAX_DFS_STATES
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return _DEFAULT_MAX_DFS_STATES
    if value <= 0:
        return 1 << 62  # effectively "no absolute cap"; RSS check still guards.
    return value


class _AttackPathMemoryBudgetExceeded(Exception):
    """Signal that attack-path discovery would exceed the memory ceiling.

    Raised by BOTH the outer projection gate (pre/post-DFS in
    ``attack_graph_service``) AND the in-DFS runaway bound (:class:`DfsMemoryBudget`
    below) so a mid-recursion OOM and a pre-decoration projection abort flow through
    the SAME clean, declared stop: the whole "declare coverage bounded, state how
    many routes/states examined" path (``build_attack_path_coverage(bounded=True,
    examined_routes=...)``) fires unchanged, turning a fatal ``SIGKILL`` into a
    reviewable coverage boundary. Caught once at the public entry point
    (``get_attack_path_summaries``). Carries the count of routes/states examined so
    the coverage boundary can state how far discovery got before the bound.

    Lives in this pure-logic module (not ``attack_graph_service``) so both the
    service layer that catches it and ``attack_graph_core`` — which imports from
    ``adscan_core`` but never from ``attack_graph_service`` — raise the SAME class.
    ``attack_graph_service`` re-exports it for its existing callers.
    """

    def __init__(
        self,
        message: str,
        *,
        examined_routes: int,
        projected_peak_bytes: int | None = None,
        before_discovery: bool = False,
    ) -> None:
        super().__init__(message)
        self.operator_message = message
        self.examined_routes = int(examined_routes)
        #: The projection the gate measured (``None`` for the in-search bound,
        #: which has a reading but no estimate of the full need).
        self.projected_peak_bytes = (
            int(projected_peak_bytes)
            if isinstance(projected_peak_bytes, int) and projected_peak_bytes > 0
            else None
        )
        #: True when the projection decided before any route was examined (the
        #: pre-search gate in its ``over`` band): the operator gets the pre-stage
        #: notice and, interactively, the choice to continue with a sample.
        self.before_discovery = bool(before_discovery)


class DfsMemoryBudget:
    """Stateful in-DFS runaway bound shared by every ``dfs()`` closure.

    ONE instance is created per compute and its :meth:`tick` is called on entry to
    every recursive ``dfs()`` invocation across all three DFS entrypoints in
    ``attack_graph_core``, so the three sites cannot drift on the bound logic.
    ``tick`` increments a state counter and, every :data:`_RSS_SAMPLE_STRIDE`
    invocations, samples live RSS vs available memory; it raises
    :class:`_AttackPathMemoryBudgetExceeded` on real memory pressure.

    **RSS is authoritative; the absolute state cap is a strict fallback.** The RSS
    fraction check is always live. The absolute ``max_states`` cap fires ONLY when
    RSS sampling has NEVER produced a usable reading (:attr:`_rss_active` still
    ``False``) — a host with no ``/proc``/cgroup and an RSS reader that returns
    ``None``. The first usable reading (a process RSS AND a positive available
    ceiling) latches :attr:`_rss_active` ``True`` and from then on the RSS fraction
    is the sole abort authority; the count cap cannot fire. This is the documented
    intent (Task 6g): the count cap used to abort UNCONDITIONALLY at ``max_states``
    even when RSS reported the host nowhere near its limit, turning a
    large-but-fitting materialisation into a false bounded/sampled result. See the
    module comment for why RSS-when-available is sufficient (incremental state
    growth, no allocation spike between samples).

    Best-effort by construction: the RSS sample is wrapped so a sampling failure
    (no ``/proc``, no cgroup, an RSS/available read that returns ``None``) silently
    leaves :attr:`_rss_active` ``False`` and lets the absolute state cap remain the
    net — a broken memory reader must never break discovery, and the count cap is
    the safety net for exactly that environment.

    The message is DEFERRED to raise-time and worded for the operator; the client
    coverage declaration is built from :attr:`examined_states` by the catch site,
    so this object stays pure (no console, no report writes).
    """

    def __init__(
        self,
        *,
        rss_stop_fraction: float = _RSS_STOP_FRACTION,
        sample_stride: int = _RSS_SAMPLE_STRIDE,
        max_states: int | None = None,
    ) -> None:
        self.examined_states = 0
        self._rss_stop_fraction = float(rss_stop_fraction)
        self._sample_stride = max(1, int(sample_stride))
        #: The ONE memory sampler of the product (:mod:`adscan_core.memory_guard`).
        #: The DFS keeps its own stride counter and its own exception type, so it
        #: only asks the guard for a reading; the ceiling, the RSS reader and the
        #: stop fraction are the guard's.
        self._guard = MemoryGuard(
            "attack_paths",
            stop_fraction=self._rss_stop_fraction,
            sample_every=self._sample_stride,
            min_interval_s=0.0,
        )
        self._max_states = (
            int(max_states) if max_states is not None else _read_max_dfs_states()
        )
        #: Latched ``True`` the first time :meth:`_rss_crossed_ceiling` obtains a
        #: USABLE reading (a process RSS and a positive available ceiling). While it
        #: is ``False`` — RSS sampling has never succeeded — the absolute state cap
        #: is the fallback net; once it is ``True`` the RSS fraction is the sole
        #: abort authority and the count cap can never fire.
        self._rss_active = False

    def tick(self) -> None:
        """Account one ``dfs()`` invocation; raise the budget exception if bound.

        Called at the top of every recursive ``dfs()``. Increments the state
        counter and applies the two bounds with RSS as the authority:

        * PRIMARY — sample live RSS vs available memory on the stride (the expensive
          read, amortised to ~zero) and abort on real memory pressure. A usable
          reading latches :attr:`_rss_active`.
        * SECONDARY (fallback) — the absolute state cap fires ONLY when RSS sampling
          has never produced a usable reading. When the cap is reached but RSS is
          not yet confirmed active, take one RSS sample now, so the cap can never
          fire ahead of a working RSS reader regardless of how ``sample_stride`` and
          ``max_states`` relate. If that sample is usable, RSS governs (and aborts
          here only if it actually crossed the ceiling); only a genuinely
          unavailable reader lets the count cap abort.
        """
        self.examined_states += 1
        at_cap = self.examined_states >= self._max_states

        # PRIMARY — RSS vs the real available ceiling. Sample on the stride, and also
        # once the absolute cap is reached while RSS has not yet confirmed usable, so
        # the fallback cap never pre-empts a working RSS reader.
        if self.examined_states % self._sample_stride == 0 or (
            at_cap and not self._rss_active
        ):
            crossed, rss_bytes, available_bytes = self._rss_crossed_ceiling()
            if crossed:
                raise _AttackPathMemoryBudgetExceeded(
                    _dfs_bound_operator_message(
                        reason="rss",
                        examined_states=self.examined_states,
                        projected_bytes=rss_bytes,
                        available_bytes=available_bytes,
                    ),
                    examined_routes=self.examined_states,
                )

        # SECONDARY net — absolute DFS-state ceiling. Fires ONLY when RSS sampling
        # has never produced a usable reading (no /proc, no cgroup, a None reader).
        # Once RSS is active the fraction check above is the sole abort authority.
        if at_cap and not self._rss_active:
            raise _AttackPathMemoryBudgetExceeded(
                _dfs_bound_operator_message(
                    reason="state_cap",
                    examined_states=self.examined_states,
                    projected_bytes=None,
                    available_bytes=None,
                ),
                examined_routes=self.examined_states,
            )

    def _rss_crossed_ceiling(self) -> tuple[bool, int | None, int | None]:
        """Return ``(crossed, rss_bytes, headroom_bytes)``, best-effort.

        Delegates the reading to :class:`adscan_core.memory_guard.MemoryGuard`,
        so the DFS and every other stage judge memory the same way: inside a
        cgroup, ``max(own RSS, the cgroup's non-reclaimable usage)`` against
        :data:`SAFETY_FRACTION` of the limit (capped by host free memory);
        without one, RSS against RSS plus host available, plus the guard's
        free-memory floor. The second element is that measured figure. ``crossed`` is True only on a USABLE reading that is
        at or over the stop line; a blind or partial read returns
        ``(False, ...)`` so the DFS proceeds under the absolute state cap alone,
        never aborting on a blind read.

        A usable reading latches :attr:`_rss_active` ``True``: from then on RSS
        is the sole abort authority and the absolute state cap is disabled. A
        partial or absent reading leaves the latch untouched.

        The third element is the memory still free before the ceiling (what the
        operator line calls "free"), or ``None`` when unknown.
        """
        reading = self._guard.sample()
        measured = (
            reading.measured_bytes
            if reading.measured_bytes is not None
            else reading.rss_bytes
        )
        if not reading.usable:
            return False, measured, reading.available_bytes
        # A usable reading: RSS is now authoritative, so the count cap is switched
        # off for the rest of the compute (the false-positive fix — RSS, when it can
        # read, is the ground truth the state count only ever approximated).
        self._rss_active = True
        if reading.free_bytes is not None:
            free = max(int(reading.free_bytes), 0)
        else:
            free = max(int(reading.ceiling_bytes) - int(measured), 0)  # type: ignore[arg-type]
        return reading.crossed, measured, free


#: Terminal lines for the operator running the scan (the real cause and the
#: remedy). Never part of a client document, so never translated; the client
#: coverage sentences are built by :func:`build_attack_path_coverage`.
_OPERATOR_COPY: dict[str, str] = {
    "dfs_rss": (
        "Attack-path discovery reached about {rss} of memory with only {avail} "
        "free, and was stopped before this environment would run out. The routes "
        "found so far are kept and the rest is declared not evaluated. Give "
        "ADscan more memory (a larger container limit, more RAM on the machine, "
        "or fewer other programs running), then reopen this workspace and choose "
        "Resume to compute the full set of routes."
    ),
    "dfs_states": (
        "Attack-path discovery examined {examined_states:,} intermediate states and "
        "was stopped at the configured limit before it could exhaust memory. The "
        "routes found so far are kept and the rest is declared not evaluated. Give "
        "ADscan more memory (or raise the state limit), then reopen this workspace "
        "and choose Resume to compute the full set of routes."
    ),
    "resize": (
        "Attack-path discovery needs about {projected} of memory but this "
        "environment is capped at {ceiling}. Raise the container or VM "
        "memory limit, then reopen this workspace and choose Resume to compute "
        "the full set of routes."
    ),
    "free_memory": (
        "Attack-path discovery needs about {projected} of memory but only "
        "{available} is free right now (of {limit}). Close other running "
        "workloads to free memory, then reopen this workspace and choose Resume "
        "to compute the full set of routes."
    ),
    "unknown": (
        "Attack-path discovery needs about {projected} of memory, more than this "
        "environment can provide. Give ADscan more memory, then reopen this "
        "workspace and choose Resume to compute the full set of routes."
    ),
}


def _dfs_bound_operator_message(
    *,
    reason: str,
    examined_states: int,
    projected_bytes: int | None,
    available_bytes: int | None,
) -> str:
    """Compose the operator terminal line for an in-DFS runaway abort.

    Operator-facing (the real cause + remedy); the CLIENT coverage sentence is a
    separate, reason-free statement built by :func:`build_attack_path_coverage` at
    the catch site. Never names an internal module or a verdict about the directory.
    """
    if reason == "rss" and projected_bytes and available_bytes is not None:
        return _OPERATOR_COPY["dfs_rss"].format(rss=_mb(projected_bytes), avail=_mb(available_bytes))
    return _OPERATOR_COPY["dfs_states"].format(examined_states=examined_states)

# Operator-scenario discriminator. When the projected need exceeds the TOTAL
# ceiling, freeing RAM cannot help — the ceiling is fixed and too small. When the
# total is ample but AVAILABLE is low, another workload is holding memory and
# freeing it resolves the pressure without a resize.
SCENARIO_RESIZE = "resize_required"
SCENARIO_FREE_MEMORY = "free_memory"
SCENARIO_UNKNOWN = "unknown"


@dataclass(frozen=True)
class MemoryProjection:
    """A projected peak and the decision derived from it against a ceiling.

    Attributes:
        projected_peak_bytes: The modelled peak resident memory of the compute.
        limit_bytes: The hard ceiling used for the decision (cgroup limit or the
            host total on the meminfo fallback), or ``None`` when unknown.
        available_bytes: Memory free right now before the process is killed, or
            ``None`` when unknown.
        threshold_bytes: ``ceiling * SAFETY_FRACTION`` — the line the projection
            must stay under, or ``None`` when no ceiling is known.
        exceeds: True when the projection is in the ``over`` band (at least
            :data:`FALLBACK_PROJECTION_RATIO` times the stop line): the compute
            goes straight to the bounded mode. Always False when no ceiling could
            be read (best-effort: never abort blind).
        scenario: One of ``SCENARIO_*`` — which operator remedy applies.
        stage: ``"pre_dfs"`` (graph term only) or ``"post_dfs"`` (full peak).
    """

    projected_peak_bytes: int
    limit_bytes: Optional[int]
    available_bytes: Optional[int]
    threshold_bytes: Optional[int]
    exceeds: bool
    scenario: str
    stage: str
    band: str = BAND_FITS
    ratio: Optional[float] = None


def projection_band(ratio: Optional[float]) -> str:
    """The band of a projected-peak / stop-line ratio (``None``: fits, unknown)."""
    if ratio is None:
        return BAND_FITS
    if ratio >= FALLBACK_PROJECTION_RATIO:
        return BAND_OVER
    if ratio >= TIGHT_PROJECTION_RATIO:
        return BAND_TIGHT
    return BAND_FITS


def fallback_may_start(
    measured_bytes: Optional[int], ceiling_bytes: Optional[int]
) -> bool:
    """Whether the bounded mode may start after a stopped full attempt.

    ``measured_bytes`` is the guard's reading once the attempt's memory was
    released; it must be under :data:`FALLBACK_RESUME_FRACTION` of the stop line
    (:data:`SAFETY_FRACTION` of ``ceiling_bytes``). An unreadable figure lets the
    bounded mode start: it runs under its own guard, so a blind read never costs
    the routes it could still find.
    """
    if not isinstance(measured_bytes, int) or not isinstance(ceiling_bytes, int):
        return True
    if ceiling_bytes <= 0 or measured_bytes < 0:
        return True
    stop_line = ceiling_bytes * SAFETY_FRACTION
    return measured_bytes <= stop_line * FALLBACK_RESUME_FRACTION


def project_graph_term_bytes(
    nodes: int, edges: int, resident_bytes: Optional[int] = None
) -> int:
    """Return the projected peak before any path exists (Stage A's figure).

    With the process's resident memory known (the graph is already loaded when
    the gate runs), the projection is that measured figure plus what the
    compute will add: :data:`ENGINE_FIXED_BYTES` and
    :data:`ENGINE_BYTES_PER_ELEMENT` per node or edge. Nothing about how the
    graph is held in memory is modelled, so a more compact graph representation
    needs no re-fit. Without it, the fallback models the whole process:
    :data:`FLOOR_BYTES` + :data:`ENGINE_FIXED_BYTES` +
    :data:`GRAPH_BYTES_PER_ELEMENT` per element.
    """
    elements = max(0, int(nodes)) + max(0, int(edges))
    if isinstance(resident_bytes, int) and resident_bytes > 0:
        return resident_bytes + ENGINE_FIXED_BYTES + ENGINE_BYTES_PER_ELEMENT * elements
    return FLOOR_BYTES + ENGINE_FIXED_BYTES + GRAPH_BYTES_PER_ELEMENT * elements


def _affected_aware_path_term_bytes(raw_paths: int, affected_count: int) -> int:
    """Return the regime-1 path term: raw * (base + affected-slope * affected).

    ``affected_count`` is the ESTIMATED blast radius per path (see
    :func:`project_peak_bytes` — the true value is not known at the gate seam, so a
    conservative upper bound is used). Non-negative, integer-clamped.
    """
    raw = max(0, int(raw_paths))
    affected = max(0, int(affected_count))
    return raw * (
        PATH_BASE_BYTES_PER_RAWPATH + PATH_BYTES_PER_RAWPATH_AFFECTED * affected
    )


def _graph_density_path_term_bytes(nodes: int, edges: int, raw_paths: int) -> int:
    """Return the regime-2 density term: coef * raw * branching (branching=e/n).

    This bounds the DFS PRE-minimisation transient a Forest-shaped graph holds,
    which the post-minimisation ``raw_paths`` alone under-predicts. When
    ``nodes`` is zero the branching is undefined and the term is zero (the graph
    term already covers a node-less graph).
    """
    n = max(0, int(nodes))
    e = max(0, int(edges))
    raw = max(0, int(raw_paths))
    if n <= 0 or raw <= 0:
        return 0
    branching = e / n
    return int(DENSITY_BYTES_PER_RAWPATH_BRANCH * raw * branching)


def project_peak_bytes(
    nodes: int,
    edges: int,
    raw_paths: int,
    affected_count: int = 0,
    resident_bytes: Optional[int] = None,
) -> int:
    """Return the full projected peak: graph term + max(regime-1, regime-2).

    Peak RSS over the floor is the larger of two independent regimes over the
    shared graph term (see the module docstring):

    * **Regime 1 — affected-aware path term.** ``raw * (base + slope * affected)``.
      Each surviving path stores its blast-radius list, so the marginal cost grows
      with ``affected_count`` (the principals a path affects).
    * **Regime 2 — graph-density term.** ``coef * raw * (edges/nodes)``. Bounds the
      DFS pre-minimisation transient that a small, high-branching graph holds, which
      the post-minimisation ``raw_paths`` under-predicts (the Forest regime).

    ``resident_bytes`` is the process's resident memory at the seam. When it is
    known the projection is that measured figure plus the path terms (the graph
    and the engine's working set are already in it); without it the modelled
    graph term of :func:`project_graph_term_bytes` stands in.

    ``affected_count`` is CONSERVATIVE — the true per-path blast radius is resolved
    only later, inside the very post-processing stage this gate protects, so at the
    projection point it is unknown. The caller passes an upper bound (the domain's
    enabled-principal count), so the affected-aware term OVER-projects and the gate
    errs toward a clean early stop rather than toward reaching the SIGKILL. Passing
    ``0`` degrades to the base per-raw term only — safe, never optimistic beyond it.
    """
    affected_term = _affected_aware_path_term_bytes(raw_paths, affected_count)
    density_term = _graph_density_path_term_bytes(nodes, edges, raw_paths)
    if isinstance(resident_bytes, int) and resident_bytes > 0:
        # Stage B runs after the DFS: the graph, the engine's working set and the
        # raw paths are already resident and measured, so only the path terms
        # are added on top.
        return resident_bytes + max(affected_term, density_term)
    return project_graph_term_bytes(nodes, edges) + max(affected_term, density_term)


def _resolve_pre_dfs_ceiling(limit_bytes: Optional[int]) -> Optional[int]:
    """Pick the DETERMINISTIC ceiling for the Stage-A (pre-DFS) verdict.

    Stage A must be reproducible: the SAME graph on the SAME host must reach the
    SAME abort/proceed decision regardless of the transient free RAM at that
    instant. So it compares ONLY against the STABLE absolute ceiling — the
    container cgroup limit or the host total — never ``available_bytes`` (which
    another workload moves minute to minute). Returns ``None`` when no hard limit
    is known, so the gate proceeds (no deterministic ceiling to judge against) and
    the in-DFS ``DfsMemoryBudget`` — sampling actual RSS vs the real headroom —
    stays the authoritative OOM guard. Stage B keeps the headroom-aware
    :func:`_resolve_ceiling` instead.
    """
    if isinstance(limit_bytes, int) and limit_bytes > 0:
        return limit_bytes
    return None


def _resolve_ceiling(
    limit_bytes: Optional[int],
    available_bytes: Optional[int],
    resident_bytes: Optional[int] = None,
) -> Optional[int]:
    """Pick the ceiling the projection is compared against — the REAL headroom.

    The figure that gets a process ``SIGKILL``ed is the memory FREE right now, not
    the total cap: a container capped at 8 GB but already holding 7 GB kills at the
    next 1 GB, not the next 8 GB. So compare against ``available_bytes`` (cgroup
    ``limit - current``, or host ``MemAvailable``) whenever it is known, and fall
    back to the total ``limit_bytes`` only when the free figure is unavailable.
    Returns ``None`` when neither is known, so the caller proceeds rather than
    aborting on no information. The total-vs-available distinction that decides the
    operator remedy lives in :func:`_classify_scenario`, not here.

    When the process's resident memory is known the ceiling is the memory this
    process can REACH: what is free plus what it already holds, capped at the
    hard limit. The projection it is compared with is a total that includes the
    resident graph; ``available_bytes`` alone would count that graph twice.
    """
    if isinstance(available_bytes, int) and available_bytes > 0:
        if isinstance(resident_bytes, int) and resident_bytes > 0:
            reachable = available_bytes + resident_bytes
            if isinstance(limit_bytes, int) and limit_bytes > 0:
                reachable = min(reachable, limit_bytes)
            return reachable
        return available_bytes
    if isinstance(limit_bytes, int) and limit_bytes > 0:
        return limit_bytes
    return None


def _classify_scenario(
    projected_peak_bytes: int,
    limit_bytes: Optional[int],
    available_bytes: Optional[int],
) -> str:
    """Return which operator remedy the pressure calls for.

    The discriminator is TOTAL vs AVAILABLE:

    * projected need exceeds the TOTAL ceiling → the ceiling is fixed and too
      small, freeing RAM cannot help → ``SCENARIO_RESIZE`` (raise the VM/container
      memory and re-run).
    * total is ample but AVAILABLE is low (another workload holds memory) →
      freeing it resolves the pressure, no resize → ``SCENARIO_FREE_MEMORY``.
    * neither figure is known → ``SCENARIO_UNKNOWN``.
    """
    if isinstance(limit_bytes, int) and limit_bytes > 0:
        if projected_peak_bytes > limit_bytes:
            return SCENARIO_RESIZE
        # Total is ample (projection fits under the limit) yet the threshold was
        # crossed against AVAILABLE — transient pressure from another workload.
        if isinstance(available_bytes, int) and available_bytes >= 0:
            return SCENARIO_FREE_MEMORY
        return SCENARIO_RESIZE
    # No hard limit: the only figure is host available. A projection that exceeds
    # the host's free memory is a resize story on that host.
    if isinstance(available_bytes, int) and available_bytes > 0:
        return (
            SCENARIO_RESIZE
            if projected_peak_bytes > available_bytes
            else SCENARIO_FREE_MEMORY
        )
    return SCENARIO_UNKNOWN


def evaluate_projection(
    *,
    nodes: int,
    edges: int,
    raw_paths: Optional[int],
    limit_bytes: Optional[int],
    available_bytes: Optional[int],
    stage: str,
    affected_count: int = 0,
    resident_bytes: Optional[int] = None,
) -> MemoryProjection:
    """Project the peak for a stage and decide whether it crosses the ceiling.

    **The ceiling is stage-aware, by design (2026-09).**

    * **Stage A (``pre_dfs``, ``raw_paths is None``) — DETERMINISTIC.** The pre-DFS
      verdict compares the graph-resident term against the STABLE absolute ceiling
      (``limit_bytes``, the container/host total limit) ONLY, never the transient
      ``available_bytes``. Comparing against free RAM made the SAME graph flip
      abort/proceed depending on what else ran on the host (non-deterministic), and
      over-aborted a domain that completes comfortably. Stage A projects only the
      graph-resident term (no path-combinatorics estimate), so a Stage-A
      ``exceeds`` is the near-certain "graph literally too big to hold" case. When
      no hard ``limit_bytes`` is known there is no deterministic ceiling → the gate
      proceeds and the in-DFS ``DfsMemoryBudget`` (actual-RSS) stays the
      authoritative OOM guard.
    * **Stage B (``post_dfs``).** It projects the full peak (graph + the
      affected-aware / density path terms) and compares against the REAL
      headroom, because a post-DFS spike is killed by the memory free RIGHT NOW.
      With ``resident_bytes`` known, that headroom is ``available_bytes`` PLUS
      the process's own resident memory: the projection is a total that already
      includes the resident graph, while ``available_bytes`` (``limit - usage``)
      already subtracts it, so comparing the two directly counted the graph
      twice and stopped computes that fit.

    Args:
        nodes: Graph node count.
        edges: Graph edge count.
        raw_paths: Raw DFS path count for the post-DFS stage; ``None`` for the
            pre-DFS stage (graph term only).
        limit_bytes: The container memory ceiling (cgroup limit), or ``None``.
        available_bytes: Memory free right now, or ``None``.
        stage: ``"pre_dfs"`` or ``"post_dfs"`` — recorded on the result and, per the
            note above, selects the ceiling (deterministic total vs real headroom).
        affected_count: CONSERVATIVE estimate of the per-path blast radius for the
            post-DFS stage — an upper bound (the domain's enabled-principal count),
            because the true value is not known until after this gate. Ignored on
            the pre-DFS stage. Defaults to ``0`` (base per-raw term only).
        resident_bytes: The process's resident memory at the seam, or ``None``
            when it cannot be read. Known, it replaces the modelled floor and
            graph term with the measured figure (see :func:`project_peak_bytes`).

    Returns:
        A :class:`MemoryProjection`. ``exceeds`` is False whenever no ceiling
        could be resolved — the gate never aborts on missing information; the
        compute proceeds exactly as it does today.
    """
    if raw_paths is None:
        projected = project_graph_term_bytes(nodes, edges, resident_bytes)
        ceiling = _resolve_pre_dfs_ceiling(limit_bytes)
    else:
        projected = project_peak_bytes(
            nodes, edges, raw_paths, affected_count, resident_bytes
        )
        ceiling = _resolve_ceiling(limit_bytes, available_bytes, resident_bytes)
    if ceiling is None:
        return MemoryProjection(
            projected_peak_bytes=projected,
            limit_bytes=limit_bytes,
            available_bytes=available_bytes,
            threshold_bytes=None,
            exceeds=False,
            scenario=SCENARIO_UNKNOWN,
            stage=stage,
        )

    threshold = int(ceiling * SAFETY_FRACTION)
    ratio = projected / threshold if threshold > 0 else None
    band = projection_band(ratio)
    exceeds = band == BAND_OVER
    scenario = (
        _classify_scenario(projected, limit_bytes, available_bytes)
        if exceeds
        else SCENARIO_UNKNOWN
    )
    return MemoryProjection(
        projected_peak_bytes=projected,
        limit_bytes=limit_bytes,
        available_bytes=available_bytes,
        threshold_bytes=threshold,
        exceeds=exceeds,
        scenario=scenario,
        stage=stage,
        band=band,
        ratio=ratio,
    )


def _mb(value: Optional[int]) -> str:
    """Render a byte count as an integer-MB string for an operator line."""
    if not isinstance(value, int) or value < 0:
        return "unknown"
    return f"{value // (1024 * 1024)} MB"


def operator_message(projection: MemoryProjection) -> str:
    """Return the terminal line for the operator — the REAL cause and the remedy.

    This is developer/operator-facing (the person running the scan), so it names
    the concrete numbers and the fix. It is NOT the client-facing coverage
    statement — that is :func:`build_attack_path_coverage`'s ``statement``.
    """
    projected = _mb(projection.projected_peak_bytes)
    limit = _mb(projection.limit_bytes)
    available = _mb(projection.available_bytes)
    if projection.scenario == SCENARIO_RESIZE:
        ceiling = limit if projection.limit_bytes else available
        return _OPERATOR_COPY["resize"].format(projected=projected, ceiling=ceiling)
    if projection.scenario == SCENARIO_FREE_MEMORY:
        return _OPERATOR_COPY["free_memory"].format(projected=projected, available=available, limit=limit)
    return _OPERATOR_COPY["unknown"].format(projected=projected)

# --- Client-facing coverage declaration (mirrors cracking_coverage) -----------
#
# Three coverage MODES, all rendered through the ONE ``attack_path_coverage``
# block so the PDF report and the web platform word every case identically:
#
#   * COMPLETE — the DFS engine evaluated every candidate route. No gap, no
#     declaration; the block records ``complete=True`` and renders nothing.
#   * BOUNDED — discovery hit a hard resource ceiling and STOPPED. The route set
#     is not exhaustive; a re-run on a larger host is needed to finish it.
#   * SAMPLED — a very large directory routed to the bounded fallback engine,
#     which returns a coverage-FLOORED sample: every reachable high-value target
#     is represented, but the number of routes shown per target is capped. The
#     exposure COUNT (how many principals can reach a high-value target) is the
#     stable figure to track across re-scans; the specific routes shown are a
#     sample and may change from one scan to the next.
#
# ``COMPLETE`` and ``BOUNDED`` are byte-identical to the pre-sampled block.

#: Coverage-mode tokens carried on the block, so a consumer can branch on the
#: mode without re-deriving it from the flags.
COVERAGE_MODE_COMPLETE = "complete"
COVERAGE_MODE_BOUNDED = "bounded"
COVERAGE_MODE_SAMPLED = "sampled"

_COMPLETE_STATEMENT = gettext_noop("Attack-path discovery evaluated the full set of candidate routes.")

#: The COMPLETE statement when the full search produced no route at all. A
#: complete search that found nothing is a measured result (a hardened domain),
#: so the block says so in words instead of leaving a bare zero to be read as an
#: unmeasured one.
_COMPLETE_NO_ROUTE_STATEMENT = gettext_noop(
    "Attack-path discovery evaluated the full set of candidate routes; none "
    "reaches a high-value target."
)


def _coverage_statement(examined_routes: int) -> str:
    """Render the client-facing coverage sentence for a bounded discovery.

    States where discovery stopped and what that leaves unevaluated. It never
    gives the internal reason (a memory limit is an operator concern, and reads as
    an apology in a deliverable), never a verdict about the client's directory,
    and never lets a bounded run read as an exhaustive one.
    """
    if examined_routes > 0:
        return trn(
            "Attack-path discovery stopped after examining {count} "
            "candidate routes; routes beyond that were not evaluated. The routes "
            "reported here are exposure paths confirmed by configuration, held to the same standard "
            "as elsewhere in this report, but the set is not exhaustive. "
            "A re-run on a larger analysis host will evaluate the remainder.",
            "Attack-path discovery stopped after examining {count} "
            "candidate routes; routes beyond that were not evaluated. The routes "
            "reported here are exposure paths confirmed by configuration, held to the same standard "
            "as elsewhere in this report, but the set is not exhaustive. "
            "A re-run on a larger analysis host will evaluate the remainder.",
            examined_routes,
            count=format_int(examined_routes),
        )
    return _(
        "Attack-path discovery could not evaluate the full set of candidate routes "
        "in this run, so the set reported is not exhaustive. A re-run on a larger "
        "analysis host will evaluate the remainder."
    )


def _sampled_statement(exposure_source_count: int | None) -> str:
    """Render the client-facing coverage sentence for a SAMPLED discovery.

    A very large directory returns a representative SAMPLE of routes rather than
    every route: every reachable high-value target is covered, but the number of
    routes shown per target is capped. The figure to track across re-scans is the
    exposure COUNT — how many principals can reach a high-value target — which is
    stable even though the individual routes shown are a sample and may change
    between scans. Like the bounded statement it never gives the internal reason,
    never renders a verdict about the client's directory, and never lets the
    sampled set read as an exhaustive one.
    """
    if isinstance(exposure_source_count, int) and exposure_source_count > 0:
        return trn(
            "This directory is large enough that attack-path discovery reports a "
            "representative sample of routes rather than every route. Every "
            "reachable high-value target is covered, and the exposure is measured "
            "as a count: {count} principals can reach a high-value target. That count is the figure to track across "
            "re-scans, as it is stable even though the specific routes shown are a "
            "sample and may change from one scan to the next. The routes reported "
            "here are exposure paths confirmed by configuration, held to the same standard as "
            "elsewhere in this report.",
            "This directory is large enough that attack-path discovery reports a "
            "representative sample of routes rather than every route. Every "
            "reachable high-value target is covered, and the exposure is measured "
            "as a count: {count} principals can reach a high-value target. That count is the figure to track across "
            "re-scans, as it is stable even though the specific routes shown are a "
            "sample and may change from one scan to the next. The routes reported "
            "here are exposure paths confirmed by configuration, held to the same standard as "
            "elsewhere in this report.",
            exposure_source_count,
            count=format_int(exposure_source_count),
        )
    return _(
        "This directory is large enough that attack-path discovery reports a "
        "representative sample of routes rather than every route. Every reachable "
        "high-value target is covered, and the exposure is measured as a count of "
        "how many principals can reach a high-value target. That count is the "
        "figure to track across re-scans, as it is stable even though the specific "
        "routes shown are a sample and may change from one scan to the next. The "
        "routes reported here are exposure paths confirmed by configuration, held to the same "
        "standard as elsewhere in this report."
    )


def exposure_population_reconciliation(
    *,
    exposure_source_count: int | None,
    user_account_count: int | None,
    ordinary_user_count: int | None,
) -> str:
    """Return one clause reconciling the three exposure-population figures.

    The sampled-coverage note anchors on ``exposure_source_count`` (every
    principal that reaches a high-value target, groups and computers included).
    Two further figures appear elsewhere in the deliverable: the user accounts
    among them and the non-administrative subset of those. A reader who meets all
    three without a bridge reads them as competing totals. This clause states how
    they nest, so the same three numbers read as one population broken down.

    Rendered only when the counts nest coherently (``ordinary <= users <= total``)
    and there is something to break down (either a non-user remainder or a
    non-administrative subset). Any incoherent or missing input yields an empty
    string, so a stale or partial artifact never prints a self-contradicting line.
    """
    try:
        total = int(exposure_source_count)
        users = int(user_account_count)
        ordinary = int(ordinary_user_count)
    except (TypeError, ValueError):
        return ""
    if not (0 <= ordinary <= users <= total) or users <= 0:
        return ""
    non_user = total - users
    if non_user <= 0 and ordinary >= users:
        # Nothing to reconcile: every reaching principal is a user account and
        # every one of those is non-administrative, so the total already says it.
        return ""
    if ordinary < users:
        clause = trn("{n} of it is non-administrative", "{n} of those are non-administrative", ordinary)
        lead = trn(
            "Of that total, {n} is a user account and {ordinary_clause}.",
            "Of that total, {n} are user accounts and {ordinary_clause}.",
            users,
            ordinary_clause=clause,
        )
    else:
        lead = trn("Of that total, {n} is a user account.", "Of that total, {n} are user accounts.", users)
    if non_user > 0:
        remainder = trn(
            "The remaining {n} is a group or a computer.", "The remaining {n} are groups and computers.", non_user
        )
        return join_sentences((lead, remainder))
    return lead


def build_attack_path_coverage(
    *,
    bounded: bool = False,
    sampled: bool = False,
    examined_routes: int | None = None,
    exposure_source_count: int | None = None,
    reported_routes: int | None = None,
    not_evaluated_upstream: str | None = None,
) -> dict[str, Any]:
    """Build the ``attack_path_coverage`` block for one domain.

    The block carries ONE of three coverage modes (see the module comment above):
    COMPLETE (the DFS evaluated every route), BOUNDED (discovery hit a resource
    ceiling and stopped short), or SAMPLED (a very large directory returned a
    coverage-floored sample). ``bounded`` and ``sampled`` are mutually exclusive;
    ``bounded`` wins if both are passed (a hard stop is the more conservative
    claim).

    Args:
        bounded: Whether attack-path discovery had to STOP under a resource
            limit — the route set is not exhaustive and a re-run on a larger host
            is needed to finish it.
        sampled: Whether the bounded fallback engine ran and returned a
            coverage-floored SAMPLE of routes (every reachable high-value target
            represented, routes per target capped). The exposure count is the
            stable metric across re-scans.
        examined_routes: Raw candidate routes the traversal examined. For a
            BOUNDED stop it is surfaced to the client as the coverage boundary,
            never the reason for it (``None`` reads as 0 there, the historical
            shape). For the COMPLETE mode it is the size of the full candidate
            set the DFS walked, and ``None`` means the recording seam did not
            know it: it is persisted as ``None``, never as a fabricated ``0``,
            because "complete over zero routes" is a claim and an unknown count
            is not. Ignored for the sampled mode (persisted as 0, unchanged).
        exposure_source_count: For the SAMPLED mode, how many principals can reach
            a high-value target — the stable exposure figure the statement anchors
            the re-scan narrative on. Omitted (``None``) still yields a valid
            statement, without the concrete number.
        reported_routes: How many routes the computation PRODUCED (the set the
            deliverable and the web render), when the recording seam knows it.
            Lets anyone reading the block reconcile it with the path set it
            describes. ``None`` when unknown. A COMPLETE block with
            ``reported_routes == 0`` carries an explicit "no route" statement.
        not_evaluated_upstream: The ``resource_coverage`` stage id whose stop
            left the domain without a graph (``graph_build``, ``collection``).
            Discovery did not run at all: the block is BOUNDED with nothing
            examined and no route reported, and its statement says discovery
            did not run and why (``resource_coverage.not_evaluated_statement``),
            so it can never read as "complete, 0 routes". Wins over every other
            mode.

    Returns:
        The block to hand to ``record_attack_path_coverage``. Always carries
        ``statement`` so the recorder accepts it, plus ``mode``, ``complete``,
        ``sampled``, ``examined_routes``, ``reported_routes`` and
        ``exposure_source_count``.
    """
    source_count = (
        max(0, int(exposure_source_count))
        if isinstance(exposure_source_count, int)
        else None
    )
    reported = (
        max(0, int(reported_routes)) if isinstance(reported_routes, int) else None
    )
    examined: int | None
    upstream = str(not_evaluated_upstream or "").strip().lower()
    if upstream:
        from adscan_core.reporting.resource_coverage import (  # noqa: PLC0415
            STAGE_ATTACK_PATHS,
            not_evaluated_statement,
        )

        mode = COVERAGE_MODE_BOUNDED
        examined = 0
        reported = None
        source_count = None
        statement = not_evaluated_statement(STAGE_ATTACK_PATHS, upstream)
    elif bounded:
        mode = COVERAGE_MODE_BOUNDED
        examined = max(0, int(examined_routes or 0))
        statement = _coverage_statement(examined)
    elif sampled:
        mode = COVERAGE_MODE_SAMPLED
        examined = 0
        statement = _sampled_statement(source_count)
    else:
        mode = COVERAGE_MODE_COMPLETE
        examined = (
            max(0, int(examined_routes)) if isinstance(examined_routes, int) else None
        )
        statement = gettext(_COMPLETE_NO_ROUTE_STATEMENT if reported == 0 else _COMPLETE_STATEMENT)
    return {
        "mode": mode,
        # ``complete`` stays the historical field the view/merge key on; it is True
        # ONLY for the full-DFS mode, so a sampled run correctly reads as a gap.
        "complete": mode == COVERAGE_MODE_COMPLETE,
        "sampled": mode == COVERAGE_MODE_SAMPLED,
        "examined_routes": examined,
        "reported_routes": reported,
        "exposure_source_count": source_count,
        "statement": statement,
    }


def _rebuilt_gap_statement(mode: str, examined: int, exposure_source_count: int | None) -> str:
    """The gap sentence this module builds for a block's mode and figures."""
    if mode == COVERAGE_MODE_SAMPLED:
        return _sampled_statement(exposure_source_count)
    return _coverage_statement(examined)


def attack_path_coverage_view(coverage: Any) -> dict[str, Any]:
    """Return the render-ready view of a persisted ``attack_path_coverage`` block.

    The one shape the PDF report and the web platform both read, so a bounded run
    is worded identically wherever a client meets it.

    Returns a mapping with:
      * ``has_gap`` — whether to surface the declaration at all;
      * ``statement`` — the client-facing sentence (empty when complete);
      * ``mode`` — ``complete`` / ``bounded`` / ``sampled``, so a renderer can
        style the declaration (a sampled run is a coverage NOTE, not a failure);
      * ``sampled`` — convenience boolean for the sampled mode;
      * ``examined_routes`` — routes examined before a bounded stop;
      * ``exposure_source_count`` — for a sampled run, the stable exposure count,
        or ``None``.

    An absent or unreadable block yields ``has_gap=False`` and an empty statement:
    a scan predating this record, or a complete run, must render exactly as it did
    before rather than grow a gap notice nobody observed.
    """
    if not isinstance(coverage, Mapping):
        return {
            "has_gap": False,
            "statement": "",
            "mode": COVERAGE_MODE_COMPLETE,
            "sampled": False,
            "examined_routes": 0,
            "exposure_source_count": None,
        }
    complete = bool(coverage.get("complete", True))
    statement = str(coverage.get("statement") or "").strip()
    try:
        examined = max(0, int(coverage.get("examined_routes") or 0))
    except (TypeError, ValueError):
        examined = 0
    sampled = bool(coverage.get("sampled", False))
    # Derive the mode from the block: an older bounded block predating the mode
    # field still resolves correctly (complete=False, sampled absent → bounded).
    mode = str(coverage.get("mode") or "").strip().lower()
    if mode not in (
        COVERAGE_MODE_COMPLETE,
        COVERAGE_MODE_BOUNDED,
        COVERAGE_MODE_SAMPLED,
    ):
        if complete:
            mode = COVERAGE_MODE_COMPLETE
        elif sampled:
            mode = COVERAGE_MODE_SAMPLED
        else:
            mode = COVERAGE_MODE_BOUNDED
    raw_source_count = coverage.get("exposure_source_count")
    try:
        exposure_source_count = (
            max(0, int(raw_source_count)) if raw_source_count is not None else None
        )
    except (TypeError, ValueError):
        exposure_source_count = None
    if not complete and statement:
        # The block stores the English (scan artifacts carry no language). A
        # sentence this module wrote is built again in the report's language.
        statement = localized_stored_text(
            statement, lambda: _rebuilt_gap_statement(mode, examined, exposure_source_count)
        )
    return {
        "has_gap": bool(not complete and statement),
        "statement": statement if not complete else "",
        "mode": mode,
        "sampled": mode == COVERAGE_MODE_SAMPLED,
        "examined_routes": examined,
        "exposure_source_count": exposure_source_count,
    }


def attack_path_coverage_view_for_entry(entry: Any) -> dict[str, Any]:
    """The coverage view of one domain entry: the stamped block, or the operator gap.

    A discovery the operator stopped, or kept from running ("Skip phase",
    "Finish now"), is a gap exactly like a bounded one: the route set is not
    exhaustive, and "no route found" would read as a clean result. The stamped
    block wins when it declares a gap; otherwise the phase-section SSOT
    (``phase_section_coverage``) supplies the sentence, as a bounded view.
    """
    block = entry.get(ATTACK_PATH_COVERAGE_KEY) if isinstance(entry, Mapping) else None
    view = attack_path_coverage_view(block)
    if view["has_gap"]:
        return view
    from adscan_core.reporting.phase_section_coverage import (  # noqa: PLC0415
        SECTION_ATTACK_PATHS,
        section_gap,
    )

    gap = section_gap(entry, SECTION_ATTACK_PATHS)
    if gap is None:
        return view
    return attack_path_coverage_view(
        {
            "complete": False,
            "mode": COVERAGE_MODE_BOUNDED,
            "statement": gap["statement"],
            "examined_routes": 0,
        }
    )


def merge_attack_path_coverage(domain_entries: Any) -> dict[str, Any]:
    """Fold every domain's recorded coverage into one report-wide view.

    A bounded OR sampled discovery in any domain means the assessment's route set
    is not exhaustive, so the union is a gap for the whole report. The statement
    returned is the one that was RECORDED (never a fresh derivation), so a later
    change to this module cannot silently rewrite a finding an already-delivered
    report made; only when several domains recorded DIFFERENT gap statements is
    one re-derived.

    When both a BOUNDED (hard stop) and a SAMPLED gap are present, the merged view
    takes the BOUNDED mode: a hard stop is the more conservative, more urgent
    claim (the route set is genuinely incomplete, versus a sampled run that still
    covers every reachable target). A report with only sampled gaps stays sampled,
    carrying the largest exposure count so the re-scan narrative anchors on the
    stable figure.

    ``domain_entries`` is any iterable of per-domain mappings (the renderer passes
    ``report_data.values()``); non-mapping entries and the reserved non-domain
    blocks that ride alongside are skipped. No recorded coverage anywhere yields
    ``has_gap=False`` — the pre-existing render, unchanged.
    """
    statements: list[str] = []
    max_examined = 0
    max_source_count = 0
    saw_bounded = False
    saw_sampled = False
    for entry in domain_entries or ():
        if not isinstance(entry, Mapping):
            continue
        view = attack_path_coverage_view_for_entry(entry)
        if not view["has_gap"]:
            continue
        if view["mode"] == COVERAGE_MODE_SAMPLED:
            saw_sampled = True
            count = view.get("exposure_source_count")
            if isinstance(count, int):
                max_source_count = max(max_source_count, count)
        else:
            saw_bounded = True
        max_examined = max(max_examined, int(view["examined_routes"]))
        if view["statement"] not in statements:
            statements.append(view["statement"])
    if not saw_bounded and not saw_sampled:
        return attack_path_coverage_view(None)
    if saw_bounded:
        merged = build_attack_path_coverage(bounded=True, examined_routes=max_examined)
    else:
        merged = build_attack_path_coverage(
            sampled=True,
            exposure_source_count=max_source_count or None,
        )
    if len(statements) == 1:
        merged["statement"] = statements[0]
    # Every statement here is already in the report's language (each came out
    # of a view, or was just built), so the merged block is not localized again.
    with report_language_scope(SOURCE_LANGUAGE):
        view = attack_path_coverage_view(merged)
    return view


__all__ = [
    "ATTACK_PATH_COVERAGE_KEY",
    "COVERAGE_MODE_COMPLETE",
    "COVERAGE_MODE_BOUNDED",
    "COVERAGE_MODE_SAMPLED",
    "FLOOR_BYTES",
    "GRAPH_BYTES_PER_ELEMENT",
    "PATH_BASE_BYTES_PER_RAWPATH",
    "PATH_BYTES_PER_RAWPATH_AFFECTED",
    "PATH_BYTES_PER_RAWPATH",
    "DENSITY_BYTES_PER_RAWPATH_BRANCH",
    "SAFETY_FRACTION",
    "SCENARIO_FREE_MEMORY",
    "SCENARIO_RESIZE",
    "SCENARIO_UNKNOWN",
    "MemoryProjection",
    "DfsMemoryBudget",
    "_AttackPathMemoryBudgetExceeded",
    "project_graph_term_bytes",
    "project_peak_bytes",
    "evaluate_projection",
    "operator_message",
    "build_attack_path_coverage",
    "attack_path_coverage_view",
    "attack_path_coverage_view_for_entry",
    "merge_attack_path_coverage",
    "exposure_population_reconciliation",
]
