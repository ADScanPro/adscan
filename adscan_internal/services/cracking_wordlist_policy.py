"""Wordlist selection policy for the auto-crack job, by wordlist profile.

The profile is the scan policy's ``cracking_wordlist`` setting
(:mod:`adscan_core.scan_policy.settings`). ``rockyou`` favours speed (it hits
weak lab passwords). ``real_world`` favours recall under a bounded wall-clock:
an ESCALATING sequence of tiers, each run as a separate background pass, so a
match on tier 1 avoids ever paying for tier 3. The functions keep their
``workspace_type`` parameter name for compatibility and accept the legacy
workspace types (``ctf`` / ``audit``) as profile spellings
(:func:`wordlist_profile`).

This module is also the cracking-effort SSOT (see
docs/superpowers/plans/2026-07-07-cracking-effort-engine.md Task 3):
``resolve_effort()`` turns a ``fast``/``balanced``/``thorough`` choice into a
concrete, time-budget-checked ladder of ``EffortTier`` (base wordlist x
rules), reading the hardware benchmark from
:mod:`adscan_internal.services.cracking_benchmark` so a CPU-only box
auto-downgrades the rule set instead of running for hours. The original
``wordlist_tiers_for_workspace`` is unchanged -- ``CrackingJobRuntime``
keeps consuming it byte-for-byte.

Audit base wordlist: the bundled ``combined_audit_base.txt`` (~94.0M entries).
It is a HOST-SIDE build-time merge of two frequency-ordered lists in strict
priority order (best first), de-duplicated keeping the FIRST occurrence so the
frequency ordering is preserved:

  1. hashmob "large" (~61.3M, richest + frequency-ordered)
  2. kerberoast_pws  (~35.6M; contributes ~32.7M UNIQUE service-account
     passwords not present in "large")

The merge is a priority-concatenation piped through ``rling`` (order-preserving
dedup) — NOT ``sort -u`` (which would destroy the frequency order). Only the
merged ``combined_audit_base.txt`` ships in the runtime image; the raw
components are dropped from the build context after the merge, so the audit
base is a single ~1GB file rather than ~2GB of overlapping lists (see
``scripts/build_combined_audit_wordlist.sh``). If the combined asset has not
been built yet the resolver falls back to the "large" component alone
(``hashmob_combined_large.found``); the caller skips any tier whose file is
missing at run time.
"""

from __future__ import annotations

from adscan_core.scan_policy import settings as policy_settings
from adscan_core.pal.platform import is_windows

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, List, Optional

from adscan_internal.services.cracking.achieved_rate_probe import (
    achieved_rate_key,
    mode_is_salted,
)
from adscan_internal.services.cracking_benchmark import BENCHMARK_MODES

#: A callable that answers "what rate does a real crack ACHIEVE for this
#: workload on this box", measuring it if it has to. Injected rather than
#: imported so this module stays pure logic and runnable with no shell: the web
#: renders the same estimates off a persisted cache and has no shell to probe
#: with. Built by ``cracking_benchmark.make_achieved_rate_provider(shell)``;
#: called with the keywords ``(mode, wordlist, rule_path, device_class,
#: hash_count)``.
AchievedRateProvider = Any

_ROCKYOU = "rockyou.txt"
# The bundled audit base: combined_audit_base.txt (~94.0M lines) — the host-side
# priority-concat + order-preserving rling merge of hashmob-large +
# kerberoast_pws. Serves both the sync tier list
# (wordlist_tiers_for_workspace) and the effort base (base_for). See the module
# docstring for the merge rationale (shipped combined-only).
_COMBINED = "combined_audit_base.txt"
# The targeted-custom wordlist built by cli/cracking.py:_build_targeted_custom_wordlist
# (custom_wordlist_service.for_crack + the base+literal merge it performs) — see
# custom_wordlist_dir(domain) / custom_targeted.txt, NOT a generic "wordlist.txt".
_CUSTOM_TARGETED = "custom_targeted.txt"

#: The legacy workspace types, read as the wordlist profile they stood for (a
#: caller, or a background-job record persisted by an older version, may still
#: pass one).
_LEGACY_WORDLIST_PROFILES: dict[str, str] = {
    "audit": policy_settings.CRACKING_WORDLIST_REAL_WORLD,
    "ctf": policy_settings.CRACKING_WORDLIST_ROCKYOU,
}


def wordlist_profile(value: Any) -> str:
    """Normalise a wordlist profile (or a legacy workspace type) to a profile.

    Anything unknown or empty is ``rockyou``, the behaviour an unknown type had.
    """
    token = str(value or "").strip().lower()
    token = _LEGACY_WORDLIST_PROFILES.get(token, token)
    if token == policy_settings.CRACKING_WORDLIST_REAL_WORLD:
        return token
    return policy_settings.CRACKING_WORDLIST_ROCKYOU


def shell_wordlist_profile(shell: Any) -> str:
    """The wordlist profile the scan policy active on ``shell`` sets."""
    return policy_settings.policy_setting(shell, policy_settings.CRACKING_WORDLIST)


def _uses_real_world_wordlists(value: Any) -> bool:
    return wordlist_profile(value) == policy_settings.CRACKING_WORDLIST_REAL_WORLD


def wordlist_tiers_for_workspace(
    workspace_type: str, domain: str, wordlists_dir: str
) -> List[str]:
    """Ordered wordlist paths to try for this workspace type.

    Returns absolute paths. The caller (the crack job) skips any tier whose file
    is missing at run time — so listing the combined/custom list here is safe
    even before it has been built.
    """
    rockyou = rockyou_path(wordlists_dir)
    if _uses_real_world_wordlists(workspace_type):
        from adscan_internal.services.custom_wordlist_service import (  # noqa: PLC0415
            custom_wordlist_dir,
        )

        try:
            targeted = str(custom_wordlist_dir(domain))
            targeted_file = os.path.join(targeted, _CUSTOM_TARGETED)
        except Exception:  # noqa: BLE001 — a missing custom dir must not break selection
            targeted_file = os.path.join(
                wordlists_dir, "custom", domain, _CUSTOM_TARGETED
            )
        combined = os.path.join(wordlists_dir, _COMBINED)
        if is_windows():
            # Windows: only a copy that passed its checksum (an unverified one is
            # deleted, so the job skips the then-missing tier).
            combined = _windows_verified_audit_base(wordlists_dir) or combined
        return [targeted_file, rockyou, combined]
    return [rockyou]


# --- Effort tiers (fast/balanced/thorough) --------------------------------
#
# Promotes this module from "which wordlist file for this workspace type"
# into the time-budget effort SSOT. Every cracking consumer resolves "how
# much effort" through resolve_effort(), which picks the largest (base
# wordlist x rules) keyspace that fits the measured hardware's time budget
# for that tier -- so a 'thorough' request exploits the full 94M combined
# audit base on a GPU box and auto-downgrades on a CPU-only box instead of
# running for hours.
#
# Design principle -- "measured benchmark drives capping, budget is
# hardware-independent wall-clock". The per-tier budget in
# _TIER_BUDGET_SECONDS is a fixed WALL-CLOCK ceiling that does NOT depend on
# the hardware. What adapts is the RULE RUNG the resolver picks: it reads the
# per-machine H/s measured by cracking_benchmark (real hashcat -b on THIS box,
# GPU or CPU) and walks the ladder backward to the largest rung whose
# estimated (base_lines x rule_lines) / H_per_s time still fits the budget.
# So the SAME 'thorough' request lands on OneRule-full on a fast GPU,
# OneRule-10k on a mid GPU, and best64/bare on a CPU-only Kali VM -- one
# ladder, hardware-adaptive, no hardcoded rate. Any H/s figure quoted in the
# comments or the design doc is calibration-only; the live cap always uses the
# value cracking_benchmark measured on the box running the scan.

EFFORT_LEVELS: tuple[str, ...] = ("fast", "balanced", "thorough")
_DEFAULT_EFFORT = "balanced"

# Rule ladder, smallest keyspace first -- 4 rungs. A CPU/weak-GPU downgrade
# walks BACKWARD through this ladder (see _pick_capped_rule_index) until the
# keyspace fits the tier's time budget, so weak hardware steps DOWN THROUGH the
# intermediate rung rather than collapsing straight from OneRule-full to
# best64 (the gap this rung was added to close: on the 94M base a GPU that
# cannot finish 48,414 rules in the thorough budget can still finish 10,000).
#
#   index 0 = bare wordlist          (1 rule-pass  -- fast floor)
#   index 1 = best64.rule            (77 rules)
#   index 2 = OneRuleToRuleThemStill-10k.rule (10,000 rules -- the frequency-
#             ordered high-yield prefix of OneRule; the intermediate rung that
#             lets a mid-tier GPU exploit the 94M base within budget)
#   index 3 = OneRuleToRuleThemStill.rule (48,414 rules -- thorough top rung,
#             and the fixed rule set the custom-targeted tier always uses,
#             see _build_custom_tier)
_RULE_BEST64 = "best64.rule"
_RULE_ONE_TO_RULE_THEM_STILL_10K = "OneRuleToRuleThemStill-10k.rule"
_RULE_ONE_TO_RULE_THEM_STILL = "OneRuleToRuleThemStill.rule"
_RULE_LADDER: tuple[tuple[Optional[str], int], ...] = (
    (None, 1),
    (_RULE_BEST64, 77),
    (_RULE_ONE_TO_RULE_THEM_STILL_10K, 10_000),
    (_RULE_ONE_TO_RULE_THEM_STILL, 48_414),
)
# Nominal (uncapped) rung each effort level targets on the 4-rung ladder:
#   fast     -> bare wordlist (index 0)
#   balanced -> OneRule-10k intermediate (index 2)
#   thorough -> OneRule-full top rung (index 3)
# The measured-benchmark cap then downgrades from the nominal rung as needed
# (a mid GPU running 'thorough' lands on index 2, a CPU on index 1/0).
_EFFORT_RULE_INDEX: dict[str, int] = {"fast": 0, "balanced": 2, "thorough": 3}

# --- generic base wordlist -- pluggable, never hardcoded into the effort
# logic below. The DEFAULT audit base is the bundled combined_audit_base.txt
# (~94.0M entries) — the host-side priority-concat + order-preserving rling
# merge of hashmob-large + kerberoast_pws (see the module
# docstring). Only the combined asset ships in the runtime image. The FALLBACK
# is the "large" component alone (hashmob_combined_large.found): on a machine
# where the merge has not run yet (a dev checkout, a synthetic test) base_for()
# degrades to it gracefully; the caller already skips any tier whose file is
# missing at run time. The default ctf base is rockyou.txt. Swapping the audit
# default for a different asset later (e.g. a curated weakpass list) is a
# one-line change to these constants, or a per-call ``override`` passed into
# base_for()/resolve_effort() -- resolve_effort()/_build_tier() never hardcode
# a filename.
_DEFAULT_CTF_BASE_FILENAME = _ROCKYOU
_DEFAULT_AUDIT_BASE_FILENAME = "combined_audit_base.txt"
_AUDIT_BASE_FALLBACK_FILENAME = "hashmob_combined_large.found"

# The Windows onefile .exe bundles its offline floor (rockyou.txt) COMPRESSED
# with xz (built at bundle time via stdlib lzma). At runtime the resolver
# decompresses a bundled .xz ONCE into the LOCALAPPDATA wordlists dir and reuses
# the plain .txt from then on (idempotent). The ~928MB combined_audit_base.txt is
# NOT embedded any more: it is a separate, integrity-pinned download
# (adscan_core.audit_wordlist_asset, audit_wordlist_store/_fetch); the bundled-xz
# path still resolves it for a build that does carry it. The plain .txt always
# wins when present (Linux image, dev checkout, or a bundle that was staged raw).
_XZ_SUFFIX = ".xz"

# Approximate line counts, used ONLY as a fallback for the time-budget
# estimate when the base file isn't present on disk yet (a fresh workspace
# before the mounted asset is downloaded, or a synthetic test path) --
# _estimate_line_count() prefers a real stat()-based estimate whenever the
# file exists, which also makes an operator-supplied ``override`` work
# without needing its own hardcoded entry here.
_ROCKYOU_LINES_FALLBACK = 14_344_391
# combined_audit_base.txt measured at ~94,003,839 lines (large + kerberoast_pws,
# order-preserving dedup, 2026-07-07 snapshot). Used only
# pre-build/pre-download; _estimate_line_count() prefers a real stat() when the
# file exists on disk.
_COMBINED_AUDIT_BASE_LINES_FALLBACK = 94_000_000
# The fallback base (the "large" component alone) is ~61,307,459 lines
# (2026-07-05 snapshot) — kept distinct from the combined count so the
# time-budget estimate stays accurate when the merge has not run and base_for()
# degrades to hashmob_combined_large.found.
_AUDIT_BASE_FALLBACK_LINES_FALLBACK = 61_300_000
# The auto-mined per-domain custom list is small (~1k-50k lines, owner-
# measured) -- used only as the fallback for the custom tier's estimate.
_CUSTOM_BASE_LINES_FALLBACK = 10_000

# Bytes-per-line average calibrated against rockyou.txt (~9.76 B/line) --
# used to turn a cheap os.path.getsize() stat() into an approximate line
# count without reading a (possibly 500MB+) wordlist on every resolution.
_AVG_BYTES_PER_LINE = 10.0

# Per-tier wall-clock ceiling (seconds), HARDWARE-INDEPENDENT: the resolver
# downgrades the rule rung until the estimated time (base_lines x rule_lines /
# measured H_per_s) fits under this budget on the ACTUAL hardware. fast stays
# near-instant even on CPU; balanced fits inside a background-job tick;
# thorough is a stoppable background job, so it gets a full 1h -- enough for a
# real GPU to reach OneRule-full (48,414 rules) over the 94M combined base,
# while the ladder still auto-downgrades to OneRule-10k / best64 / bare on
# weaker hardware that cannot finish the top rung in the hour.
_TIER_BUDGET_SECONDS: dict[str, float] = {
    "fast": 5.0,
    "balanced": 300.0,
    "thorough": 3600.0,
}

# The DEFAULT mode a tier's rule rung is capped against, for a caller that does
# not know which hash mode its lane will crack: the slowest mode ADscan
# measures (Kerberoast, consistently the slowest in the design spec's
# calibration table). Capping against the slowest mode can never overspend, so
# it is the right default for an unknown lane.
#
# It is the WRONG answer for a lane that DOES know its mode, and NT is why. NT
# benchmarks ~75x faster than Kerberoast, so planning the NT lane against
# Kerberoast's rate is not conservative, it discards most of the hardware: the
# ladder picks a rung the box finishes in seconds and the operator is quoted
# minutes. A lane that knows its mode therefore passes it as
# ``cap_reference_mode`` and is planned against the speed it will actually run
# at; every other caller keeps this default and is unchanged.
_CAP_REFERENCE_MODE = "13100"

# A mode is never planned or quoted at ANOTHER mode's rate. That used to be the
# fallback for the AES roast modes (19600/19700, 32100/32200) and timeroast (31300), which
# borrowed Kerberoast RC4's rate: measured on 2026-11-19, AES-128 roasting runs
# about 300x and AES-256 about 600x slower than RC4 on the same GPU, so a
# borrowed rate planned a rung that takes days and quoted it in seconds
# (docs/superpowers/specs/2026-11-19-crack-time-estimate-measurement.md, D1).
# A mode with no rate of its own is "not measured", and every mode the ladder
# can crack is in the hardware benchmark (cracking_benchmark.BENCHMARK_MODES).

# The custom-targeted tier always runs first, at the heaviest rule set.
_CUSTOM_TIER_NAME = "custom"

#: The tier of passwords this engagement already recovered (and their pattern
#: templates instantiated for each account). A recovery it makes is credited to
#: the "reuse" client pass (``adscan_core.reporting.recovery_passes``).
RECOVERED_TIER_NAME = "recovered"

# C0 (org context + language packs) wall-clock budget by effort (spec §11.7).
# The custom list is line-capped to the largest prefix whose estimate fits this
# budget on the measured hardware; on a GPU today's small list fits whole.
_C0_BUDGET_SECONDS: dict[str, float] = {"fast": 30.0, "balanced": 120.0, "thorough": 600.0}

#: The context tiers: the ones built from this client's own directory, culture
#: and language (spec 2026-11-18 §11.7). A password one of them recovered is
#: credited to the context class it came from; one the generic corpus recovered
#: is not. Tier names as the effort ladder names them, and the wordlists a
#: crack job's method label starts with.
#: The per-account context tier (C1, spec §11.5): one crack run per account
#: against the account's own context list, ahead of the generic ladder.
_CONTEXT_ACCOUNT_TIER_NAME = "context_account"
CONTEXT_TIER_NAMES: frozenset[str] = frozenset({_CUSTOM_TIER_NAME, _CONTEXT_ACCOUNT_TIER_NAME})
CONTEXT_WORDLIST_NAMES: frozenset[str] = frozenset({_CUSTOM_TARGETED})


#: The Kaonashi14M tier (founder decision 2026-11-18): the Kaonashi14M lines the
#: audit base lacks, run right after the base at ``balanced`` and ``thorough``
#: and not at ``fast``. The list is a SEPARATE file (GNU GPL v3, kept as its own
#: data file beside the base, never merged into it), built by
#: ``scripts/build_kaonashi14m_delta.sh``. The tier is only for a real-world
#: environment: the lab / CTF profile stays on rockyou and walks no further.
KAONASHI_TIER_NAME = "kaonashi"
KAONASHI_DELTA_FILENAME = "kaonashi14m_delta.txt"
KAONASHI_EFFORT_LEVELS: frozenset[str] = frozenset({"balanced", "thorough"})
#: Measured 2026-11-18 (Kaonashi14M minus the audit base); the estimate of last
#: resort when the file cannot be sized.
_KAONASHI_DELTA_LINES_FALLBACK = 5_944_979


def is_kaonashi_tier(label: object) -> bool:
    """Whether a tier name or a crack-job method label names the Kaonashi tier.

    Accepts the ladder's tier name (``"kaonashi"``) and a job's method label
    (``"kaonashi14m_delta.txt + OneRuleToRuleThemStill"``).
    """
    text = str(label or "").strip()
    if not text:
        return False
    if text == KAONASHI_TIER_NAME:
        return True
    return text.split(" + ", 1)[0].strip() == KAONASHI_DELTA_FILENAME


def is_context_tier(label: object) -> bool:
    """Whether a tier name or a crack-job method label names a context tier.

    Accepts the ladder's tier name (``"custom"``) and a job's method label
    (``"custom_targeted.txt + OneRuleToRuleThemStill"``).
    """
    text = str(label or "").strip()
    if not text:
        return False
    if text in CONTEXT_TIER_NAMES:
        return True
    return text.split(" + ", 1)[0].strip() in CONTEXT_WORDLIST_NAMES


@dataclass(frozen=True)
class EffortTier:
    """A concrete, budget-checked (base wordlist x rules) crack attempt."""

    name: str
    base_path: str
    rule_path: Optional[str]
    device_class: str  # "gpu" | "cpu" | "unknown"
    estimated_seconds_per_mode: "dict[str, float]" = field(default_factory=dict)
    rule_rung: Optional[int] = None
    #: The line prefix the custom (C0) tier was capped to so its estimate fits
    #: the C0 budget on THIS hardware (spec §11.7). ``None`` = uncapped (the list
    #: fits whole, the GPU case). The capped prefix of a priority-ordered list
    #: drops culture before site words, so the cap keeps the highest-signal words.
    line_limit: Optional[int] = None
    #: Where this tier RESUMES: how many words of the base list an earlier,
    #: cut-short run of this exact pass already walked against every hash it is
    #: about to load (``credential_ledger_state``). hashcat takes it as
    #: ``--skip``; John has no equivalent and starts from the beginning.
    #: ``None`` (the default) starts from the first word.
    skip_words: Optional[int] = None
    #: The file of hashes THIS pass runs against, when it differs from the walk's
    #: file: the hashes this exact pass has not finished at their current
    #: password (``nt_recovery_lane.plan_ladder``). A pass an earlier scan
    #: already finished for a hash is never run against it again just because a
    #: later pass of the same walk still needs that hash, so the ledger keeps the
    #: earlier scan as the one that tested it. ``None`` (the default) runs the
    #: walk's file.
    hash_file: Optional[str] = None


def _resolve_rule_asset_path(name: str) -> Optional[str]:
    """Resolve a hashcat rule file by name: the ONE rule resolver.

    Search order: the bundled in-repo asset dir (``best64``, the OneRule 10k
    prefix), the managed ``<ADscan home>/wordlists/rules/`` dir, then the rule
    directory of the John the Ripper build the runtime ships
    (``<tools>/john/run/rules/``). That last place is where the PRO and LITE
    images carry the full ``OneRuleToRuleThemStill.rule`` (John jumbo ships it,
    in hashcat syntax): the launcher does not mount ``wordlists/`` from the
    host, so without it the full OneRule never resolved inside a container and
    every caller that asked for it silently got a weaker attack.

    ``adscan_internal.cli.cracking.resolve_rules_path`` delegates here (the cli
    layer imports from services, never the reverse), so the interactive crack
    and the effort ladder find the same files.
    """
    if not name:
        return None

    from adscan_core.pal.paths import tools_dir  # noqa: PLC0415
    from adscan_core.paths import get_adscan_home  # noqa: PLC0415

    bundled = Path(__file__).resolve().parents[1] / "assets" / "rules" / name
    if bundled.is_file():
        return str(bundled)
    candidates: list[Path] = []
    try:
        candidates.append(get_adscan_home() / "wordlists" / "rules" / name)
    except Exception:  # noqa: BLE001
        pass
    try:
        candidates.append(tools_dir() / "john" / "run" / "rules" / name)
    except Exception:  # noqa: BLE001
        pass
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def _installed_rung_at_or_below(index: int) -> int:
    """The highest rule-ladder rung at or below ``index`` whose rule file is present.

    A rung whose file this runtime does not have must step DOWN the ladder to
    the next installed rung, never run the wordlist bare: a tier that asked for
    OneRule and got no ``-r`` at all lost every mangled candidate in silence
    (the full OneRule was missing from the container's managed rules dir, so the
    custom tier and the thorough rung ran with no rules). Rung 0 (bare) is the
    floor.
    """
    index = max(0, min(int(index), len(_RULE_LADDER) - 1))
    while index > 0:
        rule_name, _ = _RULE_LADDER[index]
        if not rule_name or _resolve_rule_asset_path(rule_name):
            return index
        index -= 1
    return 0


def _bundled_wordlists_dir() -> Optional[Path]:
    """Return the PyInstaller-bundled ``wordlists`` directory when frozen.

    The Windows onefile ``.exe`` ships heavy wordlists (the ~94M-line
    ``combined_audit_base.txt``, rockyou) inside the binary; PyInstaller extracts
    them under ``sys._MEIPASS`` at runtime (the ``.spec`` adds
    ``("wordlists", "wordlists")``, so the bundled files live in
    ``<_MEIPASS>/wordlists/``). Callers point the resolver at
    ``%LOCALAPPDATA%\\ADscan\\wordlists`` instead, which does NOT contain the
    bundled assets, so without this seam the bundled combined is unreachable and
    audit cracking silently degrades to rockyou.

    Mirrors the frozen + ``_MEIPASS`` guard in
    :mod:`adscan_internal.services.credsweeper_service`. Returns ``None`` on any
    non-frozen / non-Windows / dev checkout (``sys.frozen`` is absent), so the
    behaviour off a frozen bundle is byte-identical to before.
    """
    if not (getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS")):
        return None
    meipass = getattr(sys, "_MEIPASS", None)  # type: ignore[attr-defined]
    if not meipass:
        return None
    bundled = Path(meipass) / "wordlists"
    return bundled if bundled.is_dir() else None


def _bundled_wordlist_path(
    filename: str, decompress_dir: Optional[str] = None
) -> Optional[str]:
    """Absolute path to a bundled wordlist ``filename`` under ``_MEIPASS``.

    Handles both the direct-file layout (``<_MEIPASS>/wordlists/<filename>``) and
    the nested-dir layout PyInstaller may produce
    (``<_MEIPASS>/wordlists/<filename>/<filename>``), matching the
    credsweeper_service seam. When only an xz-compressed variant is bundled
    (``<filename>.xz`` — the Windows small-.exe case) it is decompressed once into
    ``decompress_dir`` (the caller's wordlists dir) and that plain path returned.
    Returns ``None`` when not frozen or the file (plain or .xz) is absent, so
    non-frozen callers see no change.
    """
    bundled_dir = _bundled_wordlists_dir()
    if bundled_dir is None:
        return None
    candidate = bundled_dir / filename
    if candidate.is_file():
        return str(candidate)
    if candidate.is_dir():
        nested = candidate / filename
        if nested.is_file():
            return str(nested)
    # The plain .txt is absent from the bundle. On Windows the heavy combined is
    # shipped xz-compressed (see _XZ_SUFFIX); decompress it ONCE into the
    # decompress_dir (the caller's wordlists dir, i.e. LOCALAPPDATA) and resolve
    # to that plain copy from then on.
    return _resolve_bundled_compressed(bundled_dir, filename, decompress_dir)


def _resolve_bundled_compressed(
    bundled_dir: "Path", filename: str, decompress_dir: Optional[str]
) -> Optional[str]:
    """Resolve ``filename`` from an xz-compressed bundled variant, if present.

    The Windows onefile ships the ~928MB combined_audit_base.txt as
    ``<filename>.xz`` to keep the .exe small. This locates that compressed
    variant under ``<_MEIPASS>/wordlists/`` (direct or nested layout) and
    decompresses it ONCE into ``decompress_dir`` (the CALLER's wordlists dir, so
    the decompressed copy lands exactly where ``base_for`` looks first on the
    next run — the idempotency guarantee), returning the decompressed plain path.
    A subsequent call reuses the already-decompressed file and never decompresses
    again. Returns ``None`` when no compressed variant is bundled, so non-Windows
    / raw-staged bundles are unaffected. ``decompress_dir`` falls back to the
    LOCALAPPDATA wordlists dir when not supplied.
    """
    compressed_name = filename + _XZ_SUFFIX
    compressed = bundled_dir / compressed_name
    compressed_path: Optional[Path] = None
    if compressed.is_file():
        compressed_path = compressed
    elif compressed.is_dir():
        # PyInstaller nested-dir layout: <_MEIPASS>/wordlists/<name>.xz/<name>.xz
        nested = compressed / compressed_name
        if nested.is_file():
            compressed_path = nested
    if compressed_path is None:
        return None
    return _decompress_bundled_xz_once(compressed_path, filename, decompress_dir)


def _decompress_bundled_xz_once(
    compressed_path: "Path", plain_filename: str, decompress_dir: Optional[str]
) -> Optional[str]:
    """Decompress a bundled ``.xz`` wordlist into ``decompress_dir``, once.

    Writes ``<decompress_dir>/<plain_filename>`` from ``compressed_path`` using
    stdlib :mod:`lzma` (no external ``xz`` binary), mirroring the
    decompress-on-first-run pattern used for rockyou (wordlist_service /
    adscan.py). ``decompress_dir`` is the CALLER's wordlists dir so the plain
    copy lands where ``base_for`` looks first next run; it defaults to the
    LOCALAPPDATA wordlists dir when ``None`` (the two are the SAME in production —
    both ``get_adscan_home()/wordlists``). Idempotent by construction: if the
    destination already exists (non-empty) it is returned untouched, so the
    ~928MB decompression happens only on the first run. Decompresses to a temp
    sibling and atomically renames so a crash mid-write never leaves a truncated
    file a later run would trust. Best-effort: on any error it returns ``None``
    (the caller then degrades to its next base), never raising into the crack
    flow.
    """
    import lzma  # noqa: PLC0415
    import shutil  # noqa: PLC0415

    from adscan_core.rich_output import (  # noqa: PLC0415
        print_exception,
        print_info_debug,
    )

    tmp: Optional[Path] = None
    try:
        if decompress_dir:
            dest_dir = Path(decompress_dir)
        else:
            from adscan_core.pal.paths import wordlists_dir  # noqa: PLC0415

            dest_dir = wordlists_dir()
        dest = dest_dir / plain_filename
        if dest.is_file() and dest.stat().st_size > 0:
            return str(dest)  # already decompressed on a previous run
        dest_dir.mkdir(parents=True, exist_ok=True)
        tmp = dest_dir / (plain_filename + ".partial")
        with lzma.open(compressed_path, "rb") as src, open(tmp, "wb") as out:
            shutil.copyfileobj(src, out)
        os.replace(tmp, dest)
        print_info_debug(
            f"Decompressed bundled {plain_filename} into the wordlists dir "
            "(first run only)."
        )
        return str(dest)
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
        try:
            if tmp is not None and tmp.exists():
                tmp.unlink()
        except Exception:  # noqa: BLE001
            pass
        return None


def _bundled_variant_exists(filename: str) -> bool:
    """Whether ``filename`` (plain or ``.xz``) is inside the frozen bundle.

    Purely observational: never decompresses. ``False`` off a frozen bundle.
    """
    bundled_dir = _bundled_wordlists_dir()
    if bundled_dir is None:
        return False
    for name in (filename, filename + _XZ_SUFFIX):
        candidate = bundled_dir / name
        if candidate.is_file() or (candidate.is_dir() and (candidate / name).is_file()):
            return True
    return False


def rockyou_path(wordlists_dir: str) -> str:
    """Path to a usable ``rockyou.txt`` for any cracking path, the SSOT.

    The Windows bundle ships rockyou as ``rockyou.txt.xz`` inside the binary,
    the offline cracking floor. A caller that joins ``wordlists_dir`` with
    ``rockyou.txt`` by hand points the cracker at a file that does not exist on
    a fresh install, and it then recovers nothing without saying so (the 15.0.0
    Windows defect). Every cracking path asks this instead: the plain copy in
    ``wordlists_dir`` when present, else the bundled copy (decompressed ONCE
    into ``wordlists_dir``), else the plain path, which the caller's missing-file
    handling and the coverage declaration then report. Off a frozen bundle it is
    exactly ``os.path.join(wordlists_dir, "rockyou.txt")``.
    """
    plain = os.path.join(wordlists_dir, _ROCKYOU)
    if os.path.isfile(plain):
        return plain
    bundled = _bundled_wordlist_path(_ROCKYOU, decompress_dir=wordlists_dir)
    return bundled or plain


def rockyou_is_available(wordlists_dir: str) -> bool:
    """Whether :func:`rockyou_path` can produce rockyou, without decompressing."""
    if os.path.isfile(os.path.join(wordlists_dir, _ROCKYOU)):
        return True
    return _bundled_variant_exists(_ROCKYOU)


def audit_base_is_available(wordlists_dir: str) -> bool:
    """Whether the combined audit base is resolvable, matching ``base_for``.

    The SSOT the availability check (``wordlist_service``) shares with the crack
    SELECTOR (``base_for``), so the two never disagree. It reports ``True`` when
    the combined_audit_base.txt is reachable by ANY of the routes ``base_for``
    uses for it: an operator-installed / already-decompressed copy in
    ``wordlists_dir`` (LOCALAPPDATA), the plain bundled copy under ``_MEIPASS``,
    or the xz-compressed bundled variant that ``base_for`` decompresses on first
    use. On Windows, where the corpus is a separate download, a copy or an
    ``.xz`` archive in ``wordlists_dir`` counts through
    :mod:`audit_wordlist_store` (verified by ``base_for`` before use). Purely
    observational — it never decompresses (a 928MB write is not an
    "is it present?" side effect); the actual first-run decompression is
    ``base_for``'s job when the tier is selected.
    """
    installed = os.path.join(wordlists_dir, _DEFAULT_AUDIT_BASE_FILENAME)
    if is_windows():
        # Windows: the corpus is a separate, integrity-pinned download. A plain
        # copy or an archive in the wordlists dir counts (``base_for`` verifies
        # it, and installs an archive, before using it); nothing is hashed here.
        from adscan_internal.services import audit_wordlist_store  # noqa: PLC0415

        if audit_wordlist_store.has_candidate(wordlists_dir):
            return True
    elif os.path.isfile(installed):
        return True
    bundled_dir = _bundled_wordlists_dir()
    if bundled_dir is None:
        return False
    plain = bundled_dir / _DEFAULT_AUDIT_BASE_FILENAME
    if plain.is_file() or (
        plain.is_dir() and (plain / _DEFAULT_AUDIT_BASE_FILENAME).is_file()
    ):
        return True
    compressed_name = _DEFAULT_AUDIT_BASE_FILENAME + _XZ_SUFFIX
    compressed = bundled_dir / compressed_name
    return compressed.is_file() or (
        compressed.is_dir() and (compressed / compressed_name).is_file()
    )


def _windows_verified_audit_base(wordlists_dir: str) -> Optional[str]:
    """The verified audit corpus in ``wordlists_dir`` on Windows, or ``None``.

    Delegates to the integrity store (disk only, silent): a marked copy answers
    at once, an unmarked one is hashed once, an archive is installed once.
    """
    from adscan_internal.services import audit_wordlist_store  # noqa: PLC0415

    result = audit_wordlist_store.prepare_local(wordlists_dir)
    return result.path if result.ready else None


def _estimate_line_count(path: str, fallback: int) -> int:
    """Approximate a wordlist's line count from its file size (a cheap
    ``stat()``, never a full read) -- generalizes to ANY base file, including
    an operator-supplied override, without a per-filename lookup table. Falls
    back to ``fallback`` when the file is not present on disk (yet).
    """
    try:
        size = os.path.getsize(path)
    except OSError:
        return fallback
    if size <= 0:
        return fallback
    return max(1, int(size / _AVG_BYTES_PER_LINE))


def kaonashi_delta_is_available(wordlists_dir: str) -> bool:
    """Whether the Kaonashi delta is resolvable, without decompressing anything.

    Plain on disk, or (Windows executable) inside the bundle as ``.xz``. Purely
    observational, like :func:`audit_base_is_available`.
    """
    if os.path.isfile(os.path.join(wordlists_dir, KAONASHI_DELTA_FILENAME)):
        return True
    return _bundled_variant_exists(KAONASHI_DELTA_FILENAME)


def kaonashi_delta_for(wordlists_dir: str) -> "Optional[tuple[str, int]]":
    """``(path, approx_line_count)`` of the Kaonashi delta, or ``None`` when absent.

    A bundled ``.xz`` (Windows) is decompressed once into ``wordlists_dir`` by the
    same seam rockyou uses. A missing file is simply ``None``: the tier is skipped
    and the report declares it (see ``WordlistService.missing_optional_wordlists``).
    """
    plain = os.path.join(wordlists_dir, KAONASHI_DELTA_FILENAME)
    if not os.path.isfile(plain):
        bundled = _bundled_wordlist_path(KAONASHI_DELTA_FILENAME, decompress_dir=wordlists_dir)
        if not bundled:
            return None
        plain = bundled
    return plain, _estimate_line_count(plain, _KAONASHI_DELTA_LINES_FALLBACK)


def kaonashi_extra_lines(workspace_type: str, wordlists_dir: str, effort: str) -> int:
    """Lines the Kaonashi tier adds to ``effort``'s keyspace (``0`` when it does not run).

    Used by the estimate: the level's budget is shared between the base and this
    tier in proportion to their size, so the level's total is the budget-capped
    time of ONE list of ``base + delta`` lines.
    """
    if not _uses_real_world_wordlists(workspace_type):
        return 0
    if str(effort or "").strip().lower() not in KAONASHI_EFFORT_LEVELS:
        return 0
    found = kaonashi_delta_for(wordlists_dir)
    return found[1] if found else 0


def base_for(
    workspace_type: str, wordlists_dir: str, *, override: Optional[str] = None
) -> "tuple[str, int]":
    """Resolve ``(base_path, approx_line_count)`` for a workspace type.

    This is the pluggable seam for the generic effort base -- see the module
    docstring above. ``override`` is an absolute path, or a filename resolved
    against ``wordlists_dir``, that replaces the default AUDIT base (ctf
    always stays on rockyou.txt). A missing/unreadable override silently
    falls back to the built-in default resolution so a bad config entry never
    breaks cracking.
    """
    if not _uses_real_world_wordlists(workspace_type):
        path = os.path.join(wordlists_dir, _DEFAULT_CTF_BASE_FILENAME)
        if os.path.isfile(path):
            return path, _estimate_line_count(path, _ROCKYOU_LINES_FALLBACK)
        # Frozen .exe: rockyou may only exist inside the bundle, not in the
        # user data dir the caller passed. Prefer the bundled copy over a path
        # to a missing file. No-op off a frozen bundle (helper returns None).
        bundled_rockyou = _bundled_wordlist_path(
            _DEFAULT_CTF_BASE_FILENAME, decompress_dir=wordlists_dir
        )
        if bundled_rockyou:
            return bundled_rockyou, _estimate_line_count(
                bundled_rockyou, _ROCKYOU_LINES_FALLBACK
            )
        return path, _estimate_line_count(path, _ROCKYOU_LINES_FALLBACK)

    if override:
        candidate = (
            override
            if os.path.isabs(override)
            else os.path.join(wordlists_dir, override)
        )
        if os.path.isfile(candidate):
            return candidate, _estimate_line_count(
                candidate, _COMBINED_AUDIT_BASE_LINES_FALLBACK
            )

    combined = os.path.join(wordlists_dir, _DEFAULT_AUDIT_BASE_FILENAME)
    if is_windows():
        # Windows: the corpus is not embedded but published as its own pinned
        # asset, so a copy in the wordlists dir is used only once it matches the
        # pinned checksum (verified once, then trusted through its marker), and
        # an .xz dropped there is verified and decompressed once. A copy that
        # fails is deleted, never used. No network here: the download is the
        # first-use seam's job (audit_wordlist_fetch).
        verified = _windows_verified_audit_base(wordlists_dir)
        if verified:
            return verified, _estimate_line_count(
                verified, _COMBINED_AUDIT_BASE_LINES_FALLBACK
            )
    elif os.path.isfile(combined):
        return combined, _estimate_line_count(
            combined, _COMBINED_AUDIT_BASE_LINES_FALLBACK
        )
    # Frozen .exe: the ~94M combined ships INSIDE the binary and extracts to
    # <_MEIPASS>/wordlists/, which is NOT the user data dir the caller passes.
    # An operator-installed combined in wordlists_dir (checked above) wins so an
    # override still works; otherwise reach the bundled copy. No-op off a frozen
    # bundle (helper returns None), so Linux/dev behaviour is byte-identical.
    bundled_combined = _bundled_wordlist_path(
        _DEFAULT_AUDIT_BASE_FILENAME, decompress_dir=wordlists_dir
    )
    if bundled_combined:
        return bundled_combined, _estimate_line_count(
            bundled_combined, _COMBINED_AUDIT_BASE_LINES_FALLBACK
        )
    fallback = os.path.join(wordlists_dir, _AUDIT_BASE_FALLBACK_FILENAME)
    if os.path.isfile(fallback):
        return fallback, _estimate_line_count(
            fallback, _AUDIT_BASE_FALLBACK_LINES_FALLBACK
        )
    # Last resort: any wordlist that actually EXISTS on disk beats returning a
    # path to a missing file (the cracker would then run against nothing and
    # recover zero — a silent false negative). Both audit bases above are
    # Linux build-time artifacts (a ~94M merge baked into the Docker image);
    # the Windows bundle ships only rockyou.txt, so on Windows both are absent
    # and this fallthrough is what makes cracking actually work there. rockyou
    # is the universally-present base (ctf default, and downloaded at build on
    # every deployment). Only if even rockyou is missing do we return the
    # (missing) fallback path, and the caller's coverage data-gap declares it.
    rockyou = os.path.join(wordlists_dir, _DEFAULT_CTF_BASE_FILENAME)
    if os.path.isfile(rockyou):
        return rockyou, _estimate_line_count(rockyou, _ROCKYOU_LINES_FALLBACK)
    # Frozen .exe: rockyou may only exist inside the bundle. No-op off frozen.
    bundled_rockyou = _bundled_wordlist_path(
        _DEFAULT_CTF_BASE_FILENAME, decompress_dir=wordlists_dir
    )
    if bundled_rockyou:
        return bundled_rockyou, _estimate_line_count(
            bundled_rockyou, _ROCKYOU_LINES_FALLBACK
        )
    return fallback, _estimate_line_count(fallback, _AUDIT_BASE_FALLBACK_LINES_FALLBACK)


def _device_class_for(benchmark: dict, mode: str) -> str:
    """``gpu`` / ``cpu`` / ``unknown`` for ``mode``; the machine's when the mode
    itself has no benchmark entry yet (the device is a property of the machine,
    not of the hash type)."""
    for rates in ((benchmark or {}).get(mode) or {}, *(benchmark or {}).values()):
        rates = rates or {}
        if rates.get("gpu"):
            return "gpu"
        if rates.get("cpu"):
            return "cpu"
    return "unknown"


def _resolve_cap_mode(benchmark: dict, cap_reference_mode: Optional[str]) -> str:
    """The mode a tier's rule rung is capped against.

    ``cap_reference_mode`` is the mode the LANE will actually crack, when the
    caller knows it, and it is honoured whether or not the benchmark measured
    it: the rung is then planned at that mode's own rate (live probe,
    calibration, achieved cache or its own benchmark entry), and a mode with no
    rate at all keeps its nominal rung rather than borrowing another mode's
    speed. A caller that does not know its mode is capped against
    :data:`_CAP_REFERENCE_MODE`, the slowest RC4-class mode.
    """
    requested = str(cap_reference_mode or "").strip()
    if requested:
        return requested
    return _CAP_REFERENCE_MODE


# --- keyspace, salt multiplier, and per-rung achieved rates ----------------
#
# Two corrections live here, and both moved the estimate by more than an order
# of magnitude on measured hardware.
#
# SALT. For a salted mode hashcat tries every candidate against every distinct
# hash loaded, so the keyspace is ``base_lines x rules x hash_count``, not
# ``base_lines x rules``. Measured on mode 13100 against the 94M base with the
# 10k rule file: one hash gives a keyspace of 940,038,390,000 and 25 hashes
# gives 23,500,959,750,000, exactly 25x, at the same ~155 MH/s. So a Kerberoast
# of fifty accounts costs fifty times what one costs and used to be quoted as
# though it were one. Four of the five modes ADscan benchmarks are salted; NT
# is the one that is not, which is why the NT lane's "thousands of accounts
# cost very nearly what one costs" is true THERE and false everywhere else.
#
# RATE PER WORKLOAD. The achieved rate is a property of the (mode, rule rung,
# hash count) triple, because the GPU amortizes the host's word-feed cost over
# the candidates it derives from each word: mode 1000 measured 0.017 GH/s
# ruleless, 0.52 GH/s at 77 rules and 2.12 GH/s at 10,000, and mode 13100 at 77
# rules measured 54 MH/s against one salt and 143 MH/s against twenty-five. So
# each candidate rung has to be evaluated at ITS OWN rate, never at one rate for
# the mode, or the ladder walk compares rungs against a number that only
# describes one of them.


def keyspace_for(
    base_lines: int, rule_lines: int, *, mode: str, hash_count: Optional[int]
) -> int:
    """The candidate keyspace hashcat will walk, in the units it counts in.

    ``hash_count`` multiplies only for a salted mode. ``None`` is treated as one
    hash, which is the smallest honest assumption; the caller is responsible for
    flagging such an estimate provisional for a salted mode, because a count it
    does not know could be any size.
    """
    lines = max(1, int(base_lines or 1))
    rules = max(1, int(rule_lines or 1))
    multiplier = 1
    if mode_is_salted(mode):
        try:
            multiplier = max(1, int(hash_count or 1))
        except (TypeError, ValueError):
            multiplier = 1
    return lines * rules * multiplier


def resolve_rung_rate(
    *,
    mode: str,
    rung: int,
    base_path: str,
    device_class: str,
    hash_count: Optional[int] = None,
    achieved: Optional[dict] = None,
    rate_provider: AchievedRateProvider = None,
    benchmark: Optional[dict] = None,
) -> "tuple[Optional[float], bool]":
    """``(rate, measured)`` for one (mode, rung) pair on this hardware.

    Preference order, and the reason for it:

    1. A live probe through ``rate_provider`` when one was injected. This is a
       short real attack in the production configuration, so it is the only
       number that describes what the crack will actually do. Measured.
    2. A persisted probe for the same workload. Same measurement, read off the
       cache. Measured.
    3. The ``hashcat -b`` rate for the mode. PROVISIONAL, and flagged as such:
       it benchmarks the optimized kernels against a synthetic mask and
       overstated the achieved rate by 1.7x to 15.5x across the five measured
       modes. It is kept because an honest ballpark beats no estimate on a host
       where no probe can run, but it must never be presented as measured.

    Returns ``(None, False)`` when nothing is available, which the caller turns
    into a provisional calibration estimate or an explicit "cannot estimate".
    """
    rule_name, _rule_lines = _RULE_LADDER[rung]
    rule_path = _resolve_rule_asset_path(rule_name) if rule_name else None
    # A rung whose rule FILE is not installed cannot be probed and has no cache
    # key, but it is still a rung the ladder walk has to price, so it drops
    # straight to the provisional benchmark rate. Returning nothing here would
    # stop the walk on that rung and keep a tier the budget cannot afford.
    measurable = bool(rule_path) or not rule_name

    if measurable and callable(rate_provider):
        try:
            rate = rate_provider(
                mode=str(mode),
                wordlist=base_path,
                rule_path=rule_path,
                device_class=device_class,
                hash_count=hash_count,
            )
        except Exception:  # noqa: BLE001 -- planning must never break on a probe
            rate = None
        if rate:
            return float(rate), True

    if measurable and achieved:
        key = achieved_rate_key(base_path, rule_path, hash_count)
        cached = ((achieved.get(str(mode)) or {}).get(key) or {}).get(device_class)
        if cached:
            return float(cached), True

    if benchmark:
        fallback = (benchmark.get(str(mode)) or {}).get(device_class)
        if fallback:
            return float(fallback), False
    return None, False


def _pick_capped_rule_index(
    nominal_index: int,
    base_lines: int,
    budget_seconds: float,
    *,
    rate_at: "Any",
    mode: str,
    hash_count: Optional[int],
) -> int:
    """Walk the rule ladder backward from ``nominal_index`` until the estimated
    time fits ``budget_seconds``, evaluating each rung at ITS OWN rate.

    ``rate_at(rung)`` answers the achieved H/s for that rung, or ``None`` when
    unknown. A rung whose rate is unknown is accepted as-is rather than
    downgraded past, because downgrading on absent information would quietly
    shrink coverage. Never returns below 0: a bare wordlist is always the floor.
    """
    index = nominal_index
    while index > 0:
        rate = rate_at(index)
        if not rate:
            break
        _, rule_lines = _RULE_LADDER[index]
        keyspace = keyspace_for(
            base_lines, rule_lines, mode=mode, hash_count=hash_count
        )
        if keyspace / rate <= budget_seconds:
            break
        index -= 1
    return index


def _build_tier(
    level: str,
    *,
    workspace_type: str,
    wordlists_dir: str,
    benchmark: Optional[dict],
    base_override: Optional[str] = None,
    cap_reference_mode: Optional[str] = None,
    hash_count: Optional[int] = None,
    achieved: Optional[dict] = None,
    rate_provider: AchievedRateProvider = None,
    corpus: "Optional[tuple[str, int]]" = None,
    tier_name: Optional[str] = None,
    budget_fraction: float = 1.0,
) -> EffortTier:
    """One budget-checked tier of ``level``.

    ``corpus`` / ``tier_name`` / ``budget_fraction`` let a SECOND list run at the
    same level (the Kaonashi tier): its own wordlist, its own name, and its share
    of the level's wall-clock budget, so the level never costs more than its
    ceiling.
    """
    base_path, base_lines = corpus or base_for(
        workspace_type, wordlists_dir, override=base_override
    )
    name = tier_name or level
    nominal_index = _installed_rung_at_or_below(_EFFORT_RULE_INDEX[level])

    if not benchmark:
        rule_name, _ = _RULE_LADDER[0]
        return EffortTier(
            name=name,
            base_path=base_path,
            rule_path=_resolve_rule_asset_path(rule_name) if rule_name else None,
            device_class="unknown",
            estimated_seconds_per_mode={},
            rule_rung=0,
        )

    cap_mode = _resolve_cap_mode(benchmark, cap_reference_mode)
    device_class = _device_class_for(benchmark, cap_mode)
    budget = _TIER_BUDGET_SECONDS[level] * budget_fraction

    def _rate_at(rung: int) -> Optional[float]:
        rate, _measured = resolve_rung_rate(
            mode=cap_mode,
            rung=rung,
            base_path=base_path,
            device_class=device_class,
            hash_count=hash_count,
            achieved=achieved,
            rate_provider=rate_provider,
            benchmark=benchmark,
        )
        return rate

    capped_index = _pick_capped_rule_index(
        nominal_index,
        base_lines,
        budget,
        rate_at=_rate_at,
        mode=cap_mode,
        hash_count=hash_count,
    )
    rule_name, rule_lines = _RULE_LADDER[capped_index]

    estimated: "dict[str, float]" = {}
    for mode in BENCHMARK_MODES:
        rate, _measured = resolve_rung_rate(
            mode=mode,
            rung=capped_index,
            base_path=base_path,
            device_class=device_class,
            hash_count=hash_count,
            achieved=achieved,
            # Only the rung the tier RESOLVED to is probed, and only for the
            # mode the lane will crack. Probing the other four modes here would
            # cost four short real attacks per tier for numbers nothing in this
            # ladder consumes; they read the cache or fall back.
            rate_provider=rate_provider if mode == cap_mode else None,
            benchmark=benchmark,
        )
        if rate:
            estimated[mode] = (
                keyspace_for(base_lines, rule_lines, mode=mode, hash_count=hash_count)
                / rate
            )

    return EffortTier(
        name=name,
        base_path=base_path,
        rule_path=_resolve_rule_asset_path(rule_name) if rule_name else None,
        device_class=device_class,
        estimated_seconds_per_mode=estimated,
        rule_rung=capped_index,
    )


def _resolve_custom_tier_base(domain: str) -> Optional[str]:
    """Path to the auto-mined per-domain custom-targeted list, or ``None``
    when it hasn't been built yet (fresh workspace, no domain, or the
    poisoning/auto-crack mining step never ran) -- never raises.
    """
    if not domain:
        return None
    try:
        from adscan_internal.services.custom_wordlist_service import (  # noqa: PLC0415
            custom_wordlist_dir,
        )

        candidate = custom_wordlist_dir(domain) / _CUSTOM_TARGETED
    except Exception:  # noqa: BLE001 -- a missing custom dir must not break resolution
        return None
    return str(candidate) if candidate.is_file() else None


def _custom_tier_line_cap(
    base_path: str,
    base_lines: int,
    *,
    mode: str,
    budget_seconds: float,
    rate: Optional[float],
    hash_count: Optional[int],
) -> Optional[int]:
    """The line prefix the custom list fits in ``budget_seconds`` at ``rate``.

    ``None`` when the whole list fits (the GPU case today) or the rate is
    unknown (never cap on absent information). The rule rung is the heaviest one
    (OneRule), the rung the custom tier always runs at.
    """
    if not rate or rate <= 0 or base_lines <= 0:
        return None
    _, rule_lines = _RULE_LADDER[-1]
    salt_mult = keyspace_for(1, 1, mode=mode, hash_count=hash_count)
    per_line = max(1, rule_lines * salt_mult)
    max_lines = int((budget_seconds * rate) / per_line)
    if max_lines >= base_lines:
        return None
    return max(1, max_lines)


def _capped_prefix_file(base_path: str, limit: int) -> str:
    """Write (idempotently) the first ``limit`` lines of ``base_path`` to a sibling.

    The custom list is priority-ordered, so its prefix keeps the highest-signal
    words. The prefix file lives beside the source in the custom wordlist dir,
    which the residue purge removes with the rest. Best-effort: returns the
    original path on any failure (an uncapped run beats a broken one).
    """
    try:
        source = Path(base_path)
        prefix = source.with_name(f"{source.stem}.cap{limit}{source.suffix}")
        if prefix.is_file() and prefix.stat().st_mtime >= source.stat().st_mtime:
            return str(prefix)
        with open(source, "r", encoding="utf-8", errors="ignore") as src:
            lines = []
            for idx, line in enumerate(src):
                if idx >= limit:
                    break
                lines.append(line.rstrip("\n"))
        prefix.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return str(prefix)
    except OSError:
        return base_path


def _build_custom_tier(
    domain: str,
    benchmark: Optional[dict],
    *,
    cap_reference_mode: Optional[str] = None,
    hash_count: Optional[int] = None,
    achieved: Optional[dict] = None,
    budget_seconds: Optional[float] = None,
    rate_provider: AchievedRateProvider = None,
) -> Optional[EffortTier]:
    """The custom-targeted tier -- ALWAYS run first, at the heaviest rule set.

    The auto-mined per-domain list is small (~1k-50k lines) so it can carry
    OneRuleToRuleThemStill essentially for free (owner-measured: ~10k custom
    x OneRule is <1s on GPU, <=~67s worst-mode on CPU) -- cheap enough to run
    unconditionally ahead of the effort-scaled generic tiers, and never
    subject to the CPU rule-capping those tiers use. Returns ``None`` (skip
    gracefully) when the custom list has not been mined yet.
    """
    base_path = _resolve_custom_tier_base(domain)
    if not base_path:
        return None

    # Heaviest installed rung: OneRuleToRuleThemStill, else the next one down.
    custom_rung = _installed_rung_at_or_below(len(_RULE_LADDER) - 1)
    rule_name, rule_lines = _RULE_LADDER[custom_rung]
    device_class = "unknown"
    line_limit: Optional[int] = None
    estimated: "dict[str, float]" = {}
    if benchmark:
        cap_mode = _resolve_cap_mode(benchmark, cap_reference_mode)
        device_class = _device_class_for(benchmark, cap_mode)
        base_lines = _estimate_line_count(base_path, _CUSTOM_BASE_LINES_FALLBACK)
        # C0 line budget (spec §11.7): cap the list to the largest prefix whose
        # estimate fits the C0 budget on THIS hardware, planned against the
        # mode the lane will crack at its measured rate. On a GPU the small list
        # fits whole (no cap); a CPU-only box is where the cap keeps fast fast.
        if budget_seconds:
            cap_rate, _measured = resolve_rung_rate(
                mode=cap_mode,
                rung=custom_rung,
                base_path=base_path,
                device_class=device_class,
                hash_count=hash_count,
                achieved=achieved,
                rate_provider=rate_provider,
                benchmark=benchmark,
            )
            line_limit = _custom_tier_line_cap(
                base_path,
                base_lines,
                mode=cap_mode,
                budget_seconds=budget_seconds,
                rate=cap_rate,
                hash_count=hash_count,
            )
            if line_limit is not None:
                base_path = _capped_prefix_file(base_path, line_limit)
                base_lines = min(base_lines, line_limit)
        for mode in BENCHMARK_MODES:
            # No probe here: the custom tier is deliberately never rule-capped
            # and runs unconditionally, so a measurement could not change what
            # it does. A cached one sharpens the number it reports; absent that,
            # the benchmark rate is the ballpark.
            rate, _measured = resolve_rung_rate(
                mode=mode,
                rung=custom_rung,
                base_path=base_path,
                device_class=device_class,
                hash_count=hash_count,
                achieved=achieved,
                benchmark=benchmark,
            )
            if rate:
                estimated[mode] = (
                    keyspace_for(
                        base_lines, rule_lines, mode=mode, hash_count=hash_count
                    )
                    / rate
                )

    return EffortTier(
        name=_CUSTOM_TIER_NAME,
        base_path=base_path,
        rule_path=_resolve_rule_asset_path(rule_name) if rule_name else None,
        device_class=device_class,
        estimated_seconds_per_mode=estimated,
        rule_rung=custom_rung,
        line_limit=line_limit,
    )


def resolve_effort(
    effort: str,
    *,
    workspace_type: str,
    domain: str,
    wordlists_dir: str,
    benchmark: Optional[dict],
    base_override: Optional[str] = None,
    cap_reference_mode: Optional[str] = None,
    hash_count: Optional[int] = None,
    achieved: Optional[dict] = None,
    rate_provider: AchievedRateProvider = None,
) -> "List[EffortTier]":
    """Resolve an effort choice into the tier ladder to try, in order.

    ALWAYS prepends the custom-targeted tier (max rules) when the per-domain
    auto-mined list is present, regardless of ``effort`` or ``benchmark`` --
    see ``_build_custom_tier``. The effort level then scales only the GENERIC
    base tiers that follow: the escalating ladder from ``effort`` up to
    ``thorough`` (the consumer walks it in order, stopping at the first
    crack). An unrecognised ``effort`` value falls back to ``'balanced'``. A
    missing benchmark (never run, or an unrecoverable failure with no prior
    cache) forces a single generic ``'fast'`` tier after the custom prepend --
    the only generic tier proven safe with no hardware measurement.

    ``base_override`` is the pluggable seam for the generic audit base (see
    ``base_for()``) -- swap the combined asset for a curated list without
    editing this function.

    ``cap_reference_mode`` is the hash mode this lane will actually crack. Given,
    the rule rung is capped against THAT mode's measured rate, so a lane on a
    fast kernel is planned at the speed it will run. Omitted, the cap falls back
    to the slowest measured mode (:data:`_CAP_REFERENCE_MODE`), which is the only
    safe answer when the lane is unknown and is what every caller that does not
    pass it keeps getting.

    ``hash_count`` is how many distinct hashes the lane will load. For a SALTED
    mode it multiplies the keyspace, so omitting it quotes a fifty-account
    Kerberoast as though it were one account. ``achieved`` is a persisted
    achieved-rate cache and ``rate_provider`` is the live probe seam; together
    they are what makes the planned rung and the quoted time describe the rate a
    crack actually runs at rather than the ``hashcat -b`` number.
    """
    normalized = str(effort or "").strip().lower()
    if normalized not in EFFORT_LEVELS:
        normalized = _DEFAULT_EFFORT

    tiers: "List[EffortTier]" = []
    custom_tier = _build_custom_tier(
        domain,
        benchmark,
        cap_reference_mode=cap_reference_mode,
        hash_count=hash_count,
        achieved=achieved,
        budget_seconds=_C0_BUDGET_SECONDS.get(normalized),
        rate_provider=rate_provider,
    )
    if custom_tier is not None:
        tiers.append(custom_tier)

    if not benchmark:
        tiers.append(
            _build_tier(
                "fast",
                workspace_type=workspace_type,
                wordlists_dir=wordlists_dir,
                benchmark=None,
                base_override=base_override,
                cap_reference_mode=cap_reference_mode,
                hash_count=hash_count,
            )
        )
        return tiers

    start_idx = EFFORT_LEVELS.index(normalized)
    kaonashi = (
        kaonashi_delta_for(wordlists_dir)
        if _uses_real_world_wordlists(workspace_type)
        else None
    )
    for level in EFFORT_LEVELS[start_idx:]:
        common = dict(
            workspace_type=workspace_type,
            wordlists_dir=wordlists_dir,
            benchmark=benchmark,
            cap_reference_mode=cap_reference_mode,
            hash_count=hash_count,
            achieved=achieved,
            rate_provider=rate_provider,
        )
        if kaonashi is None or level not in KAONASHI_EFFORT_LEVELS:
            tiers.append(_build_tier(level, base_override=base_override, **common))
            continue
        # The level's wall-clock ceiling is shared by the base and the Kaonashi
        # list in proportion to their size, so adding the list never makes the
        # level longer: both are capped to the same rule rung a single list of
        # base + delta lines would get.
        _, base_lines = base_for(workspace_type, wordlists_dir, override=base_override)
        delta_lines = kaonashi[1]
        share = delta_lines / float(max(1, base_lines + delta_lines))
        tiers.append(
            _build_tier(level, base_override=base_override, budget_fraction=1.0 - share, **common)
        )
        tiers.append(
            _build_tier(
                level,
                corpus=kaonashi,
                tier_name=KAONASHI_TIER_NAME,
                budget_fraction=share,
                **common,
            )
        )
    return tiers


def resolve_configured_effort(shell: Any) -> Optional[str]:
    """Read the operator-configured cracking effort off ``shell.scan_config``
    (the ``--scan-config`` YAML ``cracking.effort`` key), when present.

    Returns ``None`` when the shell has no scan_config (a plain interactive
    REPL session that never ran through ``adscan ci``) so callers fall back
    to their own default/prompt -- never raises on a missing attribute.
    """
    try:
        scan_config = getattr(shell, "scan_config", None)
        cracking = getattr(scan_config, "cracking", None)
        effort = getattr(cracking, "effort", None)
        return str(effort).strip().lower() if effort else None
    except Exception:  # noqa: BLE001
        return None


def default_effort_for_workspace(workspace_type: str) -> str:
    """The effort a legacy workspace type stood for (``audit`` -> ``balanced``,
    anything else -> ``fast``).

    Kept for callers that only hold a type; a scan reads its policy's
    ``cracking_effort`` setting through :func:`resolve_effort_or_default`.
    """
    if _uses_real_world_wordlists(workspace_type):
        return policy_settings.CRACKING_EFFORT_BALANCED
    return policy_settings.CRACKING_EFFORT_FAST


def resolve_effort_or_default(shell: Any) -> str:
    """:func:`resolve_configured_effort`, falling back to
    :func:`default_effort_for_workspace` when the scan config doesn't set
    ``cracking.effort`` explicitly (including plain interactive sessions with
    no ``scan_config`` at all).

    This is the entry point auto-crack callers use so the effort engine is
    active by default rather than dormant -- best-effort like
    ``resolve_configured_effort``, never raises.
    """
    configured = resolve_configured_effort(shell)
    if configured:
        return configured
    return policy_settings.policy_setting(shell, policy_settings.CRACKING_EFFORT)


# --- Effort ESTIMATE (per-mode wall-clock for the interactive selector + web) --
#
# The interactive CLI effort selector and (later) the web effort cards both need
# a single number per (effort, hash-mode): "how long will this tier take on THIS
# box for THIS hash type". ``estimate_effort()`` is that SSOT. It reuses the
# EXACT keyspace / H-per-s math ``resolve_effort()`` uses (base_lines x the
# benchmark-capped rule_lines / measured H/s) so the advertised estimate matches
# what the crack job will actually do, including the rule-rung downgrade on weak
# hardware -- a 'thorough' request on a CPU-only box therefore reports the capped
# (budget-fitting) time, not a raw 26h keyspace.
#
# When nothing has been measured for this workload (a cold box, a host with no
# hashcat) the rate falls back to the hardware benchmark and then to a
# design-calibration rate table (an RTX 4060 GPU reference plus the CPU numbers
# from the same run), and the estimate is flagged ``provisional`` so the UI can
# render "(provisional)". Neither fallback is a measurement of the achieved
# rate and neither may be presented as one.

# Fast fits inline (the operator waits the few seconds); anything slower routes
# to a background job. 30s is the fast/background boundary.
_BLOCKING_THRESHOLD_SECONDS = 30.0

# Design-calibration H/s (RTX 4060 reference, 2026-07-07 benchmark that
# calibrated the tiers) -- used ONLY when the live benchmark cache is cold so the
# selector can still show a ballpark. Provisional estimates use the GPU column
# (the appliance default); the CPU column is kept so a future provisional-CPU
# path stays a one-line change.
_CALIBRATION_RATES: dict[str, dict[str, float]] = {
    "5600": {"gpu": 1.79e9, "cpu": 69.6e6},
    "5500": {"gpu": 23.6e9, "cpu": 1.0e9},
    "13100": {"gpu": 555e6, "cpu": 7.27e6},
    "18200": {"gpu": 563e6, "cpu": 9.06e6},
}

# Bumped whenever the estimates-artifact SHAPE changes (the web consumes it).
# v2 adds ``hash_count``: for a salted mode the cost scales with the number of
# hashes loaded, so an estimate is only interpretable alongside the count it
# assumed.
_ESTIMATES_SCHEMA_VERSION = 2


@dataclass(frozen=True)
class EffortEstimate:
    """A single (effort x hash-mode) wall-clock estimate for THIS hardware."""

    effort: str
    mode: str
    seconds: float
    human: str
    is_blocking: bool
    provisional: bool


def human_duration(seconds: float) -> str:
    """Render a duration the way the effort selector shows it: ``"≈ 5s"``,
    ``"≈ 8 min"``, ``"≈ 2.3 h"``. Never raises on a bad input."""
    try:
        secs = max(0.0, float(seconds))
    except (TypeError, ValueError):
        return "≈ ?"
    if secs < 1:
        return "≈ <1s"
    if secs < 60:
        return f"≈ {round(secs)}s"
    if secs < 3600:
        return f"≈ {round(secs / 60)} min"
    return f"≈ {secs / 3600:.1f} h"


def _calibration_rate(mode: str) -> Optional[float]:
    """GPU calibration H/s for ``mode`` itself, or ``None`` (never another mode's)."""
    return (_CALIBRATION_RATES.get(str(mode)) or {}).get("gpu")


def estimate_effort(
    effort: str,
    mode: str,
    *,
    benchmark: Optional[dict],
    base_lines: Optional[int] = None,
    base_path: Optional[str] = None,
    hash_count: Optional[int] = None,
    achieved: Optional[dict] = None,
    rate_provider: AchievedRateProvider = None,
    extra_lines: int = 0,
) -> EffortEstimate:
    """Estimate the wall-clock for one effort tier cracking ``mode`` on THIS box.

    Pure logic. Reuses the same keyspace math and the same rule-cap walk that
    :func:`resolve_effort` uses, so the estimate matches what the crack job
    actually runs.

    Args:
        effort: ``fast`` / ``balanced`` / ``thorough``.
        mode: The hashcat mode this lane will crack.
        benchmark: The ``hashcat -b`` ``{mode: {gpu|cpu: H/s}}`` map. Used only
            as the PROVISIONAL fallback rate, because it benchmarks the
            optimized kernels against a synthetic mask and overstated the
            achieved rate by 1.7x to 15.5x across the five measured modes.
        base_lines: The base wordlist's line count, from ``base_for()``.
        extra_lines: Lines of a second list the level also runs (the Kaonashi
            tier, :func:`kaonashi_extra_lines`). The level's budget is shared in
            proportion to size, so the quote is the capped time of one list of
            ``base_lines + extra_lines`` lines.
        base_path: The base wordlist's path, which is half of the workload key
            an achieved-rate measurement is stored under. Defaults to the audit
            base's own filename so a caller that passes only ``base_lines``
            still resolves the common case.
        hash_count: How many distinct hashes the lane will load. For a SALTED
            mode this MULTIPLIES the keyspace. Omitting it for a salted mode
            makes the estimate PROVISIONAL rather than silently quoting one
            hash, because a count we do not know could be fifty.
        achieved: A persisted achieved-rate cache
            (``cracking_benchmark.load_cached_achieved_rates()``).
        rate_provider: The live probe seam
            (``cracking_benchmark.make_achieved_rate_provider(shell)``).
            Injected, never imported, so this stays pure logic.

    Returns:
        An :class:`EffortEstimate`. ``provisional`` is set whenever the rate was
        not measured on this workload or the salt multiplier is unknown, which
        is what lets the UI mark the number as provisional instead of
        asserting it.
    """
    normalized = str(effort or "").strip().lower()
    if normalized not in EFFORT_LEVELS:
        normalized = _DEFAULT_EFFORT
    lines = (
        int(base_lines)
        if base_lines and base_lines > 0
        else _COMBINED_AUDIT_BASE_LINES_FALLBACK
    ) + max(0, int(extra_lines or 0))
    resolved_base = str(base_path or _DEFAULT_AUDIT_BASE_FILENAME)
    nominal_index = _EFFORT_RULE_INDEX[normalized]
    budget = _TIER_BUDGET_SECONDS[normalized]

    device_class = _device_class_for(benchmark or {}, str(mode))
    if device_class == "unknown":
        device_class = _device_class_for(benchmark or {}, _CAP_REFERENCE_MODE)
    if device_class == "unknown":
        device_class = "gpu"

    # A salted mode's cost scales with the number of hashes. Assuming one would
    # understate a real roast by exactly the number of accounts, so the
    # assumption is made but never presented as measured.
    hash_count_unknown = hash_count is None and mode_is_salted(mode)

    # Measured-ness is tracked PER RUNG and read off the rung the tier actually
    # resolves to. The ladder walk consults lower rungs on its way down, and a
    # fallback rate on a rung that was considered and rejected says nothing
    # about the number finally quoted.
    rate_cache: "dict[int, tuple[Optional[float], bool]]" = {}

    def _rate_entry(rung: int) -> "tuple[Optional[float], bool]":
        if rung in rate_cache:
            return rate_cache[rung]
        rate, measured = resolve_rung_rate(
            mode=str(mode),
            rung=rung,
            base_path=resolved_base,
            device_class=device_class,
            hash_count=hash_count,
            achieved=achieved,
            rate_provider=rate_provider,
            benchmark=benchmark,
        )
        if rate is None:
            rate = _calibration_rate(mode)
            measured = False
        rate_cache[rung] = (rate, bool(measured))
        return rate_cache[rung]

    def _rate_at(rung: int) -> Optional[float]:
        return _rate_entry(rung)[0]

    if _rate_at(nominal_index) is None:
        # No measurement, no benchmark AND no calibration -- cannot estimate.
        return EffortEstimate(
            effort=normalized,
            mode=str(mode),
            seconds=0.0,
            human="≈ ?",
            is_blocking=nominal_index == 0,
            provisional=True,
        )

    capped_index = _pick_capped_rule_index(
        nominal_index,
        lines,
        budget,
        rate_at=_rate_at,
        mode=str(mode),
        hash_count=hash_count,
    )
    _rule_name, rule_lines = _RULE_LADDER[capped_index]
    rate, measured = _rate_entry(capped_index)
    if rate is None:
        rate, measured = _rate_entry(nominal_index)
    seconds = (
        keyspace_for(lines, rule_lines, mode=str(mode), hash_count=hash_count) / rate
    )
    return EffortEstimate(
        effort=normalized,
        mode=str(mode),
        seconds=seconds,
        human=human_duration(seconds),
        is_blocking=seconds <= _BLOCKING_THRESHOLD_SECONDS,
        provisional=(not measured) or hash_count_unknown,
    )


def resolve_single_tier(
    effort: str,
    *,
    workspace_type: str,
    wordlists_dir: str,
    benchmark: Optional[dict],
    base_override: Optional[str] = None,
    cap_reference_mode: Optional[str] = None,
    hash_count: Optional[int] = None,
    achieved: Optional[dict] = None,
    rate_provider: AchievedRateProvider = None,
) -> EffortTier:
    """The single benchmark-capped :class:`EffortTier` for one effort level.

    The interactive selector's inline / escape resolution: one tier (base
    wordlist x capped rules) rather than the escalating ladder
    :func:`resolve_effort` returns. Reuses the same ``_build_tier`` so capping
    and asset resolution stay identical, including ``cap_reference_mode`` (the
    mode this lane will actually crack, when the caller knows it).
    """
    normalized = str(effort or "").strip().lower()
    if normalized not in EFFORT_LEVELS:
        normalized = _DEFAULT_EFFORT
    return _build_tier(
        normalized,
        workspace_type=workspace_type,
        wordlists_dir=wordlists_dir,
        benchmark=benchmark,
        base_override=base_override,
        cap_reference_mode=cap_reference_mode,
        hash_count=hash_count,
        achieved=achieved,
        rate_provider=rate_provider,
    )


def build_estimates_payload(
    benchmark: Optional[dict],
    *,
    wordlists_dir: str,
    hardware_label: str,
    achieved: Optional[dict] = None,
    hash_count: Optional[int] = None,
) -> dict:
    """Build the ``cracking_benchmark_estimates.json`` payload (per mode x tier).

    The stable artifact the WEB consumes to render the same effort cards the CLI
    selector shows. Shape (schema v1)::

        {
          "schema_version": 1,
          "hardware_label": "NVIDIA GeForce RTX 4060",
          "base_wordlist": "combined_audit_base.txt",
          "base_lines": 94003839,
          "modes": {
            "13100": {
              "fast":     {"seconds": 0.9, "human": "≈ 1s",  "is_blocking": true,  "provisional": false},
              "balanced": {"seconds": 169, "human": "≈ 3 min","is_blocking": false, "provisional": false},
              "thorough": {"seconds": 1260,"human": "≈ 21 min","is_blocking": false,"provisional": false}
            },
            ...
          }
        }

    Pure logic (no IO). The IO writer lives in
    :func:`cracking_benchmark.write_benchmark_estimates`.
    """
    base_path, base_lines = base_for(policy_settings.CRACKING_WORDLIST_REAL_WORLD, wordlists_dir)
    modes: dict[str, dict] = {}
    for mode in BENCHMARK_MODES:
        per_tier: dict[str, dict] = {}
        for level in EFFORT_LEVELS:
            est = estimate_effort(
                level,
                mode,
                benchmark=benchmark,
                base_lines=base_lines,
                base_path=base_path,
                hash_count=hash_count,
                achieved=achieved,
                extra_lines=kaonashi_extra_lines(
                    policy_settings.CRACKING_WORDLIST_REAL_WORLD, wordlists_dir, level
                ),
            )
            per_tier[level] = {
                "seconds": round(est.seconds, 2),
                "human": est.human,
                "is_blocking": est.is_blocking,
                "provisional": est.provisional,
            }
        modes[str(mode)] = per_tier
    return {
        "schema_version": _ESTIMATES_SCHEMA_VERSION,
        "hardware_label": str(hardware_label or "unknown"),
        "base_wordlist": os.path.basename(base_path),
        "base_lines": base_lines,
        # What the estimates assume about how many hashes the lane loads. It
        # matters to a consumer because for a SALTED mode the cost scales with
        # it, so an estimate for one hash and an estimate for fifty are
        # different numbers for the same tier. ``null`` means unknown, which is
        # also why those tiers come back ``provisional``.
        "hash_count": int(hash_count) if hash_count else None,
        "modes": modes,
    }
