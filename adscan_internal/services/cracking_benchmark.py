"""Hardware benchmark SSOT for the cracking-effort engine.

Runs `hashcat -b` once per (mode, device-class) and caches the measured H/s
at ~/.adscan/benchmark.json, keyed by a hardware fingerprint with a 30-day
TTL. `cracking_wordlist_policy.resolve_effort()` reads this cache to pick the
largest (wordlist x rules) keyspace that fits each effort tier's time budget
on the ACTUAL hardware running the scan -- see
docs/superpowers/specs/2026-07-07-cracking-effort-engine-design.md.

Only OBSERVED numbers are ever persisted. A run that fails outright falls
back to the prior (possibly stale) cache's rates when one exists; with no
cache at all it returns None, and every caller treats None as "force the
fast tier" -- never guess a keyspace that could hang for hours.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from adscan_core import telemetry
from adscan_core.pal import tools as pal_tools
from adscan_core.rich_output import (
    print_exception,
    print_info_debug,
    print_warning_debug,
)
from adscan_internal.services.cracking.john_benchmark import run_john_benchmark

# The hardware benchmark is an OPTIONAL warm-up: every failure in it degrades
# the effort engine to the safe "fast" tier and nothing else. So none of its
# failures may reach the operator as an error.
#
# ``print_exception`` is the wrong sink for them on two counts. Without
# ``--debug`` it renders ``✗ Error: <str(exc)>``, and the exception text here is
# a raw ``subprocess`` message carrying the FULL internal command line
# (``Command 'taskset -c 0-6 nice -n 19 hashcat -b ...' timed out``) — an
# internal tool name and command string, both forbidden in default output. And
# it is operator-facing at all, for a probe the operator never asked for: in
# the field two of these landed between a live prompt and the answer being
# typed. ``print_warning_debug`` keeps the full detail in
# ``adscan.debug.log`` (always) and on the console only under ``--debug``,
# where the command line is fair game.
#
# the ``benchmark`` REPL command — the one place a human DID ask — still renders its own
# clear, tool-name-free verdict when no rates come back.

# The hashcat modes ADscan cracks: NetNTLMv2, NetNTLMv1, Kerberoast (TGS-REP,
# RC4), AS-REP Roasting (RC4), NT (a hash replicated out of the directory), the
# AES roast modes (Kerberoast 19600/19700, AS-REP 32100/32200) and timeroast
# (31300). Every mode the effort ladder can crack is benchmarked on its own: a
# mode is never planned at another mode's rate (AES-128 roasting measured about
# 300x and AES-256 about 600x slower than RC4 on the same GPU, 2026-11-19), and
# for the AES modes `hashcat -b` agrees with a real crack within a few percent,
# so their benchmark is an honest fallback when no probe can run.
#
# NT (1000) is here because it is the one mode whose rate the rest of the engine
# could not infer from the others. A mode that is not measured borrows the
# slowest measured mode's rate, which is deliberately pessimistic and harmless
# while every unmeasured mode is genuinely slower than the reference. NT is the
# FASTEST kernel in the product -- measured on the calibration-class GPU at
# ~42,700 MH/s against ~567 MH/s for Kerberoast, a factor of ~75 -- so borrowing
# the slowest rate for it is not conservatism, it plans the NT lane against a
# speed the hardware beats by that factor. It is also the cheapest pair of the
# set to measure, for exactly the same reason.
BENCHMARK_MODES: tuple[str, ...] = (
    "5600",
    "5500",
    "13100",
    "18200",
    "1000",
    "19600",
    "19700",
    "32100",
    "32200",
    "31300",
)

# v2 adds the ``complete`` flag: a record is only a full-hardware-hit when every
# (mode, device) pair was attempted in one uninterrupted pass. A ``block=True``
# crack now yields the slot promptly (services/hashcat_coordination), so a
# warm-up sweep is routinely PAUSED mid-way — its measured pairs are persisted
# as ``complete=False`` and the next scan RESUMES the remaining pairs instead of
# re-sweeping from scratch. Bumping to 2 busts any v1 cache (re-measured once).
#
# v3 adds NT (mode 1000) to ``BENCHMARK_MODES``. A v2 record is a complete sweep
# of the four modes that existed then, so nothing short of a version bump would
# make the engine go and measure the fifth -- ``complete=True`` is precisely the
# claim that there is nothing left to measure. Bumping to 3 busts every v2 cache
# so the NT rate is actually observed rather than borrowed from the slowest mode.
#
# v4 adds the AES roast modes and timeroast for the same reason v3 added NT:
# without a rate of their own they were planned and quoted at RC4's, and a
# ``complete=True`` v3 record would never go and measure them.
_BENCHMARK_SCHEMA_VERSION = 4
_BENCHMARK_TTL_SECONDS = 30 * 86400

# The version of the MEASUREMENT METHOD behind an ``achieved`` entry -- what
# ``_BENCHMARK_SCHEMA_VERSION`` is to the record's SHAPE, this is to how the
# achieved number was DERIVED. Stamped on the record beside the map and checked
# on read: a mismatched or MISSING version means every persisted achieved entry
# was produced by a method that is no longer in use, so the reader serves none
# of them and the effort engine falls back to the ``rates`` sweep (provisional,
# and reported as such) until the pairs a scan actually reaches are re-probed.
# Mirrors ``posture_probe._PROBE_SCHEMA_VERSION``, which versions probe LOGIC
# the same way for the same reason.
#
# It is deliberately SEPARATE from ``_BENCHMARK_SCHEMA_VERSION`` and must stay
# that way. Bumping this invalidates only the achieved map, which refills lazily
# one (mode, workload) pair at a time as a scan reaches it -- a handful of ~26s
# probes. Bumping the schema version would additionally discard the ``hashcat
# -b`` sweep and force ten expensive (mode, device) pairs to be re-measured to
# gain nothing, which is exactly why the achieved field was added without one.
#
# WHEN TO BUMP: any change to how the number is DERIVED, because a persisted
# entry then describes a rate nobody measures any more and the engine would keep
# planning and quoting against it for the rest of the 30-day TTL. That covers
# the probe's observation window (``PROBE_RUNTIME_SECONDS``), its status
# sampling (``PROBE_STATUS_TIMER_SECONDS``), which ticks the estimator takes and
# how it reduces them (``rate_from_status_stream`` -- lowest running tick
# today), the argv the probe runs the attack with (``build_probe_argv``: device
# selection, ``-O``, the hash file / synthetic-target decision), and what the
# workload key commits to (``achieved_rate_key``).
#
# WHEN NOT TO BUMP: anything that cannot change the number. A refactor, a
# renamed helper, a new debug line, a docstring, a widened ``try``, a change to
# WHEN a probe is allowed to run (the GPU-contention stand-down) rather than to
# what it measures. A needless bump throws away measurements that are still
# correct and buys a re-probe nobody asked for.
#
# v1 (2026-10-09): the first version. Entries written before this field existed
#                  carry no version and read as stale, because the derivation
#                  they were measured with cannot be established after the fact
#                  -- unknown means stale, never "probably current".
_ACHIEVED_METHOD_VERSION = 1
_DEVICE_FLAGS: dict[str, str] = {"gpu": "2", "cpu": "1"}
_DEVICE_NAME_LINE_RE = re.compile(r"Name\s*\.+?:\s*(.+)")
# ``hashcat -I`` prints a ``Type...........: GPU`` line per backend device
# (1=CPU / 2=GPU in hashcat's ``-D`` numbering). Parsing it lets a background
# crack pin itself GPU-only (``-D 2``) so the CPU cores stay free for the REPL.
_DEVICE_TYPE_LINE_RE = re.compile(r"Type\s*\.+?:\s*(\w+)")


@dataclass(frozen=True)
class BenchmarkRecord:
    """A single persisted `hashcat -b` measurement for this machine.

    ``complete`` is ``True`` only when every (mode, device) pair was attempted
    in one uninterrupted sweep. An interrupted warm-up (a real crack took the
    GPU) persists its measured pairs with ``complete=False`` so a later scan
    resumes the remaining pairs rather than re-sweeping from scratch.
    """

    schema_version: int
    fingerprint: str
    device_names: tuple[str, ...]
    measured_at: str
    rates: dict[str, dict[str, float]] = field(default_factory=dict)
    complete: bool = False
    # Whether ``hashcat -I`` reported at least one GPU-type backend device on
    # this machine, captured during the benchmark probe. ``None`` on legacy
    # records written before this field existed — the GPU-detection SSOT
    # (:func:`detect_gpu_present`) then falls back to the measured GPU rates, so
    # no schema bump / forced re-sweep is needed.
    has_gpu: bool | None = None
    # Rates a real crack ACHIEVES, keyed ``{mode: {workload_key: {device: H/s}}}``
    # where the workload key names the base wordlist and rule file measured (see
    # ``achieved_rate_probe.achieved_rate_key``). These are what the effort
    # engine plans and quotes against; ``rates`` above is the ``hashcat -b``
    # number, kept as the honest-but-provisional fallback for a host where no
    # probe can run and as the only signal the John CPU backend produces.
    #
    # Deliberately NOT a schema bump. The ``rates`` shape is unchanged and a
    # record written before this field existed stays valid, so an existing
    # install keeps its measured ``hashcat -b`` sweep and fills the achieved
    # map in lazily, one (mode, workload) pair at a time, as the scan actually
    # reaches those pairs. Bumping the version would have forced every install
    # to re-sweep ten (mode, device) benchmark pairs to gain nothing.
    #
    # The METHOD those numbers were measured with is versioned separately by
    # ``achieved_method_version`` below, so a change to the derivation can
    # invalidate them without touching ``rates``.
    achieved: dict[str, dict[str, dict[str, float]]] = field(default_factory=dict)
    # ``_ACHIEVED_METHOD_VERSION`` as of the measurement that wrote this map.
    # ``None`` on a record written before this field existed, which reads as
    # STALE (see :func:`current_achieved_rates`) rather than being trusted: the
    # method behind those entries cannot be established after the fact. Per
    # RECORD rather than per entry, because the version is one global constant
    # describing one derivation -- so a bump makes every pre-bump entry stale at
    # the same instant and a per-entry stamp would retain none of them, for the
    # price of a deeper persisted shape.
    achieved_method_version: int | None = None


# --- fingerprint ---------------------------------------------------------


def extract_device_names(probe_text: str) -> tuple[str, ...]:
    """Extract every 'Name...........: <device>' line from `hashcat -I` output."""
    if not probe_text:
        return ()
    names: list[str] = []
    for line in probe_text.splitlines():
        match = _DEVICE_NAME_LINE_RE.search(line)
        if match:
            name = match.group(1).strip()
            if name:
                names.append(name)
    return tuple(sorted(set(names)))


def probe_reports_gpu(probe_text: str) -> bool:
    """True when ``hashcat -I`` reports at least one GPU-type backend device.

    Parses the ``Type...........: GPU`` lines of the device enumeration. Used by
    :func:`detect_gpu_present` so a background crack can be pinned GPU-only
    (``-D 2``) — keeping the CPU cores free for the interactive REPL — only when a
    GPU is actually present.
    """
    if not probe_text:
        return False
    for line in probe_text.splitlines():
        match = _DEVICE_TYPE_LINE_RE.search(line)
        if match and match.group(1).strip().lower() == "gpu":
            return True
    return False


def compute_fingerprint(probe_text: str) -> str:
    """A stable, order-independent fingerprint of the detected compute devices.

    Changes whenever the GPU/CPU set changes (moved to different hardware, an
    appliance was cloned onto new hardware) -- the freshness check in
    is_fresh() forces a re-probe on mismatch. The fingerprint is engine-tagged
    (``hashcat:`` prefix) so a GPU-tool record can never be confused with a
    :func:`compute_john_fingerprint` CPU-tool record in the shared cache file
    (see :func:`_run_john_warmup`).
    """
    names = extract_device_names(probe_text)
    digest_input = ("hashcat:" + "|".join(sorted(names))).encode("utf-8")
    return hashlib.sha256(digest_input).hexdigest()[:16]


def compute_john_fingerprint() -> str:
    """The fingerprint of a John (CPU) benchmark record.

    A John self-test has no ``hashcat -I`` device enumeration to fingerprint, so
    the record is keyed to a fixed engine-tagged seed. Because it is derived from
    a DIFFERENT seed than :func:`compute_fingerprint`, a John-measured record can
    never satisfy the hashcat path's freshness check (``fingerprint_matches``) and
    vice versa — the same shared ``benchmark.json`` holds one engine's record at a
    time and the other engine always re-measures rather than reading a stale,
    wrong-engine record.
    """
    return hashlib.sha256(b"john-cpu:selftest").hexdigest()[:16]


# --- cache IO --------------------------------------------------------------


def _benchmark_cache_path() -> Path:
    from adscan_core.paths import get_adscan_home  # noqa: PLC0415

    # Persist under ``state/`` -- NOT the ``/opt/adscan`` root. The launcher
    # bind-mounts only SPECIFIC subdirs of ``/opt/adscan`` to the host
    # (``state/``, ``logs/``, ``workspaces/``, ``tools/``, ``wordlists/``, ...);
    # the ``/opt/adscan`` ROOT itself is the container's EPHEMERAL writable
    # layer, wiped on every ``docker run --rm``. A cache written to the root
    # (the previous behaviour) was written correctly inside the container but
    # vanished when the container exited -- so every scan re-ran the full
    # ``hashcat -b`` sweep. ``state/`` maps to ``~/.adscan/state`` on the host
    # (see adscan_launcher/docker_runtime.py ``state_host_dir``) and is the
    # natural home for machine-level persisted state, so the record now survives
    # across containers and the warm-cache fast path actually hits.
    return get_adscan_home() / "state" / "benchmark.json"


def _coerce_achieved(raw: Any) -> dict[str, dict[str, dict[str, float]]]:
    """Coerce a persisted achieved-rate map, dropping anything unparseable.

    A legacy record has no ``achieved`` key at all, which reads as an empty map
    and means every pair is still to be probed.
    """
    out: dict[str, dict[str, dict[str, float]]] = {}
    for mode, workloads in (raw or {}).items():
        if not isinstance(workloads, dict):
            continue
        per_mode: dict[str, dict[str, float]] = {}
        for workload, devices in workloads.items():
            if not isinstance(devices, dict):
                continue
            per_device: dict[str, float] = {}
            for device, rate in devices.items():
                try:
                    value = float(rate)
                except (TypeError, ValueError):
                    continue
                if value > 0:
                    per_device[str(device)] = value
            if per_device:
                per_mode[str(workload)] = per_device
        if per_mode:
            out[str(mode)] = per_mode
    return out


def _coerce_method_version(raw: Any) -> int | None:
    """The persisted achieved-method version, or ``None`` when absent/unusable.

    An unparseable value is indistinguishable from an absent one for this
    purpose: neither establishes which derivation produced the entries, so both
    read as stale.
    """
    if raw is None:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def current_achieved_rates(
    record: BenchmarkRecord | None,
) -> dict[str, dict[str, dict[str, float]]]:
    """The achieved rates of `record` that TODAY's method measured.

    The single gate every achieved-rate reader goes through. Returns an empty
    map when there is no record, when it holds no achieved entries, or when its
    ``achieved_method_version`` does not match ``_ACHIEVED_METHOD_VERSION``
    (including the ``None`` of a record written before the field existed). An
    empty map is the honest answer and reaches the documented fallback: the
    effort policy then prices the workload off the ``hashcat -b`` ``rates``
    number and flags the estimate provisional.
    """
    if record is None or not record.achieved:
        return {}
    if record.achieved_method_version != _ACHIEVED_METHOD_VERSION:
        print_info_debug(
            "achieved-rate: persisted entries were measured by method version "
            f"{record.achieved_method_version} (current "
            f"{_ACHIEVED_METHOD_VERSION}) -- not served, the estimate stays "
            "provisional until the pairs are re-probed"
        )
        return {}
    return {
        mode: {workload: dict(devices) for workload, devices in workloads.items()}
        for mode, workloads in record.achieved.items()
    }


def _load_cache() -> BenchmarkRecord | None:
    path = _benchmark_cache_path()
    try:
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return BenchmarkRecord(
            schema_version=int(data.get("schema_version", 0)),
            fingerprint=str(data.get("fingerprint", "")),
            device_names=tuple(data.get("device_names") or ()),
            measured_at=str(data.get("measured_at", "")),
            rates={
                str(mode): {str(k): float(v) for k, v in (rates or {}).items()}
                for mode, rates in (data.get("rates") or {}).items()
            },
            # Default False: an unknown/legacy completeness triggers a resume
            # rather than trusting a possibly-partial record as a full hit.
            complete=bool(data.get("complete", False)),
            # None (missing) on legacy records → detect_gpu_present falls back to
            # the measured GPU rates.
            has_gpu=(
                None if data.get("has_gpu") is None else bool(data.get("has_gpu"))
            ),
            achieved=_coerce_achieved(data.get("achieved")),
            # None (missing) reads as a stale measurement method -- the achieved
            # map is then not served and the engine falls back to ``rates``.
            achieved_method_version=_coerce_method_version(
                data.get("achieved_method_version")
            ),
        )
    except Exception as exc:  # noqa: BLE001 -- a corrupt cache is cold, never crashes
        telemetry.capture_exception(exc)
        print_warning_debug(f"benchmark: cache unreadable, treating as cold: {exc}")
        return None


def _save_cache(record: BenchmarkRecord) -> None:
    from rich.markup import escape  # noqa: PLC0415

    from adscan_core.rich_output import print_info_debug, print_warning  # noqa: PLC0415

    path = _benchmark_cache_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": record.schema_version,
            "fingerprint": record.fingerprint,
            "device_names": list(record.device_names),
            "measured_at": record.measured_at,
            "rates": record.rates,
            "complete": record.complete,
            "has_gpu": record.has_gpu,
            "achieved": record.achieved,
            "achieved_method_version": record.achieved_method_version,
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        # Visible under --debug with the RESOLVED absolute path so a future
        # "cache never persists" investigation reads the truth immediately.
        print_info_debug(
            f"benchmark-cache: saved complete={record.complete} "
            f"modes={len(record.rates)} to {escape(str(path))}"
        )
    except Exception as exc:  # noqa: BLE001 -- persistence is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        # Surface the failure LOUDLY, not just via telemetry: a benchmark cache
        # that never lands means ``hashcat -b`` re-sweeps every scan, and a
        # silent write error (perms / wrong path / serialisation) is otherwise
        # invisible to the operator.
        print_warning(
            f"benchmark-cache: FAILED to persist to {escape(str(path))}: "
            f"{escape(str(exc))}"
        )


def _utcnow_iso() -> str:
    return _iso_from_epoch(time.time())


def _iso_from_epoch(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _parse_iso(value: str) -> float | None:
    try:
        return datetime.fromisoformat(value).timestamp()
    except (ValueError, TypeError):
        return None


# --- freshness ---------------------------------------------------------


def is_fresh(
    record: BenchmarkRecord | None,
    *,
    current_fingerprint: str | None,
    now: float | None = None,
) -> bool:
    """True when `record` is usable as-is: same schema, same hardware, within TTL.

    A `current_fingerprint` of None means fingerprint DETECTION failed (not
    "no devices") -- per the design spec's error-handling section this is
    treated as a mismatch, forcing a fresh probe rather than trusting a stale
    record against unknown hardware.
    """
    if record is None:
        return False
    if record.schema_version != _BENCHMARK_SCHEMA_VERSION:
        return False
    if current_fingerprint is None or record.fingerprint != current_fingerprint:
        return False
    measured_at = _parse_iso(record.measured_at)
    if measured_at is None:
        return False
    current = now if now is not None else time.time()
    return (current - measured_at) < _BENCHMARK_TTL_SECONDS


# --- hashcat -b runner -------------------------------------------------


_SPEED_UNIT_MULTIPLIERS: dict[str, float] = {
    "H/s": 1.0,
    "kH/s": 1e3,
    "MH/s": 1e6,
    "GH/s": 1e9,
    "TH/s": 1e12,
}


def _parse_machine_readable_speed(output: str, mode: str) -> float | None:
    """Parse `hashcat -b --machine-readable` lines: <dev>:<mode>:...:<speed>."""
    total = 0.0
    found = False
    for line in (output or "").splitlines():
        parts = line.strip().split(":")
        if len(parts) >= 2 and parts[1] == str(mode):
            try:
                total += float(parts[-1])
                found = True
            except ValueError:
                continue
    return total if found and total > 0 else None


def _parse_human_readable_speed(output: str) -> float | None:
    total = 0.0
    found = False
    for line in (output or "").splitlines():
        if "Speed.#" not in line or "/s" not in line:
            continue
        for unit, multiplier in _SPEED_UNIT_MULTIPLIERS.items():
            if unit in line:
                try:
                    number = float(line.split(unit)[0].split()[-1])
                except (ValueError, IndexError):
                    continue
                total += number * multiplier
                found = True
                break
    return total if found else None


def _parse_benchmark_speed(output: str, mode: str) -> float | None:
    return _parse_machine_readable_speed(output, mode) or _parse_human_readable_speed(
        output
    )


def _run_single_benchmark(shell: Any, mode: str, device_flag: str) -> float | None:
    from adscan_internal.cli.tools_env import (  # noqa: PLC0415
        maybe_wrap_hashcat_for_container,
    )
    from adscan_internal.services.background_jobs.cracking_job import (  # noqa: PLC0415
        _cpu_reservation_prefix,
        _nice_prefix,
    )

    # Run the warm-up benchmark with the SAME resource isolation as a real
    # background crack, for two reasons:
    #   * it pegs the CPU/GPU exactly like a real crack, so at normal OS priority
    #     it would lag the interactive REPL during the warm-up sweep;
    #   * it must measure at the SAME workload the crack runs at so the derived
    #     ETA/effort estimate matches the real crack speed. Neither the benchmark
    #     nor the crack forces a ``-w`` profile anymore — both run at hashcat's
    #     DEFAULT workload — so the same-workload invariant holds (both default)
    #     without the old ``-w 1`` throttle that cost ~15% crack speed.
    # The prefixes reuse the crack's SSOT levers (services/background_jobs/
    # cracking_job): ``nice`` for priority + a ``taskset`` core reservation on a
    # GPU-less host, mirroring the crack's REPL-responsiveness isolation. All
    # degrade gracefully to no-ops when nice / taskset are unavailable; the
    # ``-D <device_flag>`` device probe is left exactly as-is.
    argv = [
        *_cpu_reservation_prefix(),
        *_nice_prefix(),
        "hashcat",
        "-b",
        "-m",
        mode,
        "-D",
        device_flag,
        "--machine-readable",
        "--quiet",
    ]
    cmd = " ".join(shlex.quote(a) for a in argv)
    try:
        wrapped = maybe_wrap_hashcat_for_container(cmd)
        # untrusted_output: hashcat's --machine-readable benchmark line and the
        # OpenCL device banner are raw tool chatter, not operator-authored
        # content the pattern-sanitizer needs to preserve — suppress the
        # debug head/tail preview so it doesn't pollute the session recording
        # between unrelated interactive steps. The parsed speed result below
        # is unaffected; only the recorded preview is suppressed.
        result = shell.run_command(wrapped, timeout=120, untrusted_output=True)
    except Exception as exc:  # noqa: BLE001 -- optional probe, degrades to "fast"
        telemetry.capture_exception(exc)
        print_warning_debug(f"benchmark: mode {mode} measurement failed: {exc}")
        return None
    if result is None:
        return None
    combined = (
        f"{getattr(result, 'stdout', '') or ''}\n{getattr(result, 'stderr', '') or ''}"
    )
    return _parse_benchmark_speed(combined, mode)


def _probe_devices(shell: Any) -> str | None:
    from adscan_internal.cli.tools_env import (  # noqa: PLC0415
        maybe_wrap_hashcat_for_container,
    )

    try:
        wrapped = maybe_wrap_hashcat_for_container("hashcat -I")
        # untrusted_output: the OpenCL/CUDA device-info banner is raw tool
        # chatter (not operator-authored content) that clutters the debug
        # preview between unrelated interactive prompts — suppress it there;
        # the full text is still returned to the caller below.
        result = shell.run_command(wrapped, timeout=30, untrusted_output=True)
    except Exception as exc:  # noqa: BLE001 -- optional probe, degrades to "fast"
        telemetry.capture_exception(exc)
        print_warning_debug(f"benchmark: device probe failed: {exc}")
        return None
    if result is None:
        return None
    return (
        f"{getattr(result, 'stdout', '') or ''}\n{getattr(result, 'stderr', '') or ''}"
    )


def _run_john_warmup(shell: Any, *, force: bool) -> dict[str, dict[str, float]] | None:
    """Measure John (CPU) rates and persist them into the shared benchmark cache.

    The CPU-only backend for the effort engine: on a host with no hashcat/GPU
    tool, ``run_john_benchmark`` runs ``john --test`` per benchmark mode and
    returns the SAME ``{mode: {"cpu": rate}}`` shape ``get_or_run_benchmark``
    otherwise produces, so ``resolve_effort`` reads calibrated CPU tiers. The
    record is fingerprinted with :func:`compute_john_fingerprint` — a DIFFERENT
    seed than the hashcat path — so a John record and a hashcat record can never
    be confused by the freshness check.

    Runs ONLY John's self-test — never ``hashcat -b`` / ``hashcat -I``. Best-
    effort throughout: any failure returns the prior cache's rates when one exists
    (and is a John record on the same seed), else ``None``. NEVER raises.

    Args:
        shell: The pentest shell (or a shell-shaped object); its ``run_command``
            is injected into ``run_john_benchmark`` as the command executor.
        force: When ``True``, re-measures even if a fresh John record exists.

    Returns:
        ``{mode: {"cpu": rate}}`` for every measured mode, or ``None`` when
        nothing measured and no usable cache exists.
    """
    from adscan_core.rich_output import print_info_debug  # noqa: PLC0415

    fingerprint = compute_john_fingerprint()
    cached = _load_cache()
    cache_is_john = cached is not None and cached.fingerprint == fingerprint

    # Warm-cache fast path: a complete, within-TTL John record on this seed — no
    # john --test sweep at all.
    if (
        not force
        and cache_is_john
        and cached.complete
        and is_fresh(cached, current_fingerprint=fingerprint)
    ):
        print_info_debug(
            "benchmark-cache: warm-cache HIT (John CPU, complete + fresh) -- no "
            "john --test sweep this scan"
        )
        return cached.rates

    command_executor = getattr(shell, "run_command", None)
    if command_executor is None:
        return cached.rates if cache_is_john else None

    rates = run_john_benchmark(command_executor)
    if not rates:
        # A total John failure keeps the prior John cache (better than nothing);
        # with no usable John record, degrade to None (effort engine → "fast").
        return cached.rates if cache_is_john else None

    record = BenchmarkRecord(
        schema_version=_BENCHMARK_SCHEMA_VERSION,
        fingerprint=fingerprint,
        device_names=(),
        measured_at=_utcnow_iso(),
        rates=rates,
        complete=True,
        has_gpu=False,
        # Carried forward, never discarded: a re-measured John self-test says
        # nothing about the achieved rates already probed on the same seed. The
        # method version travels with the map, so a carried-forward entry keeps
        # being judged against the derivation that measured it.
        achieved=dict(cached.achieved) if cache_is_john and cached else {},
        achieved_method_version=(
            cached.achieved_method_version if cache_is_john and cached else None
        ),
    )
    _save_cache(record)
    return record.rates


def get_or_run_benchmark(
    shell: Any, *, force: bool = False
) -> dict[str, dict[str, float]] | None:
    """Return {mode: {"gpu": h_per_s, "cpu": h_per_s}} for every BENCHMARK_MODES
    entry, running a `hashcat -b` sweep only when the cache is missing, stale
    (TTL/fingerprint/schema), incomplete, or ``force`` is set.

    The measurement backend is selected by PAL capability, so a host with no
    hashcat NEVER shells ``hashcat -b`` / ``hashcat -I``:

    * ``cracking_gpu`` available → the ``hashcat -b`` path below (unchanged).
    * else ``cracking_cpu`` available → the John (CPU) ``john --test`` backend
      (:func:`_run_john_warmup`), producing the same ``{mode: {"cpu": rate}}``
      cache shape ``resolve_effort`` reads.
    * else → ``None``; the effort engine forces the safe "fast" tier.

    Best-effort, never raises. On total failure: returns the prior cache's
    rates when one exists (better than nothing), else None (callers treat
    None as "force the fast tier" -- see cracking_wordlist_policy.resolve_effort).

    Two invariants make this cheap and starvation-free (hashcat path):

    * **Warm cache => NO sweep.** A complete, fingerprint-fresh record short-
      circuits before any ``hashcat -b`` runs, so a machine benchmarked once
      never re-sweeps for the TTL (30 days). This is the biggest win — with a
      warm cache there is no GPU contention with a running crack at all.
    * **Cold/partial cache => the sweep YIELDS to any real crack and RESUMES.**
      The best-effort warm-up takes the slot non-blocking, checks
      ``real_crack_pending()`` between pairs, and PAUSES the moment a real crack
      wants the GPU (so the crack runs within one in-flight mode). The slot and
      the demand signal both span PROCESSES, so a crack in ANOTHER ADscan
      session pauses this sweep exactly as one in this session does. Whatever it
      measured is PERSISTED (``complete=False``); the next scan resumes the
      remaining pairs instead of re-sweeping. Without this, a scan where a crack
      always contends would discard its work every time and re-sweep forever.
    """
    # Backend selection is capability-gated. hashcat absent → NEVER shell it.
    if not pal_tools.capability_available("cracking_gpu").available:
        if pal_tools.capability_available("cracking_cpu").available:
            return _run_john_warmup(shell, force=force)
        return None

    # Every hashcat launch (probe `-I`, benchmark `-b`) is serialized against
    # real cracks via the shared single-instance slot. (See
    # services/hashcat_coordination.)
    from adscan_internal.services.hashcat_coordination import (  # noqa: PLC0415
        hashcat_slot,
        real_crack_pending,
    )
    from adscan_core.rich_output import print_info_debug  # noqa: PLC0415

    cached = _load_cache()
    print_info_debug(
        f"benchmark-cache: enter force={force} cache_hit={cached is not None} "
        f"cached_complete={cached.complete if cached is not None else None}"
    )

    # Fingerprint the hardware via `hashcat -I`. It needs the single-instance
    # slot; a real crack holding it means we must NOT sweep now anyway, so bail
    # to the cached rates and let a later warm-up retry.
    with hashcat_slot(block=False) as slot:
        probe_text = _probe_devices(shell) if slot else None
    fingerprint = compute_fingerprint(probe_text) if probe_text else None
    if fingerprint is None:
        return cached.rates if cached is not None else None

    fingerprint_matches = cached is not None and cached.fingerprint == fingerprint

    # Warm-cache fast path: a COMPLETE, fingerprint-fresh, within-TTL record —
    # no sweep at all.
    if (
        not force
        and fingerprint_matches
        and cached.complete
        and is_fresh(cached, current_fingerprint=fingerprint)
    ):
        print_info_debug(
            "benchmark-cache: warm-cache HIT (complete + fresh + fingerprint "
            "match) -- no hashcat -b sweep this scan"
        )
        return cached.rates

    # Resume from prior measurements on the SAME hardware (never re-run an
    # already-measured pair — GPU passes are the expensive ones); ``force``
    # re-measures everything from empty.
    resume = fingerprint_matches and not force
    rates: dict[str, dict[str, float]] = (
        {mode: dict(vals) for mode, vals in cached.rates.items()} if resume else {}
    )

    try:
        interrupted = False
        newly_measured = 0
        for mode in BENCHMARK_MODES:
            rates.setdefault(mode, {})
            for device_class, flag in _DEVICE_FLAGS.items():
                if device_class in rates[mode]:
                    continue  # already measured on this hardware — skip (resume)
                # Yield PROMPTLY to any real crack: a block=True crack waiting or
                # holding the slot must get the GPU within one in-flight mode.
                # Checking demand BEFORE re-acquiring also breaks the unfair-RLock
                # tight-loop that would otherwise let the warm-up keep winning.
                if real_crack_pending():
                    interrupted = True
                    break
                with hashcat_slot(block=False) as slot:
                    if not slot:
                        interrupted = True
                        break
                    speed = _run_single_benchmark(shell, mode, flag)
                if speed:
                    rates[mode][device_class] = speed
                    newly_measured += 1
            if interrupted:
                break

        completed_full_pass = not interrupted
        measured_any = any(rates.get(m) for m in BENCHMARK_MODES)
        print_info_debug(
            f"benchmark-cache: sweep done interrupted={interrupted} "
            f"newly_measured={newly_measured} "
            f"completed_full_pass={completed_full_pass} measured_any={measured_any}"
        )

        if not measured_any:
            if completed_full_pass:
                # A full, uninterrupted pass that measured nothing = no usable
                # device / total failure.
                raise RuntimeError("hashcat -b produced no usable rate for any mode")
            return cached.rates if cached is not None else None

        # Persist progress when we measured something new, or when a full pass
        # just flipped an incomplete cache to complete. A pass that only yielded
        # (nothing new, still incomplete) keeps the prior cache untouched.
        if newly_measured > 0 or (
            completed_full_pass and not (cached is not None and cached.complete)
        ):
            record = BenchmarkRecord(
                schema_version=_BENCHMARK_SCHEMA_VERSION,
                fingerprint=fingerprint,
                device_names=extract_device_names(probe_text or ""),
                measured_at=_utcnow_iso(),
                rates=rates,
                complete=completed_full_pass,
                has_gpu=probe_reports_gpu(probe_text or ""),
                # Carried forward on the SAME hardware, discarded on a
                # fingerprint change: an achieved rate is a property of this
                # machine, so a different machine's numbers must not survive.
                achieved=(
                    dict(cached.achieved) if (resume and cached is not None) else {}
                ),
                # Travels with the map it describes: a carried-forward entry is
                # still judged against the method that measured it, and a
                # discarded map leaves no version claiming to describe it.
                achieved_method_version=(
                    cached.achieved_method_version
                    if (resume and cached is not None)
                    else None
                ),
            )
            _save_cache(record)
            return record.rates
        print_info_debug(
            "benchmark-cache: persist SKIPPED (nothing new measured, still "
            "incomplete) -- prior cache kept as-is"
        )
        return rates
    except Exception as exc:  # noqa: BLE001 -- optional probe, degrades to "fast"
        telemetry.capture_exception(exc)
        print_warning_debug(f"benchmark: sweep failed: {exc}")
        return cached.rates if cached is not None else None


# --- estimates artifact + non-blocking warm-up ----------------------------
#
# The interactive effort selector and the web effort cards both want INSTANT
# real time-estimates. Two pieces make that possible:
#
#   1. warm_benchmark_async(shell) -- kicked off ONCE at scan start on a daemon
#      thread so the hardware benchmark (30s-2min the first time, a no-op when
#      cached-fresh) never blocks the scan and is warm by the time the operator
#      reaches the crack step. NOT a background-JOB (no per-scan lifecycle) --
#      a hardware warm-up is a plain guarded daemon thread, deliberately NOT
#      routed through BackgroundJobRegistry.
#   2. cracking_benchmark_estimates.json -- a small per-workspace artifact
#      (per hash-mode x per effort tier) written best-effort once the benchmark
#      resolves. The WEB consumes this to render the same effort cards; the
#      shape SSOT is cracking_wordlist_policy.build_estimates_payload.

_ESTIMATES_ARTIFACT_NAME = "cracking_benchmark_estimates.json"


def load_cached_benchmark() -> dict[str, dict[str, float]] | None:
    """Return the persisted benchmark rates WITHOUT running hashcat.

    The instant, best-effort read the interactive effort selector uses so it can
    show real estimates the moment the cache is warm (freshness/TTL is not
    re-checked here -- a slightly stale rate on the same hardware is a fine
    ballpark, and a hardware change is caught by ``get_or_run_benchmark`` on the
    next real resolve). ``None`` when no cache exists yet.
    """
    record = _load_cache()
    if record is None or not record.rates:
        return None
    return record.rates


def load_cached_achieved_rates() -> dict[str, dict[str, dict[str, float]]] | None:
    """Return the persisted ACHIEVED rates without running hashcat.

    The instant read the interactive effort selector and the estimates artifact
    use, in the same shape and with the same freshness stance as
    :func:`load_cached_benchmark`: a slightly stale number on unchanged hardware
    is a fine basis for an estimate, and a hardware change is caught by the
    fingerprint check the next time a probe runs. ``None`` when nothing has been
    probed yet, which makes every estimate provisional until a pair is measured.

    The measurement METHOD is not treated so loosely: entries measured by an
    older (or unknown) derivation are not served at all, because a rate nobody
    measures any more is not a ballpark, it is a wrong number
    (:func:`current_achieved_rates`).
    """
    current = current_achieved_rates(_load_cache())
    return current or None


def _device_args_for_probe() -> list[str]:
    """``["-D", "2"]`` when a GPU is known present, else no device restriction.

    Mirrors the crack's own device selection
    (``cracking_job._gpu_only_device_args``) so the probe measures on the
    devices the crack will run on. Imported lazily to keep this module free of a
    background_jobs import at load.
    """
    try:
        from adscan_internal.services.background_jobs.cracking_job import (  # noqa: PLC0415
            _gpu_only_device_args,
        )

        return list(_gpu_only_device_args())
    except Exception as exc:  # noqa: BLE001 -- device selection is best-effort
        telemetry.capture_exception(exc)
        print_warning_debug(f"achieved-rate: device selection failed: {exc}")
        return []


def _persist_achieved_rate(
    *, mode: str, workload_key: str, device_class: str, rate: float
) -> None:
    """Merge one measured achieved rate into the persisted record.

    Writes into whatever record exists rather than demanding a fresh benchmark:
    the achieved map is independent of the ``hashcat -b`` sweep's completeness,
    and a host that never finished a sweep still deserves to keep the pairs it
    did measure. Does nothing when no record exists at all, because there is no
    fingerprint to attribute the measurement to and a record invented here
    could be mistaken for a measured hardware identity.
    """
    record = _load_cache()
    if record is None:
        print_warning_debug(
            "achieved-rate: no benchmark record to attach the measurement to"
        )
        return
    # Merge onto the entries TODAY's method measured. When the record carries an
    # older/unknown method version its entries are already not being served, so
    # this drops them rather than letting a stale number sit beside a current
    # one under a single current-version stamp.
    achieved = current_achieved_rates(record)
    achieved.setdefault(str(mode), {}).setdefault(workload_key, {})[
        str(device_class)
    ] = float(rate)
    _save_cache(
        BenchmarkRecord(
            schema_version=record.schema_version,
            fingerprint=record.fingerprint,
            device_names=record.device_names,
            measured_at=record.measured_at,
            rates=record.rates,
            complete=record.complete,
            has_gpu=record.has_gpu,
            achieved=achieved,
            achieved_method_version=_ACHIEVED_METHOD_VERSION,
        )
    )


def get_or_probe_achieved_rate(
    shell: Any,
    *,
    mode: str,
    wordlist: str,
    rule_path: str | None,
    device_class: str,
    hash_count: int | None = None,
    hash_file: str | None = None,
    domain: str | None = None,
) -> float | None:
    """The rate a real crack achieves for one workload on this machine.

    A workload is (base wordlist, rule file, number of distinct hashes). Reads
    the persisted measurement when there is one, otherwise runs ONE short real
    attack (:func:`achieved_rate_probe.run_achieved_rate_probe`) and persists
    what it measured. Lazy by design: a scan pays for the workloads it actually
    reaches, which is a handful rather than the five modes times four rungs a
    sweep would cost.

    ``hash_file`` is the file the crack will run. Supplying it is what makes the
    measurement right for a salted mode, where the number of distinct hashes
    changes the rate as much as the rule count does.

    ``domain`` is the domain the hash file belongs to. A password the probe
    recovers from the real hashes is credited to the list the probe ran, for
    that domain, before any pass can read it back from the pot
    (``context_crack_attribution.record_probe_recoveries``).

    Returns ``None`` when no probe can run (no hashcat, no device, the slot is
    held by a real crack, a probe that failed). ``None`` is the honest answer
    and the policy degrades to a provisional estimate rather than quoting the
    ``hashcat -b`` number as though it had been measured.
    """
    from adscan_internal.services.cracking.achieved_rate_probe import (  # noqa: PLC0415
        achieved_rate_key,
        run_achieved_rate_probe,
    )

    workload_key = achieved_rate_key(wordlist, rule_path, hash_count)
    cached = current_achieved_rates(_load_cache())
    existing = ((cached.get(str(mode)) or {}).get(workload_key) or {}).get(
        str(device_class)
    )
    if existing:
        return float(existing)

    if not pal_tools.capability_available("cracking_gpu").available:
        # No hashcat on this host. The John CPU backend has no equivalent
        # achieved-rate probe, so its estimate stays on the ``john --test``
        # rates and is reported provisional.
        return None

    from adscan_internal.services.hashcat_coordination import (  # noqa: PLC0415
        real_crack_pending,
    )

    # Demand is published across processes as well, so this also stands down
    # for a crack in another ADscan session rather than measuring a GPU that
    # session is using. The estimate then stays on its provisional calibration
    # and is reported as provisional, which is the honest answer.
    if real_crack_pending():
        print_info_debug(
            f"achieved-rate: a real crack wants the GPU, no probe for mode {mode} "
            f"(the estimate stays provisional)"
        )
        return None

    command_executor = getattr(shell, "run_command", None)
    if command_executor is None:
        return None

    rate = run_achieved_rate_probe(
        command_executor,
        mode=str(mode),
        wordlist=wordlist,
        rule_path=rule_path,
        hash_file=hash_file,
        device_args=_device_args_for_probe(),
        on_recovered=_probe_recovery_recorder(shell, domain, wordlist, rule_path),
    )
    if not rate:
        return None
    _persist_achieved_rate(
        mode=str(mode),
        workload_key=workload_key,
        device_class=str(device_class),
        rate=float(rate),
    )
    return float(rate)


def _probe_recovery_recorder(
    shell: Any, domain: str | None, wordlist: str, rule_path: str | None
) -> Any:
    """The ``on_recovered`` callback that credits a probe's recoveries to its list."""
    if not domain:
        return None

    def _record(recovered: dict, sources: dict) -> None:
        from adscan_internal.services.context_crack_attribution import (  # noqa: PLC0415
            record_probe_recoveries,
        )

        record_probe_recoveries(
            shell,
            str(domain),
            wordlist=wordlist,
            rule_path=rule_path,
            recovered=recovered,
            sources=sources,
        )

    return _record


def make_achieved_rate_provider(
    shell: Any,
    *,
    hash_file: str | None = None,
    domain: str | None = None,
    lane_mode: str | None = None,
) -> Any:
    """A rate provider the effort policy can call without importing this module.

    The policy is pure logic and must stay runnable with no shell (the web
    renders estimates off a persisted cache), so the lazy-probing capability is
    INJECTED as a callable rather than imported. Mirrors the cross-layer
    provider-injection pattern used for the finding catalog.

    ``hash_file`` is the file the lane is about to crack. Pass it whenever the
    caller has it: the probe then runs the operator's real hashes, which is the
    only way the measurement carries the right salt count for a salted mode, and
    a password recovered inside the probe window is credited to the list the
    probe ran (for ``domain``) and reaches the crack that follows instead of
    being discarded.

    The returned callable takes ``(mode, wordlist, rule_path, device_class,
    hash_count)`` as keywords and answers an achieved H/s or ``None``.

    ``lane_mode`` is the mode the lane's hash file holds. When it is given, a
    request for any OTHER mode answers ``None`` without running anything: a
    probe of ``-m 13100`` against an AES-256 roast file loads no hash and, worse,
    used to be how the AES lane ended up planned at RC4 speed. Pass it whenever
    ``hash_file`` is passed.
    """
    bound_mode = str(lane_mode or "").strip()

    def _provider(
        *,
        mode: str,
        wordlist: str,
        rule_path: str | None,
        device_class: str,
        hash_count: int | None = None,
    ) -> float | None:
        if bound_mode and str(mode) != bound_mode:
            print_info_debug(
                f"achieved-rate: refused a mode {mode} probe on a mode {bound_mode} hash file"
            )
            return None
        # The machine's calibration first: the crack-time estimate the operator
        # was shown was computed from it, so planning from the same numbers is
        # what keeps the quote and the run on the same rule rungs. The live
        # probe is the fallback (no calibration, or another machine's).
        try:
            from adscan_internal.services.crack_time_calibration import (  # noqa: PLC0415
                calibrated_rate_provider,
                load_current_calibration,
            )

            calibration = load_current_calibration()
            if calibration is not None and calibration.measured(str(mode)):
                calibrated = calibrated_rate_provider(calibration, str(mode))(
                    mode=str(mode),
                    wordlist=wordlist,
                    rule_path=rule_path,
                    device_class=device_class,
                    hash_count=hash_count,
                )
                if calibrated:
                    return calibrated
        except Exception as exc:  # noqa: BLE001 -- planning never breaks on the model
            telemetry.capture_exception(exc)
            print_warning_debug(f"achieved-rate: calibrated rate unavailable: {exc}")
        try:
            return get_or_probe_achieved_rate(
                shell,
                mode=mode,
                wordlist=wordlist,
                rule_path=rule_path,
                device_class=device_class,
                hash_count=hash_count,
                hash_file=hash_file,
                domain=domain,
            )
        except Exception as exc:  # noqa: BLE001 -- planning must never break
            telemetry.capture_exception(exc)
            print_warning_debug(f"achieved-rate: provider failed: {exc}")
            return None

    return _provider


def detect_gpu_present() -> bool | None:
    """Whether a usable GPU is present, from the benchmark's cached device info.

    Runs NO new hashcat probe — it reads the persisted benchmark record only, so
    a background crack can pin itself GPU-only (``-D 2``) without contending for
    the single-instance hashcat slot.

    Returns:
        ``True``  — a usable GPU is known present.
        ``False`` — the host is known CPU-only.
        ``None``  — unknown (no benchmark yet / inconclusive); the caller treats
        this as "omit ``-D``" so hashcat still runs on whatever devices exist.

    Signal order:

    1. The persisted ``has_gpu`` flag parsed from this machine's ``hashcat -I``
       enumeration during the benchmark warm-up (the direct device signal).
    2. Legacy records (written before ``has_gpu`` existed): infer from the
       measured GPU rates — a positive ``-D 2`` H/s for ANY mode proves a usable
       GPU (the sweep literally ran on it); a COMPLETE sweep with no GPU rate
       anywhere means GPU-absent; an incomplete legacy record is inconclusive.
    """
    record = _load_cache()
    if record is None:
        return None
    if record.has_gpu is not None:
        return bool(record.has_gpu)
    if not record.rates:
        return None
    if any(
        float((vals or {}).get("gpu", 0) or 0) > 0 for vals in record.rates.values()
    ):
        return True
    return False if record.complete else None


def write_benchmark_estimates(
    shell: Any, benchmark: dict[str, dict[str, float]] | None
) -> None:
    """Persist ``cracking_benchmark_estimates.json`` into the workspace.

    Best-effort: a missing workspace dir or any write/serialisation error is
    swallowed + telemetered, never raised. ``benchmark`` is the measured rates
    map (``None`` still writes a provisional artifact from calibration).
    """
    try:
        from adscan_core.paths import get_adscan_home  # noqa: PLC0415
        from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
            build_estimates_payload,
        )

        ws_dir = getattr(shell, "current_workspace_dir", None)
        if not ws_dir:
            return

        record = _load_cache()
        hardware_label = (
            ", ".join(record.device_names)
            if record is not None and record.device_names
            else "unknown"
        )
        wordlists_dir = str(get_adscan_home() / "wordlists")
        payload = build_estimates_payload(
            benchmark,
            wordlists_dir=wordlists_dir,
            hardware_label=hardware_label,
            # Whatever achieved rates have already been probed sharpen the
            # artifact; the warm-up never probes new pairs itself, because a
            # pair is only worth a short real attack once some lane is about to
            # run it.
            achieved=(current_achieved_rates(record) or None),
        )
        payload["generated_at"] = _utcnow_iso()

        out_path = Path(ws_dir) / _ESTIMATES_ARTIFACT_NAME
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    except Exception as exc:  # noqa: BLE001 -- artifact write is best-effort
        telemetry.capture_exception(exc)
        print_warning_debug(f"benchmark: estimates artifact not written: {exc}")


def _warm_benchmark_worker(shell: Any) -> None:
    """Daemon-thread body: resolve the benchmark (no-op when fresh) and write the
    estimates artifact. NEVER prints/prompts; best-effort throughout.

    The whole body runs inside ``background_console_context`` so the ``hashcat
    -b`` / ``hashcat -I`` subprocess chatter (``run_command`` DEBUG lines) can
    never paint the live console mid-scan or collide with an interactive prompt
    -- it is telemetered + deferred for the foreground to flush instead.

    The failure handler is INSIDE that context, not around it. An ``except``
    wrapped around the ``with`` runs after ``__exit__`` has already dropped the
    background marker, so its own output would paint LIVE from this worker
    thread -- exactly the collision the context exists to prevent.
    """
    from adscan_core.rich_output import background_console_context  # noqa: PLC0415

    with background_console_context("benchmark-warmup"):
        try:
            rates = get_or_run_benchmark(shell)
            write_benchmark_estimates(shell, rates)
            # The machine-level crack-time estimates (CLI table, web panel):
            # records what this machine looks like now and rebuilds the set
            # from its calibration, or leaves it stale when the hardware changed.
            from adscan_internal.services.crack_time_calibration import (  # noqa: PLC0415
                refresh_estimate_set,
            )

            refresh_estimate_set(shell)
        except Exception as exc:  # noqa: BLE001 -- warm-up failure is never fatal
            telemetry.capture_exception(exc)
            print_warning_debug(f"benchmark: warm-up failed: {exc}")


def warm_benchmark_async(shell: Any) -> None:
    """Kick off the hardware benchmark warm-up on a daemon thread, once.

    Idempotent + safe to call from multiple scan-entry points: a per-shell guard
    (``_benchmark_warmup_started``) makes every call after the first a no-op.
    Never blocks the scan, never prints/prompts from the thread, and swallows
    every error (a warm-up failure must never break a scan). The thread itself
    no-ops fast when the cache is already fresh (``get_or_run_benchmark`` returns
    the cached rates without running ``hashcat -b``).
    """
    try:
        if getattr(shell, "_benchmark_warmup_started", False):
            return
        setattr(shell, "_benchmark_warmup_started", True)
        thread = threading.Thread(
            target=_warm_benchmark_worker,
            args=(shell,),
            name="benchmark-warmup",
            daemon=True,
        )
        thread.start()
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


__all__ = [
    "BENCHMARK_MODES",
    "BenchmarkRecord",
    "extract_device_names",
    "probe_reports_gpu",
    "compute_fingerprint",
    "compute_john_fingerprint",
    "current_achieved_rates",
    "detect_gpu_present",
    "is_fresh",
    "get_or_probe_achieved_rate",
    "get_or_run_benchmark",
    "load_cached_achieved_rates",
    "load_cached_benchmark",
    "make_achieved_rate_provider",
    "write_benchmark_estimates",
    "warm_benchmark_async",
]
