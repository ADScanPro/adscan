"""Crack-time estimates: the contract the engine, the CLI and the web share.

What a client is shown before choosing a cracking effort: for each hash type
ADscan cracks and each effort level (``fast`` / ``balanced`` / ``thorough``), an
approximate wall-clock RANGE on the hardware of the machine that runs the scan,
with the device it was measured on, when, whether the measurement still
describes this machine, and, on a CPU-only machine, how much a GPU would help.

Three layers, and this module is the middle one:

* **The model** (engine, ``adscan_internal``) turns a calibration of this
  machine into numbers: ``services/crack_time_calibration.py``
  (``method_version="calibrated-1"``), designed from the measurement in
  ``docs/superpowers/specs/2026-11-19-crack-time-estimate-measurement.md``.
  A set the earlier interim adapter wrote (``"interim"``, the effort engine's
  ``hashcat -b`` estimate) reads as nothing measured.
* **The contract** (here): :class:`CrackTimeEstimate` per (hash mode x level),
  grouped in a :class:`CrackTimeEstimateSet`, persisted in the ADscan STATE
  directory (a property of the machine, never of a workspace), plus the one
  function that scales a range to N hashes and the one view both surfaces
  render, so the CLI and the web word the same estimate identically.
* **The surfaces**: the CLI effort selector and ``benchmark estimates``; the
  web panel beside the effort setting (``GET /api/v1/cracking/estimates``).

Dependency-light by design (stdlib only): the web backend and the host Celery
worker import it, and neither can import the engine.

Honesty rules the contract encodes, so no surface can drop them:

* A range, never a point. ``low_seconds`` / ``high_seconds``.
* ``calibration_state`` is ``measured``, ``not_measured`` (no number exists and
  none is invented) or ``stale`` (the hardware, hashcat or driver changed since
  the measurement: the number describes another machine).
* A salted mode scales linearly with the number of hashes loaded
  (``per_hash_scaling="linear"``); NT does not (``"flat"``). The stored range is
  for :data:`REFERENCE_HASH_COUNT` hashes; :func:`range_for_hashes` scales it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence

#: Minutes per pass of a measurement in passes (the appliance's automatic one
#: and the console's Re-measure): the worker runs one scan at a time, so a scan
#: started meanwhile waits at most one pass. Shared by the worker and the web.
CALIBRATION_PASS_MINUTES = 15

#: Version of the persisted document's SHAPE.
SCHEMA_VERSION = 1

#: The model that produced the numbers. ``interim`` was the effort engine's
#: own estimate wrapped in this contract (sets written before the calibrated
#: model still carry it, and every surface says so); ``calibrated-1`` is the
#: measured model (``adscan_internal/services/crack_time_calibration.py``).
METHOD_INTERIM = "interim"
METHOD_CALIBRATED = "calibrated-1"

#: Effort levels, in display order. Mirrors ``cracking_wordlist_policy.EFFORT_LEVELS``
#: and ``scan_policy.settings.CRACKING_EFFORT_*`` (drift-locked by test).
EFFORT_LEVELS: tuple[str, ...] = ("fast", "balanced", "thorough")
LEVEL_LABELS: dict[str, str] = {
    "fast": "Fast",
    "balanced": "Balanced",
    "thorough": "Thorough",
}

#: Wordlist profiles (``scan_policy.settings.CRACKING_WORDLIST_*``). The effort
#: ladder runs on a different base list for each, so an estimate is per profile.
WORDLIST_REAL_WORLD = "real_world"
WORDLIST_ROCKYOU = "rockyou"
WORDLIST_PROFILES: tuple[str, ...] = (WORDLIST_REAL_WORLD, WORDLIST_ROCKYOU)

STATE_MEASURED = "measured"
STATE_NOT_MEASURED = "not_measured"
STATE_STALE = "stale"
CALIBRATION_STATES: tuple[str, ...] = (STATE_MEASURED, STATE_NOT_MEASURED, STATE_STALE)
CALIBRATION_STATE_LABELS: dict[str, str] = {
    STATE_MEASURED: "Measured",
    STATE_NOT_MEASURED: "Not measured",
    STATE_STALE: "Stale",
}

SCALING_FLAT = "flat"
SCALING_LINEAR = "linear"

#: How the rate behind a number was obtained. ``workload``: a real crack of the
#: same wordlist and rules was timed on this machine. ``device_benchmark``: only
#: the device's synthetic benchmark exists, which overstates a real crack, so
#: the range is wide. ``none``: nothing measured.
RATE_BASIS_WORKLOAD = "workload"
RATE_BASIS_DEVICE_BENCHMARK = "device_benchmark"
RATE_BASIS_NONE = "none"

DEVICE_GPU = "gpu"
DEVICE_CPU = "cpu"
DEVICE_UNKNOWN = "unknown"

#: The number of hashes a stored range describes.
REFERENCE_HASH_COUNT = 1


@dataclass(frozen=True)
class HashModeSpec:
    """One hash type the estimate covers."""

    mode: str
    label: str
    salted: bool


#: The hash types a client is shown, in display order. ``salted`` mirrors
#: ``achieved_rate_probe._MODE_IS_SALTED`` (drift-locked by test).
ESTIMATE_MODES: tuple[HashModeSpec, ...] = (
    HashModeSpec("1000", "NT hash", False),
    HashModeSpec("5500", "NetNTLMv1", True),
    HashModeSpec("5600", "NetNTLMv2", True),
    HashModeSpec("13100", "Kerberoast (RC4)", True),
    HashModeSpec("19700", "Kerberoast (AES)", True),
    HashModeSpec("18200", "AS-REP roast (RC4)", True),
)
_MODE_SPECS: dict[str, HashModeSpec] = {spec.mode: spec for spec in ESTIMATE_MODES}


def mode_label(mode: str) -> str:
    """Client label for a hashcat mode (the mode id when it is not covered)."""
    spec = _MODE_SPECS.get(str(mode))
    return spec.label if spec else str(mode)


# --------------------------------------------------------------------------- #
# Contract
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class CrackTimeEstimate:
    """The wall-clock range for one (hash mode x effort level) on this machine.

    ``low_seconds`` / ``high_seconds`` describe :data:`REFERENCE_HASH_COUNT`
    hashes. ``fixed_low_seconds`` / ``fixed_high_seconds`` are the part of that
    range that does NOT grow with the number of hashes (start-up, the cost of
    feeding candidates); the remainder grows linearly for a salted mode. The
    interim model has no such split and leaves them at zero.

    ``None`` bounds mean no number exists (``calibration_state`` is
    ``not_measured``).
    """

    mode: str
    level: str
    calibration_state: str
    per_hash_scaling: str
    low_seconds: Optional[float] = None
    high_seconds: Optional[float] = None
    fixed_low_seconds: float = 0.0
    fixed_high_seconds: float = 0.0
    rate_basis: str = RATE_BASIS_NONE
    wordlist_profile: str = WORDLIST_REAL_WORLD
    #: What the job runs, in a client's words ("best64 rules, then OneRule
    #: rules"); empty when the model does not know.
    rule_set: str = ""

    @property
    def has_range(self) -> bool:
        return self.low_seconds is not None and self.high_seconds is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "level": self.level,
            "calibration_state": self.calibration_state,
            "per_hash_scaling": self.per_hash_scaling,
            "low_seconds": self.low_seconds,
            "high_seconds": self.high_seconds,
            "fixed_low_seconds": self.fixed_low_seconds,
            "fixed_high_seconds": self.fixed_high_seconds,
            "rate_basis": self.rate_basis,
            "wordlist_profile": self.wordlist_profile,
            "rule_set": self.rule_set,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CrackTimeEstimate":
        state = str(data.get("calibration_state") or STATE_NOT_MEASURED)
        if state not in CALIBRATION_STATES:
            state = STATE_NOT_MEASURED
        scaling = str(data.get("per_hash_scaling") or SCALING_LINEAR)
        if scaling not in (SCALING_FLAT, SCALING_LINEAR):
            scaling = SCALING_LINEAR
        low = _optional_seconds(data.get("low_seconds"))
        high = _optional_seconds(data.get("high_seconds"))
        if low is None or high is None:
            low = high = None
            if state != STATE_STALE:
                state = STATE_NOT_MEASURED
        return cls(
            mode=str(data.get("mode") or ""),
            level=str(data.get("level") or ""),
            calibration_state=state,
            per_hash_scaling=scaling,
            low_seconds=low,
            high_seconds=high,
            fixed_low_seconds=_optional_seconds(data.get("fixed_low_seconds")) or 0.0,
            fixed_high_seconds=_optional_seconds(data.get("fixed_high_seconds")) or 0.0,
            rate_basis=str(data.get("rate_basis") or RATE_BASIS_NONE),
            wordlist_profile=str(data.get("wordlist_profile") or WORDLIST_REAL_WORLD),
            rule_set=str(data.get("rule_set") or ""),
        )


def _optional_seconds(value: Any) -> Optional[float]:
    if value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number != number or number < 0:  # NaN or negative
        return None
    return number


def range_for_hashes(
    estimate: CrackTimeEstimate, hash_count: Optional[int]
) -> Optional[tuple[float, float]]:
    """The range for ``hash_count`` hashes, or ``None`` when no number exists.

    ``flat``: the count does not change the cost (an unsalted hash is tested
    against every loaded hash in one pass). ``linear``: the per-hash part of the
    range grows with the count, the fixed part does not. A missing or
    non-positive count is read as :data:`REFERENCE_HASH_COUNT`.
    """
    if not estimate.has_range:
        return None
    low = float(estimate.low_seconds or 0.0)
    high = float(estimate.high_seconds or 0.0)
    try:
        count = int(hash_count) if hash_count is not None else REFERENCE_HASH_COUNT
    except (TypeError, ValueError):
        count = REFERENCE_HASH_COUNT
    count = max(REFERENCE_HASH_COUNT, count)
    if estimate.per_hash_scaling == SCALING_FLAT or count == REFERENCE_HASH_COUNT:
        return (low, high)
    fixed_low = min(estimate.fixed_low_seconds, low)
    fixed_high = min(estimate.fixed_high_seconds, high)
    factor = count / REFERENCE_HASH_COUNT
    return (
        fixed_low + (low - fixed_low) * factor,
        fixed_high + (high - fixed_high) * factor,
    )


@dataclass(frozen=True)
class EstimateDevice:
    """The compute device the numbers describe."""

    kind: str = DEVICE_UNKNOWN
    name: str = ""

    @property
    def label(self) -> str:
        if self.kind == DEVICE_GPU:
            if not self.name:
                return "GPU"
            return self.name if "gpu" in self.name.lower() else f"{self.name} (GPU)"
        if self.kind == DEVICE_CPU:
            return f"{self.name} (CPU only)" if self.name else "CPU only"
        return "Unknown device"

    @property
    def tag(self) -> str:
        """The short per-row tag: ``GPU · <card>`` / ``CPU · <processor>``."""
        if self.kind == DEVICE_GPU:
            return f"GPU · {self.name}" if self.name else "GPU"
        if self.kind == DEVICE_CPU:
            return f"CPU · {self.name}" if self.name else "CPU"
        return "Unknown device"

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "name": self.name}

    @classmethod
    def from_dict(cls, data: Any) -> "EstimateDevice":
        if not isinstance(data, Mapping):
            return cls()
        kind = str(data.get("kind") or DEVICE_UNKNOWN)
        if kind not in (DEVICE_GPU, DEVICE_CPU, DEVICE_UNKNOWN):
            kind = DEVICE_UNKNOWN
        return cls(kind=kind, name=str(data.get("name") or ""))


@dataclass(frozen=True)
class GpuComparison:
    """How much faster a reference GPU cracked the covered modes than a CPU.

    Carried only when the device is a CPU, so the recommendation to install a
    GPU comes with figures. ``reference`` names where the factors come from.
    """

    speedup_low: float
    speedup_high: float
    reference: str
    #: The factor per hash mode (reference GPU rate / this machine's rate on
    #: the same work), so a recommendation can quote one hash type both ways.
    per_mode: Mapping[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "speedup_low": self.speedup_low,
            "speedup_high": self.speedup_high,
            "reference": self.reference,
            "per_mode": dict(self.per_mode),
        }

    @classmethod
    def from_dict(cls, data: Any) -> Optional["GpuComparison"]:
        if not isinstance(data, Mapping):
            return None
        low = _optional_seconds(data.get("speedup_low"))
        high = _optional_seconds(data.get("speedup_high"))
        if not low or not high:
            return None
        per_mode: dict[str, float] = {}
        for mode, factor in (data.get("per_mode") or {}).items():
            value = _optional_seconds(factor)
            if value:
                per_mode[str(mode)] = value
        return cls(
            speedup_low=low,
            speedup_high=high,
            reference=str(data.get("reference") or ""),
            per_mode=per_mode,
        )


@dataclass(frozen=True)
class HardwareFingerprint:
    """What a calibration is valid for: the devices, hashcat and the driver."""

    devices: tuple[str, ...] = ()
    cracker_version: str = ""
    driver_versions: tuple[str, ...] = ()

    @property
    def digest(self) -> str:
        return compute_hardware_fingerprint(
            self.devices, self.cracker_version, self.driver_versions
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "devices": list(self.devices),
            "cracker_version": self.cracker_version,
            "driver_versions": list(self.driver_versions),
            "digest": self.digest,
        }

    @classmethod
    def from_dict(cls, data: Any) -> Optional["HardwareFingerprint"]:
        if not isinstance(data, Mapping):
            return None
        return cls(
            devices=tuple(str(d) for d in (data.get("devices") or ()) if str(d)),
            cracker_version=str(data.get("cracker_version") or ""),
            driver_versions=tuple(
                str(d) for d in (data.get("driver_versions") or ()) if str(d)
            ),
        )


def compute_hardware_fingerprint(
    devices: Iterable[str], cracker_version: str, driver_versions: Iterable[str]
) -> str:
    """Stable digest of (devices, cracker version, driver versions).

    Order-independent within each part. A change to any part makes a
    calibration ``stale``: a new driver or hashcat release can move the
    achieved rate as much as a new card.
    """
    devs = "|".join(sorted({str(d).strip() for d in devices if str(d).strip()}))
    drivers = "|".join(
        sorted({str(d).strip() for d in driver_versions if str(d).strip()})
    )
    raw = f"devices={devs};cracker={str(cracker_version or '').strip()};drivers={drivers}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


_DRIVER_LINE_RE = re.compile(r"Driver\.Version\.*:\s*(.+)")


def parse_driver_versions(probe_text: str) -> tuple[str, ...]:
    """Every ``Driver.Version...: <v>`` value in ``hashcat -I`` output."""
    if not probe_text:
        return ()
    found = {
        match.group(1).strip()
        for line in probe_text.splitlines()
        if (match := _DRIVER_LINE_RE.search(line)) and match.group(1).strip()
    }
    return tuple(sorted(found))


@dataclass(frozen=True)
class CrackTimeEstimateSet:
    """Every estimate for this machine, from one calibration."""

    method_version: str
    device: EstimateDevice
    estimates: tuple[CrackTimeEstimate, ...]
    calibrated_at: Optional[str] = None
    fingerprint: Optional[HardwareFingerprint] = None
    gpu_comparison: Optional[GpuComparison] = None
    reference_hash_count: int = REFERENCE_HASH_COUNT
    schema_version: int = SCHEMA_VERSION
    #: The device each hash type was measured on, when the calibration stamped
    #: it. A mode absent here was measured on :attr:`device` (a set written
    #: before the field existed reads every row that way).
    measured_on: Mapping[str, EstimateDevice] = field(default_factory=dict)

    def device_for(self, mode: str) -> EstimateDevice:
        """The device ``mode``'s numbers were measured on."""
        return self.measured_on.get(str(mode)) or self.device

    def get(
        self, mode: str, level: str, *, wordlist_profile: str = WORDLIST_REAL_WORLD
    ) -> Optional[CrackTimeEstimate]:
        for est in self.estimates:
            if (
                est.mode == str(mode)
                and est.level == level
                and est.wordlist_profile == wordlist_profile
            ):
                return est
        return None

    @property
    def calibration_state(self) -> str:
        """The set's overall state: stale wins, then measured, else not measured."""
        states = {est.calibration_state for est in self.estimates}
        if STATE_STALE in states:
            return STATE_STALE
        if STATE_MEASURED in states:
            return STATE_MEASURED
        return STATE_NOT_MEASURED

    def mark_stale(self) -> "CrackTimeEstimateSet":
        """The same numbers, flagged as describing another machine."""
        return replace(
            self,
            estimates=tuple(
                replace(est, calibration_state=STATE_STALE)
                if est.calibration_state == STATE_MEASURED
                else est
                for est in self.estimates
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "method_version": self.method_version,
            "device": self.device.to_dict(),
            "calibrated_at": self.calibrated_at,
            "fingerprint": self.fingerprint.to_dict() if self.fingerprint else None,
            "gpu_comparison": self.gpu_comparison.to_dict() if self.gpu_comparison else None,
            "reference_hash_count": self.reference_hash_count,
            "estimates": [est.to_dict() for est in self.estimates],
            "measured_on": {mode: dev.to_dict() for mode, dev in self.measured_on.items()},
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CrackTimeEstimateSet":
        estimates = tuple(
            CrackTimeEstimate.from_dict(item)
            for item in (data.get("estimates") or ())
            if isinstance(item, Mapping)
        )
        try:
            reference = int(data.get("reference_hash_count") or REFERENCE_HASH_COUNT)
        except (TypeError, ValueError):
            reference = REFERENCE_HASH_COUNT
        return cls(
            method_version=str(data.get("method_version") or METHOD_INTERIM),
            device=EstimateDevice.from_dict(data.get("device")),
            estimates=estimates,
            calibrated_at=(str(data["calibrated_at"]) if data.get("calibrated_at") else None),
            fingerprint=HardwareFingerprint.from_dict(data.get("fingerprint")),
            gpu_comparison=GpuComparison.from_dict(data.get("gpu_comparison")),
            reference_hash_count=reference,
            schema_version=int(data.get("schema_version") or SCHEMA_VERSION),
            measured_on=_measured_on_from_dict(data.get("measured_on")),
        )


def _measured_on_from_dict(data: Any) -> dict[str, EstimateDevice]:
    """``{mode: EstimateDevice}`` from a persisted ``measured_on`` (absent: empty)."""
    if not isinstance(data, Mapping):
        return {}
    devices: dict[str, EstimateDevice] = {}
    for mode, value in data.items():
        device = EstimateDevice.from_dict(value)
        if device.kind != DEVICE_UNKNOWN:
            devices[str(mode)] = device
    return devices


def measured_on_from_dict(data: Any) -> dict[str, EstimateDevice]:
    """Public reader for a ``measured_on`` block (the engine's calibration uses it)."""
    return _measured_on_from_dict(data)


# --------------------------------------------------------------------------- #
# Persistence (machine state, never a workspace)
# --------------------------------------------------------------------------- #

#: Overrides the directory (the web backend reads a read-only bind mount).
ENV_CRACK_TIME_DIR = "ADSCAN_CRACK_TIME_DIR"
ESTIMATES_FILENAME = "estimates.json"
OBSERVED_FILENAME = "observed_hardware.json"
STATUS_FILENAME = "calibration_status.json"

CALIBRATION_RUNNING = "running"
CALIBRATION_DONE = "done"
CALIBRATION_FAILED = "failed"
CALIBRATION_QUEUED = "queued"
#: An administrator stopped the measurement, or its engine was stopped from
#: outside. Not a failure: the hash types it measured are in use, and the next
#: measurement (Re-measure, or the next start) continues it.
CALIBRATION_STOPPED = "stopped"
#: Redis key the console sets to stop a measurement (the backend reads the
#: state directory read-only, so it cannot write the yield request itself).
#: The worker turns it into the yield request and ends the chain.
CALIBRATION_STOP_REQUEST_KEY = "adscan:crack_time:stop_request"
#: Reasons a pass is asked to step aside.
YIELD_REASON_ASSESSMENT = "assessment"
YIELD_REASON_OPERATOR = "operator"


def crack_time_dir() -> Path:
    """``<ADscan state>/crack_time`` (``~/.adscan/state/crack_time`` on Linux)."""
    explicit = os.getenv(ENV_CRACK_TIME_DIR, "").strip()
    if explicit:
        return Path(explicit)
    from adscan_core.path_utils import get_adscan_state_dir  # noqa: PLC0415

    return get_adscan_state_dir() / "crack_time"


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def _read_json(path: Path) -> Optional[dict[str, Any]]:
    try:
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def write_json_document(path: Path, payload: Mapping[str, Any]) -> None:
    """Write a crack-time document atomically (shared with the engine's model)."""
    _write_json(path, payload)


def read_json_document(path: Path) -> Optional[dict[str, Any]]:
    """Read a crack-time document; ``None`` when absent or unreadable."""
    return _read_json(path)


def save_estimate_set(
    estimate_set: CrackTimeEstimateSet, *, directory: Optional[Path] = None
) -> Path:
    """Persist the set atomically. Raises ``OSError`` on a write failure."""
    path = (directory or crack_time_dir()) / ESTIMATES_FILENAME
    _write_json(path, estimate_set.to_dict())
    return path


@dataclass(frozen=True)
class HostGpuObservation:
    """Whether the machine that runs ADscan has a GPU, as an engine run last saw it.

    The engine's own device probe sees only what its container was given, so a
    machine whose GPU the run did not get would read as CPU-only. The launcher
    closes that gap: it forwards its degradation code when it withheld a GPU
    (``ADSCAN_GPU_DEGRADED``) and ``ADSCAN_HOST_GPU`` when the host has a GPU
    the run did not get for another reason. Recorded beside the observed
    fingerprint (never part of its digest), read by every surface that draws
    the crack-time table.

    Attributes:
        present: The machine has a GPU.
        name: Its name, when known.
        run_had_gpu: The run that observed it cracked on it (re-measuring will
            use it).
        degraded_code: The launcher's ``adscan_core.gpu_runtime`` code when it
            withheld the GPU, else "".
    """

    present: bool = False
    name: str = ""
    run_had_gpu: bool = False
    degraded_code: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "present": self.present,
            "name": self.name,
            "run_had_gpu": self.run_had_gpu,
            "degraded_code": self.degraded_code,
        }

    @classmethod
    def from_dict(cls, data: Any) -> Optional["HostGpuObservation"]:
        if not isinstance(data, Mapping):
            return None
        return cls(
            present=bool(data.get("present")),
            name=str(data.get("name") or ""),
            run_had_gpu=bool(data.get("run_had_gpu")),
            degraded_code=str(data.get("degraded_code") or ""),
        )


def observe_host_gpu(
    *, run_has_gpu: bool, run_gpu_name: str = "", env: Optional[Mapping[str, str]] = None
) -> HostGpuObservation:
    """What this run can say about the machine's GPU (see :class:`HostGpuObservation`)."""
    from adscan_core.gpu_runtime import (  # noqa: PLC0415
        ENV_GPU_DEGRADED,
        ENV_HOST_GPU,
        is_degraded_code,
        parse_host_gpu,
    )

    source = os.environ if env is None else env
    if run_has_gpu:
        return HostGpuObservation(present=True, name=str(run_gpu_name or ""), run_had_gpu=True)
    code = str(source.get(ENV_GPU_DEGRADED, "") or "").strip().lower()
    forwarded = parse_host_gpu(source.get(ENV_HOST_GPU))
    if is_degraded_code(code):
        return HostGpuObservation(present=True, name=forwarded or "", degraded_code=code)
    if forwarded is not None:
        return HostGpuObservation(present=True, name=forwarded)
    return HostGpuObservation()


_HOST_GPU_KEY = "host_gpu"


def record_observed_fingerprint(
    fingerprint: HardwareFingerprint,
    *,
    directory: Optional[Path] = None,
    host_gpu: Optional[HostGpuObservation] = None,
) -> None:
    """Record what this machine looks like NOW (read back by :func:`load_estimate_set`).

    ``host_gpu`` rides in the same document under its own key; the fingerprint
    reader ignores it, so it never moves the digest a calibration is checked
    against.
    """
    payload = fingerprint.to_dict()
    payload["observed_at"] = utc_now_iso()
    if host_gpu is not None:
        payload[_HOST_GPU_KEY] = host_gpu.to_dict()
    _write_json((directory or crack_time_dir()) / OBSERVED_FILENAME, payload)


def load_host_gpu_observation(*, directory: Optional[Path] = None) -> Optional[HostGpuObservation]:
    """The machine's GPU as last observed by an engine run, or ``None`` (never recorded)."""
    data = _read_json((directory or crack_time_dir()) / OBSERVED_FILENAME) or {}
    return HostGpuObservation.from_dict(data.get(_HOST_GPU_KEY))


def load_observed_fingerprint(*, directory: Optional[Path] = None) -> Optional[HardwareFingerprint]:
    return HardwareFingerprint.from_dict(_read_json((directory or crack_time_dir()) / OBSERVED_FILENAME))


def load_estimate_set(*, directory: Optional[Path] = None) -> Optional[CrackTimeEstimateSet]:
    """The persisted set, marked ``stale`` when this machine changed since.

    Stale when the most recently observed fingerprint differs from the one the
    set was calibrated on, or when the set's shape is from another schema. A
    missing or unreadable file is ``None`` (nothing has been measured).
    """
    base = directory or crack_time_dir()
    data = _read_json(base / ESTIMATES_FILENAME)
    if data is None:
        return None
    try:
        estimate_set = CrackTimeEstimateSet.from_dict(data)
    except Exception:  # noqa: BLE001 -- a corrupt document reads as nothing measured
        return None
    if estimate_set.method_version == METHOD_INTERIM:
        # Quoted from the device benchmark, which overstated a real crack by
        # up to 19x and quoted one tier of the job: not a measurement.
        return None
    if estimate_set.schema_version != SCHEMA_VERSION:
        return estimate_set.mark_stale()
    observed = load_observed_fingerprint(directory=base)
    if (
        observed is not None
        and estimate_set.fingerprint is not None
        and observed.digest != estimate_set.fingerprint.digest
    ):
        return estimate_set.mark_stale()
    return estimate_set


def write_calibration_status(
    state: str,
    *,
    message: str = "",
    started_at: Optional[str] = None,
    directory: Optional[Path] = None,
    passes: Optional[Mapping[str, Any]] = None,
) -> None:
    """Record the progress of a calibration run (written by whoever runs it).

    ``passes`` marks a measurement that runs as a chain of bounded passes (the
    appliance's automatic one): ``pass_minutes``, ``measured``, ``declared``,
    ``remaining`` and ``paused_for_scan``. Every write of the chain carries it,
    so the status a client sees stays "measuring" from the first pass to the
    last, with no "finished" in between, and the worker reads ``remaining`` to
    decide whether another pass follows.
    """
    payload: dict[str, Any] = {"state": state, "message": message, "updated_at": utc_now_iso()}
    if started_at:
        payload["started_at"] = started_at
    if passes:
        payload["passes"] = dict(passes)
    _write_json((directory or crack_time_dir()) / STATUS_FILENAME, payload)


def calibration_passes_remaining(status: Optional[Mapping[str, Any]]) -> int:
    """How many hash types a chained measurement still has to measure (0 if none)."""
    passes = (status or {}).get("passes")
    if not isinstance(passes, Mapping):
        return 0
    try:
        return max(0, int(passes.get("remaining") or 0))
    except (TypeError, ValueError):
        return 0


def load_calibration_status(*, directory: Optional[Path] = None) -> Optional[dict[str, Any]]:
    return _read_json((directory or crack_time_dir()) / STATUS_FILENAME)


#: Written by the platform's worker when an assessment starts while a pass of
#: the automatic measurement runs (the pass runs on the background worker, so
#: it no longer holds the scan back, and must not measure beside it either).
#: The engine reads it between samples and ends the pass at once; the modes it
#: finished are saved and the worker queues the rest behind the assessment.
#: An administrator's Stop (``CALIBRATION_STOP_REQUEST_KEY``) ends the pass the
#: same way, and then the worker ends the chain instead of queuing it again.
YIELD_REQUEST_FILENAME = "calibration_yield_request.json"


def request_calibration_yield(reason: str = "assessment", *, directory: Optional[Path] = None) -> None:
    """Ask a running measurement pass to step aside (best-effort, never raises)."""
    try:
        _write_json(
            (directory or crack_time_dir()) / YIELD_REQUEST_FILENAME,
            {"reason": str(reason), "requested_at": utc_now_iso()},
        )
    except OSError:
        pass


def clear_calibration_yield_request(*, directory: Optional[Path] = None) -> None:
    """Withdraw a yield request (before a pass starts, and after it ends)."""
    try:
        ((directory or crack_time_dir()) / YIELD_REQUEST_FILENAME).unlink(missing_ok=True)
    except OSError:
        pass


def calibration_yield_requested(*, directory: Optional[Path] = None) -> bool:
    """Whether a measurement pass has been asked to step aside. Cheap: one stat."""
    try:
        return ((directory or crack_time_dir()) / YIELD_REQUEST_FILENAME).is_file()
    except OSError:
        return False


def calibration_yield_reason(*, directory: Optional[Path] = None) -> str:
    """Why a pass was asked to step aside (``assessment``, ``operator``), or ``""``."""
    data = _read_json((directory or crack_time_dir()) / YIELD_REQUEST_FILENAME) or {}
    return str(data.get("reason") or "")


#: Where the recovery service runs the measurement (spec 2026-12-09 section
#: 8.2), the console's Re-measure reaches it as this file: the service has no
#: network and no Redis, so the platform's worker writes it in the state
#: directory both share. The service reads it when idle, runs the chained
#: measurement in its own passes and removes it. The console's Stop reaches the
#: running pass as the yield request with :data:`YIELD_REASON_OPERATOR`.
SERVICE_REQUEST_FILENAME = "calibration_service_request.json"


def request_service_calibration(
    *, remeasure: bool, requested_by: str = "", directory: Optional[Path] = None
) -> None:
    """Hand a measurement request to the recovery service (written by the worker)."""
    _write_json(
        (directory or crack_time_dir()) / SERVICE_REQUEST_FILENAME,
        {"remeasure": bool(remeasure), "requested_by": str(requested_by or ""), "requested_at": utc_now_iso()},
    )


def service_calibration_request(*, directory: Optional[Path] = None) -> Optional[dict[str, Any]]:
    """The pending request for the recovery service, or ``None``."""
    return _read_json((directory or crack_time_dir()) / SERVICE_REQUEST_FILENAME)


def clear_service_calibration_request(*, directory: Optional[Path] = None) -> None:
    try:
        ((directory or crack_time_dir()) / SERVICE_REQUEST_FILENAME).unlink(missing_ok=True)
    except OSError:
        pass


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


# --------------------------------------------------------------------------- #
# Wording (shared by the CLI and the web)
# --------------------------------------------------------------------------- #


def format_duration(seconds: float) -> str:
    """``"under 1 s"``, ``"40 s"``, ``"12 min"``, ``"2.5 h"``, ``"3.1 days"``."""
    secs = max(0.0, float(seconds))
    if secs < 1:
        return "under 1 s"
    if secs < 60:
        return f"{round(secs)} s"
    if secs < 3600:
        return f"{max(1, round(secs / 60))} min"
    if secs < 86400:
        return f"{_one_decimal(secs / 3600)} h"
    return f"{_one_decimal(secs / 86400)} days"


def _one_decimal(value: float) -> str:
    """``2.5`` / ``2`` (never ``2.0``) below ten, a whole number above."""
    if value >= 10:
        return str(round(value))
    return f"{value:.1f}".rstrip("0").rstrip(".")


def _split_unit(text: str) -> tuple[str, str]:
    number, _, unit = text.partition(" ")
    return number, unit


def format_duration_range(low: float, high: float) -> str:
    """``"3 to 8 min"`` when both ends share a unit, else ``"40 s to 2 min"``.

    Words rather than a dash: the range reads the same in a terminal, a screen
    reader and the copy guard every client-facing string passes.
    """
    low_text = format_duration(min(low, high))
    high_text = format_duration(max(low, high))
    if low_text == high_text:
        return low_text if low_text == "under 1 s" else f"about {low_text}"
    if low_text == "under 1 s":
        return f"up to {high_text}"
    low_num, low_unit = _split_unit(low_text)
    high_num, high_unit = _split_unit(high_text)
    if low_unit == high_unit:
        return f"{low_num} to {high_num} {high_unit}"
    return f"{low_text} to {high_text}"


#: Short client copy, one place.
INTERIM_METHOD_NOTE = (
    "Estimate method being calibrated. Treat these ranges as a guide, not a promise."
)
NOT_MEASURED_LABEL = "Not measured"
PER_HASH_NOTE = "per hash"
SCALING_NOTE = (
    "Salted hash types are timed per hash and take longer the more hashes a crack "
    "loads. NT hashes take the same time however many there are."
)


def gpu_recommendation(estimate_set: Optional[CrackTimeEstimateSet]) -> Optional[str]:
    """The recommendation to install a GPU, with figures, on a CPU-only machine."""
    if estimate_set is None or estimate_set.device.kind != DEVICE_CPU:
        return None
    example = _cpu_example(estimate_set)
    comparison = estimate_set.gpu_comparison
    parts = ["No GPU was found, so cracking runs on this machine's CPU."]
    if example is not None:
        label, level, text, mode, low, high = example
        parts.append(f"{LEVEL_LABELS[level]} on one {label} hash takes {text} here.")
        factor = (comparison.per_mode or {}).get(mode) if comparison is not None else None
        if factor:
            reference_text = format_duration_range(low / factor, high / factor)
            parts.append(f"The same work takes {reference_text} on the reference GPU.")
    if comparison is not None:
        reference = f" ({comparison.reference})" if comparison.reference else ""
        parts.append(
            f"Across these hash types the reference GPU{reference} was "
            f"{comparison.speedup_low:.0f} to {comparison.speedup_high:.0f} times faster "
            "than this CPU, so a dedicated NVIDIA GPU is the largest speed-up available."
        )
    else:
        parts.append("A dedicated NVIDIA GPU is the largest speed-up available.")
    return " ".join(parts)


def _cpu_example(
    estimate_set: CrackTimeEstimateSet,
) -> Optional[tuple[str, str, str, str, float, float]]:
    for mode in ("13100", "5600", "18200"):
        for level in ("thorough", "balanced"):
            est = estimate_set.get(mode, level)
            if est is not None and est.has_range:
                low, high = float(est.low_seconds or 0), float(est.high_seconds or 0)
                return (
                    mode_label(mode),
                    level,
                    format_duration_range(low, high),
                    mode,
                    low,
                    high,
                )
    return None


def _running_label(passes: Any) -> str:
    """The label of a measurement that runs in passes, or "" for a single run.

    One wording from the first pass to the last, so the client never sees a
    "finished" between two passes, and it says the one thing a client needs to
    know about a measurement they did not ask for: their scans never wait on it
    (it runs on the background worker and steps aside when one starts).
    """
    if not isinstance(passes, Mapping):
        return ""
    try:
        measured = int(passes.get("measured") or 0)
        declared = int(passes.get("declared") or 0)
        minutes = int(passes.get("pass_minutes") or 0)
    except (TypeError, ValueError):
        return ""
    if declared <= 0 or minutes <= 0:
        return ""
    progress = f"Measuring this machine: {measured} of {declared} hash types done."
    if passes.get("paused_for_scan"):
        return f"{progress} Paused while a scan runs; it continues after the scan."
    return (
        f"{progress} It runs in the background in passes of at most {minutes} minutes "
        "and steps aside when a scan starts."
    )


def _status_view(status: Optional[Mapping[str, Any]]) -> Optional[dict[str, Any]]:
    if not status:
        return None
    state = str(status.get("state") or "")
    labels = {
        CALIBRATION_QUEUED: "Measurement queued. It runs in the background; scans never wait for it.",
        CALIBRATION_RUNNING: "Measuring this machine. This takes about half an hour.",
        CALIBRATION_DONE: "Measurement finished.",
        CALIBRATION_FAILED: "The last measurement did not finish.",
        CALIBRATION_STOPPED: (
            "The measurement was stopped. The hash types it measured are in use; "
            "Re-measure to measure the machine again."
        ),
    }
    if state not in labels:
        return None
    label = labels[state]
    message = str(status.get("message") or "").strip()
    if state == CALIBRATION_RUNNING:
        label = _running_label(status.get("passes")) or label
    elif state == CALIBRATION_FAILED and message:
        # The run's own sentence already says it did not finish, and why when
        # it knows. Said once: the panel used to print the generic label and
        # then the message ("The last measurement did not finish. The
        # measurement did not finish.").
        label = message
    return {
        "state": state,
        "label": label,
        "message": str(status.get("message") or ""),
        "updated_at": status.get("updated_at") or status.get("requested_at"),
        "active": state in (CALIBRATION_QUEUED, CALIBRATION_RUNNING),
    }


def crack_time_view(
    estimate_set: Optional[CrackTimeEstimateSet],
    *,
    wordlist_profile: str = WORDLIST_REAL_WORLD,
    hash_counts: Optional[Mapping[str, int]] = None,
    modes: Optional[Sequence[str]] = None,
    status: Optional[Mapping[str, Any]] = None,
    host_gpu: Optional[HostGpuObservation] = None,
) -> dict[str, Any]:
    """The render model both surfaces draw, worded once.

    ``host_gpu`` is the machine's GPU as last observed
    (:func:`load_host_gpu_observation`): a row measured on the CPU of a machine
    that has a GPU is flagged, the view carries the warning that says why and
    how to fix it, and the "install a GPU" advice is withheld.

    ``hash_counts`` scales a row to a known number of hashes (the CLI lane
    knows how many it loaded); a row without one is per hash. ``modes`` limits
    and orders the rows. ``status`` is a calibration-run record
    (:func:`load_calibration_status`, or the web's queued request).
    """
    profile = wordlist_profile if wordlist_profile in WORDLIST_PROFILES else WORDLIST_REAL_WORLD
    counts = dict(hash_counts or {})
    wanted = [str(m) for m in modes] if modes else [spec.mode for spec in ESTIMATE_MODES]
    rows: list[dict[str, Any]] = []
    for mode in wanted:
        spec = _MODE_SPECS.get(mode)
        count = counts.get(mode)
        cells: list[dict[str, Any]] = []
        scaling = SCALING_LINEAR if (spec is None or spec.salted) else SCALING_FLAT
        for level in EFFORT_LEVELS:
            est = (
                estimate_set.get(mode, level, wordlist_profile=profile)
                if estimate_set is not None
                else None
            )
            if est is None:
                cells.append(_cell(level, STATE_NOT_MEASURED, None))
                continue
            scaling = est.per_hash_scaling
            cells.append(
                _cell(
                    level,
                    est.calibration_state,
                    range_for_hashes(est, count),
                    est.rate_basis,
                    est.rule_set,
                )
            )
        if count and scaling == SCALING_LINEAR and count > REFERENCE_HASH_COUNT:
            scope_note = f"{count} hashes"
        elif count:
            scope_note = f"{count} hash" if count == 1 else f"{count} hashes (one pass)"
        else:
            scope_note = PER_HASH_NOTE if scaling == SCALING_LINEAR else "any number"
        row_device = (
            estimate_set.device_for(mode) if estimate_set is not None else EstimateDevice()
        )
        has_numbers = any(cell["low_seconds"] is not None for cell in cells)
        rows.append(
            {
                "mode": mode,
                "label": mode_label(mode),
                "per_hash_scaling": scaling,
                "hash_count": count,
                "scope_note": scope_note,
                "cells": cells,
                "device": {**row_device.to_dict(), "label": row_device.tag},
                "measured_without_host_gpu": bool(
                    has_numbers
                    and row_device.kind == DEVICE_CPU
                    and host_gpu is not None
                    and host_gpu.present
                ),
            }
        )
    state = estimate_set.calibration_state if estimate_set is not None else STATE_NOT_MEASURED
    device = estimate_set.device if estimate_set is not None else EstimateDevice()
    method = estimate_set.method_version if estimate_set is not None else METHOD_CALIBRATED
    return {
        "available": estimate_set is not None,
        "wordlist_profile": profile,
        "method_version": method,
        "method_note": INTERIM_METHOD_NOTE if method == METHOD_INTERIM else "",
        "scaling_note": SCALING_NOTE,
        "device": {**device.to_dict(), "label": device.label},
        "calibration_state": state,
        "calibration_state_label": CALIBRATION_STATE_LABELS[state],
        "calibration_note": _calibration_note(estimate_set, state),
        "calibrated_at": estimate_set.calibrated_at if estimate_set is not None else None,
        "levels": [{"value": level, "label": LEVEL_LABELS[level]} for level in EFFORT_LEVELS],
        "rows": rows,
        "gpu_recommendation": (
            None if host_gpu is not None and host_gpu.present else gpu_recommendation(estimate_set)
        ),
        "gpu_on_cpu_warning": (
            gpu_on_cpu_warning(host_gpu)
            if any(row["measured_without_host_gpu"] for row in rows)
            else None
        ),
        "calibration_run": _status_view(status),
    }


def gpu_on_cpu_warning(host_gpu: Optional[HostGpuObservation]) -> Optional[dict[str, str]]:
    """Why rows measured on the processor are slow on a machine with a GPU, and the fix.

    Three cases, each with the fix that actually works: the runs now get the GPU
    (re-measure), the launcher withheld it with a diagnosis (its fix, then
    re-measure), or Docker on the host does not offer the GPU to containers
    (set that up, then re-measure). Worded once for the CLI and the web.
    """
    if host_gpu is None or not host_gpu.present:
        return None
    card = f" ({host_gpu.name})" if host_gpu.name else ""
    title = "Measured on the processor"
    if host_gpu.run_had_gpu:
        return {
            "title": title,
            "reason": (
                f"This machine has a GPU{card}, but the measurement of the flagged hash types "
                "ran without it, so their times are those of the processor."
            ),
            "action": "Re-measure to time them on the GPU.",
        }
    if host_gpu.degraded_code:
        from adscan_core.gpu_runtime import gpu_degradation_copy  # noqa: PLC0415

        copy = gpu_degradation_copy(host_gpu.degraded_code)
        return {
            "title": title,
            "reason": (
                f"This machine has a GPU{card} that ADscan cannot use yet, so the flagged hash "
                f"types were timed on the processor. {copy.container_sentence}"
            ),
            "action": f"{copy.fix_lines[0]} Then Re-measure to time them on the GPU."
            if copy.fix_lines
            else "Fix the GPU, then Re-measure to time them on the GPU.",
        }
    return {
        "title": title,
        "reason": (
            f"This machine has a GPU{card}, but Docker does not hand it to ADscan's "
            "containers, so the flagged hash types were timed on the processor."
        ),
        "action": (
            "Install the NVIDIA container toolkit on this machine and restart Docker, "
            "then Re-measure to time them on the GPU."
        ),
    }


def _calibration_note(estimate_set: Optional[CrackTimeEstimateSet], state: str) -> str:
    if estimate_set is None:
        return "This machine has not been measured yet. Measure it to see how long each level takes here."
    if state == STATE_STALE:
        return (
            "The hardware, hashcat or the driver changed since these were measured. "
            "Measure again for numbers that describe this machine."
        )
    if state == STATE_NOT_MEASURED:
        return "Nothing usable has been measured on this machine yet."
    return ""


def _cell(
    level: str,
    state: str,
    bounds: Optional[tuple[float, float]],
    rate_basis: str = RATE_BASIS_NONE,
    rule_set: str = "",
) -> dict[str, Any]:
    if bounds is None:
        return {
            "level": level,
            "state": STATE_NOT_MEASURED if state != STATE_STALE else STATE_STALE,
            "low_seconds": None,
            "high_seconds": None,
            "range_label": NOT_MEASURED_LABEL,
            "rate_basis": RATE_BASIS_NONE,
            "rules_label": "",
        }
    low, high = bounds
    return {
        "level": level,
        "state": state,
        "low_seconds": round(low, 2),
        "high_seconds": round(high, 2),
        "range_label": format_duration_range(low, high),
        "rate_basis": rate_basis,
        "rules_label": rule_set,
    }


__all__ = [
    "CALIBRATION_DONE",
    "CALIBRATION_FAILED",
    "CALIBRATION_QUEUED",
    "CALIBRATION_RUNNING",
    "CALIBRATION_STATES",
    "CrackTimeEstimate",
    "CrackTimeEstimateSet",
    "DEVICE_CPU",
    "DEVICE_GPU",
    "DEVICE_UNKNOWN",
    "EFFORT_LEVELS",
    "ESTIMATE_MODES",
    "EstimateDevice",
    "GpuComparison",
    "HardwareFingerprint",
    "HashModeSpec",
    "HostGpuObservation",
    "METHOD_CALIBRATED",
    "METHOD_INTERIM",
    "RATE_BASIS_DEVICE_BENCHMARK",
    "RATE_BASIS_NONE",
    "RATE_BASIS_WORKLOAD",
    "REFERENCE_HASH_COUNT",
    "SCALING_FLAT",
    "SCALING_LINEAR",
    "STATE_MEASURED",
    "STATE_NOT_MEASURED",
    "STATE_STALE",
    "WORDLIST_PROFILES",
    "WORDLIST_REAL_WORLD",
    "WORDLIST_ROCKYOU",
    "compute_hardware_fingerprint",
    "crack_time_dir",
    "crack_time_view",
    "format_duration",
    "format_duration_range",
    "gpu_recommendation",
    "gpu_on_cpu_warning",
    "load_host_gpu_observation",
    "measured_on_from_dict",
    "observe_host_gpu",
    "calibration_passes_remaining",
    "load_calibration_status",
    "calibration_yield_requested",
    "clear_calibration_yield_request",
    "request_calibration_yield",
    "YIELD_REQUEST_FILENAME",
    "load_estimate_set",
    "load_observed_fingerprint",
    "mode_label",
    "parse_driver_versions",
    "range_for_hashes",
    "read_json_document",
    "record_observed_fingerprint",
    "save_estimate_set",
    "write_json_document",
    "write_calibration_status",
]
