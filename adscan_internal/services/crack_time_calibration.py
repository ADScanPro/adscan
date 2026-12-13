"""Calibrated crack-time model: measure this machine once, then quote whole jobs.

Why it exists, measured on 2026-11-19
(``docs/superpowers/specs/2026-11-19-crack-time-estimate-measurement.md``): the
effort selector quoted from ``hashcat -b`` (1.8x to 19x too fast on a GPU), for
ONE tier while the job walks the whole ladder, without the start-up a short
pass is made of. With a measured rate for every rule rung the quote of the tier
that runs landed within 0.88x to 1.04x of reality, so the fix is measuring the
right thing, not a better formula.

What a calibration measures, per hash mode, on the machine that cracks:

* **Overhead**: the wall clock of a hashcat invocation that does no work (kernel
  build, dictionary statistics, autotune). Measured twice; the first run also
  pays the kernel compile a fresh container pays on a mode's first use.
* **Cost per candidate**, per rule rung, at 1 and :data:`MANY_SALTS` hashes:
  a short real attack in the production argv against fabricated, uncrackable
  hashes, read off hashcat's own ``--status-json`` progress. From the two salt
  counts, ``seconds per (word x rule) = a + b x n``: ``a`` the host/feed cost,
  ``b`` the per-hash kernel cost. NT (unsalted) has ``b = 0``. The AES modes are
  kernel-bound and flat across rungs, so their heavier rungs reuse best64's
  coefficients.
* **Corpus lines**: the exact line count of the wordlists the ladder reads
  (``size / 10`` was 3.5 % to 6.8 % off).

A JOB is then ``sum over the tiers resolve_effort returns (the chosen level up to
thorough, each Kaonashi tier, the domain's targeted list) of overhead + lines x
rules x (a + b x n)``, plus the reuse and per-account context passes, and the
rungs are planned with the same calibrated rates the job itself plans with
(``cracking_benchmark.make_achieved_rate_provider`` asks this model first), so
the quote and the run cannot pick different attacks.

Every number is a RANGE (:data:`GPU_RANGE` / :data:`CPU_RANGE`, from the spread
measured between repeated samples, thermal drift and complete passes), and a
mode the calibration did not measure is "not measured", never another mode's.

**A measured mode is saved, and usable, the moment it is measured.** The
document is written after EVERY mode, not once at the end, because a mode is
worth something on its own: the rate provider asks :meth:`CrackCalibration.measured`
per mode and :func:`load_current_calibration` only checks that the calibration
still describes this machine, never that it is complete. So a scan that starts
two minutes into a measurement already plans the modes that are measured from
their calibrated rate while the rest fall back to the live probe. It also means
a stop (an operator leaving the REPL, a reboot, a worker restart, a budget)
keeps every mode it finished instead of throwing half an hour away, and asking
again with ``--if-needed`` measures only what is left: re-running IS the resume.
The unit is the MODE because that is the unit every reader asks about.
"""

from __future__ import annotations

import os
import random
import shlex
import statistics
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

from adscan_core import crack_time_estimate as cte
from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug, print_warning_debug

from adscan_internal.services.cracking.achieved_rate_probe import (
    mode_is_salted,
    parse_status_tick,
)

#: ``method_version`` of a set this model produced.
METHOD_CALIBRATED = cte.METHOD_CALIBRATED

#: The calibration document, beside the estimates in the crack-time directory.
CALIBRATION_FILENAME = "calibration.json"
CALIBRATION_SCHEMA_VERSION = 1

#: The modes measured: every row the contract shows, plus the other modes the
#: effort ladder plans (Kerberoast AES-128, AS-REP AES, timeroast). Each lane is
#: quoted at its own measured rate, never a sibling's.
#:
#: **The ORDER is deliberate, because a partial calibration is usable.** Each
#: mode is saved as it is measured, so a measurement that stops part-way has
#: given the scan whatever it got to first. The order is therefore (1) how early
#: in a scan that hash type can appear, and (2) on a tie, how likely it is to
#: appear at all. It was numeric order until 2026-11-19, which is arbitrary with
#: respect to both.
CALIBRATION_MODES: tuple[str, ...] = (
    # From the scan's own first minutes: the capture job starts with the scan,
    # and v2 is the common capture, v1 the one that needs a downgrade.
    "5600",
    "5500",
    # The roasts, reached as attack steps right after path discovery. RC4 first:
    # a kerberoastable SPN account is far more common than an AES-only one, and
    # AS-REP needs an account with pre-auth disabled.
    "13100",
    "18200",
    # Same two seams, AES etypes. Cheaper to measure as well (kernel-bound, so
    # only two rule rungs are sampled), which is why they sit behind the RC4 pair
    # rather than in front of it.
    "19600",
    "19700",
    "32100",
    "32200",
    # Computer-account hashes, after the roasts in the phase order, and a real
    # computer password is not crackable anyway: this is a weak-password check.
    "31300",
    # An NT hash comes out of a dump, so this mode needs a compromise first. It
    # is also the fastest mode on any machine, the one where falling back to the
    # live probe costs the least.
    "1000",
)

#: Kernel-bound modes: the rate is flat across rule rungs (measured 0.78 to
#: 0.83 MH/s for AES-128 on every rung), so only bare and best64 are sampled.
FLAT_RUNG_MODES: frozenset[str] = frozenset({"19600", "19700", "32100", "32200"})

#: The second salt count sampled for a salted mode.
MANY_SALTS = 64

#: Trivial runs per mode for the invocation overhead. Two once read 14 s on a
#: host whose steady overhead was 4 s; the minimum of three held.
OVERHEAD_RUNS = 3

#: One sample's attack time and status cadence. Long enough to pass the GPU's
#: boost-to-sustained ramp (first ~10 s), short enough that a full calibration
#: of ten modes stays near half an hour (the two AS-REP AES modes add ~5 min).
SAMPLE_RUNTIME_SECONDS = 30
STATUS_TIMER_SECONDS = 3
#: Running ticks skipped at the start of a sample (warm-up: the boost clock on a
#: GPU, pocl's first-use compile on a CPU, which read 3.7x slow on AES).
WARMUP_TICKS = 2

#: How far a real job lands from the model, from the 2026-11-19 measurement
#: (complete passes vs model 0.93x to 1.07x, repeats 0.97x to 1.09x, thermal
#: drift over a 6-minute pass -7 %), and on CPU the larger run-to-run noise.
GPU_RANGE: tuple[float, float] = (0.9, 1.2)
CPU_RANGE: tuple[float, float] = (0.8, 1.3)

#: Rule-rung names a client recognises (``EffortTier.rule_rung`` -> label).
RUNG_LABELS: dict[int, str] = {
    0: "wordlist only",
    1: "best64 rules",
    2: "OneRule 10k rules",
    3: "OneRule rules",
}

#: Inline (``fast``) roast passes on these modes run best64 under this cap
#: (``cli.cracking.select_rules_for_crack``); the model mirrors that.
_INLINE_AES_CAP_SECONDS = 300.0

#: Sample files written per run live under the PAL scratch dir.
_SCRATCH_SUBDIR = "crack-time-calibration"


# --------------------------------------------------------------------------- #
# The calibration document
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Coefficients:
    """Seconds per base candidate (one word x one rule): ``a + b x hashes``."""

    a: float
    b: float

    def seconds_per_candidate(self, hash_count: int) -> float:
        return max(0.0, self.a) + max(0.0, self.b) * max(1, int(hash_count))

    def to_dict(self) -> dict[str, float]:
        return {"a": self.a, "b": self.b}


@dataclass(frozen=True)
class CrackCalibration:
    """One machine's measured cracking costs."""

    calibrated_at: str
    device_kind: str
    device_name: str
    fingerprint: Optional[cte.HardwareFingerprint]
    overhead_seconds: Mapping[str, float]
    first_use_seconds: Mapping[str, float]
    coefficients: Mapping[str, Mapping[int, Coefficients]]
    corpus_lines: Mapping[str, int] = field(default_factory=dict)
    method_version: str = METHOD_CALIBRATED
    schema_version: int = CALIBRATION_SCHEMA_VERSION
    #: What a fresh container pays ONCE for hashcat's dictionary statistics over
    #: the big wordlist, measured on the first mode and held apart from the
    #: per-mode kernel build so each mode can be saved as it is measured (it
    #: used to be folded into every ``first_use_seconds`` after the whole loop,
    #: which is what made the document un-writable before the end). Absent from
    #: a document written before 2026-11-19, where it IS folded in: reading it
    #: as zero there keeps that document's numbers exactly as they were.
    dictionary_first_use_seconds: float = 0.0
    #: Every declared mode this calibration TRIED, measured or not. A mode the
    #: machine cannot measure (hashcat does not support it) is tried once and
    #: then counts as done, so ``--if-needed`` cannot ask for it on every boot
    #: for ever.
    attempted_modes: tuple[str, ...] = ()
    #: Modes a re-measure asked for that this document has not re-measured yet.
    #: They stay in use (their old coefficients) and read as missing, so a
    #: measurement in passes resumes the re-measure where a pass stopped.
    remeasure_pending: tuple[str, ...] = ()
    #: The device each mode was measured on, stamped as the mode is measured.
    #: A mode absent here (every mode of a document written before 2026-12-11)
    #: was measured on the document's device. Read through :meth:`device_for`.
    measured_on: Mapping[str, cte.EstimateDevice] = field(default_factory=dict)

    def device_for(self, mode: str) -> cte.EstimateDevice:
        """The device ``mode`` was measured on."""
        return self.measured_on.get(str(mode)) or cte.EstimateDevice(
            kind=self.device_kind, name=self.device_name
        )

    def __post_init__(self) -> None:
        # No explicit list means this calibration tried exactly what it
        # measured. That is what a document written before the field existed
        # means (it was a finished run of the whole list), so a mode a later
        # release adds still reads as missing while nothing already measured is
        # ever re-asked.
        if not self.attempted_modes and self.coefficients:
            object.__setattr__(self, "attempted_modes", tuple(str(m) for m in self.coefficients))

    # -- the model ---------------------------------------------------------

    def measured(self, mode: str) -> bool:
        return bool(self.coefficients.get(str(mode)))

    def missing_modes(self, modes: Sequence[str] = CALIBRATION_MODES) -> tuple[str, ...]:
        """Declared modes this calibration has neither measured nor tried.

        This is what makes re-running the resume: whatever is left here is what
        the next pass measures, in :data:`CALIBRATION_MODES` order.
        """
        done = {str(m) for m in self.attempted_modes} | {str(m) for m in self.coefficients}
        done -= {str(m) for m in self.remeasure_pending}
        return tuple(str(m) for m in modes if str(m) not in done)

    def coefficients_for(self, mode: str, rung: int) -> Optional[Coefficients]:
        per_rung = self.coefficients.get(str(mode)) or {}
        found = per_rung.get(int(rung))
        if found is None and str(mode) in FLAT_RUNG_MODES and int(rung) > 1:
            found = per_rung.get(1)
        return found

    def seconds_per_candidate(self, mode: str, rung: int, hash_count: int) -> Optional[float]:
        coeff = self.coefficients_for(mode, rung)
        if coeff is None:
            return None
        count = max(1, int(hash_count or 1)) if mode_is_salted(mode) else 1
        value = coeff.seconds_per_candidate(count)
        return value if value > 0 else None

    def rate(self, mode: str, rung: int, hash_count: int) -> Optional[float]:
        """In hashcat's own unit (candidate x hash per second) for this count."""
        spc = self.seconds_per_candidate(mode, rung, hash_count)
        if spc is None:
            return None
        count = max(1, int(hash_count or 1)) if mode_is_salted(mode) else 1
        return count / spc

    def overhead(self, mode: str) -> float:
        value = self.overhead_seconds.get(str(mode))
        if value is None and self.overhead_seconds:
            value = statistics.median(self.overhead_seconds.values())
        return float(value or 0.0)

    def lines(self, path: str) -> int:
        """Exact line count when calibrated, else the policy's size estimate."""
        name = os.path.basename(str(path or ""))
        if name in self.corpus_lines:
            return int(self.corpus_lines[name])
        return _count_lines(path) or 1

    @property
    def range_factors(self) -> tuple[float, float]:
        return CPU_RANGE if self.device_kind == cte.DEVICE_CPU else GPU_RANGE

    def first_use_extra(self, mode: str) -> float:
        """What a fresh container adds on the first crack of ``mode``.

        The mode's own kernel build plus the dictionary statistics the first
        pass over the big wordlist builds, which is paid once per container and
        is therefore stored once (zero on a pre-2026-11-19 document, where it is
        already inside the per-mode value).
        """
        value = self.first_use_seconds.get(str(mode))
        if value is None and self.first_use_seconds:
            value = max(self.first_use_seconds.values())
        return max(0.0, float(value or 0.0)) + max(0.0, float(self.dictionary_first_use_seconds))

    # -- persistence -------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "method_version": self.method_version,
            "calibrated_at": self.calibrated_at,
            "device": {"kind": self.device_kind, "name": self.device_name},
            "fingerprint": self.fingerprint.to_dict() if self.fingerprint else None,
            "overhead_seconds": dict(self.overhead_seconds),
            "first_use_seconds": dict(self.first_use_seconds),
            "coefficients": {
                mode: {str(rung): c.to_dict() for rung, c in per.items()}
                for mode, per in self.coefficients.items()
            },
            "corpus_lines": dict(self.corpus_lines),
            "dictionary_first_use_seconds": float(self.dictionary_first_use_seconds),
            "attempted_modes": list(self.attempted_modes),
            "remeasure_pending": list(self.remeasure_pending),
            "measured_on": {mode: dev.to_dict() for mode, dev in self.measured_on.items()},
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CrackCalibration":
        device = data.get("device") or {}
        coefficients: dict[str, dict[int, Coefficients]] = {}
        for mode, per in (data.get("coefficients") or {}).items():
            if not isinstance(per, Mapping):
                continue
            parsed: dict[int, Coefficients] = {}
            for rung, value in per.items():
                try:
                    parsed[int(rung)] = Coefficients(
                        a=float(value.get("a") or 0.0), b=float(value.get("b") or 0.0)
                    )
                except (TypeError, ValueError, AttributeError):
                    continue
            if parsed:
                coefficients[str(mode)] = parsed
        return cls(
            calibrated_at=str(data.get("calibrated_at") or ""),
            device_kind=str(device.get("kind") or cte.DEVICE_UNKNOWN),
            device_name=str(device.get("name") or ""),
            fingerprint=cte.HardwareFingerprint.from_dict(data.get("fingerprint")),
            overhead_seconds={
                str(k): float(v) for k, v in (data.get("overhead_seconds") or {}).items()
            },
            first_use_seconds={
                str(k): float(v) for k, v in (data.get("first_use_seconds") or {}).items()
            },
            coefficients=coefficients,
            corpus_lines={str(k): int(v) for k, v in (data.get("corpus_lines") or {}).items()},
            method_version=str(data.get("method_version") or METHOD_CALIBRATED),
            schema_version=int(data.get("schema_version") or CALIBRATION_SCHEMA_VERSION),
            dictionary_first_use_seconds=float(data.get("dictionary_first_use_seconds") or 0.0),
            # Absent from a document written before the field existed; the
            # measured modes then stand in for it (see ``__post_init__``).
            attempted_modes=tuple(str(m) for m in (data.get("attempted_modes") or ())),
            remeasure_pending=tuple(str(m) for m in (data.get("remeasure_pending") or ())),
            measured_on=cte.measured_on_from_dict(data.get("measured_on")),
        )


def save_calibration(calibration: CrackCalibration, *, directory: Optional[Path] = None) -> Path:
    path = (directory or cte.crack_time_dir()) / CALIBRATION_FILENAME
    cte.write_json_document(path, calibration.to_dict())
    return path


def load_calibration(*, directory: Optional[Path] = None) -> Optional[CrackCalibration]:
    """The persisted calibration, or ``None`` (none, unreadable, other schema)."""
    data = cte.read_json_document((directory or cte.crack_time_dir()) / CALIBRATION_FILENAME)
    if not data:
        return None
    try:
        calibration = CrackCalibration.from_dict(data)
    except Exception:  # noqa: BLE001 -- a corrupt document reads as nothing measured
        return None
    if calibration.schema_version != CALIBRATION_SCHEMA_VERSION:
        return None
    return calibration


def mark_for_remeasure(calibration: CrackCalibration, modes: Sequence[str] = CALIBRATION_MODES) -> CrackCalibration:
    """The same calibration with every mode of ``modes`` waiting to be re-measured."""
    from dataclasses import replace  # noqa: PLC0415

    return replace(calibration, remeasure_pending=tuple(str(m) for m in modes))


def calibration_is_current(
    calibration: Optional[CrackCalibration],
    observed: Optional[cte.HardwareFingerprint] = None,
    *,
    directory: Optional[Path] = None,
) -> bool:
    """Whether ``calibration`` still describes this machine.

    False when there is none, or when the most recently observed fingerprint
    (devices, hashcat version, driver) differs from the one it was measured on.
    An unknown current fingerprint does not invalidate it.
    """
    if calibration is None or calibration.fingerprint is None:
        return calibration is not None
    seen = observed or cte.load_observed_fingerprint(directory=directory)
    return seen is None or seen.digest == calibration.fingerprint.digest


def load_current_calibration() -> Optional[CrackCalibration]:
    """The calibration when it still describes this machine, else ``None``."""
    calibration = load_calibration()
    return calibration if calibration_is_current(calibration) else None


# --------------------------------------------------------------------------- #
# Lines, hashes
# --------------------------------------------------------------------------- #


def _count_lines(path: str) -> int:
    """Exact newline-terminated line count, streamed (never the whole file)."""
    try:
        total = 0
        last = b"\n"
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(1 << 22)
                if not chunk:
                    break
                total += chunk.count(b"\n")
                last = chunk[-1:]
        if last != b"\n":
            total += 1
        return total
    except OSError:
        return 0


def _rand_hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def _netntlmv1(user: str, rng: random.Random) -> str:
    """A well-formed NetNTLMv1 response of a RANDOM NT hash.

    hashcat 5500 rejects a line whose third DES block does not come from a
    two-byte key, so the response is computed, not invented. Nothing maps to
    the random NT hash, so no word can crack it.
    """
    from Cryptodome.Cipher import DES  # noqa: PLC0415

    def key7(k7: bytes) -> bytes:
        bits = int.from_bytes(k7, "big")
        return bytes((((bits >> (49 - 7 * i)) & 0x7F) << 1) for i in range(8))

    nt = bytes(rng.getrandbits(8) for _ in range(16)) + b"\x00" * 5
    challenge = bytes(rng.getrandbits(8) for _ in range(8))
    response = b"".join(
        DES.new(key7(nt[i : i + 7]), DES.MODE_ECB).encrypt(challenge) for i in (0, 7, 14)
    )
    lm = bytes(rng.getrandbits(8) for _ in range(24))
    return f"{user}::CORP:{lm.hex()}:{response.hex()}:{challenge.hex()}"


def fabricate_hashes(mode: str, count: int, *, seed: str = "adscan-calibration") -> list[tuple[str, str]]:
    """``count`` distinct, well-formed, uncrackable hashes of ``mode``.

    Every digest, salt and ciphertext is random and every hash carries its own
    salt, so a salted mode really loads ``count`` salts and rejecting a candidate
    costs exactly what it costs against a real wrong password. Fabricated data
    only: nothing here comes from, or resembles, an engagement.
    """
    rng = random.Random(f"{seed}-{mode}-{count}")
    out: list[tuple[str, str]] = []
    for i in range(max(1, int(count))):
        user = f"cal{_rand_hex(rng, 6)}{i}"
        if mode == "1000":
            line = _rand_hex(rng, 32)
        elif mode == "5500":
            line = _netntlmv1(user, rng)
        elif mode == "5600":
            blob = "0101000000000000" + _rand_hex(rng, 32) + "00000000" + _rand_hex(rng, 120)
            line = f"{user}::CORP:{_rand_hex(rng, 16)}:{_rand_hex(rng, 32)}:{blob}"
        elif mode == "13100":
            line = (
                f"$krb5tgs$23$*{user}$CORP.EXAMPLE$http/{user}.corp.example*$"
                f"{_rand_hex(rng, 32)}${_rand_hex(rng, 2200)}"
            )
        elif mode == "18200":
            line = f"$krb5asrep$23${user}@CORP.EXAMPLE:{_rand_hex(rng, 32)}${_rand_hex(rng, 460)}"
        elif mode in ("19600", "19700"):
            etype = "17" if mode == "19600" else "18"
            line = f"$krb5tgs${etype}${user}$CORP.EXAMPLE${_rand_hex(rng, 24)}${_rand_hex(rng, 2200)}"
        elif mode in ("32100", "32200"):
            etype = "17" if mode == "32100" else "18"
            line = f"$krb5asrep${etype}${user}$CORP.EXAMPLE${_rand_hex(rng, 24)}${_rand_hex(rng, 460)}"
        elif mode == "31300":
            # Field-shaped like a real timeroast line (``RID:$sntp-ms$...``):
            # the writer keeps it verbatim and ``--username`` reads the RID.
            line = f"{1000 + i}:$sntp-ms${_rand_hex(rng, 32)}${_rand_hex(rng, 96)}"
        else:
            raise ValueError(f"no calibration hash generator for mode {mode}")
        out.append((user if mode != "31300" else str(1000 + i), line))
    return out


# --------------------------------------------------------------------------- #
# Measuring
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class SampleResult:
    """One timed hashcat run."""

    wall_seconds: float
    rate: Optional[float]
    keyspace: Optional[int]
    exhausted: bool


def read_sample(output: str, wall_seconds: float) -> SampleResult:
    """Rate, keyspace and completion from a sample's ``--status-json`` stream.

    The rate is the mean of the running ticks after the warm-up, the sustained
    rate a long pass holds. A pass that finished inside the sample reports the
    speed of its ticks (its partial last batch is the slowest and is left out
    when there are others).
    """
    ticks = [t for t in (parse_status_tick(line) for line in (output or "").splitlines()) if t]
    running = [t["speed"] for t in ticks if t.get("status") == 3]
    exhausted = any(t.get("status") == 5 for t in ticks)
    keyspace = next((t["keyspace"] for t in reversed(ticks) if t.get("keyspace")), None)
    rate: Optional[float]
    if len(running) > WARMUP_TICKS + 1:
        rate = statistics.fmean(running[WARMUP_TICKS:])
    elif running:
        rate = max(running)
    elif ticks:
        rate = max(t["speed"] for t in ticks)
    else:
        rate = None
    return SampleResult(wall_seconds=wall_seconds, rate=rate, keyspace=keyspace, exhausted=exhausted)


class CalibrationAborted(Exception):
    """The measurement stopped before it finished (operator stop, busy device)."""


@dataclass
class _Runner:
    """Runs one hashcat sample at a time, yielding the device to any real crack."""

    executor: Callable[..., Any]
    device_args: Sequence[str]
    launch_prefix: Sequence[str]
    scratch: Path
    stop_check: Optional[Callable[[], bool]] = None
    max_wait_seconds: float = 900.0
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep

    def run(
        self,
        mode: str,
        hash_file: str,
        wordlist: str,
        rule_path: Optional[str],
        *,
        runtime: Optional[int],
    ) -> SampleResult:
        from adscan_internal.cli.tools_env import (  # noqa: PLC0415
            maybe_wrap_hashcat_for_container,
        )
        from adscan_internal.services.hashcat_coordination import (  # noqa: PLC0415
            hashcat_slot,
            real_crack_pending,
            unique_crack_session_name,
        )

        argv = [
            *self.launch_prefix,
            "hashcat",
            "-m",
            str(mode),
            "--username",
            "--session",
            unique_crack_session_name("adscan-calibrate"),
            "--potfile-disable",
            "--status",
            "--status-json",
            "--status-timer",
            str(STATUS_TIMER_SECONDS),
            *self.device_args,
            *([f"--runtime={int(runtime)}"] if runtime else []),
            *(["-r", rule_path] if rule_path else []),
            hash_file,
            wordlist,
        ]
        cmd = " ".join(shlex.quote(str(a)) for a in argv)
        waited_from = self.clock()
        while True:
            if self.stop_check is not None and self.stop_check():
                raise CalibrationAborted("stopped")
            if not real_crack_pending():
                with hashcat_slot(block=False) as slot:
                    if slot:
                        started = self.clock()
                        result = self.executor(
                            maybe_wrap_hashcat_for_container(cmd),
                            timeout=int(runtime or SAMPLE_RUNTIME_SECONDS) + 180,
                            untrusted_output=True,
                        )
                        # An executor may report the process's own run time
                        # (one that queues before starting must not count it).
                        reported = getattr(result, "elapsed_seconds", None)
                        wall = float(reported) if reported else self.clock() - started
                        output = (
                            f"{getattr(result, 'stdout', '') or ''}\n"
                            f"{getattr(result, 'stderr', '') or ''}"
                        )
                        return read_sample(output, wall)
            # A real crack holds or wants the device: a calibration never
            # measures through it, it waits for the device to be free.
            if self.clock() - waited_from > self.max_wait_seconds:
                raise CalibrationAborted("the cracking device stayed busy")
            self.sleep(5.0)


def _cpu_launch_prefix(has_gpu: bool) -> list[str]:
    """The background crack's own launch prefix, so the sample runs as it will."""
    from adscan_internal.services.background_jobs.cracking_job import (  # noqa: PLC0415
        _nice_prefix,
        _repl_reserved_cores,
    )
    import shutil  # noqa: PLC0415

    prefix: list[str] = []
    if not has_gpu and shutil.which("taskset"):
        cpus = os.cpu_count() or 0
        reserved = _repl_reserved_cores(cpus)
        if cpus - reserved >= 2:
            prefix = ["taskset", "-c", f"0-{cpus - reserved - 1}"]
    return [*prefix, *_nice_prefix()]


def _steadiest_sample(run: Callable[[], SampleResult]) -> SampleResult:
    """One sample; a pass that finished inside it is run twice more, fastest kept.

    A whole pass of a few seconds is mostly start-up, and a busy host stretches
    it (a 5 s NetNTLMv2 pass read 12 s at a load average of 20). It only ever
    reads slower, never faster, so the fastest of three is the steady one; a
    long sample is not repeated (it costs the full sample time).
    """
    first = run()
    if not first.exhausted:
        return first
    candidates = [first, run(), run()]
    return min(candidates, key=lambda sample: sample.wall_seconds)


def _whole_pass_rate(sample: SampleResult, overhead: float) -> SampleResult:
    """A pass that finished inside the sample is timed whole, not by its ticks.

    A bare or best64 pass on a fast mode ends in a few seconds, inside one or
    two status ticks, and the last tick covers a partial batch: its speed read
    the bare NT pass about 2x slow. Its keyspace over the wall clock left after
    the invocation's own overhead is the rate it really ran at.
    """
    if not sample.exhausted or not sample.keyspace:
        return sample
    attack = sample.wall_seconds - overhead
    if attack <= 0.25:
        return sample
    return SampleResult(
        wall_seconds=sample.wall_seconds,
        rate=sample.keyspace / attack,
        keyspace=sample.keyspace,
        exhausted=True,
    )


def _fit(
    samples: Mapping[int, SampleResult], *, salted: bool
) -> Optional[Coefficients]:
    """``a + b x n`` from the 1-hash and many-hash samples (rate is per n hashes)."""
    one = samples.get(1)
    if one is None or not one.rate:
        return None
    c1 = 1.0 / one.rate
    many = samples.get(MANY_SALTS)
    if not salted or many is None or not many.rate:
        return Coefficients(a=c1, b=0.0)
    c_many = MANY_SALTS / many.rate
    b = max(0.0, (c_many - c1) / (MANY_SALTS - 1))
    a = max(0.0, c1 - b)
    return Coefficients(a=a, b=b)


def measure_calibration(
    shell: Any,
    *,
    fingerprint: Optional[cte.HardwareFingerprint],
    has_gpu: bool,
    device_name: str,
    modes: Iterable[str] = CALIBRATION_MODES,
    wordlists_dir: Optional[str] = None,
    stop_check: Optional[Callable[[], bool]] = None,
    on_progress: Optional[Callable[[str], None]] = None,
    runner: Optional[_Runner] = None,
    base: Optional[CrackCalibration] = None,
    skip_measured: bool = False,
    save: Optional[Callable[[CrackCalibration], None]] = None,
) -> CrackCalibration:
    """Measure this machine. Raises :class:`CalibrationAborted` on a stop.

    Modes that could not be measured (a sample that returned no rate) are left
    out, so they read "not measured" rather than borrowing anything.

    Args:
        base: a calibration of THIS machine to start from. Its modes are carried
            into every document written here, so a stop never leaves fewer modes
            on disk than there were before the run.
        skip_measured: do not re-measure a mode ``base`` already measured or
            tried. This is the ``--if-needed`` resume; a re-measure the operator
            asked for passes ``base`` without it, so each mode is replaced as it
            is re-measured and an abort keeps the old value for the rest.
        save: called with the whole document after EVERY mode. The caller
            supplies the writer (``save_calibration``) so a measurement in a test
            persists nothing; production always supplies it, and a save that
            fails is logged, never fatal.
    """
    from adscan_core.pal.paths import scratch_dir  # noqa: PLC0415
    from adscan_core.scan_policy import settings as policy_settings  # noqa: PLC0415
    from adscan_internal.cli.cracking import write_crack_hashfile  # noqa: PLC0415
    from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
        _RULE_LADDER,
        _resolve_rule_asset_path,
        base_for,
        kaonashi_delta_for,
    )

    wl_dir = wordlists_dir or _wordlists_dir()
    base_path, _ = base_for(policy_settings.CRACKING_WORDLIST_REAL_WORLD, wl_dir)
    if not os.path.isfile(base_path):
        raise CalibrationAborted("the audit wordlist is not installed")
    scratch = Path(scratch_dir()) / _SCRATCH_SUBDIR
    scratch.mkdir(parents=True, exist_ok=True)
    if runner is None:
        runner = _Runner(
            executor=shell.run_command,
            device_args=["-D", "2"] if has_gpu else [],
            launch_prefix=_cpu_launch_prefix(has_gpu),
            scratch=scratch,
            stop_check=stop_check,
        )

    tiny = scratch / "overhead-words.txt"
    rng = random.Random("adscan-calibration-overhead")
    tiny.write_text("".join(f"{_rand_hex(rng, 12)}\n" for _ in range(1000)), encoding="utf-8")

    def note(text: str) -> None:
        print_info_debug(f"crack-time calibration: {text}")
        if on_progress is not None:
            on_progress(text)

    # The corpora are counted BEFORE the first mode, so every document written
    # here is whole: a partial calibration is read by the same model as a
    # complete one, and it must not be missing the line counts the model needs.
    corpora = [base_path, base_for(policy_settings.CRACKING_WORDLIST_ROCKYOU, wl_dir)[0]]
    kaonashi = kaonashi_delta_for(wl_dir)
    if kaonashi is not None:
        corpora.append(kaonashi[0])
    corpus_lines: dict[str, int] = dict(base.corpus_lines) if base is not None else {}
    corpus_lines.update(
        {os.path.basename(p): _count_lines(p) for p in corpora if p and os.path.isfile(p)}
    )

    overhead: dict[str, float] = dict(base.overhead_seconds) if base is not None else {}
    first_use: dict[str, float] = dict(base.first_use_seconds) if base is not None else {}
    coefficients: dict[str, dict[int, Coefficients]] = (
        {m: dict(per) for m, per in base.coefficients.items()} if base is not None else {}
    )
    attempted: list[str] = list(base.attempted_modes) if base is not None else []
    pending: list[str] = list(base.remeasure_pending) if base is not None else []
    run_device = cte.EstimateDevice(
        kind=cte.DEVICE_GPU if has_gpu else cte.DEVICE_CPU, name=device_name
    )
    measured_on: dict[str, cte.EstimateDevice] = (
        {m: base.device_for(m) for m in base.coefficients} if base is not None else {}
    )
    # Measured once per fresh container, so a resume keeps the figure it already
    # has instead of spending two more samples on it.
    dictionary_first_use: Optional[float] = (
        base.dictionary_first_use_seconds
        if base is not None and base.dictionary_first_use_seconds
        else None
    )

    def snapshot() -> CrackCalibration:
        return CrackCalibration(
            calibrated_at=cte.utc_now_iso(),
            device_kind=cte.DEVICE_GPU if has_gpu else cte.DEVICE_CPU,
            device_name=device_name,
            fingerprint=fingerprint,
            overhead_seconds=dict(overhead),
            first_use_seconds=dict(first_use),
            coefficients={m: dict(per) for m, per in coefficients.items()},
            corpus_lines=dict(corpus_lines),
            dictionary_first_use_seconds=float(dictionary_first_use or 0.0),
            attempted_modes=tuple(attempted),
            remeasure_pending=tuple(pending),
            measured_on=dict(measured_on),
        )

    def persist() -> None:
        """Write what is measured so far. Never raises: a scan does not depend on it."""
        if save is None:
            return
        try:
            save(snapshot())
        except Exception as exc:  # noqa: BLE001 -- an unwritable document is not fatal
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_warning_debug(f"crack-time: the calibration could not be saved: {exc}")

    try:
        for mode in modes:
            mode = str(mode)
            if skip_measured and (mode in coefficients or mode in attempted) and mode not in pending:
                note(f"mode {mode} is already measured")
                continue
            salted = mode_is_salted(mode)
            files: dict[int, str] = {}
            for count in (1, MANY_SALTS) if salted else (1,):
                path = scratch / f"m{mode}_h{count}.hash"
                write_crack_hashfile(str(path), fabricate_hashes(mode, count), mode=mode)
                files[count] = str(path)
            trivial = [
                runner.run(mode, files[1], str(tiny), None, runtime=None).wall_seconds
                for _ in range(OVERHEAD_RUNS)
            ]
            # The first run of a mode also builds its kernels (what a fresh
            # container pays once); the cheapest run is the steady overhead (a
            # busy host only ever makes a run slower, never faster).
            overhead[mode] = min(trivial)
            first_use[mode] = max(0.0, trivial[0] - overhead[mode])
            if dictionary_first_use is None:
                # The first pass over the big wordlist builds hashcat's
                # dictionary statistics (once per fresh container): measured
                # here, out of every sample, and stored once beside the per-mode
                # kernel build (``first_use_extra`` sums the two).
                cold_pass = runner.run(mode, files[1], base_path, None, runtime=SAMPLE_RUNTIME_SECONDS)
                warm_pass = runner.run(mode, files[1], base_path, None, runtime=SAMPLE_RUNTIME_SECONDS)
                dictionary_first_use = max(0.0, cold_pass.wall_seconds - warm_pass.wall_seconds)
            rungs = (0, 1) if mode in FLAT_RUNG_MODES else tuple(range(len(_RULE_LADDER)))
            per_rung: dict[int, Coefficients] = {}
            for rung in rungs:
                rule_name, _ = _RULE_LADDER[rung]
                rule_path = _resolve_rule_asset_path(rule_name) if rule_name else None
                if rule_name and not rule_path:
                    continue
                samples = {
                    count: _whole_pass_rate(
                        _steadiest_sample(
                            lambda path=path: runner.run(
                                mode, path, base_path, rule_path, runtime=SAMPLE_RUNTIME_SECONDS
                            )
                        ),
                        overhead[mode],
                    )
                    for count, path in files.items()
                }
                fitted = _fit(samples, salted=salted)
                if fitted is not None:
                    per_rung[rung] = fitted
                note(f"mode {mode} rung {rung} measured")
            if mode not in attempted:
                attempted.append(mode)
            if mode in pending:
                pending.remove(mode)
            if per_rung:
                coefficients[mode] = per_rung
                measured_on[mode] = run_device
            # Saved here, one mode at a time: this mode is usable from now on,
            # and whatever stops the run next cannot take it away.
            persist()
    finally:
        for leftover in scratch.glob("*"):
            try:
                leftover.unlink()
            except OSError:
                pass

    return snapshot()


def _wordlists_dir() -> str:
    from adscan_core.paths import get_adscan_home  # noqa: PLC0415

    return str(get_adscan_home() / "wordlists")


# --------------------------------------------------------------------------- #
# The model: a whole job
# --------------------------------------------------------------------------- #

LANE_INLINE_SINGLE = "inline_single"
LANE_BACKGROUND = "background"
LANE_BLOCKING_LADDER = "blocking_ladder"


@dataclass(frozen=True)
class JobEstimate:
    """The wall-clock range of the job a level starts, and what it runs."""

    low_seconds: float
    high_seconds: float
    rules_label: str
    #: The part of the range that does not grow with the number of hashes.
    fixed_low_seconds: float = 0.0
    fixed_high_seconds: float = 0.0
    #: Set for a lane that stops at a wall-clock budget the job exceeds.
    stops_at_seconds: Optional[float] = None


def calibrated_rate_provider(calibration: CrackCalibration, lane_mode: str) -> Callable[..., Optional[float]]:
    """A ``resolve_effort`` rate provider answering from the calibration."""
    from adscan_internal.services.cracking_wordlist_policy import _RULE_LADDER  # noqa: PLC0415

    by_rule = {name: rung for rung, (name, _) in enumerate(_RULE_LADDER) if name}

    def _provider(
        *,
        mode: str,
        wordlist: str,
        rule_path: Optional[str],
        device_class: str,
        hash_count: Optional[int] = None,
    ) -> Optional[float]:
        del wordlist, device_class
        if str(mode) != str(lane_mode):
            return None
        rung = by_rule.get(os.path.basename(rule_path or "")) if rule_path else 0
        if rung is None:
            return None
        return calibration.rate(str(mode), rung, hash_count or 1)

    return _provider


def _rules_label(rungs: Sequence[int]) -> str:
    ordered: list[str] = []
    for rung in rungs:
        label = RUNG_LABELS.get(int(rung), "")
        if label and label not in ordered:
            ordered.append(label)
    if not ordered:
        return ""
    if len(ordered) == 1:
        return ordered[0]
    return ", then ".join(ordered)


def estimate_job(
    calibration: CrackCalibration,
    *,
    mode: str,
    level: str,
    hash_count: Optional[int],
    wordlist_profile: str,
    wordlists_dir: str,
    domain: str = "",
    lane: str = LANE_BACKGROUND,
    budget_seconds: Optional[float] = None,
    context_passes: bool = True,
) -> Optional[JobEstimate]:
    """The job ``level`` starts for ``hash_count`` hashes of ``mode``, or ``None``
    when the calibration did not measure what that job runs."""
    from adscan_internal.services.cracking.context_account_crack import (  # noqa: PLC0415
        _C1_BUDGET_SECONDS,
    )
    from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
        _RULE_LADDER,
        base_for,
        resolve_effort,
    )

    mode = str(mode)
    if not calibration.measured(mode):
        return None
    count = max(1, int(hash_count or 1))
    overhead = calibration.overhead(mode)

    def tier_cost(base_path: str, rung: int, line_limit: Optional[int] = None) -> Optional[tuple[float, float]]:
        coeff = calibration.coefficients_for(mode, rung)
        if coeff is None:
            return None
        lines = calibration.lines(base_path)
        if line_limit:
            lines = min(lines, int(line_limit))
        rules = _RULE_LADDER[rung][1]
        salts = count if mode_is_salted(mode) else 1
        fixed = overhead + lines * rules * max(0.0, coeff.a)
        return fixed, fixed + lines * rules * max(0.0, coeff.b) * salts

    if lane == LANE_INLINE_SINGLE:
        base_path, _ = base_for(wordlist_profile, wordlists_dir)
        rung = 1 if mode in FLAT_RUNG_MODES else 0
        cost = tier_cost(base_path, rung)
        if cost is None:
            return None
        fixed, total = cost
        if mode in FLAT_RUNG_MODES:
            total = min(total, overhead + _INLINE_AES_CAP_SECONDS)
            fixed = min(fixed, total)
        return _ranged(calibration, mode, total, fixed, _rules_label([rung]))

    benchmark = {mode: {calibration.device_kind: calibration.rate(mode, 1, count) or 1.0}}
    tiers = resolve_effort(
        level,
        workspace_type=wordlist_profile,
        domain=domain,
        wordlists_dir=wordlists_dir,
        benchmark=benchmark,
        cap_reference_mode=mode,
        hash_count=count,
        rate_provider=calibrated_rate_provider(calibration, mode),
    )
    fixed_total = 0.0
    total = 0.0
    rungs: list[int] = []
    for tier in tiers:
        rung = int(tier.rule_rung or 0)
        cost = tier_cost(tier.base_path, rung, tier.line_limit)
        if cost is None:
            return None
        fixed_total += cost[0]
        total += cost[1]
        if tier.name in ("fast", "balanced", "thorough"):
            rungs.append(rung)
    # The reuse pass (one or two short rounds of the passwords already held)
    # and, for a salted mode, the per-account context pass: one short run per
    # account, bounded by its own budget at the ladder's top level.
    if context_passes:
        passes = 2 * overhead
        if mode_is_salted(mode) and lane == LANE_BACKGROUND:
            passes += min(count * overhead, float(_C1_BUDGET_SECONDS["thorough"]))
        fixed_total += 2 * overhead
        total += passes
    estimate = _ranged(calibration, mode, total, fixed_total, _rules_label(rungs))
    if lane == LANE_BLOCKING_LADDER and budget_seconds:
        cap = float(budget_seconds)
        if estimate.high_seconds > cap:
            return JobEstimate(
                low_seconds=min(estimate.low_seconds, cap),
                high_seconds=cap,
                rules_label=estimate.rules_label,
                fixed_low_seconds=min(estimate.fixed_low_seconds, cap),
                fixed_high_seconds=min(estimate.fixed_high_seconds, cap),
                stops_at_seconds=cap,
            )
    return estimate


def _ranged(
    calibration: CrackCalibration, mode: str, total: float, fixed: float, rules: str
) -> JobEstimate:
    low_f, high_f = calibration.range_factors
    extra = calibration.first_use_extra(mode)
    return JobEstimate(
        low_seconds=total * low_f,
        high_seconds=total * high_f + extra,
        rules_label=rules,
        fixed_low_seconds=fixed * low_f,
        fixed_high_seconds=fixed * high_f + extra,
    )


# --------------------------------------------------------------------------- #
# The estimate set the CLI and the web render
# --------------------------------------------------------------------------- #


def build_calibrated_estimate_set(
    calibration: CrackCalibration,
    *,
    wordlists_dir: Optional[str] = None,
    gpu_comparison: Optional[cte.GpuComparison] = None,
) -> cte.CrackTimeEstimateSet:
    """Every (hash type x level x wordlist profile) cell, for one hash.

    ``fast`` is the inline single pass; ``balanced`` and ``thorough`` are the
    background job each starts (the ladder from that level up to thorough,
    Kaonashi, the context passes). The part of each range that does not grow
    with the number of hashes is kept apart so the contract scales a salted
    row; the rung a job picks for many hashes can be lighter than for one, which
    the CLI lane, knowing its count, computes exactly.
    """
    wl_dir = wordlists_dir or _wordlists_dir()
    estimates: list[cte.CrackTimeEstimate] = []
    for profile in cte.WORDLIST_PROFILES:
        for spec in cte.ESTIMATE_MODES:
            scaling = cte.SCALING_LINEAR if mode_is_salted(spec.mode) else cte.SCALING_FLAT
            for level in cte.EFFORT_LEVELS:
                job = None
                try:
                    job = estimate_job(
                        calibration,
                        mode=spec.mode,
                        level=level,
                        hash_count=cte.REFERENCE_HASH_COUNT,
                        wordlist_profile=profile,
                        wordlists_dir=wl_dir,
                        lane=LANE_INLINE_SINGLE if level == "fast" else LANE_BACKGROUND,
                    )
                except Exception as exc:  # noqa: BLE001 -- one cell must not sink the set
                    telemetry.capture_exception(exc)
                    print_warning_debug(f"crack-time: {spec.mode}/{level} not estimated: {exc}")
                if job is None:
                    estimates.append(
                        cte.CrackTimeEstimate(
                            mode=spec.mode,
                            level=level,
                            calibration_state=cte.STATE_NOT_MEASURED,
                            per_hash_scaling=scaling,
                            wordlist_profile=profile,
                        )
                    )
                    continue
                estimates.append(
                    cte.CrackTimeEstimate(
                        mode=spec.mode,
                        level=level,
                        calibration_state=cte.STATE_MEASURED,
                        per_hash_scaling=scaling,
                        low_seconds=job.low_seconds,
                        high_seconds=job.high_seconds,
                        fixed_low_seconds=job.fixed_low_seconds,
                        fixed_high_seconds=job.fixed_high_seconds,
                        rate_basis=cte.RATE_BASIS_WORKLOAD,
                        wordlist_profile=profile,
                        rule_set=job.rules_label,
                    )
                )
    device = cte.EstimateDevice(kind=calibration.device_kind, name=calibration.device_name)
    return cte.CrackTimeEstimateSet(
        method_version=METHOD_CALIBRATED,
        device=device,
        estimates=tuple(estimates),
        calibrated_at=calibration.calibrated_at,
        fingerprint=calibration.fingerprint,
        gpu_comparison=gpu_comparison,
        measured_on={
            mode: calibration.device_for(mode)
            for mode in calibration.coefficients
            if mode in calibration.measured_on
        },
    )


# --------------------------------------------------------------------------- #
# Hardware identity and the calibration run
# --------------------------------------------------------------------------- #

#: Backend PLATFORM names ``hashcat -I`` lists beside the devices (a platform
#: is a driver stack, not a card) and the PoCL CPU device prefix.
_PLATFORM_NAMES: frozenset[str] = frozenset(
    {
        "nvidia cuda",
        "portable computing language",
        "amd accelerated parallel processing",
        "intel(r) opencl",
        "intel(r) opencl graphics",
        "apple",
        "metal",
    }
)


def device_display_name(names: "tuple[str, ...]", kind: str) -> str:
    """The device a client recognises: the card for a GPU, the processor for a CPU."""
    import re  # noqa: PLC0415

    pocl_cpu = re.compile(r"^cpu-[\w.]+-", re.IGNORECASE)
    devices = [n for n in names if n.strip().lower() not in _PLATFORM_NAMES]
    cpus = [n for n in devices if pocl_cpu.match(n)]
    if kind == cte.DEVICE_GPU:
        chosen = [n for n in devices if n not in cpus]
    else:
        chosen = [pocl_cpu.sub("", n) for n in cpus] or [n for n in devices if n not in cpus]
    return ", ".join(dict.fromkeys(chosen))


@dataclass(frozen=True)
class HardwareProbe:
    """What ``hashcat -I`` / ``--version`` said about this machine."""

    fingerprint: cte.HardwareFingerprint
    has_gpu: bool
    device_names: tuple[str, ...]


def probe_hardware(shell: Any) -> Optional[HardwareProbe]:
    """Devices, hashcat version and driver, read under the shared hashcat slot.

    Runs ``hashcat -I`` and ``hashcat --version`` (no host is contacted), without
    waiting for the slot: a real crack holding it means this is not the moment.
    ``None`` when nothing could be read or there is no hashcat.
    """
    import re  # noqa: PLC0415

    from adscan_core.pal import tools as pal_tools  # noqa: PLC0415
    from adscan_internal.cli.tools_env import (  # noqa: PLC0415
        maybe_wrap_hashcat_for_container,
    )
    from adscan_internal.services import cracking_benchmark as bench  # noqa: PLC0415
    from adscan_internal.services.hashcat_coordination import hashcat_slot  # noqa: PLC0415

    if not pal_tools.capability_available("cracking_gpu").available:
        return None
    version = ""
    with hashcat_slot(block=False) as slot:
        if not slot:
            return None
        probe_text = bench._probe_devices(shell)  # noqa: SLF001 -- the benchmark's own device probe
        try:
            result = shell.run_command(
                maybe_wrap_hashcat_for_container("hashcat --version"),
                timeout=30,
                untrusted_output=True,
            )
            text = f"{getattr(result, 'stdout', '') or ''}".strip()
            match = re.search(r"v?\d+\.\d+(?:\.\d+)?[\w.+-]*", text)
            version = match.group(0) if match else text[:40]
        except Exception as exc:  # noqa: BLE001 -- the version is one part of the identity
            telemetry.capture_exception(exc)
            print_warning_debug(f"crack-time: cracker version not read: {exc}")
    if not probe_text:
        return None
    names = bench.extract_device_names(probe_text)
    return HardwareProbe(
        fingerprint=cte.HardwareFingerprint(
            devices=names,
            cracker_version=version,
            driver_versions=cte.parse_driver_versions(probe_text),
        ),
        has_gpu=bench.probe_reports_gpu(probe_text),
        device_names=names,
    )


@dataclass(frozen=True)
class CalibrationOutcome:
    """What a calibration run did, for the operator line and the job result."""

    ran: bool
    estimate_set: Optional[cte.CrackTimeEstimateSet]
    message: str
    #: False when the run stopped with declared modes left. What it measured is
    #: saved and in use; running it again measures the rest. A surface that
    #: reports the outcome says "stopped part-way", never "finished" and never
    #: "failed": nothing failed, and nothing was lost.
    complete: bool = True
    #: True when a pass of a chained measurement ended with modes left and the
    #: chain goes on (its budget, or it stepped aside for an assessment). Not a
    #: failure even when this pass measured nothing yet.
    continues: bool = False


def _record_observation(probe: HardwareProbe) -> None:
    """Record this machine's fingerprint and what is known of its GPU.

    The probe sees only what this run's container was given; the launcher's
    ``ADSCAN_GPU_DEGRADED`` / ``ADSCAN_HOST_GPU`` say when the host has a GPU
    the run did not get, which is what lets the crack-time table explain a row
    measured on the processor of a GPU machine.
    """
    gpu_name = (
        device_display_name(probe.device_names, cte.DEVICE_GPU) if probe.has_gpu else ""
    )
    cte.record_observed_fingerprint(
        probe.fingerprint,
        host_gpu=cte.observe_host_gpu(run_has_gpu=probe.has_gpu, run_gpu_name=gpu_name),
    )


def calibration_needed(observed: Optional[cte.HardwareFingerprint]) -> bool:
    """Whether a calibration should run.

    Three cases: none exists, this machine changed, or the last measurement
    stopped with declared modes left. The third is the resume: the modes it
    finished are saved and in use, so asking again measures only the rest.
    """
    calibration = load_calibration()
    if calibration is None:
        return True
    if not calibration_is_current(calibration, observed):
        return True
    return bool(calibration.missing_modes())


def refresh_estimate_set(shell: Any) -> None:
    """Record this machine's identity; rebuild the set from the calibration.

    Called after the scan-start benchmark warm-up. Cheap (no measurement): it
    re-reads the corpora the ladder would use now (a new Kaonashi list, a
    different audit base) against the calibrated costs. A changed machine
    leaves the persisted set ``stale`` until someone measures again. Never raises.
    """
    try:
        probe = probe_hardware(shell)
        if probe is not None:
            _record_observation(probe)
        calibration = load_calibration()
        if calibration is None or not calibration_is_current(
            calibration, probe.fingerprint if probe is not None else None
        ):
            return
        cte.save_estimate_set(
            build_calibrated_estimate_set(
                calibration, gpu_comparison=gpu_comparison_for(calibration)
            )
        )
    except Exception as exc:  # noqa: BLE001 -- best-effort refresh
        telemetry.capture_exception(exc)
        print_warning_debug(f"crack-time: estimate refresh failed: {exc}")


#: The reference GPU: sustained rates (hashes per second, one hash, the
#: OneRule-10k rung over the 94 M audit base, hashcat 8.0.0, production argv)
#: measured on 2026-11-19, docs/superpowers/specs/2026-11-19-crack-time-
#: estimate-measurement.md, Appendix B.
REFERENCE_GPU_LABEL = "an NVIDIA RTX 4060 Laptop GPU"
REFERENCE_GPU_RATES: dict[str, float] = {
    "1000": 2.49e9,
    "5500": 2.41e9,
    "5600": 1.05e9,
    "13100": 2.54e8,
    "18200": 1.91e8,
    "19600": 8.17e5,
    "19700": 4.16e5,
}
_REFERENCE_RUNG = 2


def gpu_comparison_for(calibration: CrackCalibration) -> Optional[cte.GpuComparison]:
    """How much faster the reference GPU did the same work than this CPU.

    Only for a CPU machine: the factor per mode is the reference GPU's
    measured rate over THIS machine's calibrated rate on the same rule rung,
    so the recommendation quotes this machine's own figures, not a table.
    """
    if calibration.device_kind != cte.DEVICE_CPU:
        return None
    per_mode: dict[str, float] = {}
    for mode, reference_rate in REFERENCE_GPU_RATES.items():
        local = calibration.rate(mode, _REFERENCE_RUNG, 1)
        if local:
            per_mode[mode] = reference_rate / local
    if not per_mode:
        return None
    return cte.GpuComparison(
        speedup_low=min(per_mode.values()),
        speedup_high=max(per_mode.values()),
        reference=REFERENCE_GPU_LABEL,
        per_mode=per_mode,
    )


#: Monotonic clock for a pass budget, a seam for the tests. Never the wall
#: clock: ADscan steps the host clock to the DC mid-scan, which would corrupt
#: an elapsed measured against it.
_monotonic = time.monotonic


class _PassBudget:
    """A bound on one pass of a chained measurement, checked between samples.

    A stop the budget causes is not a failure and not an operator stop: the
    chain's next pass picks up the modes this one did not reach.
    """

    def __init__(
        self,
        seconds: float,
        inner: Optional[Callable[[], bool]],
        yield_check: Optional[Callable[[], bool]] = None,
    ) -> None:
        self._deadline = _monotonic() + float(seconds)
        self._inner = inner
        self._yield_check = yield_check
        self.reached = False
        #: The platform asked the pass to step aside for an assessment that
        #: started meanwhile (``cte.request_calibration_yield``). Ends the pass
        #: like its budget does: what it measured stays, the chain goes on.
        self.yielded = False

    def __call__(self) -> bool:
        if self._inner is not None and self._inner():
            return True
        if self._yield_check is not None:
            try:
                if self._yield_check():
                    self.yielded = True
                    return True
            except Exception:  # noqa: BLE001 -- an unreadable request never stops a pass
                pass
        if _monotonic() >= self._deadline:
            self.reached = True
            return True
        return False


class _PassStatus:
    """The status of a chained measurement, kept "measuring" across every pass.

    Every write carries the chain's progress (``cte.write_calibration_status``
    ``passes``), so the label a client reads never drops back to a generic
    "measuring" or forward to "finished" between two passes.
    """

    def __init__(self, started: str, minutes: int, base: Optional[CrackCalibration]) -> None:
        self.started = started
        self.passes: dict[str, Any] = {
            "pass_minutes": int(minutes),
            "declared": len(CALIBRATION_MODES),
            "measured": len(base.coefficients) if base is not None else 0,
            "remaining": len(base.missing_modes()) if base is not None else len(CALIBRATION_MODES),
            "paused_for_scan": False,
        }

    def running(self, message: str = "") -> None:
        cte.write_calibration_status(
            cte.CALIBRATION_RUNNING, message=message, started_at=self.started, passes=self.passes
        )

    def saved(self, calibration: CrackCalibration) -> None:
        save_calibration(calibration)
        self.passes["measured"] = len(calibration.coefficients)
        self.passes["remaining"] = len(calibration.missing_modes())
        self.running()


def run_crack_time_calibration(
    shell: Any,
    *,
    if_needed: bool = False,
    stop_check: Optional[Callable[[], bool]] = None,
    pass_seconds: Optional[float] = None,
    remeasure: bool = False,
) -> CalibrationOutcome:
    """Measure this machine and persist its calibration and estimates.

    ``remeasure`` (with ``pass_seconds``): the first pass of a re-measure in
    passes, the console's button. Every mode is marked pending on the stored
    calibration, so this pass and the ones after it measure all of them again;
    each old value stays in use until its mode is re-measured.

    ``if_needed``: only when no calibration exists, the hardware, hashcat or
    driver changed, or a previous measurement stopped with modes left (the
    appliance boot trigger, where re-running IS the resume). Writes the run
    status for the web. Never raises.

    ``pass_seconds``: run ONE bounded pass of a chained measurement, the
    appliance's automatic one. The platform's worker runs one scan at a time,
    so an unbounded measurement would hold every scan the client starts behind
    it for most of an hour; a pass gives the worker back after at most this
    long, and the worker runs the next pass behind any scan that was queued in
    the meantime. A pass always resumes (``if_needed`` is implied: a chain of
    passes IS a resume), and while modes remain the status stays "measuring"
    with ``passes.remaining`` set, which is how the worker knows to continue.

    A measurement that stops part-way is not a failure: every mode it finished
    is already on disk and already in use, so the outcome carries the partial
    estimate set and ``complete=False``.
    """
    started = cte.utc_now_iso()
    chained = bool(pass_seconds) and float(pass_seconds or 0) > 0
    if chained and not remeasure:
        # A pass that continues a chain keeps the chain's start, so the whole
        # measurement is ONE run for every reader (the platform's notification
        # is keyed on it: a new start per pass was a new notification per pass).
        previous_status = cte.load_calibration_status() or {}
        if (
            previous_status.get("state") == cte.CALIBRATION_RUNNING
            and previous_status.get("passes")
            and previous_status.get("started_at")
        ):
            started = str(previous_status["started_at"])
    if chained:
        if_needed = True
    budget = (
        _PassBudget(float(pass_seconds or 0), stop_check, cte.calibration_yield_requested)
        if chained
        else None
    )
    status: Optional[_PassStatus] = None
    try:
        probe = probe_hardware(shell)
        if probe is not None:
            _record_observation(probe)
        if (
            if_needed
            and not remeasure
            and not calibration_needed(probe.fingerprint if probe else None)
        ):
            return CalibrationOutcome(
                ran=False,
                estimate_set=cte.load_estimate_set(),
                message="The crack-time estimates already describe this machine.",
            )
        if probe is None:
            message = "No cracking device could be measured on this machine (or one was busy)."
            cte.write_calibration_status(cte.CALIBRATION_FAILED, message=message, started_at=started)
            return CalibrationOutcome(ran=True, estimate_set=None, message=message)
        kind = cte.DEVICE_GPU if probe.has_gpu else cte.DEVICE_CPU
        # Anything already measured on THIS machine is carried into every
        # document this run writes, so a stop can only ever add modes, never
        # remove one. ``if_needed`` additionally skips what is already there
        # (the resume); a re-measure the operator asked for replaces each mode
        # as it goes.
        previous = load_calibration()
        base = previous if calibration_is_current(previous, probe.fingerprint) else None
        if remeasure and base is not None:
            base = mark_for_remeasure(base)
            save_calibration(base)
        if chained:
            status = _PassStatus(started, round(float(pass_seconds or 0) / 60), base)
            status.running()
            on_progress: Callable[[str], None] = lambda _text: None  # noqa: E731
            save: Callable[[CrackCalibration], None] = status.saved
        else:
            cte.write_calibration_status(cte.CALIBRATION_RUNNING, started_at=started)
            on_progress = lambda text: cte.write_calibration_status(  # noqa: E731
                cte.CALIBRATION_RUNNING, message=text, started_at=started
            )
            save = save_calibration
        calibration = measure_calibration(
            shell,
            fingerprint=probe.fingerprint,
            has_gpu=probe.has_gpu,
            device_name=device_display_name(probe.device_names, kind),
            stop_check=budget if budget is not None else stop_check,
            on_progress=on_progress,
            base=base,
            skip_measured=bool(if_needed),
            save=save,
        )
        if not calibration.coefficients:
            message = "No cracking speed could be measured on this machine."
            cte.write_calibration_status(cte.CALIBRATION_FAILED, message=message, started_at=started)
            return CalibrationOutcome(ran=True, estimate_set=None, message=message)
        save_calibration(calibration)
        estimate_set = _publish_estimate_set(calibration)
        message = f"Crack-time estimates measured on {estimate_set.device.label}."
        cte.write_calibration_status(cte.CALIBRATION_DONE, message=message, started_at=started)
        return CalibrationOutcome(ran=True, estimate_set=estimate_set, message=message)
    except CalibrationAborted as exc:
        if budget is not None and (budget.reached or budget.yielded) and status is not None:
            return _outcome_for_pass_end(status, yielded=budget.yielded)
        return _outcome_for_stop(str(exc), started)
    except Exception as exc:  # noqa: BLE001 -- a calibration failure never breaks a scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning_debug(f"crack-time: calibration failed: {exc}")
        return _outcome_for_stop("the measurement did not finish", started)


def _outcome_for_pass_end(status: _PassStatus, *, yielded: bool = False) -> CalibrationOutcome:
    """A pass reached its budget: publish what is measured, keep the chain "measuring".

    Not a stop and not a failure. The status stays running with the modes left,
    which is what tells the worker to run the next pass; the estimate set is
    rebuilt so the modes measured so far show in the panel straight away.

    ``yielded``: the pass ended early because an assessment started (the
    platform's request). Same outcome, and the status says it is paused for
    the scan rather than working.
    """
    partial = load_calibration()
    estimate_set: Optional[cte.CrackTimeEstimateSet] = None
    if partial is not None and partial.coefficients:
        try:
            estimate_set = _publish_estimate_set(partial)
        except Exception as exc:  # noqa: BLE001 -- the saved calibration still stands
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            estimate_set = cte.load_estimate_set()
        status.passes["measured"] = len(partial.coefficients)
        status.passes["remaining"] = len(partial.missing_modes())
    if partial is not None and not status.passes["remaining"]:
        device = estimate_set.device.label if estimate_set is not None else "this machine"
        message = f"Crack-time estimates measured on {device}."
        _write_status(cte.CALIBRATION_DONE, message, status.started)
        return CalibrationOutcome(ran=True, estimate_set=estimate_set, message=message)
    status.passes["paused_for_scan"] = bool(yielded)
    status.running()
    if yielded:
        message = (
            f"Measured {status.passes['measured']} of {status.passes['declared']} hash types; "
            "the pass stepped aside for an assessment and the next one measures the rest."
        )
    else:
        message = (
            f"Measured {status.passes['measured']} of {status.passes['declared']} hash types "
            "in this pass's time; the next pass measures the rest."
        )
    return CalibrationOutcome(
        ran=True, estimate_set=estimate_set, message=message, complete=False, continues=True
    )


def _publish_estimate_set(calibration: CrackCalibration) -> cte.CrackTimeEstimateSet:
    """Build and persist the estimate set the panels read from a calibration."""
    estimate_set = build_calibrated_estimate_set(
        calibration, gpu_comparison=gpu_comparison_for(calibration)
    )
    cte.save_estimate_set(estimate_set)
    return estimate_set


def _outcome_for_stop(reason: str, started: str) -> CalibrationOutcome:
    """The outcome of a run that stopped, reading back whatever reached the disk.

    The modes measured before the stop were saved as they were measured, so this
    publishes the estimate set for them rather than reporting a total loss: the
    panel shows the rows it has, the planner uses their rates, and the next run
    measures the rest.
    """
    partial = load_calibration()
    if partial is None or not partial.coefficients or not calibration_is_current(partial):
        message = f"The measurement stopped: {reason}."
        _write_status(cte.CALIBRATION_FAILED, message, started)
        return CalibrationOutcome(ran=True, estimate_set=None, message=message, complete=False)
    measured = len(partial.coefficients)
    declared = len(CALIBRATION_MODES)
    left = len(partial.missing_modes())
    try:
        estimate_set = _publish_estimate_set(partial)
    except Exception as exc:  # noqa: BLE001 -- the saved calibration still stands
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        estimate_set = cte.load_estimate_set()
    if not left:
        message = (
            f"Crack-time estimates measured for {measured} of {declared} hash types; "
            "this machine cannot measure the rest."
        )
        _write_status(cte.CALIBRATION_DONE, message, started)
        return CalibrationOutcome(ran=True, estimate_set=estimate_set, message=message)
    message = (
        f"The measurement stopped after {measured} of {declared} hash types ({reason}). "
        "Those are in use; running it again measures the rest."
    )
    _write_status(cte.CALIBRATION_FAILED, message, started)
    return CalibrationOutcome(
        ran=True, estimate_set=estimate_set, message=message, complete=False
    )


def _write_status(state: str, message: str, started: str) -> None:
    try:
        cte.write_calibration_status(state, message=message, started_at=started)
    except OSError:
        pass


__all__ = [
    "CALIBRATION_MODES",
    "CalibrationOutcome",
    "HardwareProbe",
    "build_calibrated_estimate_set",
    "calibration_needed",
    "device_display_name",
    "gpu_comparison_for",
    "probe_hardware",
    "refresh_estimate_set",
    "run_crack_time_calibration",
    "CPU_RANGE",
    "CalibrationAborted",
    "Coefficients",
    "CrackCalibration",
    "GPU_RANGE",
    "JobEstimate",
    "LANE_BACKGROUND",
    "LANE_BLOCKING_LADDER",
    "LANE_INLINE_SINGLE",
    "MANY_SALTS",
    "METHOD_CALIBRATED",
    "SampleResult",
    "calibrated_rate_provider",
    "calibration_is_current",
    "estimate_job",
    "fabricate_hashes",
    "load_calibration",
    "load_current_calibration",
    "measure_calibration",
    "read_sample",
    "save_calibration",
]
