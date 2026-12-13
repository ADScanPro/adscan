"""The password judge behind the facade (design spec 2026-12-09, section 4).

The judge scores how likely an extracted value is a password a person wrote. It
ORDERS candidates and decides nothing: no candidate is ever dropped because of its
score. The confidence a client reads is a band (high, medium, low) from the
model's own evaluation thresholds, never a raw decimal.

Where the judge comes from:

* a shipped build: the engine wheel carries the scorer and the pinned model
  (``adscan_secret_engine.judge``), checked against its sha256 on load. A wheel
  without it is the packaging defect, reported once, and the judge is then
  declared off (``score`` returns ``None``) so the scan still reports every secret;
* a private checkout: the same scorer from ``native/`` and the model staged there
  by ``wheel_store.py stage-judge`` (absent: declared off).

Never imports ``tools/``: the training pipeline imports the shipped scorer, not
the other way round.
"""

from __future__ import annotations

import importlib.util
import math
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

from adscan_internal.services.share_secrets.selector import (
    _missing_engine_defect,
    _native_module,
    engine_required,
)

__all__ = [
    "BAND_HIGH",
    "BAND_LOW",
    "BAND_MEDIUM",
    "JudgeInfo",
    "JudgeScore",
    "PasswordJudge",
    "load_judge",
]

BAND_HIGH = "high"
BAND_MEDIUM = "medium"
BAND_LOW = "low"

_CHECKOUT_PACKAGE = "adscan_password_judge"
_CHECKOUT_SOURCE = (
    Path(__file__).resolve().parents[3]
    / "native" / "share_secrets" / "crates" / "secrets-py" / "python" / "adscan_secret_engine" / "judge"
)


@dataclass(frozen=True)
class JudgeInfo:
    """Which judge runs, or why none does."""

    available: bool
    version: str | None
    sha256: str | None
    #: ``wheel``, ``checkout`` or ``None`` (off).
    source: str | None
    reason: str

    def describe(self) -> str:
        if not self.available:
            return f"password judge off: {self.reason}"
        return f"password judge {self.version} ({self.source}; sha256 {str(self.sha256)[:12]})"


@dataclass(frozen=True)
class JudgeScore:
    """One candidate's score: an ordering signal, never a verdict."""

    score: float
    logit: float
    band: str


class PasswordJudge:
    """The loaded judge, or the declared absence of one."""

    def __init__(self, info: JudgeInfo, scorer: Any = None, bands: dict | None = None) -> None:
        self.info = info
        self._scorer = scorer
        bands = bands or {}
        self._high = float(bands.get("high_min_logit", math.inf))
        self._medium = float(bands.get("medium_min_logit", math.inf))
        self.band_basis = str(bands.get("basis", ""))

    @property
    def available(self) -> bool:
        return self._scorer is not None

    @property
    def version(self) -> str | None:
        return self.info.version if self.available else None

    def band_for_logit(self, logit: float) -> str:
        if logit >= self._high:
            return BAND_HIGH
        if logit >= self._medium:
            return BAND_MEDIUM
        return BAND_LOW

    def band_for_probability(self, probability: Any) -> str | None:
        """The band of a score this judge gave (the grouped-findings slot), ``None`` when absent."""
        try:
            value = float(probability)
        except (TypeError, ValueError):
            return None
        if value != value:  # NaN
            return None
        value = min(max(value, 1e-12), 1 - 1e-12)
        return self.band_for_logit(math.log(value / (1 - value)))

    def score(self, value: str, line: str | None = None, path: str | None = None) -> JudgeScore | None:
        """The score of ``value`` in its line, or ``None`` when the judge is off."""
        if self._scorer is None or not value:
            return None
        logit = float(self._scorer.logit(value, line, path))
        if logit >= 0:
            probability = 1.0 / (1.0 + math.exp(-logit))
        else:
            exp = math.exp(logit)
            probability = exp / (1.0 + exp)
        return JudgeScore(score=probability, logit=logit, band=self.band_for_logit(logit))


def _checkout_package() -> ModuleType | None:
    """The scorer package of a private checkout (absent from the public tree and images)."""
    loaded = sys.modules.get(_CHECKOUT_PACKAGE)
    if loaded is not None:
        return loaded
    init = _CHECKOUT_SOURCE / "__init__.py"
    if not init.is_file():
        return None
    spec = importlib.util.spec_from_file_location(
        _CHECKOUT_PACKAGE, init, submodule_search_locations=[str(_CHECKOUT_SOURCE)]
    )
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    sys.modules[_CHECKOUT_PACKAGE] = module
    try:
        spec.loader.exec_module(module)
    except Exception:  # noqa: BLE001 - a broken checkout is reported as "judge off"
        sys.modules.pop(_CHECKOUT_PACKAGE, None)
        return None
    return module


def _from_package(package: ModuleType, source: str) -> PasswordJudge:
    try:
        loaded = package.load_bundled()
    except Exception as err:  # noqa: BLE001 - a model that does not match its pin is never used
        return PasswordJudge(JudgeInfo(False, None, None, None, f"{source} model refused: {err}"))
    if loaded is None:
        where = "the engine wheel" if source == "wheel" else "the checkout (run wheel_store.py stage-judge)"
        return PasswordJudge(JudgeInfo(False, None, None, None, f"no model in {where}"))
    scorer, model = loaded
    info = JudgeInfo(True, model.version, model.sha256, source, "pinned model verified")
    return PasswordJudge(info, scorer, model.bands)


def _load() -> PasswordJudge:
    module, missing = _native_module()
    wheel_judge: ModuleType | None = None
    if module is not None:
        try:
            wheel_judge = importlib.import_module(f"{module.__name__}.judge")
        except ImportError:
            missing = f"the compiled engine {module.__version__} carries no judge"
    if wheel_judge is not None:
        judge = _from_package(wheel_judge, "wheel")
        if judge.available:
            return judge
        missing = judge.info.reason
    if engine_required():
        # The packaging defect is reported; the scan goes on with the judge declared off.
        _missing_engine_defect("password judge", missing)
        return PasswordJudge(JudgeInfo(False, None, None, None, f"missing from this build ({missing})"))
    return _checkout_or(missing)


def _checkout_or(why: str) -> PasswordJudge:
    package = _checkout_package()
    if package is None:
        return PasswordJudge(JudgeInfo(False, None, None, None, why))
    return _from_package(package, "checkout")


_LOCK = threading.Lock()
_CACHED: list[PasswordJudge] = []


def load_judge(*, refresh: bool = False) -> PasswordJudge:
    """The process's judge (loaded once; a model is a few MB and loads in about a second)."""
    with _LOCK:
        if refresh or not _CACHED:
            judge = _load()
            _CACHED[:] = [judge]
            from adscan_core.rich_output import print_info_debug  # noqa: PLC0415

            print_info_debug(f"Share secret engine: {judge.info.describe()}")
        return _CACHED[0]
