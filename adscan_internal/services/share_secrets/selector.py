"""Path decisions and line selection of the share secret engine, behind one facade.

Two calls, in scan order. :func:`load_path_rules` gives stage 0: what to do with each
listed file from its path and size (read its content, keep it as a small or large
artefact, skip it, or sniff its first bytes). :func:`load_selector` gives the line
selection: which rules a line of text is worth confirming with. Each has two
implementations that must agree on every file and every line:

``native``
    The compiled ``adscan_secret_engine`` wheel (Rust, ``native/share_secrets/``),
    pinned by sha256 and carried by each runtime that installs it. It brings the
    ruleset it was built with.
``reference``
    The Python reference (``native.share_secrets.reference_impl.selection`` and
    ``.paths``), over the ruleset file of a private checkout. Same answer, about
    forty times slower on lines.

This module is the only place outside ``native/`` that imports either. It prefers
the native engine and says which one ran (and why) in :class:`SelectorInfo`, and
once per process in the debug log. The fallback to the reference exists ONLY for
development: a dev venv or a unit test (a private checkout, where the reference is
present) and a dev image. A shipped build (any build not on the dev channel,
without the private tree) that finds no compiled engine has a packaging DEFECT:
release builds refuse to build without it (``scripts/lib_secret_engine_wheel.sh``,
``build_adscan_windows.ps1 -Release``), so the facade reports it
(:class:`SecretEngineMissing`, telemetry and an error line) and raises instead of
degrading. Where neither engine can run it raises :class:`SelectorUnavailable`
with the reason; it never selects nothing. The scan path does not call it yet.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, Sequence

from adscan_core.runtime_channel import is_dev_image

TEXT_PROFILE = "filesystem_text"
DOC_PROFILE = "filesystem_doc"
PROFILES = (TEXT_PROFILE, DOC_PROFILE)

#: Stage 0 actions, heaviest first (``path_semantics.actions``), and the no-rule action.
CONTENT = "content"
ARTEFACT_SMALL = "artefact_small"
ARTEFACT_LARGE = "artefact_large"
SKIP = "skip"
SNIFF = "sniff"

#: The compiled ruleset in a private checkout (absent from the public tree and images).
_CHECKOUT_RULESET = (
    Path(__file__).resolve().parents[3] / "native" / "share_secrets" / "rules" / "ruleset-v1.json"
)


class SelectorBackend(str, Enum):
    """Which implementation selected the lines."""

    NATIVE = "native"
    REFERENCE = "reference"


@dataclass(frozen=True)
class SelectorInfo:
    """What ran, for the operator and for the record of a scan."""

    backend: SelectorBackend
    #: The line-selection profile, or ``None`` for the stage 0 path rules.
    profile: str | None
    ruleset_version: str
    engine_version: str | None
    #: Why this backend ran (always set; names what was missing on a fallback).
    reason: str

    def describe(self) -> str:
        what = "path rules" if self.profile is None else "selector"
        if self.backend is SelectorBackend.NATIVE:
            return f"compiled {what} {self.engine_version}, ruleset {self.ruleset_version}"
        return f"Python reference {what}, ruleset {self.ruleset_version} ({self.reason})"


class SelectorUnavailable(RuntimeError):
    """Neither the compiled selector nor the reference can run here."""


class SecretEngineMissing(SelectorUnavailable):
    """A shipped build carries no compiled engine: a packaging defect, never a fallback."""


#: (what, backend) pairs already announced by this process (the debug line is once each).
_ANNOUNCED: set[tuple[str, str]] = set()
#: Whether this process already reported the missing engine (once per process).
_DEFECT_REPORTED: list[bool] = [False]


def _announce(what: str, info: SelectorInfo) -> None:
    """Log once per process which engine runs ``what``."""
    key = (what, info.backend.value)
    if key in _ANNOUNCED:
        return
    _ANNOUNCED.add(key)
    from adscan_core.rich_output import print_info_debug  # noqa: PLC0415 - keep the import light

    print_info_debug(f"Share secret engine ({what}): {info.describe()}")


def engine_required() -> bool:
    """Whether this process is a shipped build, which must carry the compiled engine.

    Development is the only place a missing engine is allowed: a private checkout
    (dev venv, unit tests: the reference implementation is importable) or a dev
    image (``ADSCAN_IMAGE_CHANNEL=dev``). Everything else is shipped.
    """
    if is_dev_image():
        return False
    return _reference_selection_class() is None and _reference_path_rules_class() is None


def _missing_engine_defect(what: str, missing: str) -> SecretEngineMissing:
    """Report the missing engine of a shipped build (once) and return the error to raise."""
    defect = SecretEngineMissing(
        f"defect: this build ships without the compiled share secret engine ({missing}); "
        f"the {what} cannot run. Release builds must carry adscan_secret_engine."
    )
    if not _DEFECT_REPORTED[0]:
        _DEFECT_REPORTED[0] = True
        from adscan_core import telemetry  # noqa: PLC0415
        from adscan_core.rich_output import print_error, print_exception  # noqa: PLC0415

        telemetry.capture_exception(defect)
        print_exception(exception=defect)
        print_error("The share secret engine is missing from this build. Please report it to ADscan support.")
    return defect


def _prefer_native(what: str, load_native: Any, load_reference: Any) -> Any:
    """The native engine; the reference only in development; a defect when shipped."""
    try:
        loaded = load_native()
    except SelectorUnavailable as err:
        if engine_required():
            raise _missing_engine_defect(what, str(err)) from err
        loaded = load_reference(str(err))
    _announce(what, loaded.info)
    return loaded


class _Backend(Protocol):
    def select(self, line: str) -> Any: ...


class LineSelector:
    """Selects the rules worth confirming on each line, for one profile."""

    def __init__(self, info: SelectorInfo, backend: _Backend) -> None:
        self.info = info
        self._backend = backend

    @property
    def profile(self) -> str:
        return self.info.profile

    def select(self, line: str) -> list[str]:
        """Ids of the rules that select ``line``, sorted."""
        return sorted(self._backend.select(line))

    def select_many(self, lines: Sequence[str]) -> list[list[str]]:
        """:meth:`select` for each line (the native selector releases the GIL)."""
        many = getattr(self._backend, "select_many", None)
        if many is not None:
            return many(list(lines))
        return [self.select(line) for line in lines]


@dataclass(frozen=True)
class PathDecision:
    """What stage 0 does with one listed file, and the rules that said so."""

    #: ``content``, ``artefact_small``, ``artefact_large``, ``skip`` or ``sniff``.
    action: str
    #: Ids of the selecting path rules, sorted (empty for ``sniff``).
    rules: tuple[str, ...]
    #: Their reasons, sorted and deduplicated.
    reasons: tuple[str, ...]
    #: Whether the file is a container a later stage opens (a disk image).
    chain: bool = False


class PathRuleSet:
    """Stage 0: decides what to do with each listed file from its path and size."""

    def __init__(self, info: SelectorInfo, backend: Any, *, native: bool) -> None:
        self.info = info
        self._backend = backend
        self._native = native

    def decide(self, relative_path: str, size: int | None = None) -> PathDecision:
        """The decision for one share-relative path (``size`` in bytes when listed)."""
        if self._native:
            action, rules, reasons, chain = self._backend.decide(relative_path, size)
            return PathDecision(action, tuple(rules), tuple(reasons), chain)
        decision = self._backend.decide(relative_path, size)
        return PathDecision(decision.action, tuple(decision.rules), tuple(decision.reasons), decision.chain)

    def decide_many(self, entries: Sequence[tuple[str, int | None]]) -> list[PathDecision]:
        """:meth:`decide` for each ``(path, size)`` (the native rules release the GIL)."""
        if self._native:
            return [
                PathDecision(action, tuple(rules), tuple(reasons), chain)
                for action, rules, reasons, chain in self._backend.decide_many(list(entries))
            ]
        return [self.decide(path, size) for path, size in entries]


def _native_module() -> tuple[Any | None, str]:
    try:
        import adscan_secret_engine  # noqa: PLC0415 - optional compiled component
    except ImportError as err:
        return None, f"the compiled engine is not installed ({err.name or err})"
    return adscan_secret_engine, ""


def _reference_selection_class() -> Any | None:
    """The reference selector of a private checkout (absent from the public tree and images)."""
    try:
        from native.share_secrets.reference_impl.selection import Selection  # noqa: PLC0415
    except ImportError:
        return None
    return Selection


def _reference_path_rules_class() -> Any | None:
    """The reference path rules of a private checkout (absent from the public tree and images)."""
    try:
        from native.share_secrets.reference_impl.paths import PathRules  # noqa: PLC0415
    except ImportError:
        return None
    return PathRules


def _load_native(profile: str, ruleset_path: Path | None) -> LineSelector:
    module, missing = _native_module()
    if module is None:
        raise SelectorUnavailable(missing)
    if ruleset_path is None:
        backend = module.Selector.bundled(profile)
        reason = "compiled engine installed; ruleset carried by the wheel"
    else:
        backend = module.Selector(str(ruleset_path), profile)
        reason = f"compiled engine installed; ruleset {ruleset_path.name} given by the caller"
    info = SelectorInfo(
        backend=SelectorBackend.NATIVE,
        profile=profile,
        ruleset_version=backend.ruleset_version,
        engine_version=module.__version__,
        reason=reason,
    )
    return LineSelector(info, backend)


def _load_reference(profile: str, ruleset_path: Path | None, why: str) -> LineSelector:
    path = ruleset_path or _CHECKOUT_RULESET
    if not path.is_file():
        raise SelectorUnavailable(f"{why}, and no ruleset file for the reference selector at {path}")
    selection_class = _reference_selection_class()
    if selection_class is None:
        raise SelectorUnavailable(f"{why}, and the reference selector is not in this tree")
    ruleset = json.loads(path.read_text(encoding="utf-8"))
    info = SelectorInfo(
        backend=SelectorBackend.REFERENCE,
        profile=profile,
        ruleset_version=ruleset["ruleset_version"],
        engine_version=None,
        reason=why,
    )
    return LineSelector(info, selection_class(ruleset, profile))


def load_selector(
    profile: str = TEXT_PROFILE,
    *,
    ruleset_path: Path | None = None,
    backend: SelectorBackend | None = None,
) -> LineSelector:
    """The line selector for ``profile``: the compiled one when installed, else the reference.

    Args:
        profile: ``filesystem_text`` or ``filesystem_doc``.
        ruleset_path: A compiled ruleset to use instead of the one the wheel carries
            (or, for the reference, the private checkout's).
        backend: Force one implementation (parity checks); ``None`` prefers native.

    Raises:
        SelectorUnavailable: The forced backend, or both, cannot run here.
        SecretEngineMissing: A shipped build without the compiled engine (a defect).
    """
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}; one of {PROFILES}")
    if backend is SelectorBackend.NATIVE:
        return _load_native(profile, ruleset_path)
    if backend is SelectorBackend.REFERENCE:
        return _load_reference(profile, ruleset_path, "the reference selector was requested")
    return _prefer_native(
        f"line selection, {profile}",
        lambda: _load_native(profile, ruleset_path),
        lambda why: _load_reference(profile, ruleset_path, why),
    )


def _load_native_path_rules(ruleset_path: Path | None) -> PathRuleSet:
    module, missing = _native_module()
    if module is None:
        raise SelectorUnavailable(missing)
    path_rules_class = getattr(module, "PathRules", None)
    if path_rules_class is None:
        raise SelectorUnavailable(f"the compiled engine {module.__version__} has no path rules")
    if ruleset_path is None:
        backend = path_rules_class.bundled()
        reason = "compiled engine installed; ruleset carried by the wheel"
    else:
        backend = path_rules_class(str(ruleset_path))
        reason = f"compiled engine installed; ruleset {ruleset_path.name} given by the caller"
    info = SelectorInfo(
        backend=SelectorBackend.NATIVE,
        profile=None,
        ruleset_version=backend.ruleset_version,
        engine_version=module.__version__,
        reason=reason,
    )
    return PathRuleSet(info, backend, native=True)


def _load_reference_path_rules(ruleset_path: Path | None, why: str) -> PathRuleSet:
    path = ruleset_path or _CHECKOUT_RULESET
    if not path.is_file():
        raise SelectorUnavailable(f"{why}, and no ruleset file for the reference path rules at {path}")
    path_rules_class = _reference_path_rules_class()
    if path_rules_class is None:
        raise SelectorUnavailable(f"{why}, and the reference path rules are not in this tree")
    ruleset = json.loads(path.read_text(encoding="utf-8"))
    info = SelectorInfo(
        backend=SelectorBackend.REFERENCE,
        profile=None,
        ruleset_version=ruleset["ruleset_version"],
        engine_version=None,
        reason=why,
    )
    return PathRuleSet(info, path_rules_class(ruleset), native=False)


def load_path_rules(
    *,
    ruleset_path: Path | None = None,
    backend: SelectorBackend | None = None,
) -> PathRuleSet:
    """Stage 0 path rules: the compiled ones when installed, else the reference.

    Args:
        ruleset_path: A compiled ruleset to use instead of the one the wheel carries
            (or, for the reference, the private checkout's).
        backend: Force one implementation (parity checks); ``None`` prefers native.

    Raises:
        SelectorUnavailable: The forced backend, or both, cannot run here.
        SecretEngineMissing: A shipped build without the compiled engine (a defect).
    """
    if backend is SelectorBackend.NATIVE:
        return _load_native_path_rules(ruleset_path)
    if backend is SelectorBackend.REFERENCE:
        return _load_reference_path_rules(ruleset_path, "the reference path rules were requested")
    return _prefer_native(
        "path rules",
        lambda: _load_native_path_rules(ruleset_path),
        lambda why: _load_reference_path_rules(ruleset_path, why),
    )


def native_selector_available() -> bool:
    """Whether the compiled selector is installed in this runtime."""
    return _native_module()[0] is not None
