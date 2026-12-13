"""hashcat releases that miss passwords written with wide characters, and the cover.

hashcat 7.1.0 to 7.1.2 reject most 3-byte and some 4-byte UTF-8 characters in every
hash mode that converts the candidate from UTF-8 to UTF-16 inside the kernel. The
UTF-8 decoder (``hc_enc_next`` in ``OpenCL/inc_common.cl``) recognises only the
lead bytes ``0xe0``, ``0xec``, ``0xed`` and ``0xef`` for a 3-byte sequence and
``0xf0``, ``0xf3`` and ``0xf4`` for a 4-byte one; any other valid lead discards the
candidate silently. Every Han character (``0xe4``-``0xe9``), Japanese kana
(``0xe3``) and the euro sign (``0xe2``) falls in that gap, so a password written
with them is never matched even when it is in the wordlist. hashcat 8.0.0 restores
the full ranges (upstream commit ``5c840aaec``). Releases before 7.1.0 decoded the
ranges correctly.

Measured on the release binaries (7.1.2 and 8.0.0, GPU and CPU backends) for
every mode listed in :data:`WIDE_CHAR_DEFECT_MODES`. The Kerberos AES modes derive
their key with PBKDF2 over the UTF-8 bytes and never convert, so they are not
affected.

This module is the one place that knows:

* which hashcat versions carry the defect (:func:`hashcat_version_has_wide_char_defect`)
  and which version is installed (:func:`installed_hashcat_version`, probed once per
  binary);
* which modes it reaches, and which of those John the Ripper can cover;
* how to cover it: after a hashcat pass on an affected release, the wordlist's
  wide-character candidates are run through John for the same hash file
  (:func:`run_wide_character_followup`), and where John cannot run them the caller
  declares the candidates untried (:func:`wide_character_untried_cause`).

With hashcat 8.0.0 or later nothing here does anything.
"""

from __future__ import annotations

import dataclasses
import os
import re
import shutil
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Iterable, Optional

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug

if TYPE_CHECKING:
    from adscan_internal.services.cracking.crack_engine import AbortCheck
    from adscan_internal.services.cracking_wordlist_policy import EffortTier

#: First hashcat release whose UTF-8 decoder drops valid lead bytes.
WIDE_CHAR_DEFECT_FIRST_VERSION: tuple[int, int, int] = (7, 1, 0)
#: First hashcat release that decodes every valid lead byte again.
WIDE_CHAR_DEFECT_FIXED_VERSION: tuple[int, int, int] = (8, 0, 0)

#: The hashcat version the ADscan images and the Windows bundle ship. ``adscan
#: check`` recommends it; older releases still work within their limits.
RECOMMENDED_HASHCAT_VERSION: tuple[int, int, int] = WIDE_CHAR_DEFECT_FIXED_VERSION

#: Every hash mode ADscan cracks whose kernel converts UTF-8 to UTF-16, and so
#: misses wide-character candidates on an affected release: NT (1000),
#: NetNTLMv1 (5500), NetNTLMv2 (5600), Kerberoast RC4 (13100), AS-REP RC4
#: (18200), the Windows time-service hash (31300) and DCC2 (2100). Measured on
#: 7.1.2 against 8.0.0 for all seven.
WIDE_CHAR_DEFECT_MODES: frozenset[str] = frozenset(
    {"1000", "5500", "5600", "13100", "18200", "31300", "2100"}
)


_VERSION_RE = re.compile(r"\bv?(\d+)\.(\d+)\.(\d+)\b")

#: Probe cache: ``(binary realpath, mtime_ns) -> version``. A version is a
#: property of the binary, so one probe per binary per process is enough, and an
#: upgraded binary (new mtime) is probed again.
_VERSION_CACHE: dict[tuple[str, int], tuple[int, int, int]] = {}
_VERSION_CACHE_LOCK = threading.Lock()


def parse_hashcat_version(output: str) -> tuple[int, int, int] | None:
    """Extract ``(major, minor, patch)`` from ``hashcat --version`` output."""

    match = _VERSION_RE.search(output or "")
    if not match:
        return None
    major, minor, patch = (int(part) for part in match.groups())
    return (major, minor, patch)


def hashcat_version_has_wide_char_defect(
    version: tuple[int, int, int] | None,
) -> bool:
    """Whether a hashcat release drops valid 3- and 4-byte UTF-8 candidates.

    An UNKNOWN version counts as affected: the cover costs one John pass over the
    wordlist's wide-character subset, while assuming a fixed release when it is
    not would miss those passwords and say nothing.
    """
    if version is None:
        return True
    return WIDE_CHAR_DEFECT_FIRST_VERSION <= tuple(version) < WIDE_CHAR_DEFECT_FIXED_VERSION


def _binary_identity() -> tuple[str, int] | None:
    path = shutil.which("hashcat")
    if not path:
        return None
    try:
        real = os.path.realpath(path)
        return real, os.stat(real).st_mtime_ns
    except OSError:
        return None


def installed_hashcat_version(
    command_executor: Callable[..., object],
) -> tuple[int, int, int] | None:
    """Return the installed hashcat version, probing ``hashcat --version`` once.

    Cached per binary (real path and mtime). ``None`` when hashcat is not on the
    ``PATH``, the probe fails, or the output carries no version. Never raises.
    """
    identity = _binary_identity()
    if identity is not None:
        with _VERSION_CACHE_LOCK:
            if identity in _VERSION_CACHE:
                return _VERSION_CACHE[identity]
    version: tuple[int, int, int] | None = None
    try:
        from adscan_internal.cli.tools_env import (  # noqa: PLC0415
            maybe_wrap_hashcat_for_container,
        )

        result = command_executor(
            maybe_wrap_hashcat_for_container("hashcat --version"), timeout=30
        )
        if result is not None:
            output = (
                (getattr(result, "stdout", "") or "")
                + "\n"
                + (getattr(result, "stderr", "") or "")
            )
            if isinstance(output, str):
                version = parse_hashcat_version(output)
    except Exception as exc:  # noqa: BLE001 - a version probe is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        version = None
    if identity is not None and version is not None:
        # Only a version the binary actually printed is cached: a failed probe
        # is retried next time rather than pinning "unknown" for the process.
        with _VERSION_CACHE_LOCK:
            _VERSION_CACHE[identity] = version
    return version


def reset_version_cache() -> None:
    """Forget every probed version (tests, or after installing a new binary)."""
    with _VERSION_CACHE_LOCK:
        _VERSION_CACHE.clear()


def mode_reached_by_wide_char_defect(mode: str) -> bool:
    """Whether hashcat ``mode`` is one the decoder defect reaches."""
    return str(mode or "").strip() in WIDE_CHAR_DEFECT_MODES


def _john_kind_for_mode(mode: str):
    """The ``HashKind`` John cracks ``mode`` as, or ``None`` when it cannot."""
    from adscan_internal.services.cracking.hash_kind import (  # noqa: PLC0415
        john_format_for,
        resolve_kind_for_mode,
    )

    kind = resolve_kind_for_mode(str(mode or "").strip())
    if kind is None or john_format_for(kind) is None:
        return None
    return kind


def rule_rung_for_rules_path(rules_path: Optional[str]) -> Optional[int]:
    """The effort-ladder rung a hashcat rule file stands for, for John's ladder.

    John cannot read a hashcat ``.rule`` file; it applies the bundled rule
    section of the same rung instead (``john_rules``). A rule file of the shared
    ladder maps to its own rung; any other rule file (an operator's own) maps to
    the lightest ruled rung; no rule file is the bare wordlist.
    """
    if not rules_path:
        return None
    from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
        _RULE_LADDER,
    )

    name = os.path.basename(str(rules_path))
    for index, (rule_name, _lines) in enumerate(_RULE_LADDER):
        if rule_name and os.path.basename(rule_name) == name:
            return index
    return 1


#: Operator wording for each ``WIDE_UNTRIED_*`` cause (the terminal, never the
#: client deliverable, which states only the boundary).
_UNTRIED_OPERATOR_CAUSE: dict[str, str] = {
    "no_cpu_cracking_capability": (
        "the CPU cracking capability (John the Ripper) is not available on this host"
    ),
    "no_cracker_binary": "no John the Ripper binary could be resolved on this host",
    "no_cracker_format": "John the Ripper has no format for this hash type",
}


def wide_untried_operator_line(cause: str) -> str:
    """One terminal line telling the operator why wide candidates went untried."""
    reason = _UNTRIED_OPERATOR_CAUSE.get(cause, cause)
    return (
        "Password candidates with Chinese, Japanese or Korean characters or the euro sign "
        f"were not tried: {reason}. The installed hashcat release cannot hash them "
        "(hashcat 8.0.0 can). The report declares this as a coverage gap."
    )


@dataclass(frozen=True)
class WideCharFollowup:
    """What the cover did for one hashcat pass.

    Attributes:
        recovered: ``{account: password}`` John recovered from the wordlist's
            wide-character candidates.
        untried_cause: A ``WIDE_UNTRIED_*`` token when the wordlist holds such
            candidates and nothing could run them, else ``""``. The caller
            declares that coverage gap.
    """

    recovered: dict[str, str] = dataclasses.field(default_factory=dict)
    untried_cause: str = ""


_NOTHING = WideCharFollowup()


def _cover_needed(mode: str, command_executor: Callable[..., object]) -> bool:
    if not mode_reached_by_wide_char_defect(mode):
        return False
    return hashcat_version_has_wide_char_defect(
        installed_hashcat_version(command_executor)
    )


def _john_blocker(mode: str) -> tuple[str, Optional[str]]:
    """``(untried_cause, john_path)``: why John cannot cover ``mode``, or its path."""
    from adscan_core.pal import tools as pal_tools  # noqa: PLC0415
    from adscan_internal.services.cracking.crack_engine import (  # noqa: PLC0415
        WIDE_UNTRIED_NO_BINARY,
        WIDE_UNTRIED_NO_CAPABILITY,
        WIDE_UNTRIED_NO_FORMAT,
    )
    from adscan_internal.services.john_artifact_cracking_service import (  # noqa: PLC0415
        JohnArtifactCrackingService,
    )

    if _john_kind_for_mode(mode) is None:
        return WIDE_UNTRIED_NO_FORMAT, None
    if not pal_tools.capability_available("cracking_cpu").available:
        return WIDE_UNTRIED_NO_CAPABILITY, None
    john_path = JohnArtifactCrackingService.resolve_john_path()
    if not john_path:
        return WIDE_UNTRIED_NO_BINARY, None
    return "", john_path


def wide_character_untried_cause(
    mode: str,
    wordlists: Iterable[str],
    command_executor: Callable[..., object],
) -> str:
    """Predict, before a crack runs, whether its wide candidates will go untried.

    For a caller that cannot hear back from the pass itself (a background job on
    a worker thread). Returns a ``WIDE_UNTRIED_*`` token when the installed
    hashcat carries the defect, ``mode`` is affected, one of ``wordlists`` holds
    wide-character candidates, and John cannot run them; else ``""``. Never
    raises.
    """
    try:
        if not _cover_needed(mode, command_executor):
            return ""
        from adscan_internal.services.cracking.john_hex_wordlist import (  # noqa: PLC0415
            build_wide_character_sidecar,
        )

        if not any(build_wide_character_sidecar(w) for w in wordlists if w):
            return ""
        cause, _ = _john_blocker(mode)
        return cause
    except Exception as exc:  # noqa: BLE001 - a coverage prediction is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ""


def run_wide_character_followup(
    command_executor: Callable[..., object],
    *,
    mode: str,
    hash_file: str,
    wordlist: str,
    rules_path: Optional[str] = None,
    rule_rung: Optional[int] = None,
    tier_name: str = "",
    runtime_seconds: Optional[int] = None,
    abort_check: Optional["AbortCheck"] = None,
) -> WideCharFollowup:
    """Cover one hashcat pass whose release drops wide-character candidates.

    Does nothing (an empty result) unless the installed hashcat carries the
    defect, ``mode`` is affected and ``wordlist`` holds wide-character
    candidates. Then those candidates are run through John for the same hash
    file, within the same runtime ceiling, with John's rule section for the
    pass's rung (``rule_rung``, else derived from ``rules_path``). Where John
    cannot (no format for the hash family, no CPU cracking on this platform, or
    no binary) the result names why, and nothing is run.

    Best effort: any failure adds nothing and declares nothing it did not see.
    """
    try:
        if not _cover_needed(mode, command_executor):
            return _NOTHING
        from adscan_internal.services.cracking.john_engine import (  # noqa: PLC0415
            JohnEngine,
        )
        from adscan_internal.services.cracking.john_hex_wordlist import (  # noqa: PLC0415
            build_wide_character_sidecar,
        )
        from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
            EffortTier,
        )

        sidecar = build_wide_character_sidecar(wordlist)
        if not sidecar:
            return _NOTHING
        cause, john_path = _john_blocker(mode)
        if cause or not john_path:
            print_info_debug(
                f"wide-char cover: mode={mode} wide candidates untried ({cause})"
            )
            return WideCharFollowup(untried_cause=cause)
        kind = _john_kind_for_mode(mode)
        tier: EffortTier = EffortTier(
            name=tier_name or "wide-character candidates",
            base_path=sidecar,
            rule_path=rules_path,
            device_class="cpu",
            rule_rung=(
                rule_rung if rule_rung is not None else rule_rung_for_rules_path(rules_path)
            ),
        )
        result = JohnEngine(command_executor=command_executor, john_path=john_path).run(
            tier,
            hash_file,
            hash_kind=kind.value,
            runtime_seconds=runtime_seconds,
            abort_check=abort_check,
        )
        recovered = dict(result.recovered or {})
        print_info_debug(
            f"wide-char cover: mode={mode} john recovered={len(recovered)}"
        )
        return WideCharFollowup(recovered=recovered)
    except Exception as exc:  # noqa: BLE001 - a best-effort addition to a finished pass
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return _NOTHING


__all__ = [
    "RECOMMENDED_HASHCAT_VERSION",
    "WIDE_CHAR_DEFECT_FIRST_VERSION",
    "WIDE_CHAR_DEFECT_FIXED_VERSION",
    "WIDE_CHAR_DEFECT_MODES",
    "WideCharFollowup",
    "hashcat_version_has_wide_char_defect",
    "installed_hashcat_version",
    "mode_reached_by_wide_char_defect",
    "parse_hashcat_version",
    "reset_version_cache",
    "rule_rung_for_rules_path",
    "run_wide_character_followup",
    "wide_character_untried_cause",
    "wide_untried_operator_line",
]
