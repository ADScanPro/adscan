"""CLI orchestration for hash cracking (hashcat and weakpass).

This module keeps hash cracking *UI + reporting* logic out of the monolith. The
service layer (e.g. ``HashcatCrackingService``) handles post-processing of
results; this module:

- selecciona y resuelve rutas de wordlists
- construye comandos hashcat compatibles con distintos runtimes
- maneja cracking de hashes NTLM con weakpass
- imprime cabeceras de operación y mensajes Rich
- emite telemetría de alto nivel
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

from adscan_core.domain_auth_state import is_authenticated_state
from adscan_core.scan_control import scan_control
from adscan_core.scan_policy import settings as policy_settings

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Protocol, Sequence
from pathlib import Path
import os
import re
import shlex
import shutil
import subprocess

from adscan_internal import (
    print_error,
    print_info,
    print_info_debug,
    print_info_verbose,
    print_success,
    print_success_verbose,
    print_warning,
    print_warning_debug,
    print_operation_header,
    telemetry,
)
from adscan_internal.cli.common import build_lab_event_fields
from adscan_internal.cli.host_file_picker import (
    is_full_container_runtime as _shared_is_full_container_runtime,
    maybe_import_host_file_to_workspace as _shared_import_host_file_to_workspace,
    select_host_file_via_gui as _shared_select_host_file_via_gui,
)
from adscan_internal.path_utils import get_adscan_home
from adscan_internal.questionary_prompts import prompt_questionary_select
from adscan_internal.rich_output import mark_sensitive, print_exception, print_panel
from adscan_internal.text_utils import strip_ansi_codes
from adscan_core.theme import (
    COLOR_AMBER,
    COLOR_CRIMSON,
    COLOR_MUTED,
    COLOR_SAGE,
    COLOR_STEEL,
)
from adscan_core.tui.patience_notice import (
    PatienceNoticeConfig,
    maybe_show_patience_notice,
)
from adscan_core.tui.progress_dashboard import (
    ProgressDashboard,
    ProgressDashboardConfig,
)

# Import services directly to avoid circular dependencies
try:
    from adscan_internal.services.credential_service import CredentialService
    from adscan_internal.services.kerberos_ticket_service import KerberosTicketService
except ImportError:
    # Fallback if services module has issues
    CredentialService = None  # type: ignore[assignment, misc]
    KerberosTicketService = None  # type: ignore[assignment, misc]

from adscan_internal.services.cracking import hash_kind
from adscan_internal.services.cracking.hash_kind import HashKind
from adscan_internal.services.cracking.kerberos_hash_shapes import (
    asrep_aes_principal,
    normalize_asrep_aes,
)
from adscan_internal.services.hashcat_coordination import unique_crack_session_name
from adscan_internal.services.hashcat_service import HashcatCrackingService
from adscan_internal.services.weakpass_service import WeakpassService, weakpass_allowed
from adscan_internal.services.cracking_history_service import (
    build_cracking_attempt,
    find_matching_attempt,
    register_cracking_attempt,
)
from adscan_internal.services.cracking_benchmark import (
    load_cached_achieved_rates,
    load_cached_benchmark,
)
from adscan_internal.services.cracking_wordlist_policy import (
    _resolve_rule_asset_path,
    EffortEstimate,
    base_for,
    estimate_effort,
    human_duration,
    resolve_single_tier,
)
from adscan_internal.services.audit_wordlist_fetch import (
    ensure_audit_wordlist_before_crack,
)
from adscan_internal.services.wordlist_service import (
    record_cracking_coverage_for_domain,
)
from adscan_core.rich_output import questionary_select_index
from adscan_core.pal.platform import is_windows
from adscan_core.pal import tools as pal_tools
from adscan_internal.services.john_artifact_cracking_service import (
    JohnArtifactCrackingService,
)
import rich.box
from rich.console import Group
from rich.markup import escape
from rich.table import Table
from rich.prompt import Confirm, Prompt
from rich.text import Text
from adscan_internal.interaction import is_non_interactive
from adscan_internal.services.unauth_funnel_telemetry import (
    normalize_hash_type_for_telemetry,
)

# Lazily bound to avoid an import cycle: the ``background_jobs`` package
# __init__ imports poisoning_job -> cli.creds -> cli.cracking. A module-level
# ``from ... import enqueue_cracking_job`` therefore deadlocks at import time.
# Kept as a module GLOBAL (not a local) so tests can still patch
# ``adscan_internal.cli.cracking.enqueue_cracking_job`` and the dispatch resolves
# the patched value at call time.
enqueue_cracking_job = None  # type: ignore[assignment]


def _ensure_enqueue_cracking_job():
    """Resolve :func:`enqueue_cracking_job` lazily (cycle-safe)."""
    global enqueue_cracking_job  # noqa: PLW0603
    if enqueue_cracking_job is None:
        from adscan_internal.services.background_jobs.cracking_enqueue import (  # noqa: PLC0415
            enqueue_cracking_job as _impl,
        )

        enqueue_cracking_job = _impl
    return enqueue_cracking_job


# hashcat added the Windows time-service mode (31300) in 7.1.2. On 7.1.x its
# wide-character candidates go untried (John has no format for it) and are
# declared; 8.0.0, which ADscan ships, tries them all.
_MINIMUM_TIMEROAST_HASHCAT_VERSION = (7, 1, 2)
_GRAPH_TRACKED_ROAST_HASH_TYPES = {"asreproast", "kerberoast"}
# The hashcat mode of each hash type this module cracks, for a pass whose own
# mode could not be resolved (the crack-outcome seam keys on the mode).
_HASH_TYPE_MODES: dict[str, str] = {
    "kerberoast": "13100",
    "asreproast": "18200",
    "timeroast": "31300",
    "ntlmv1": "5500",
    "ntlmv2": "5600",
}
_HASHCAT_NO_DEVICE_TEXT = "No devices found/left"

# Well-known values for HashcatBackendSelection.unavailable_reason. They let the
# caller distinguish "the hashcat binary is absent / not runnable" from "hashcat
# ran but found no usable compute device", so the operator gets an honest
# diagnosis (install hashcat vs. check GPU/OpenCL drivers).
_HASHCAT_UNAVAILABLE_BINARY_ABSENT = "binary_absent"
_HASHCAT_UNAVAILABLE_NO_DEVICE = "no_device"

# Hashcat mode -> John the Ripper --format, for the Windows-only CPU fallback.
# On a hardened Windows host there is frequently no OpenCL/CUDA runtime, so
# hashcat cannot see any compute device (or is not installed at all); John cracks
# roast/NetNTLM/NT hashes on pure CPU with nothing installed. A mode absent from
# this map (e.g. timeroast 31300) has no John fallback and stays on the honest
# no_device/binary_absent degrade. This fallback is gated on ``is_windows()`` at
# the call site — Linux keeps using hashcat and today's honest-degrade unchanged.
#
# Derived from the neutral HashKind registry (the SSOT) so the mode/format pairs
# never drift. The registry carries one canonical mode per kind; the AES256 roast
# modes (19700/32200) are not canonical representatives, so they are added here
# explicitly from their kind's John format to preserve the historic key set.
_HASHCAT_MODE_TO_JOHN_FORMAT: dict[str, str] = {
    hash_kind.hashcat_mode_for(kind): john
    for kind in HashKind
    if (john := hash_kind.john_format_for(kind))
}
# AES256 roast modes share their kind's John format but are not the canonical
# hashcat mode for that kind (the AES128 mode is). Add them so every mode the map
# historically carried is still present.
_HASHCAT_MODE_TO_JOHN_FORMAT["19700"] = (
    _HASHCAT_MODE_TO_JOHN_FORMAT[  # Kerberoast AES256
        hash_kind.hashcat_mode_for(HashKind.KERBEROAST_AES)
    ]
)
_HASHCAT_MODE_TO_JOHN_FORMAT["32200"] = (
    _HASHCAT_MODE_TO_JOHN_FORMAT[  # AS-REP roast AES256
        hash_kind.hashcat_mode_for(HashKind.ASREP_AES)
    ]
)

# Substrings that indicate the hashcat binary could not be located/executed at
# all (as opposed to running and reporting no devices). Matched case-insensitively
# against the combined probe stdout/stderr.
_HASHCAT_BINARY_ABSENT_MARKERS = (
    "command not found",
    "not recognized",
    "no such file",
    "not found",
    "cannot execute",
    "permission denied",
)
_HASHCAT_EXHAUSTED_EXIT_CODE = 1
# hashcat's final exit codes are distinct per abort reason (see hashcat's
# ``main.c``: STATUS_ABORTED -> 2, STATUS_ABORTED_CHECKPOINT -> 3,
# STATUS_ABORTED_RUNTIME -> 4). Measured on hashcat v7.1.2:
#   hashcat -a3 -m0 --runtime 3 --quiet --potfile-disable <md5> '?a?a?a?a?a?a?a'
#     -> rc 4   (the --runtime cap was reached, keyspace NOT exhausted)
#   hashcat -a3 -m0 --quiet --potfile-disable <md5> '?d?d'      -> rc 1 (exhausted)
#   hashcat -a0 -m0 --quiet --potfile-disable <md5> <wordlist>  -> rc 0 (cracked)
# Reaching the cap ADscan itself set is expected, not a failure: the potfile
# still holds any creds recovered before the cap, and the run was TRUNCATED —
# nothing at all was proven about the rest of the keyspace.
_HASHCAT_RUNTIME_ABORT_EXIT_CODE = 4
# A clean abort requested from outside the run (interactive ``[q]uit``, or a
# checkpoint quit -> 3). ADscan launches hashcat with ``stdin=DEVNULL`` so this
# is not expected, but it is an orderly shutdown with a valid potfile, not an
# operational failure.
_HASHCAT_USER_ABORT_EXIT_CODE = 2
_HASHCAT_CHECKPOINT_ABORT_EXIT_CODE = 3
# hashcat 8.0.0 names two error causes that 7.x reported as a bare -1 (255).
# Measured on the 8.0.0 release binary: a named file whose content cannot be used
# (an empty wordlist, for one) exits -12, seen by the parent as 244; a wrong attack
# command (an unknown option, a missing wordlist or rule file) exits -2, seen as
# 254. Neither walked a single candidate.
_HASHCAT_INPUT_UNUSABLE_EXIT_CODES = frozenset({244, -12})
_HASHCAT_BAD_COMMAND_EXIT_CODES = frozenset({254, -2})
_HASHCAT_FATAL_ERROR_PATTERNS = (
    "Kernel /",
    "build failed",
    ".kernel: Permission denied",
)
# Out-of-memory: hashcat / CUDA / OpenCL cannot allocate enough device or host
# memory for the attack (typically exits rc 252). This is NOT "no candidate
# matched" — another wordlist will not help; the operator needs a smaller
# wordlist, more free memory, or a machine with a dedicated GPU. Classified as a
# DISTINCT cause so the no-match panel gives the right advice instead of the
# misleading "try a different wordlist" (field session a38bbbff: a 256 MB host
# crashed with this and got told to try another wordlist).
_HASHCAT_OOM_ERROR_PATTERNS = (
    "not enough allocatable device memory",
    "cuda_error_out_of_memory",
    "cl_out_of_resources",
    "cl_mem_object_allocation_failure",
    "out of memory",
)
_HASHCAT_BENIGN_STDERR_PATTERNS = (
    "nvmlDeviceGetFanSpeed(): Not Supported",
    "Mixing --show with --username or --dynamic-x can cause exponential delay in output.",
)

# hashcat's multi-line status / setup screen ("Sorting salts", "Comparing hashes
# with potfile", "Loading rules", device init, dictionary-cache build, ...) is
# pure progress noise, not a diagnosable failure cause. Dumping the raw hashcat
# stderr VERBATIM into the session recording floods it and buries the surrounding
# attack-path output (prod session 342efff7d: the hashcat status screen mangled a
# GenericWrite failure line). ``_compact_hashcat_stderr`` drops these lines so
# only a genuinely-diagnostic remainder (capped) ever reaches console/recording.
_HASHCAT_PROGRESS_NOISE_MARKERS = (
    "sorting salts",
    "comparing hashes with potfile",
    "comparing hashes with the potfile",
    "comparing hashes with",
    "loading rules",
    "dictionary cache building",
    "dictionary cache built",
    "dictionary cache hit",
    "generating dictionary stats",
    "counted lines in",
    "counting lines in",
    "parsed hashes",
    "removing duplicate hashes",
    "sorting hashes",
    "sorting words",
    "hashes loaded",
    "initializing backend runtime",
    "initializing device kernels",
    "initialized device kernels",
    "host memory required",
    "generated bitmap tables",
    "watchdog: temperature",
    "watchdog: hardware monitoring",
    "starting attack in stdin mode",
    "autotuned",
)


def _compact_hashcat_stderr(stderr: str, *, max_lines: int = 6) -> str:
    """Return a compact, recording-safe rendering of hashcat stderr.

    hashcat emits a multi-line status / setup screen that is pure progress noise
    (see ``_HASHCAT_PROGRESS_NOISE_MARKERS``). Printing the raw stderr verbatim
    floods the session recording and buries the surrounding output, so this drops
    the known progress-noise lines, keeps at most ``max_lines`` of the remaining
    (genuinely diagnostic) lines, and appends a suppressed-count note when it
    truncates. Returns ``""`` when nothing diagnostic remains, so the caller can
    stay silent instead of dumping the noise.
    """
    lines = [ln.strip() for ln in (stderr or "").splitlines() if ln.strip()]
    meaningful = [
        ln
        for ln in lines
        if not any(marker in ln.lower() for marker in _HASHCAT_PROGRESS_NOISE_MARKERS)
    ]
    if not meaningful:
        return ""
    kept = meaningful[:max_lines]
    suppressed = len(meaningful) - len(kept)
    rendered = "\n".join(kept)
    if suppressed > 0:
        rendered += f"\n(+{suppressed} more hashcat stderr line(s) suppressed)"
    return rendered


# hashcat's single-instance guard: a second process sharing the same session
# name (the default ``hashcat``) aborts with this line and exit code 255. Every
# ADscan crack now runs under a unique ``--session`` name (see
# ``_build_hashcat_cmd`` / hashcat_coordination), so ADscan's own runs can no
# longer collide — but an EXTERNAL hashcat the operator started, or a genuinely
# concurrent instance, can still hold the lock. When that happens we report it
# as a clean, actionable line, never as a raw rc=255 error dump.
_HASHCAT_ALREADY_RUNNING_TEXT = "Already an instance"

# Output signatures that mean hashcat could NOT PARSE the hash file (a FORMAT
# error), as opposed to "wordlist exhausted / no match". These are emitted by
# hashcat at parse time, before any candidate is tried, so they must never be
# interpreted as a genuine no-match. The single most common cause in ADscan is
# a hash line that is not ``--username``-safe (see ``_HASHCAT_USERNAME_RULES``):
# every crack ADscan launches passes ``--username``, which strips the first
# colon-field of each line, so a line that lacks a leading ``username:`` field
# gets its real hash corrupted -> "Token length exception" / "No hashes loaded".
_HASHCAT_FORMAT_ERROR_MARKERS = (
    "token length exception",
    "salt-length exception",
    "separator unmatched",
    "no hashes loaded",
    "signature unmatched",
)

# Placeholder used for the prepended username field when a hash line is bare
# AND no embedded username can be extracted AND we cannot prompt (CI). It keeps
# the line a valid ``field:hash`` shape so hashcat parses it; the field is
# stripped by ``--username`` and never affects the crack itself.
_HASHCAT_UNKNOWN_USERNAME = "unknown"

# Symbols used in cracked / not-cracked rows. Glyphs pair with color so the
# panels stay legible under NO_COLOR.
_GLYPH_CRACKED = "★"
_GLYPH_FAILED = "✗"
_GLYPH_INFO = "•"


#: Operator notice when a crack (hashcat or John) is stopped through the scan
#: control plane. One wording for both crackers.
_CRACK_STOPPED_NOTICE = (
    "Credential cracking was stopped. Any credentials recovered so far are "
    "kept; the scan continues."
)

# How long a crack the scan flow is waiting on will wait for the host's one
# cracking device before it gives up and lets the scan move on. An unbounded
# wait here is what froze a scan for 38 minutes behind a background crack over
# a 94-million-entry corpus; priority now makes that crack yield, and this bound
# is the net under it. See ``services/hashcat_coordination``.
_SCAN_FLOW_SLOT_WAIT_SECONDS = 120.0

_CRACK_DEVICE_BUSY_NOTICE = (
    "The cracking device is still in use by another password-recovery run, so "
    "this one did not start. The scan continues; these hashes were not tested."
)


#: Stable id of the password-recovery step (both crackers, every stage).
CRACK_STEP_ID = "credential_cracking"


def _crack_step(*, unit: str = "candidates", total: int | None = None):
    """The scan-control long step every foreground crack runs inside.

    ONE definition for both crackers (hashcat, and John on a host without a
    compute device), so stopping either reads and behaves the same: the Ctrl+C
    menu offers "Stop this step and keep what it found", a platform skip-step
    targets it, and the stop ends this password recovery. The scan goes on with
    its remaining steps and phases.

    :func:`run_cracking` opens it around every pass of a capture (the reuse
    pass, the targeted list, the wordlist); each pass's own step joins it
    (``join_enclosing``), so a stop ends the remaining passes too, not only
    the one in flight.
    """
    return scan_control().step(
        CRACK_STEP_ID,
        label="Credential cracking",
        long=True,
        unit=unit,
        total=total,
        join_enclosing=True,
    )


def _crack_run_owner() -> bool:
    """Whether a new crack step would own its scope (no crack step is open)."""
    return scan_control().open_step(CRACK_STEP_ID) is None


def _crack_stop_pending(step: Any) -> bool:
    """Whether the password-recovery step was stopped (or is being stopped now)."""
    return bool(step.stopped) or bool(step.should_stop())


def _announce_crack_passes_not_run(passes_not_run: list[str]) -> None:
    """Tell the operator which passes of this capture a stop left untested."""
    if not passes_not_run:
        return
    if len(passes_not_run) == 1:
        named = passes_not_run[0]
        verb = "pass did"
    else:
        named = ", ".join(passes_not_run[:-1]) + f" and {passes_not_run[-1]}"
        verb = "passes did"
    print_info(
        f"Password recovery stopped by the operator: the {named} {verb} not run, "
        "so these hashes were not tested against them. They stay untested in the "
        "credential testing record."
    )


def _crack_stream_noop(_line: str) -> None:
    """A no-op per-line sink that puts the foreground crack on the streaming path.

    ``shell.run_command`` streams (and so honours ``abort_check`` and launches the
    crack in its own process group, detached from the terminal's Ctrl+C) only when
    an ``on_line`` handler is set. The foreground crack reads its result after the
    process exits, not line by line, so it needs streaming only for the
    cooperative stop — hence a sink that discards every line.
    """
    return None


def _count_hashes_in_file(hash_file: str) -> int:
    """Best-effort count of non-empty hash lines for the pre-flight panel."""
    if not hash_file or not os.path.exists(hash_file):
        return 0
    try:
        with open(hash_file, "r", encoding="utf-8", errors="ignore") as handle:
            return sum(1 for line in handle if line.strip())
    except OSError:
        return 0


def _classify_hashcat_failure(combined_output: str, returncode: int | None) -> str:
    """Return a short label for the most likely failure cause.

    Returns one of: ``no_device``, ``out_of_memory``, ``exhausted``,
    ``runtime_capped``, ``hash_format``, ``runtime``, ``input_unusable``,
    ``command_error``, ``error``, ``unknown``. The last is reserved for an
    orderly exit that recovered nothing for no recognisable reason; an error
    exit is never ``unknown``.

    ``runtime_capped`` and ``exhausted`` are opposites and must never be
    conflated: exhausted means every candidate was tried and none matched;
    runtime_capped means the run was cut short and most of the keyspace was
    never touched.
    """
    lowered = (combined_output or "").lower()
    if _HASHCAT_NO_DEVICE_TEXT.lower() in lowered:
        return "no_device"
    if "no hashes loaded" in lowered or "separator unmatched" in lowered:
        return "hash_format"
    if "salt-length exception" in lowered or "token length exception" in lowered:
        return "hash_format"
    if any(pattern in lowered for pattern in _HASHCAT_OOM_ERROR_PATTERNS):
        return "out_of_memory"
    if _is_fatal_hashcat_runtime_error(combined_output):
        return "runtime"
    if int(returncode or 0) == _HASHCAT_EXHAUSTED_EXIT_CODE:
        return "exhausted"
    if int(returncode or 0) == _HASHCAT_RUNTIME_ABORT_EXIT_CODE:
        return "runtime_capped"
    if int(returncode or 0) in _HASHCAT_INPUT_UNUSABLE_EXIT_CODES:
        return "input_unusable"
    if int(returncode or 0) in _HASHCAT_BAD_COMMAND_EXIT_CODES:
        return "command_error"
    if not _is_nonfatal_hashcat_exit_code(returncode):
        # Any other error code: hashcat stopped without walking its candidates.
        # Never "unknown", which reads as a run that finished and found nothing.
        return "error"
    return "unknown"


# The wordlists the image actually ships as SELECTABLE standalone files.
# ``kaonashi`` and ``kerberoast_pws`` are no longer shipped standalone — they are
# folded into ``combined_audit_base.txt`` (see the wordlist manifest components),
# so they must not appear as bundled telemetry names or as selector options.
_BUNDLED_WORDLIST_TELEMETRY_NAMES: frozenset[str] = frozenset(
    {
        "rockyou.txt",
        "combined_audit_base.txt",
        "hashmob.net_2025.micro.found",
    }
)

# Canonical telemetry labels for non-bundled wordlists. A generic operator list
# buckets to ``custom``; a list built by ``custom_wordlist_service`` (mined from
# this environment) gets its own ``custom_targeted`` label so the crack-ratio
# analytics can A/B the targeted builder against generic lists.
_GENERIC_CUSTOM_TELEMETRY_LABEL = "custom"
_CUSTOM_TARGETED_TELEMETRY_LABEL = "custom_targeted"

# The SSOT layout for a targeted custom wordlist is
# ``.../wordlists/custom/<domain>/`` (see
# ``custom_wordlist_service.custom_wordlist_dir`` — host ``~/.adscan`` <->
# container ``/opt/adscan``). This marker segment is what distinguishes a
# targeted build from an arbitrary operator "other" path.
_CUSTOM_WORDLIST_PATH_MARKER = "/wordlists/custom/"


def _is_targeted_custom_wordlist(wordlist: str | None) -> bool:
    """Return ``True`` when ``wordlist`` is a targeted list built by the service.

    A targeted custom wordlist always lives under ``.../wordlists/custom/`` (the
    SSOT layout of ``custom_wordlist_service.custom_wordlist_dir``), so a path
    location check reliably separates it from an arbitrary operator-supplied
    "other" path. Never raises — telemetry labelling must not crash a crack.
    """
    if not wordlist:
        return False
    normalized = str(wordlist).replace("\\", "/")
    return _CUSTOM_WORDLIST_PATH_MARKER in normalized


def _wordlist_telemetry_label(wordlist: str | None) -> str | None:
    """Map a wordlist path/name to a telemetry-safe analytics label.

    Operator-supplied CUSTOM wordlists are often named after the client or its
    domain, so the raw basename either leaks client data into telemetry OR gets
    pseudonymized into an unreadable token by the domain sanitizer (a bare
    ``word.ext`` looks like an FQDN). Emit the basename ONLY for a KNOWN bundled
    wordlist; a wordlist mined from this environment gets the dedicated
    ``custom_targeted`` label; everything else buckets to ``custom``. This keeps
    the crack-ratio analytics clean (real bundled names + a ``custom`` /
    ``custom_targeted`` aggregate for the A/B) and guarantees no client-named
    path reaches the recording. The operator still sees the real wordlist name
    on screen; this is the telemetry LABEL only.

    Idempotent: ``run_cracking`` labels the wordlist once and passes the LABEL to
    ``execute_cracking``, which re-labels it — a value already mapped to a
    canonical label passes through unchanged (so ``custom_targeted`` is never
    silently downgraded to ``custom`` on the second pass).
    """
    if not wordlist:
        return None
    name = os.path.basename(str(wordlist)).strip()
    if name in {_GENERIC_CUSTOM_TELEMETRY_LABEL, _CUSTOM_TARGETED_TELEMETRY_LABEL}:
        return name
    if name in _BUNDLED_WORDLIST_TELEMETRY_NAMES:
        return name
    if _is_targeted_custom_wordlist(wordlist):
        return _CUSTOM_TARGETED_TELEMETRY_LABEL
    return _GENERIC_CUSTOM_TELEMETRY_LABEL


def format_chosen_wordlist_line(
    *,
    wordlist_path: str | None = None,
    rules_path: str | None = None,
    tiers: "Sequence[tuple[str, str | None]] | None" = None,
) -> str:
    """Format the operator-visible "which wordlist/rules got picked" line.

    Two calling shapes:

    * ``tiers`` — an ordered sequence of ``(base_path, rule_path)`` pairs, for
      when the effort engine (``cracking_wordlist_policy.resolve_effort``)
      resolved an escalating ladder of tiers to try in order. Takes priority
      over ``wordlist_path``/``rules_path`` when non-empty.
    * ``wordlist_path`` (+ optional ``rules_path``) — the plain single-choice
      interactive selection.

    Only basenames are shown (never a full path). Returns ``""`` when nothing
    was resolved (defensive; callers should not print an empty line).
    """

    def _piece(base_path: str, rule_path: str | None) -> str:
        piece = os.path.basename(str(base_path))
        if rule_path:
            piece += f"  ·  rules: {os.path.basename(str(rule_path))}"
        return piece

    if tiers:
        pieces = [_piece(base, rule) for base, rule in tiers if base]
        if not pieces:
            return ""
        if len(pieces) == 1:
            return f"Cracking with wordlist: {pieces[0]}"
        return "Cracking with wordlists: " + " → ".join(pieces)

    if not wordlist_path:
        return ""
    return f"Cracking with wordlist: {_piece(wordlist_path, rules_path)}"


_HASH_TYPE_TO_HARVEST_SOURCE: dict[str, str] = {
    "kerberoast": "kerberoasting",
    "asreproast": "asreproasting",
    "NTLMv1": "poisoning",
    "NTLMv2": "poisoning",
}


def _harvest_source_for_hash_type(hash_type: str) -> str:
    """Map a hashcat ``hash_type`` label to the shared harvest ``source`` slug.

    NTLMv1/v2 crack successes reaching this path are broadcast-poisoning
    captures (the only NTLM-capture flow that lands in ``execute_cracking``'s
    interactive path); kerberoast/asreproast map 1:1 to their own harvest
    source. Falls back to the raw ``hash_type`` for anything unmapped
    (e.g. ``timeroast``) so a future hash type still gets a source label
    instead of an empty string.
    """
    return _HASH_TYPE_TO_HARVEST_SOURCE.get(hash_type, hash_type)


def _next_action_for_failure(
    cause: str, hash_type: str, *, runtime_seconds: int | None = None
) -> str:
    """Human-readable next action paired with a failure cause.

    ``runtime_seconds`` is the ``--runtime`` cap that truncated the run; it is
    only consulted for the ``runtime_capped`` cause.
    """
    if cause == "runtime_capped":
        cap = (
            f"the {int(runtime_seconds)}s time cap"
            if runtime_seconds is not None and int(runtime_seconds) > 0
            else "its time cap"
        )
        return (
            f"The run stopped at {cap} with most of the candidate space still "
            "untried, so nothing has been proven about this password. Repeating "
            "the same wordlist under the same cap stops at the same point. "
            "Raise the effort level for a longer budget, or run the crack on a "
            "machine with a GPU — this mode is far too slow on CPU."
        )
    if cause == "exhausted":
        return (
            "Wordlist exhausted without a match. "
            "Retry with the combined audit base wordlist or a targeted ruleset."
        )
    if cause == "no_device":
        return _hashcat_no_device_guidance()
    if cause == "hash_format":
        return (
            "Hash file did not parse as expected for this mode. "
            "Confirm the hash type and that the file format matches hashcat "
            "(one hash per line, no extra prefixes)."
        )
    if cause == "runtime":
        return (
            "Hashcat hit a fatal runtime error before any candidates were tried. "
            "Re-run with ADSCAN_HASHCAT_FORCE_CPU=1 to bypass an unstable GPU stack."
        )
    if cause == "input_unusable":
        return (
            "Hashcat could not use one of its input files (the hash file, the "
            "wordlist or the rule file is empty or unreadable), so no candidates "
            "were tried. Check those files and run the crack again."
        )
    if cause == "command_error":
        return (
            "Hashcat rejected the crack command (an option it does not accept, or a "
            "wordlist or rule file that does not exist), so no candidates were "
            "tried. Run with --debug to see the command and hashcat's message."
        )
    if cause == "error":
        return (
            "Hashcat stopped with an error before finishing, so this password has "
            "not been tested. Run with --debug to see hashcat's message."
        )
    if cause == "out_of_memory":
        return (
            "Hashcat ran out of GPU/host memory before cracking could begin, so no "
            "candidates were tried. Free up memory, use a smaller wordlist, or run "
            "on a machine with more RAM or a dedicated GPU. A different wordlist "
            "will not help."
        )
    if hash_type == "asreproast":
        return "Try a Kerberos-specific wordlist or AS-REP rule set."
    if hash_type == "kerberoast":
        return "Service accounts often use long passphrases; try the combined audit base wordlist."
    return "Try a different wordlist or add hashcat rules."


@dataclass(frozen=True)
class HashcatBackendSelection:
    """Resolved hashcat backend strategy for the current runtime."""

    args: tuple[str, ...]
    label: str
    is_available: bool
    probe_output: str = ""
    # Why the backend is unavailable, when ``is_available`` is False. One of
    # ``_HASHCAT_UNAVAILABLE_BINARY_ABSENT`` / ``_HASHCAT_UNAVAILABLE_NO_DEVICE``,
    # or "" when available or the cause is indeterminate.
    unavailable_reason: str = ""


class CrackingShell(Protocol):
    """Minimal shell surface used by the cracking controller."""

    console: object
    auto: bool
    type: str | None
    scan_mode: str | None
    current_workspace_dir: str | None
    domains_data: dict
    username: str | None

    def run_command(
        self,
        command: str,
        *,
        timeout: int | None = None,
        shell: bool = False,
        capture_output: bool = False,
        text: bool = False,
        use_clean_env: bool | None = None,
        **kwargs,
    ): ...

    def _get_lab_slug(self) -> str | None: ...

    def ask_for_cracking(
        self, hash_type: str, domain: str, hashes_file: str
    ) -> None: ...

    def add_credential(
        self, domain: str, username: str, password: str, **kwargs: object
    ) -> None: ...

    def cracking(
        self, type: str, domain: str, hash: str, failed: bool = False
    ) -> None: ...

    def ask_for_kerberoast_preauth(self, domain: str, user: str) -> None: ...

    def _is_full_adscan_container_runtime(self) -> bool: ...

    def _sudo_validate(self) -> bool: ...

    def _is_ntp_service_available(self, host: str, timeout: int = 3) -> bool: ...

    def _is_tcp_port_open(self, host: str, port: int, timeout: int = 3) -> bool: ...

    def _sync_clock_via_net_time(
        self, host: str, *, domain: str | None = None
    ) -> bool: ...

    def do_sync_clock_with_pdc(self, domain: str, verbose: bool = False) -> bool: ...


class HashCrackingShell(Protocol):
    """Minimal shell surface required for weakpass hash cracking."""

    domains_data: dict
    # Session type ("ctf" / "audit" / None) — read by ``weakpass_allowed`` to
    # gate external egress.
    type: str | None

    def run_command(
        self, command: str, *, timeout: int | None = None, **kwargs
    ) -> subprocess.CompletedProcess[str] | None: ...


def _cracking_wordlist_option_rows(workspace_type: str) -> list[tuple[str, str]]:
    # ``workspace_type`` is the wordlist profile (the policy's cracking_wordlist).
    """Return the ``(key, label)`` rows offered by the wordlist selector.

    Only the wordlists the image actually ships standalone are offered, so an
    operator can never pick a file that was folded into
    ``combined_audit_base.txt`` and no longer exists on disk (``kaonashi14M``,
    ``kerberoast_pws``, the retired hashmob-medium list). The shipped set is:
    the combined audit base, rockyou, the per-domain targeted custom list
    (mined from this environment, ``custom_targeted`` — a selectable option but
    NEVER the non-interactive default, so ``adscan ci`` never auto-builds it),
    and an "Other" custom-path escape hatch. Audit workspaces lead with the
    combined base; every other workspace leads with rockyou (the CTF default).
    """
    from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
        wordlist_profile,
    )

    targeted_row = (
        "custom_targeted",
        "Targeted custom wordlist (mined from this environment)",
    )
    other_row = ("other", "Other (custom path)")
    if wordlist_profile(workspace_type) == policy_settings.CRACKING_WORDLIST_REAL_WORLD:
        return [
            (
                "combined_audit",
                "combined_audit_base.txt (Recommended for real-world environments)",
            ),
            ("rockyou", "rockyou.txt (Recommended for CTFs)"),
            targeted_row,
            other_row,
        ]
    return [
        ("rockyou", "rockyou.txt (Recommended for CTF)"),
        ("combined_audit", "combined_audit_base.txt"),
        targeted_row,
        other_row,
    ]


def choose_cracking_wordlist(
    shell: CrackingShell,
    hash_type: str,
    wordlists_dir: str,
    *,
    domain: str | None = None,
) -> str:
    """Interactive wordlist selector for cracking operations.

    Args:
        shell: Active cracking shell (workspace, non-interactive predicate).
        hash_type: Logical hash type being cracked (drives copy only).
        wordlists_dir: Directory holding the bundled wordlists.
        domain: Target domain, required to offer the targeted custom wordlist
            (mined from this environment). When ``None`` the targeted option is
            still shown but resolves to the generic default if chosen.
    """
    from adscan_internal import print_instruction

    from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
        rockyou_path,
        shell_wordlist_profile,
    )

    workspace_type = shell_wordlist_profile(shell)
    default_wordlist = (
        os.path.join(wordlists_dir, "combined_audit_base.txt")
        if workspace_type == policy_settings.CRACKING_WORDLIST_REAL_WORLD
        else rockyou_path(wordlists_dir)
    )
    # The audit default (combined_audit_base.txt) is a Linux build-time artifact
    # baked into the Docker image; it is NOT in the Windows bundle, which ships
    # only rockyou.txt. If the chosen default is not on disk, degrade to any
    # wordlist that actually exists rather than handing the cracker a missing
    # file (which silently recovers zero — the exact false-negative seen on the
    # Windows .exe). rockyou is the universally-present base.
    if not os.path.isfile(default_wordlist):
        rockyou_fallback = rockyou_path(wordlists_dir)
        if os.path.isfile(rockyou_fallback):
            print_info_debug(
                "[cracking] default wordlist "
                f"'{os.path.basename(default_wordlist)}' not present; "
                "falling back to rockyou.txt."
            )
            default_wordlist = rockyou_fallback

    option_rows = _cracking_wordlist_option_rows(workspace_type)
    options = [label for _, label in option_rows]
    key_by_label = {label: key for key, label in option_rows}
    recommended_key = option_rows[0][0] if option_rows else "rockyou"

    message_lines = [f"Select the cracking wordlist for {hash_type}:"]
    for idx, (key, label) in enumerate(option_rows, start=1):
        suffix = " [recommended]" if key == recommended_key else ""
        message_lines.append(f"{idx}) {label}{suffix}")
    print_instruction("\n".join(message_lines) + "\n")

    if bool(getattr(shell, "auto", False)) or is_non_interactive(shell=shell):
        print_info_debug(
            "[cracking] Non-interactive/auto mode detected; using default wordlist: "
            f"{os.path.basename(default_wordlist)}."
        )
        return default_wordlist

    selection: str | None = None

    if hasattr(shell, "_questionary_select"):
        idx = _prompt_events.ask_as("cracking.choose_cracking_wordlist.select_cracking_wordlist", shell._questionary_select)(
            f"Select the cracking wordlist for {hash_type}", options, default_idx=0
        )
        if idx is None:
            selection = None
        elif 0 <= idx < len(option_rows):
            selection = option_rows[idx][0]
        else:
            selection = None
    else:
        selected_label = _prompt_events.ask_as("cracking.choose_cracking_wordlist.select_cracking_wordlist_2", prompt_questionary_select)(
            title=f"Select the cracking wordlist for {hash_type}",
            options=options,
        )
        selection = key_by_label.get(selected_label or "")
        if not selection:
            # Backward-compatible aliases for older wrappers/tests. The
            # ``kaonashi``/``kerberoast_pws`` keys are no longer offered in the
            # live menu (folded into combined_audit_base), but the aliases +
            # resolution branches below are retained so an externally-supplied
            # legacy label still resolves deterministically rather than falling
            # through to the default.
            selected_lower = str(selected_label or "").strip().lower()
            aliases = {
                "rockyou": "rockyou",
                "rockyou (default)": "rockyou",
                # kerberoast_pws is folded into the combined base and not shipped.
                "kerberoast_pwd": "combined_audit",
                "kerberoast_pws": "combined_audit",
                "other (custom path)": "other",
                "other": "other",
                "combined": "combined_audit",
                "combined_audit": "combined_audit",
                "combined_audit_base.txt": "combined_audit",
                # Legacy aliases: the retired hashmob-medium keys now resolve to
                # the shipped combined audit base (medium's content is subsumed).
                "hashmob": "combined_audit",
                "hashmob medium": "combined_audit",
                "hashmob_medium": "combined_audit",
                # kaonashi14M is not shipped: an externally-supplied legacy label
                # resolves to the shipped combined base, never a missing file.
                "kaonashi": "combined_audit",
                "kaonashi14m": "combined_audit",
                "kaonashi14m.txt": "combined_audit",
                "kaonashi14m.txt (recommended for audit - es environments)": "combined_audit",
            }
            selection = aliases.get(selected_lower)
    if selection is None:
        # User aborted (Ctrl+C). Stay robust and keep workspace-aware default.
        return default_wordlist

    if selection == "rockyou":
        return rockyou_path(wordlists_dir)
    if selection == "combined_audit":
        return os.path.join(wordlists_dir, "combined_audit_base.txt")
    if selection == "custom_targeted":
        built = _build_targeted_custom_wordlist(shell, domain=domain)
        if built:
            return built
        print_warning(
            "Could not build a targeted custom wordlist for this environment; "
            "using the recommended default wordlist instead."
        )
        return default_wordlist
    if selection == "other":
        return _prompt_custom_wordlist_path(shell, default_wordlist=default_wordlist)

    return default_wordlist


def _prompt_custom_wordlist_path(shell: CrackingShell, *, default_wordlist: str) -> str:
    """Prompt for an operator-supplied wordlist path (the "Other / custom" escape
    hatch), returning ``default_wordlist`` when nothing is provided or the stream
    ends. Shared by :func:`choose_cracking_wordlist` and
    :func:`choose_cracking_effort` so the picker behaviour stays identical."""
    in_container_runtime = _is_full_container_runtime(shell)

    custom_path = ""
    if in_container_runtime:
        custom_path = (
            _select_host_file_via_gui(
                shell,
                title="Select the cracking wordlist (host file)",
                initial_dir=str(Path.home()),
            )
            or ""
        ).strip()
        if not custom_path:
            print_info_debug(
                "[cracking] Host GUI picker not used/failed; falling back to manual path prompt"
            )
    else:
        print_info_debug(
            "[cracking] Not running in container runtime; skipping host GUI picker"
        )

    if not custom_path:
        try:
            custom_path = (
                _prompt_events.ask_as("cracking.prompt_custom_wordlist_path", Prompt.ask)("Enter the full path of the wordlist", default="") or ""
            ).strip()
        except EOFError:
            print_warning(
                "Input stream ended while requesting custom wordlist path. "
                "Using recommended default wordlist."
            )
            return default_wordlist
    if not custom_path:
        print_warning("No path provided. Using recommended default wordlist.")
        return default_wordlist
    # In Docker runtime, user-provided paths commonly refer to the host FS and
    # will be imported into the workspace later. Avoid emitting a false warning
    # before we get a chance to do that.
    if not in_container_runtime and not os.path.exists(custom_path):
        marked_path = mark_sensitive(custom_path, "path")
        print_warning(f"Wordlist not found at {marked_path}. Hashcat may fail.")
    return custom_path


# --- Benchmark-driven interactive effort selector -----------------------------
#
# Replaces the legacy audit WORDLIST picker with an EFFORT picker: for the hash
# type being cracked, offer fast / balanced / thorough with real per-tier time
# estimates pulled from the hardware benchmark (cracking_benchmark), plus an
# "Other / custom wordlist" escape hatch for power users. fast runs INLINE
# (blocking, a few seconds); balanced / thorough run as BACKGROUND jobs so the
# REPL is never blocked for minutes/hours (same deferred-notification bus as the
# poisoning capture-crack). See docs/superpowers/specs/2026-07-07-cracking-
# effort-engine-design.md.

_EFFORT_SELECTOR_LEVELS: tuple[str, ...] = ("fast", "balanced", "thorough")
_EFFORT_SELECTOR_DEFAULT_IDX = 1  # balanced

# Wall-clock ceilings (seconds) applied ONLY when a background tier has to run
# INLINE (a non-NetNTLM audit crack that cannot be handed to the NetNTLM
# background job yet) so it can never hang the REPL. 0 = no cap (fast is a bare
# wordlist and finishes on its own). Mirrors the policy tier budgets.
_EFFORT_INLINE_RUNTIME_CAP: dict[str, int] = {
    "fast": 0,
    "balanced": 300,
    "thorough": 3600,
}


@dataclass(frozen=True)
class EffortSelection:
    """The operator's effort choice from :func:`choose_cracking_effort`."""

    kind: str  # "inline" | "background" | "custom"
    effort: str  # fast | balanced | thorough | custom
    wordlist: str | None
    rule_path: str | None = None
    is_blocking: bool = True
    provisional: bool = False


@dataclass(frozen=True)
class _EffortDispatch:
    """How :func:`run_cracking` should proceed after the effort selector."""

    dispatched_background: bool
    wordlist: str | None
    rules_path: str | None = None
    runtime_seconds: int | None = None


def _effort_tier_label(
    level: str,
    est: EffortEstimate | None = None,
    *,
    inline_budget: float | None = None,
    time_range: "tuple[float, float] | None" = None,
    rules_label: str = "",
    stale: bool = False,
) -> str:
    """Menu label for one effort level:
    ``Balanced — best64 rules, then OneRule rules · 5 to 7 min · background``.

    ``time_range`` is the range of the WHOLE job the level starts on this
    machine (``services.crack_time_calibration.estimate_job``): for a background
    level that is the ladder up to thorough, Kaonashi and the context passes.
    ``None`` means this machine has not been measured for this hash type, and
    the label says so rather than quoting a number. ``rules_label`` names what
    the job runs; ``stale`` marks a measurement of different hardware.

    ``inline_budget`` switches the label to the BLOCKING lane's vocabulary: every
    tier runs now, under a declared budget, so the lane is named by its budget
    rather than by a hand-off that is not going to happen. A tier whose range
    for THIS hardware exceeds that budget says so, because offering it as though
    it were free would be the overclaim: the run would reach the budget and stop
    part-way, which is a coverage boundary the operator should get to choose
    knowingly rather than discover in the report.
    """
    from adscan_core.crack_time_estimate import format_duration_range  # noqa: PLC0415

    del est
    title = level.capitalize()
    timing = (
        format_duration_range(*time_range) if time_range is not None else "time not measured"
    )
    if stale and time_range is not None:
        timing += " (measured on other hardware)"
    if rules_label:
        title = f"{title} — {rules_label}"
    if inline_budget is None:
        lane = "runs now" if level == "fast" else "background"
        return f"{title} · {timing} · {lane}" if rules_label else f"{title} — {timing} · {lane}"
    budget_label = human_duration(inline_budget).replace("≈ ", "")
    sep = " · " if rules_label else " — "
    if time_range is not None and time_range[0] > float(inline_budget):
        # The run is the budget, not the job: say what the operator waits and
        # how much bigger the whole job is, so stopping part-way is a choice.
        return f"{title}{sep}stops at {budget_label} of a {timing} job · runs now"
    if time_range is not None and time_range[1] > float(inline_budget):
        lane = f"runs now, may stop at {budget_label}"
    elif time_range is None:
        lane = f"runs now, up to {budget_label}"
    else:
        lane = f"runs now, within {budget_label}"
    return f"{title} · {timing} · {lane}" if rules_label else f"{title} — {timing} · {lane}"


def _crack_time_lane_view(
    *,
    wordlists_dir: str,
    wordlist_setting: str,
    mode: str,
    hash_count: int | None,
    domain: str,
    inline_budgets: "Mapping[str, float] | None",
) -> "tuple[dict, dict[str, Any], bool]":
    """The crack-time table for the selector and this lane's per-level jobs.

    The table is the machine's persisted set (``benchmark calibrate``); the
    lane's own row is recomputed for the number of hashes it loads, because
    the ladder picks lighter rule rungs for more hashes and the time is then
    not a multiple of the one-hash figure. No hashcat runs at a prompt.
    Returns ``(view, {level: JobEstimate | None}, stale)``.
    """
    from adscan_core import crack_time_estimate as cte  # noqa: PLC0415
    from adscan_internal.services import crack_time_calibration as ctc  # noqa: PLC0415
    from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
        wordlist_profile,
    )

    profile = wordlist_profile(wordlist_setting)
    calibration = ctc.load_calibration()
    stale = calibration is not None and not ctc.calibration_is_current(calibration)
    modes = [spec.mode for spec in cte.ESTIMATE_MODES]
    if str(mode) not in modes:
        modes.append(str(mode))
    view = cte.crack_time_view(
        cte.load_estimate_set(),
        wordlist_profile=profile,
        modes=modes,
        host_gpu=cte.load_host_gpu_observation(),
    )
    jobs: dict[str, Any] = {}
    for level in _EFFORT_SELECTOR_LEVELS:
        if calibration is None:
            jobs[level] = None
            continue
        if inline_budgets is not None:
            lane = ctc.LANE_BLOCKING_LADDER
        elif level == "fast":
            lane = ctc.LANE_INLINE_SINGLE
        else:
            lane = ctc.LANE_BACKGROUND
        try:
            jobs[level] = ctc.estimate_job(
                calibration,
                mode=str(mode),
                level=level,
                hash_count=hash_count,
                wordlist_profile=profile,
                wordlists_dir=wordlists_dir,
                domain=str(domain or ""),
                lane=lane,
            )
        except Exception as exc:  # noqa: BLE001 -- one level must not sink the menu
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            jobs[level] = None
    for row in view["rows"]:
        if row["mode"] != str(mode):
            continue
        count = int(hash_count) if hash_count else None
        if count:
            row["scope_note"] = f"this crack, {count} hash" + ("" if count == 1 else "es")
        else:
            row["scope_note"] = "this crack"
        for cell in row["cells"]:
            job = jobs.get(cell["level"])
            if job is None:
                cell.update(
                    state=cte.STATE_NOT_MEASURED,
                    low_seconds=None,
                    high_seconds=None,
                    range_label=cte.NOT_MEASURED_LABEL,
                    rules_label="",
                )
            else:
                cell.update(
                    state=cte.STATE_STALE if stale else cte.STATE_MEASURED,
                    low_seconds=round(job.low_seconds, 2),
                    high_seconds=round(job.high_seconds, 2),
                    range_label=cte.format_duration_range(job.low_seconds, job.high_seconds),
                    rules_label=job.rules_label,
                )
    return view, jobs, stale


def choose_cracking_effort(
    shell: CrackingShell,
    *,
    hash_type: str,
    mode: str,
    wordlists_dir: str,
    domain: str | None = None,
    inline_budgets: "Mapping[str, float] | None" = None,
    cap_reference_mode: str | None = None,
    hash_count: int | None = None,
    level: str | None = None,
) -> EffortSelection:
    """Interactive effort selector, for any lane that cracks an effort ladder.

    ``level`` preselects the effort (``fast`` / ``balanced`` / ``thorough``) with
    no prompt: a lane that runs mid-scan and takes the policy's effort (the
    share-document lane) still gets the same selection, routing included.

    Presents fast / balanced / thorough with live per-tier time estimates for
    ``mode`` on THIS hardware (plus an "Other / custom wordlist" escape hatch).
    Non-interactive resolves to ``balanced`` with NO prompt. ``mode`` is the
    resolved hashcat mode string driving the estimate.

    ``inline_budgets`` selects the LANE. Omitted (the audit crack path) routing
    is by level, per the effort-engine design: ``fast`` runs inline and
    ``balanced`` / ``thorough`` always become background jobs, even on a fast
    hash mode where the balanced keyspace would finish in seconds.

    Given, it is a lane whose tiers ALL run inline under the per-tier wall-clock
    budgets it carries, so the menu names the budget instead of a hand-off and
    flags any tier whose estimate for this hardware exceeds it. The NT lane is
    the carve-out that uses this, and the reason is the cost shape of that hash:
    a cracker tests every loaded hash in one pass over the keyspace, so a
    replication returning thousands of accounts costs very nearly what one
    costs, and the only variable is the tier.

    The budgets deliberately do NOT change which rule rung each tier resolves
    to. They are a wall-clock backstop, not a planning input: capping the rung
    against a budget this small collapsed ``thorough`` onto ``balanced``'s rung
    for no gain. Each tier keeps the rung it resolves to and the budget stops a
    run that genuinely overruns.

    ``cap_reference_mode`` is the mode this lane will actually crack, for the
    rung the returned selection describes. Omitted, the rung is capped against
    the slowest measured mode, which is the safe answer for a lane whose mode is
    unknown. Passing it matters on a fast kernel: NT measures ~75x faster than
    the slowest mode, so planning it against that mode quotes minutes for a run
    that finishes in seconds. The per-tier ESTIMATE in the label is already
    per-mode and needs no flag.

    ``hash_count`` is how many distinct hashes this lane will load. It matters
    because four of the five modes ADscan cracks are SALTED, so the cost scales
    with the count: a fifty-account roast takes fifty times as long as one
    account, and quoting it as one account is the error the operator feels. A
    lane that does not know its count gets a provisional estimate rather than a
    confident wrong one.
    """
    from adscan_internal import print_instruction  # noqa: PLC0415

    from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
        shell_wordlist_profile,
    )

    workspace_type = shell_wordlist_profile(shell)
    benchmark = load_cached_benchmark()
    # Achieved rates already measured on this box, read instantly off the cache.
    # The live probe seam is deliberately NOT wired into the selector: the
    # operator is sitting at a prompt, and spending a short real attack per tier
    # before the menu renders is the wrong trade. The probe runs when a tier is
    # RESOLVED for execution, and the menu sharpens from the cache from then on.
    achieved = load_cached_achieved_rates()
    base_path, base_lines = base_for(workspace_type, wordlists_dir)
    default_wordlist = os.path.join(wordlists_dir, "combined_audit_base.txt")

    estimates = {
        level: estimate_effort(
            level,
            mode,
            benchmark=benchmark,
            base_lines=base_lines,
            base_path=base_path,
            hash_count=hash_count,
            achieved=achieved,
        )
        for level in _EFFORT_SELECTOR_LEVELS
    }

    def _selection_for(level: str) -> EffortSelection:
        est = estimates[level]
        tier = resolve_single_tier(
            level,
            workspace_type=workspace_type,
            wordlists_dir=wordlists_dir,
            benchmark=benchmark,
            cap_reference_mode=cap_reference_mode,
            hash_count=hash_count,
            achieved=achieved,
        )
        return EffortSelection(
            kind="inline"
            if (inline_budgets is not None or level == "fast")
            else "background",
            effort=level,
            wordlist=tier.base_path,
            rule_path=tier.rule_path,
            is_blocking=est.is_blocking,
            provisional=est.provisional,
        )

    if level in _EFFORT_SELECTOR_LEVELS:
        return _selection_for(str(level))

    if bool(getattr(shell, "auto", False)) or is_non_interactive(shell=shell):
        print_info_debug(
            "[cracking] Non-interactive/auto mode; using default cracking effort: balanced."
        )
        return _selection_for("balanced")

    lane_jobs: dict[str, Any] = {}
    stale = False
    try:
        view, lane_jobs, stale = _crack_time_lane_view(
            wordlists_dir=wordlists_dir,
            wordlist_setting=workspace_type,
            mode=mode,
            hash_count=hash_count,
            domain=str(domain or ""),
            inline_budgets=inline_budgets,
        )
        from adscan_internal import get_console  # noqa: PLC0415
        from adscan_internal.cli.crack_time_table import (  # noqa: PLC0415
            build_crack_time_renderable,
        )

        get_console().print(build_crack_time_renderable(view, highlight_mode=mode))
        if not any(lane_jobs.values()):
            print_info(
                "The times above are generic, because this machine has not been measured for "
                "this hash type. `benchmark calibrate` measures it in the background (about "
                "half an hour) and the selector then shows this machine's own times."
            )
    except Exception as exc:  # noqa: BLE001 -- the table is guidance; the menu must still render
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    def _range(level: str) -> "tuple[float, float] | None":
        job = lane_jobs.get(level)
        return (job.low_seconds, job.high_seconds) if job is not None else None

    tier_labels = [
        _effort_tier_label(
            level,
            inline_budget=(
                None
                if inline_budgets is None
                else float(inline_budgets.get(level) or 0.0) or None
            ),
            time_range=_range(level),
            rules_label=getattr(lane_jobs.get(level), "rules_label", "") or "",
            stale=stale,
        )
        for level in _EFFORT_SELECTOR_LEVELS
    ]
    options = tier_labels + ["Other / custom wordlist"]

    message_lines = [f"Select the cracking effort for {hash_type}:"]
    for idx, label in enumerate(options, start=1):
        message_lines.append(f"{idx}) {label}")
    print_instruction("\n".join(message_lines) + "\n")

    idx = _prompt_events.ask_as("cracking.choose_cracking_effort", questionary_select_index)(
        title=f"Select the cracking effort for {hash_type}",
        options=options,
        default_idx=_EFFORT_SELECTOR_DEFAULT_IDX,
        shell=shell,
    )
    if idx is None:
        # Cancelled (Ctrl+C): the least-surprising safe default is a quick
        # inline fast crack rather than launching a long background job.
        return _selection_for("fast")
    if idx == len(_EFFORT_SELECTOR_LEVELS):
        custom_path = _prompt_custom_wordlist_path(
            shell, default_wordlist=default_wordlist
        )
        return EffortSelection(
            kind="custom", effort="custom", wordlist=custom_path, is_blocking=True
        )
    level = (
        _EFFORT_SELECTOR_LEVELS[idx]
        if 0 <= idx < len(_EFFORT_SELECTOR_LEVELS)
        else "balanced"
    )
    return _selection_for(level)


def _ntlm_version_for_hash_type(hash_type: str) -> str | None:
    """Map a NetNTLM hash type to the ``v1``/``v2`` the background crack job
    keys on. ``None`` for non-NetNTLM types (Kerberoast / AS-REP / timeroast) —
    for those the background job keys on the hashcat ``mode`` directly, so this
    returns ``None`` and the caller passes no ``ntlm_version``."""
    t = str(hash_type or "").strip().lower()
    if t in {"ntlmv1", "netntlmv1"}:
        return "v1"
    if t in {"ntlmv2", "netntlmv2"}:
        return "v2"
    return None


def _primary_user_for_hash_file(hash_file: str, mode: str, domain: str) -> str:
    """Resolve a representative principal for a hash file, for the crack-job scope.

    The per-mode embedded-username extractor is tried FIRST — it correctly parses
    the principal out of a raw ``$krb5tgs$`` / ``$krb5asrep$`` (roast) or
    ``user::domain`` (NetNTLM) line, and is not fooled by the colons inside an
    AS-REP body the way a naive ``split(":")`` would be. Only when no mode
    extractor matches does it fall back to the first ``user:hash`` colon-field
    (an already-prepended file). Falls back to the domain, or to the reserved
    unattributed-credentials bucket name when there is not even one. Never raises.
    """
    from adscan_core.workspace_domain_buckets import (  # noqa: PLC0415
        UNATTRIBUTED_CREDENTIALS_BUCKET,
    )

    try:
        if os.path.exists(hash_file):
            with open(hash_file, "r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    embedded = extract_embedded_username(line, mode=str(mode))
                    if embedded:
                        return embedded
    except OSError as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    users = _extract_hash_users(hash_file)
    if users:
        return users[0]
    # Routed through the shared reserved-bucket name so there is exactly one
    # placeholder token in the product. A bare literal here reads as a domain
    # wherever a job scope is rendered, and nothing would filter it.
    return domain or UNATTRIBUTED_CREDENTIALS_BUCKET


def _capture_origin_for_hash_type(
    shell: CrackingShell, hash_type: str, domain: str, user: str
) -> str:
    """Where the hash this lane hands to a background job came from.

    A roast names its own origin. A NetNTLM response is a broadcast-poisoning
    capture only when the poisoning handler recorded it as one. A caller that
    knows better passes ``capture_origin`` to :func:`run_cracking` (the share
    bait does); what is left is an authentication ADscan's own listener
    received after triggering it, a coerced authentication. Best-effort.
    """
    from adscan_internal.services.credential_harvest_record import (  # noqa: PLC0415
        CAPTURE_COERCION,
        CAPTURE_POISONING,
    )
    from adscan_internal.services.cracking.crack_outcome import (  # noqa: PLC0415
        CrackOutcome,
        default_capture_origin,
        resolve_capture_origin,
    )

    mode = _HASH_TYPE_MODES.get(str(hash_type or "").strip().lower(), "")
    implied = default_capture_origin(mode)
    if implied:
        return implied
    if not mode:
        return ""
    origin = resolve_capture_origin(shell, CrackOutcome(domain=domain, mode=mode), user)
    return CAPTURE_POISONING if origin == CAPTURE_POISONING else CAPTURE_COERCION


def _stamp_roast_hand_off(
    shell: CrackingShell,
    *,
    hash_type: str,
    domain: str,
    hash_file: str,
    users: Iterable[str] | None = None,
) -> None:
    """A roast hash handed to a background crack: the roast ran, its crack is pending.

    The edge reads ``attempted`` (ADscan executed the roast and holds the hash)
    with the cause ``crack_pending`` (no pass has finished yet); the background
    job's outcome settles it when it finishes, through the crack-outcome seam.
    Best-effort.
    """
    if hash_type not in _GRAPH_TRACKED_ROAST_HASH_TYPES:
        return
    try:
        from adscan_core.reporting.attack_step_reason_codes import ReasonCode  # noqa: PLC0415
        from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
            update_roast_entry_edge_status,
        )

        for user in users if users is not None else _extract_hash_users(hash_file):
            update_roast_entry_edge_status(
                shell,
                domain,
                roast_type=hash_type,
                status="attempted",
                username=user,
                reason_code=ReasonCode.CRACK_PENDING.value,
            )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _stamp_roast_crack_not_run(
    shell: CrackingShell, *, hash_type: str, domain: str, hash_file: str, reason_code: str
) -> None:
    """A captured roast hash no recovery pass will run against: say why on its step.

    The roast ran and ADscan holds the hash, so the step reads ``attempted`` and
    carries the cause (no engine on the assessment host, or the operator chose
    to skip it), never the generic "password not recovered". Recorded in the
    credential testing state too, so a later outcome write states the same
    cause. Best-effort.
    """
    _stamp_roast_users_crack_not_run(
        shell,
        hash_type=hash_type,
        domain=domain,
        users=_extract_hash_users(hash_file),
        reason_code=reason_code,
    )


def _stamp_roast_users_crack_not_run(
    shell: CrackingShell, *, hash_type: str, domain: str, users: Sequence[str], reason_code: str
) -> None:
    """:func:`_stamp_roast_crack_not_run` for accounts the caller already holds."""
    if hash_type not in _GRAPH_TRACKED_ROAST_HASH_TYPES:
        return
    try:
        from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
            update_roast_entry_edge_status,
        )
        from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
            record_crack_not_run,
        )

        users = [str(user) for user in users if str(user or "").strip()]
        record_crack_not_run(shell, domain, users, reason_code)
        for user in users:
            update_roast_entry_edge_status(
                shell,
                domain,
                roast_type=hash_type,
                status="attempted",
                username=user,
                reason_code=reason_code,
            )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def mark_roast_crack_skipped_by_operator(
    shell: CrackingShell, *, hash_type: str, domain: str, users: Sequence[str]
) -> None:
    """The operator chose not to crack these captured roast hashes: record why."""
    _stamp_roast_users_crack_not_run(
        shell,
        hash_type=hash_type,
        domain=domain,
        users=users,
        reason_code="crack_skipped_by_operator",
    )


def _maybe_dispatch_audit_effort(
    shell: CrackingShell,
    *,
    hash_type: str,
    hashcat_mode: str,
    domain: str,
    hash_file: str,
    wordlists_dir: str,
    failed: bool,
    capture_origin: str = "",
) -> _EffortDispatch | None:
    """Run the interactive effort selector for the audit crack path and decide
    inline-vs-background.

    Returns ``None`` when the selector does not apply (non-audit workspace,
    unknown mode, failed-retry re-prompt, or non-interactive/CI) so
    :func:`run_cracking` keeps its existing wordlist resolution. Otherwise a
    :class:`_EffortDispatch`: ``dispatched_background`` short-circuits
    ``run_cracking`` (a background job now owns the crack); ``wordlist`` (+
    optional ``rules_path``/``runtime_seconds``) drives an inline crack.
    """
    if (
        policy_settings.policy_setting(shell, policy_settings.CRACKING_WORDLIST)
        != policy_settings.CRACKING_WORDLIST_REAL_WORLD
    ):
        return None
    if not hashcat_mode or hashcat_mode == "Unknown":
        return None
    if failed:
        return None
    if bool(getattr(shell, "auto", False)) or is_non_interactive(shell=shell):
        return None

    return dispatch_cracking_effort(
        shell,
        hash_type=hash_type,
        hashcat_mode=hashcat_mode,
        domain=domain,
        hash_file=hash_file,
        wordlists_dir=wordlists_dir,
        capture_origin=capture_origin,
    )


def _hash_file_not_held_by_recovery(
    shell: CrackingShell,
    *,
    hash_type: str,
    domain: str,
    hash_file: str,
    hashcat_mode: str,
    capture_origin: str = "",
) -> str | None:
    """The part of ``hash_file`` no password recovery job is already cracking.

    Accounts whose hash the recovery service already holds in an open job (an
    earlier scan handed it over) are joined to that job, so their recovery
    reaches this scan, and taken out of the crack: nothing is cracked twice.
    Returns the file to crack (``hash_file`` itself when nothing is held), or
    ``None`` when every account is held and there is nothing left to crack.
    """
    from adscan_internal.services.password_recovery import routing  # noqa: PLC0415

    split = routing.split_hash_file_by_open_jobs(
        shell,
        domain=domain or "",
        hash_file=hash_file,
        mode=str(hashcat_mode),
        capture_origin=capture_origin,
    )
    if not split.held_accounts:
        return hash_file
    _stamp_roast_hand_off(
        shell, hash_type=hash_type, domain=domain, hash_file=hash_file, users=split.held_accounts
    )
    held = len(split.held_accounts)
    if split.remaining_file is None:
        print_info(
            f"Password recovery is already cracking these {held} account(s); "
            "this scan joins it instead of cracking them again."
        )
        return None
    print_info(
        f"Password recovery is already cracking {held} of these accounts; "
        "this scan joins it for those and cracks the rest."
    )
    return split.remaining_file


def dispatch_cracking_effort(
    shell: CrackingShell,
    *,
    hash_type: str,
    hashcat_mode: str,
    domain: str,
    hash_file: str,
    wordlists_dir: str,
    capture_origin: str = "",
    level: str | None = None,
    user: str | None = None,
) -> _EffortDispatch:
    """Choose the effort and route the crack: ``fast`` inline, deeper tiers to a background job.

    The one foreground/background rule every crack lane follows. ``level``
    preselects the effort (no prompt); omitted, the operator picks it
    (:func:`choose_cracking_effort`). ``balanced`` and ``thorough`` hand the hash
    file to the background cracking job; when that hand-off is declined or fails
    the caller runs the tier inline, capped by ``_EFFORT_INLINE_RUNTIME_CAP``.
    ``user`` names the job's scope when the file holds no account (a document
    label); omitted, it is the file's first principal.
    """
    selection = choose_cracking_effort(
        shell,
        hash_type=hash_type,
        mode=str(hashcat_mode),
        wordlists_dir=wordlists_dir,
        domain=domain,
        # Every mode this lane reaches except NT is SALTED, so the estimate is
        # only right if it knows how many hashes the file holds.
        hash_count=_count_hashes_in_file(hash_file),
        level=level,
    )

    if selection.kind != "background":
        # fast (inline) or the custom escape hatch: run inline as today.
        return _EffortDispatch(dispatched_background=False, wordlist=selection.wordlist)

    # A background tier was chosen. Hand it to the generalized background crack
    # job for ANY supported hashcat mode — NetNTLM (5500/5600) AND Kerberoast /
    # AS-REP roast (13100/18200 and their AES variants). The job runs
    # ``-m <mode>`` off the scan flow. ``hashcat_mode`` is already the concrete,
    # etype-resolved mode here (the roast mixed-etype split ran upstream in
    # ``run_cracking``), so the roast hash file it points at is single-mode.
    version = _ntlm_version_for_hash_type(hash_type)  # None for roast
    user = user or _primary_user_for_hash_file(hash_file, hashcat_mode, domain)
    job_id = None
    try:
        job_id = _ensure_enqueue_cracking_job()(
            shell,
            domain=domain or "",
            user=user,
            mode=str(hashcat_mode),
            ntlm_version=version,
            hash_file=hash_file,
            effort=selection.effort,
            capture_origin=capture_origin
            or _capture_origin_for_hash_type(shell, hash_type, domain, user),
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    if job_id:
        _stamp_roast_hand_off(shell, hash_type=hash_type, domain=domain, hash_file=hash_file)
        print_success(
            f"Cracking handed off to a background job at {selection.effort} effort — "
            "the scan continues and you'll get a notification when it finishes."
        )
        return _EffortDispatch(dispatched_background=True, wordlist=None)

    # No background job launched (e.g. enqueue declined by policy — a machine
    # NetNTLM account — or an internal failure): fall back to an inline
    # (benchmark-capped) run so the audit crack still completes.
    cap = _EFFORT_INLINE_RUNTIME_CAP.get(selection.effort) or None
    print_info(f"Running the {selection.effort} cracking tier now.")
    return _EffortDispatch(
        dispatched_background=False,
        wordlist=selection.wordlist,
        rules_path=selection.rule_path,
        runtime_seconds=cap,
    )


def _is_full_container_runtime(shell: CrackingShell) -> bool:
    """Return True if running inside the ADscan FULL container runtime."""
    return _shared_is_full_container_runtime(shell)


def _select_host_file_via_gui(
    shell: CrackingShell,
    *,
    title: str,
    initial_dir: str | None = None,
) -> str | None:
    """Open a host GUI file picker (Docker runtime) and return selected host path."""
    return _shared_select_host_file_via_gui(
        shell,
        title=title,
        initial_dir=initial_dir,
        log_prefix="cracking",
    )


def _read_int_env(name: str, *, default: int) -> int:
    """Parse an int env var, returning default on errors."""

    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def _maybe_import_wordlist_from_host(
    shell: CrackingShell, *, domain: str, wordlist_path: str
) -> str:
    """Best-effort: import a host file into the workspace when running in Docker.

    This is intended for Docker mode where users may type a host filesystem path
    that is not bind-mounted into the container.

    Note:
        This is intentionally permissive for now (user can paste any host path).
        If the file isn't available inside the container but the host helper is,
        we import it into the current workspace and use that path for hashcat.
    """

    return _shared_import_host_file_to_workspace(
        shell,
        domain=domain,
        source_path=wordlist_path,
        dest_dir="wordlists_custom",
        log_prefix="cracking",
    )


def _hashcat_device_args(shell: CrackingShell) -> list[str]:
    """Return hashcat device selection args for the current runtime."""

    return list(_select_hashcat_backend(shell).args)


def cracking_gpu_capability_available() -> bool:
    """Return whether the PAL declares the ``cracking_gpu`` (hashcat) capability.

    The single seam every hashcat entry point consults BEFORE probing or shelling
    hashcat, symmetric with the ``cracking_cpu`` (John) consult at
    :func:`_maybe_run_john_cpu_fallback`. When the PAL says GPU cracking is not
    available on this platform, hashcat must never be probed (``hashcat -I``) or
    invoked for a crack; the caller degrades to the no-device path (John on
    Windows, honest degrade elsewhere). Best-effort: any resolution failure
    resolves to unavailable so a probe error never suppresses degrade.

    Returns:
        ``True`` when the ``cracking_gpu`` capability is available on this
        platform; ``False`` otherwise.
    """
    try:
        return bool(pal_tools.capability_available("cracking_gpu").available)
    except Exception:  # noqa: BLE001 -- capability probe is best-effort
        return False


def _select_hashcat_backend(shell: CrackingShell) -> HashcatBackendSelection:
    """Choose the best available hashcat backend.

    Preference order:
    1. GPU/CUDA/OpenCL backends exposed to the container
    2. CPU OpenCL fallback
    3. Unavailable when hashcat cannot see any compute device

    Consults the PAL ``cracking_gpu`` capability FIRST: when GPU cracking is not
    available on this platform, the backend is reported unavailable with a
    no-device reason WITHOUT probing ``hashcat -I`` — so a host the PAL says has
    no hashcat never shells it, and the caller degrades to John (Windows) or the
    honest no-device panel (elsewhere).
    """

    cached = getattr(shell, "_hashcat_backend_selection_cache", None)
    if isinstance(cached, HashcatBackendSelection):
        return cached

    if not cracking_gpu_capability_available():
        selection = HashcatBackendSelection(
            args=(),
            label="Unavailable",
            is_available=False,
            probe_output="",
            unavailable_reason=_HASHCAT_UNAVAILABLE_NO_DEVICE,
        )
        setattr(shell, "_hashcat_backend_selection_cache", selection)
        setattr(shell, "_hashcat_device_args_cache", list(selection.args))
        return selection

    force_cpu = os.getenv("ADSCAN_HASHCAT_FORCE_CPU", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }

    from adscan_internal.cli.tools_env import maybe_wrap_hashcat_for_container

    # Honest binary-presence check first: `which hashcat` on the bare name is the
    # ground truth for "is it on PATH". If it is not, there is nothing to probe —
    # the operator needs to install/bundle hashcat, not check GPU drivers.
    if shutil.which("hashcat") is None:
        selection = HashcatBackendSelection(
            args=(),
            label="Unavailable",
            is_available=False,
            probe_output="",
            unavailable_reason=_HASHCAT_UNAVAILABLE_BINARY_ABSENT,
        )
        setattr(shell, "_hashcat_backend_selection_cache", selection)
        setattr(shell, "_hashcat_device_args_cache", list(selection.args))
        return selection

    try:
        probe_cmd = maybe_wrap_hashcat_for_container("hashcat -I")
        # untrusted_output: the OpenCL/CUDA device-info banner is raw hashcat
        # chatter, not operator-authored content — suppress the routine
        # debug-preview so it doesn't pollute the session recording; the full
        # text is still parsed below via probe.stdout/stderr.
        probe = shell.run_command(probe_cmd, timeout=30, untrusted_output=True)
        if probe is None:
            # The wrapped invocation did not run at all (binary not runnable /
            # exec failure) — treat as binary-absent, not "no device".
            selection = HashcatBackendSelection(
                args=(),
                label="Unavailable",
                is_available=False,
                probe_output="",
                unavailable_reason=_HASHCAT_UNAVAILABLE_BINARY_ABSENT,
            )
            setattr(shell, "_hashcat_backend_selection_cache", selection)
            setattr(shell, "_hashcat_device_args_cache", list(selection.args))
            return selection

        output = (
            (getattr(probe, "stdout", "") or "")
            + "\n"
            + (getattr(probe, "stderr", "") or "")
        ).strip()
        returncode = getattr(probe, "returncode", 0)
        lowered_output = output.lower()
        binary_absent = any(
            marker in lowered_output for marker in _HASHCAT_BINARY_ABSENT_MARKERS
        ) or (returncode not in (0, None) and not output)
        has_gpu = bool(
            re.search(r"Type\s*\.+?:\s*(GPU|Accelerator)\b", output, re.IGNORECASE)
        )
        has_cpu_opencl = bool(re.search(r"Type\s*\.+?:\s*CPU\b", output, re.IGNORECASE))

        if binary_absent:
            selection = HashcatBackendSelection(
                args=(),
                label="Unavailable",
                is_available=False,
                probe_output=output,
                unavailable_reason=_HASHCAT_UNAVAILABLE_BINARY_ABSENT,
            )
        elif force_cpu and has_cpu_opencl:
            selection = HashcatBackendSelection(
                args=("-D", "1", "--opencl-device-types", "1"),
                label="CPU OpenCL (forced)",
                is_available=True,
                probe_output=output,
            )
        elif has_gpu:
            selection = HashcatBackendSelection(
                args=(),
                label="GPU auto-select",
                is_available=True,
                probe_output=output,
            )
        elif has_cpu_opencl:
            selection = HashcatBackendSelection(
                args=("-D", "1", "--opencl-device-types", "1"),
                label="CPU OpenCL fallback",
                is_available=True,
                probe_output=output,
            )
        else:
            # hashcat ran (binary present) but exposed no usable device — either
            # the explicit "No devices found/left" banner or simply no Type line.
            selection = HashcatBackendSelection(
                args=(),
                label="Unavailable",
                is_available=False,
                probe_output=output,
                unavailable_reason=_HASHCAT_UNAVAILABLE_NO_DEVICE,
            )
    except FileNotFoundError as exc:
        print_info_debug(f"[cracking] hashcat binary not found: {exc}")
        selection = HashcatBackendSelection(
            args=(),
            label="Unavailable",
            is_available=False,
            probe_output=str(exc),
            unavailable_reason=_HASHCAT_UNAVAILABLE_BINARY_ABSENT,
        )
    except Exception as exc:  # noqa: BLE001
        print_info_debug(f"[cracking] hashcat backend probe failed: {exc}")
        selection = HashcatBackendSelection(
            args=(),
            label="Unavailable",
            is_available=False,
            probe_output=str(exc),
            unavailable_reason=_HASHCAT_UNAVAILABLE_NO_DEVICE,
        )

    setattr(shell, "_hashcat_backend_selection_cache", selection)
    setattr(shell, "_hashcat_device_args_cache", list(selection.args))
    return selection


# --- Hashcat rules (-r) + interactive runtime cap -----------------------------
#
# A hashcat rule file (``-r``) mangles each wordlist candidate into many variants
# (best64, OneRule...), multiplying the candidate space. ADscan uses two rules,
# chosen by mode + wordlist size:
#
#   best64.rule                 ~77 rules    bundled in-repo; cheap, always safe
#   OneRuleToRuleThemStill.rule ~49.5k rules managed or shipped with John (large); ONLY for a small
#                                            custom list on a FAST (RC4) mode
#
# The rule multiplier is only affordable when the base wordlist is small (a
# custom list) OR the per-candidate cost is low (RC4 modes). AES roast modes are
# 20-40x slower than RC4, so they always take the cheap best64 rule regardless
# of list size. Every rules-enabled run is bounded by a ``--runtime`` cap so a
# mangled attack cannot run unbounded during the interactive step.

# Canonical rule filenames.
BEST64_RULE = "best64.rule"
ONE_RULE_TO_RULE_THEM_STILL = "OneRuleToRuleThemStill.rule"
ONE_RULE_TO_RULE_THEM_STILL_10K = "OneRuleToRuleThemStill-10k.rule"

# hashcat modes whose per-candidate cost is high (AES-encrypted Kerberos
# tickets). Feeding a large rule to these explodes the runtime, so they always
# get the cheap best64 rule.
_AES_ROAST_HASHCAT_MODES: frozenset[str] = frozenset(
    {"19600", "19700", "32100", "32200"}
)

# Interactive runtime caps (seconds) for a rules-mangled attack.
_RULES_RUNTIME_CAP_AES = 300
_RULES_RUNTIME_CAP_FAST = 180


def resolve_rules_path(name: str) -> str | None:
    """Resolve a hashcat rule file by name to an on-disk path.

    Delegates to the one rule resolver,
    ``cracking_wordlist_policy._resolve_rule_asset_path``: the bundled in-repo
    asset dir (``best64``, the OneRule 10k prefix), the managed
    ``wordlists/rules/`` dir under the ADscan home, then the rules the runtime's
    John the Ripper build ships (where the images carry the full OneRule).

    Args:
        name: Rule filename (e.g. ``best64.rule``).

    Returns:
        The first existing path as a string, or ``None`` when the rule is not
        present (so the caller can fall back to a no-rules attack).
    """
    return _resolve_rule_asset_path(name)


def select_rules_for_crack(
    mode: str, wordlist_is_custom: bool
) -> tuple[str | None, int | None]:
    """Pick the hashcat rule file and runtime cap for a crack run.

    Policy (see the module comment above):

    * AES roast modes (19600/19700/32100/32200) -> ``best64`` regardless of
      wordlist size; the per-candidate cost is too high for a large rule.
    * A small CUSTOM wordlist on a FAST (RC4/NTLM) mode -> the large
      ``OneRuleToRuleThemStill`` rule, falling back to ``best64`` when the large
      rule is not installed.
    * The default path -- a big BUNDLED wordlist on a fast mode -> ``(None,
      None)`` so existing behaviour is unchanged unless a caller opts in (the
      bundled lists are already ~14M lines, so they are left unmangled).

    Args:
        mode: The resolved hashcat mode string (e.g. ``13100``, ``19700``).
        wordlist_is_custom: ``True`` when the base wordlist is an operator/custom
            list (small) rather than a large bundled list.

    Returns:
        ``(rules_path, runtime_seconds)``. ``rules_path`` is ``None`` when no
        rule applies (or the resolved rule is missing on disk); ``runtime_seconds``
        is ``None`` on the behaviour-preserving default path.
    """
    if mode in _AES_ROAST_HASHCAT_MODES:
        return resolve_rules_path(BEST64_RULE), _RULES_RUNTIME_CAP_AES
    if wordlist_is_custom:
        # The heaviest installed rung, never straight to best64: the bundled
        # 10k prefix of OneRule carries the symbol and suffix appends best64
        # lacks, and it is always present.
        rule = (
            resolve_rules_path(ONE_RULE_TO_RULE_THEM_STILL)
            or resolve_rules_path(ONE_RULE_TO_RULE_THEM_STILL_10K)
            or resolve_rules_path(BEST64_RULE)
        )
        return rule, _RULES_RUNTIME_CAP_FAST
    # Default non-custom (big bundled) fast path -- behaviour-preserving.
    return None, None


def _build_hashcat_cmd(
    hash_value: str,
    wordlist: str,
    mode: str,
    shell: CrackingShell,
    *,
    rules_path: str | None = None,
    runtime_seconds: int | None = None,
) -> str:
    """Build a hashcat command string for a given mode.

    Args:
        hash_value: Path to the hashfile hashcat should crack.
        wordlist: Path to the base wordlist.
        mode: The hashcat ``-m`` mode string.
        shell: The cracking shell (provides device/backend args).
        rules_path: Optional hashcat rule file (``-r``); appended only when set.
        runtime_seconds: Optional interactive time cap (``--runtime=<n>``);
            appended only when a positive value is given.
    """

    device_args = _hashcat_device_args(shell)
    tuning_args = ["-w", "1"] if device_args else []
    rules_args = ["-r", rules_path] if rules_path else []
    runtime_args = (
        [f"--runtime={int(runtime_seconds)}"]
        if runtime_seconds is not None and int(runtime_seconds) > 0
        else []
    )
    # A per-run session name (not the default ``hashcat``) so a leftover lock
    # from a killed prior run — or a concurrent ADscan cracking process — never
    # aborts this launch with "Already an instance '<...>' running on pid N"
    # (exit 255). The lock hashcat enforces is keyed on the session name; a
    # unique name makes the collision impossible. See hashcat_coordination.
    session_args = ["--session", unique_crack_session_name()]
    # The pot beside the hash file, inside the workspace (never the cracker's
    # profile directory, which no workspace delete or secret purge reaches).
    # With a rule file, hashcat also traces each recovery to the debug file
    # beside the pot (list word, rule, plaintext), read back after the --show
    # pass to name the published list a password came from.
    from adscan_internal.services.cracking.potfile import (  # noqa: PLC0415
        hashcat_debug_args,
        hashcat_potfile_args,
    )

    argv: list[str] = [
        "hashcat",
        "-m",
        mode,
        "-a",
        "0",
        "--username",
        "--force",
        *session_args,
        *hashcat_potfile_args(hash_value),
        *hashcat_debug_args(hash_value, rules_path),
        *tuning_args,
        *device_args,
        *rules_args,
        *runtime_args,
        hash_value,
        wordlist,
    ]
    return " ".join(shlex.quote(a) for a in argv)


# --- Per-hash etype → hashcat-mode routing (AES-only domains) -----------------
#
# A Kerberos roast hash carries its ticket encryption type (etype) in its 2nd
# ``$``-delimited field: ``$krb5tgs$<etype>$...`` (TGS-REP / kerberoast) and
# ``$krb5asrep$<etype>$...`` (AS-REP roast). hashcat uses a DIFFERENT mode per
# etype, and runs exactly ONE mode per invocation. Hardcoding the RC4 (etype 23)
# mode means AES tickets (etype 17/18 — the DEFAULT on hardened / AES-only
# domains) get fed to an RC4-only kernel, which rejects them at parse time
# (``Separator unmatched``) and they are SILENTLY never cracked.
#
# The mode is therefore a function of the hash's etype, not of the hash_type
# alone. ``_KRB_ETYPE_HASHCAT_MODES`` is the canonical map; ``18`` (AES256) and
# ``17`` (AES128) are the increasingly-common defaults, ``23`` (RC4) the legacy.
_KRB_ETYPE_HASHCAT_MODES: dict[str, dict[int, str]] = {
    # kerberoast (TGS-REP): RC4 -> 13100, AES128 -> 19600, AES256 -> 19700
    "kerberoast": {23: "13100", 17: "19600", 18: "19700"},
    # AS-REP roast: RC4 -> 18200, AES128 -> 32100, AES256 -> 32200. Not
    # 19800/19900: those are hashcat's Kerberos PRE-AUTH modes ($krb5pa$) and
    # load no AS-REP line.
    "asreproast": {23: "18200", 17: "32100", 18: "32200"},
}

# Human-readable description per resolved hashcat mode (keeps the preflight /
# cracked-credentials panels accurate when the mode is etype-derived rather than
# the hash_type default).
_HASHCAT_MODE_DESCRIPTIONS: dict[str, str] = {
    "13100": "Kerberos 5 TGS-REP etype 23 (RC4)",
    "19600": "Kerberos 5 TGS-REP etype 17 (AES128)",
    "19700": "Kerberos 5 TGS-REP etype 18 (AES256)",
    "18200": "Kerberos 5 AS-REP etype 23 (RC4)",
    "32100": "Kerberos 5 AS-REP etype 17 (AES128)",
    "32200": "Kerberos 5 AS-REP etype 18 (AES256)",
    "31300": "MS-SNTP Timeroast",
    "5500": "NetNTLMv1",
    "5600": "NetNTLMv2",
    "1000": "NTLM (NT hash)",
}

# The etype field of every AES mode needs the same --username prepend handling as
# its RC4 sibling: the on-disk format is the identical ``$krb5tgs$``/``$krb5asrep$``
# raw shape, only the etype digit differs. Register the AES modes against the same
# extractor/needs-prepend rules so the SSOT hashfile writer materialises them
# --username-safe too (see ``_HASHCAT_USERNAME_RULES`` below, which adds them).


def _parse_krb_hash_etype(raw_hash: str) -> int | None:
    """Return the Kerberos etype encoded in a ``$krb5(tgs|asrep)$<etype>$`` line.

    The etype is the 2nd ``$``-delimited field of a kerberoast / AS-REP roast
    hash. Returns ``None`` when the line is not a recognised Kerberos roast hash
    or carries no numeric etype field (some legacy AS-REP emitters omit it).
    """
    match = re.match(r"\$krb5(?:tgs|asrep)\$(\d+)\$", (raw_hash or "").strip())
    if not match:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def resolve_hashcat_mode_for_hash(raw_hash: str, hash_type: str) -> str:
    """Resolve the correct hashcat mode for a SINGLE roast hash by its etype.

    For ``kerberoast`` / ``asreproast`` the mode is a function of the per-hash
    etype field, NOT the hash_type alone (an AES256 TGS-REP must route to 19700,
    not the RC4-only 13100). For every other hash_type, or an unparseable etype,
    fall back to the hash_type default from
    :func:`_resolve_hashcat_mode_and_description`.
    """
    etype_map = _KRB_ETYPE_HASHCAT_MODES.get(hash_type)
    if etype_map is not None:
        etype = _parse_krb_hash_etype(raw_hash)
        if etype is not None and etype in etype_map:
            return etype_map[etype]
    default_mode, _ = _resolve_hashcat_mode_and_description(hash_type)
    return default_mode


def _resolve_hashcat_mode_and_description(
    hash_type: str, *, mode_override: str | None = None
) -> tuple[str, str]:
    """Return the hashcat mode and human-readable description for a hash type.

    Args:
        hash_type: The logical hash type (``kerberoast``, ``asreproast``,
            ``timeroast``, ``NTLMv1``/``NTLMv2``).
        mode_override: When set (e.g. a per-etype-resolved mode for a single
            roast group), use this exact hashcat mode and look its description up
            in :data:`_HASHCAT_MODE_DESCRIPTIONS`. This is how mixed-etype roast
            captures keep an accurate per-mode description.
    """
    if mode_override is not None:
        return mode_override, _HASHCAT_MODE_DESCRIPTIONS.get(mode_override, hash_type)

    hash_details = {
        "asreproast": ("18200", "Kerberos 5 AS-REP etype 23"),
        "kerberoast": ("13100", "Kerberos 5 TGS-REP etype 23"),
        "timeroast": ("31300", "MS-SNTP Timeroast"),
    }
    if "NTLMv1" in hash_type:
        return "5500", "NetNTLMv1"
    if "NTLMv2" in hash_type:
        return "5600", "NetNTLMv2"
    return hash_details.get(hash_type, ("Unknown", hash_type))


def _hashcat_no_device_guidance() -> str:
    """Return a user-facing hint when no hashcat backend is available.

    When the host launcher already diagnosed WHY the GPU is missing, that
    diagnosis wins. The container can only observe "no compute device", so on
    its own it has to guess at a cause, and its guess used to be the wrong one
    for the most common failure: it told the operator to install
    nvidia-container-toolkit on a host where the toolkit is installed and
    working, and where the actual fix is to restart because the driver was
    upgraded under a still-loaded kernel module. The launcher knows which
    failure it is and forwards it, so both surfaces name the same cause and
    the same fix.
    """

    from adscan_core.gpu_runtime import gpu_degradation_from_env

    forwarded = gpu_degradation_from_env()
    if forwarded is not None:
        return forwarded.container_sentence

    if os.getenv("ADSCAN_CONTAINER_RUNTIME") == "1":
        return (
            "This ADscan container does not currently expose a usable hashcat device. "
            "For NVIDIA hosts, relaunch with ADSCAN_DOCKER_GPU=nvidia (or auto) and "
            "ensure nvidia-container-toolkit is installed on the host."
        )
    return (
        "The local runtime does not expose any usable hashcat compute device. "
        "Check OpenCL/CUDA availability with `hashcat -I`."
    )


def _hashcat_binary_absent_guidance() -> str:
    """Return a user-facing hint when the hashcat binary itself is unavailable.

    Distinct from :func:`_hashcat_no_device_guidance`: here hashcat is not
    installed / not on PATH, so pointing the operator at ``hashcat -I`` or GPU
    drivers would be misleading. The fix is to install/bundle hashcat.
    """

    if os.name == "nt":
        return (
            "hashcat is not available on this system. The native Windows build "
            "must ship a bundled hashcat; install hashcat and add it to PATH, "
            "then re-run the cracking step."
        )
    return (
        "hashcat is not available on this system. Install hashcat and ensure it "
        "is on PATH, then re-run the cracking step."
    )


def _is_fatal_hashcat_runtime_error(output: str) -> bool:
    """Return True when hashcat failed before any useful cracking work began."""

    lowered = output.lower()
    return any(pattern.lower() in lowered for pattern in _HASHCAT_FATAL_ERROR_PATTERNS)


def _is_benign_hashcat_stderr(stderr: str) -> bool:
    """Return True when stderr only contains known non-fatal hashcat warnings."""

    lines = [line.strip() for line in (stderr or "").splitlines() if line.strip()]
    if not lines:
        return False
    return all(
        any(
            pattern.lower() in line.lower()
            for pattern in _HASHCAT_BENIGN_STDERR_PATTERNS
        )
        for line in lines
    )


def _is_nonfatal_hashcat_exit_code(returncode: int | None) -> bool:
    """Return True for hashcat exit codes that are not operational failures.

    Every orderly termination qualifies: cracked (0), exhausted (1), and the
    three abort reasons (user 2, checkpoint 3, runtime cap 4). All of them leave
    a valid potfile behind, so none of them warrants a "command may have failed"
    warning — only a genuine error (negative codes, 252 out-of-memory, ...) does.
    """

    return int(returncode or 0) in {
        0,
        _HASHCAT_EXHAUSTED_EXIT_CODE,
        _HASHCAT_USER_ABORT_EXIT_CODE,
        _HASHCAT_CHECKPOINT_ABORT_EXIT_CODE,
        _HASHCAT_RUNTIME_ABORT_EXIT_CODE,
    }


def _parse_hashcat_version(output: str) -> tuple[int, int, int] | None:
    """Extract a semantic version tuple from ``hashcat --version`` output."""
    from adscan_internal.services.cracking.hashcat_wide_char import (  # noqa: PLC0415
        parse_hashcat_version,
    )

    return parse_hashcat_version(output)


def _ensure_timeroast_hashcat_support(shell: CrackingShell) -> bool:
    """Return ``True`` when the installed hashcat version supports Timeroast."""

    from adscan_internal.cli.tools_env import maybe_wrap_hashcat_for_container

    minimum = ".".join(str(part) for part in _MINIMUM_TIMEROAST_HASHCAT_VERSION)
    try:
        version_cmd = maybe_wrap_hashcat_for_container("hashcat --version")
        result = shell.run_command(version_cmd, timeout=15)
        if result is None:
            raise RuntimeError("hashcat --version returned no result")

        output = (
            (getattr(result, "stdout", "") or "")
            + "\n"
            + (getattr(result, "stderr", "") or "")
        ).strip()
        parsed_version = _parse_hashcat_version(output)
        if parsed_version is None:
            raise ValueError(f"Unable to parse hashcat version from: {output!r}")
        if parsed_version < _MINIMUM_TIMEROAST_HASHCAT_VERSION:
            print_error(
                f"Timeroast cracking requires hashcat >= {minimum}. "
                f"Detected version: {'.'.join(str(part) for part in parsed_version)}"
            )
            return False
        return True
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_error(
            "Unable to confirm the local hashcat version required for Timeroast."
        )
        print_exception(exc)
        return False


def _extract_hash_users(hash_file: str) -> list[str]:
    """Extract usernames from a hash file formatted as user:hash."""
    if not os.path.exists(hash_file):
        return []
    try:
        with open(hash_file, "r", encoding="utf-8") as handle:
            users = []
            for line in handle:
                line = line.strip()
                if not line or ":" not in line:
                    continue
                user = line.split(":", 1)[0].strip()
                if user:
                    users.append(user)
            return users
    except OSError:
        return []


# --- Centralized --username guardrail -----------------------------------------
#
# ALL ADscan cracking goes through ``_build_hashcat_cmd``, which ALWAYS passes
# ``--username``. ``--username`` makes hashcat strip the first colon-field of
# every hashfile line as a username, so EVERY line must be shaped ``field:hash``
# for the real hash to survive parsing. A BARE hash line (no leading field)
# gets its first hash token stripped -> "Token length exception" / "No hashes
# loaded" -> the crack SILENTLY reports "no match".
#
# The per-mode behaviour below was validated empirically against hashcat v7.1.2
# (see the PR handoff for the full table). For each mode ADscan invokes:
#
#   mode 13100 (kerberoast)  raw ``$krb5tgs$...``      NOT --username-safe -> prepend
#   mode 18200 (asreproast)  raw ``$krb5asrep$...``    NOT --username-safe -> prepend
#   mode 31300 (timeroast)   ``RID:$sntp-ms$...``      already field:hash  -> leave
#   mode  5500 (NetNTLMv1)   ``user::dom:...``         NOT --username-safe -> prepend
#   mode  5600 (NetNTLMv2)   ``user::dom:...``         NOT --username-safe -> prepend
#
# The guardrail is CONSERVATIVE: it only prepends a field to a line it can
# CONFIDENTLY identify as bare-and-needing-a-prepend for its mode, and it never
# touches a line that already parses (already has a leading ``field:`` for a
# mode that wants one, or is a mode that does not want one at all). Anything it
# cannot fix is left untouched so Layer 3 (post-run format-error detection)
# catches it loudly.


def _extract_kerberoast_username(hash_value: str) -> str | None:
    """Extract the principal from a ``$krb5tgs$`` line (mode 13100).

    Format: ``$krb5tgs$<etype>$*<user>$<realm>$<spn>*$<checksum>$<edata>``.
    The username is the ``*<user>$`` segment immediately after the etype.
    """
    match = re.search(r"\$krb5tgs\$\d+\$\*([^$*]+)\$", hash_value)
    if match:
        user = match.group(1).strip()
        return user or None
    return None


def _extract_asrep_username(hash_value: str) -> str | None:
    """Extract the principal from a ``$krb5asrep$`` line (modes 18200/32100/32200).

    RC4: ``$krb5asrep$23$<user>@<realm>:<checksum>$<edata>``, the
    ``<user>@<realm>`` token before the first ``:``. AES:
    ``$krb5asrep$<17|18>$<user>$<realm>$<checksum>$<edata>``, returned as
    ``<user>@<realm>`` too so both shapes credit the account the same way.
    """
    aes_principal = asrep_aes_principal(hash_value)
    if aes_principal:
        return aes_principal
    match = re.search(r"\$krb5asrep\$\d+\$([^:$]+@[^:$]+):", hash_value)
    if match:
        user = match.group(1).strip()
        return user or None
    # Some emitters omit the etype prefix on the principal; fall back to the
    # leading ``user@realm`` token if one is present before a colon.
    match = re.search(r"\$krb5asrep\$([^:$]+@[^:$]+):", hash_value)
    if match:
        user = match.group(1).strip()
        return user or None
    return None


def _extract_netntlm_username(hash_value: str) -> str | None:
    """Extract the account from a NetNTLMv1/v2 line (modes 5500/5600).

    Format: ``<user>::<domain>:...``. The username is the field before the
    ``::`` separator.
    """
    idx = hash_value.find("::")
    if idx <= 0:
        return None
    user = hash_value[:idx].strip()
    return user or None


def _sanitize_username_field(username: str) -> str:
    """Collapse characters that would shift hashcat's ``--username`` split."""
    return (
        username.replace(":", "_").replace(" ", "_").strip()
        or _HASHCAT_UNKNOWN_USERNAME
    )


# Per-mode guardrail rules. ``needs_prepend`` is True when the mode's raw on-disk
# format does NOT carry a leading ``field:`` for ``--username`` to strip (so a
# bare line must be repaired by prepending the embedded username). ``extractor``
# pulls that embedded username from the raw hash for the auto-fix; ``None`` means
# the mode is already field-prefixed and must be left untouched.
_HASHCAT_USERNAME_RULES: dict[str, dict[str, object]] = {
    # kerberoast (TGS-REP) — identical raw ``$krb5tgs$`` shape across etypes, so
    # RC4 (13100) AND AES (19600/19700) share the same prepend extractor.
    "13100": {"needs_prepend": True, "extractor": _extract_kerberoast_username},
    "19600": {"needs_prepend": True, "extractor": _extract_kerberoast_username},
    "19700": {"needs_prepend": True, "extractor": _extract_kerberoast_username},
    # AS-REP roast — RC4 (18200) and AES (32100/32200) lines carry no leading
    # field either, and one extractor reads the account out of both shapes.
    "18200": {"needs_prepend": True, "extractor": _extract_asrep_username},
    "32100": {"needs_prepend": True, "extractor": _extract_asrep_username},
    "32200": {"needs_prepend": True, "extractor": _extract_asrep_username},
    "31300": {"needs_prepend": False, "extractor": None},
    # Office documents: the share review writes ``<label>:<token>`` itself
    # (services/cracking/office_hash_shapes.py), so the field is already there.
    "9400": {"needs_prepend": False, "extractor": None},
    "9500": {"needs_prepend": False, "extractor": None},
    "9600": {"needs_prepend": False, "extractor": None},
    "9700": {"needs_prepend": False, "extractor": None},
    "9800": {"needs_prepend": False, "extractor": None},
    "5500": {"needs_prepend": True, "extractor": _extract_netntlm_username},
    "5600": {"needs_prepend": True, "extractor": _extract_netntlm_username},
    # NT hash (mode 1000) — a bare 32-hex string that carries no principal of
    # its own, so the prepend is the ONLY way a recovery can be credited to the
    # account that owns it. There is nothing to extract (hence no extractor);
    # the caller supplies the sAMAccountName and the writer falls back to the
    # placeholder when it genuinely has none.
    "1000": {"needs_prepend": True, "extractor": None},
}


def extract_embedded_username(raw_hash: str, *, mode: str) -> str | None:
    """Return the account embedded in ``raw_hash`` for ``mode`` (or ``None``).

    Public accessor over the per-mode extractor table so other modules (e.g. the
    roasting materialisation path) can resolve the per-line principal without
    reaching into the private rules dict. Mirrors exactly the extraction
    ``write_crack_hashfile`` performs internally.
    """
    extractor = _HASHCAT_USERNAME_RULES.get(mode, {}).get("extractor")
    if not callable(extractor):
        return None
    return extractor((raw_hash or "").strip())


def _line_is_username_safe_for_mode(line: str, mode: str) -> bool:
    """Return True when ``line`` already survives hashcat ``--username`` parsing.

    A line is safe when stripping its first colon-field leaves an intact hash.
    For modes that do NOT need a prepend (e.g. timeroast, whose RID is the
    field), every non-empty line is considered safe. For modes that DO need a
    prepend, a line is only safe when its first colon-field is a plain prefix
    (no hash-signature characters / no ``::`` immediately after the first
    field), i.e. it has already been repaired.
    """
    rule = _HASHCAT_USERNAME_RULES.get(mode)
    if rule is None or not rule.get("needs_prepend"):
        return True
    if ":" not in line:
        # No field at all -> --username would strip the whole line. Not safe.
        return False
    first_field, remainder = line.split(":", 1)
    # The raw, un-repaired formats all begin their hash material right at the
    # start of the line: ``$krb5tgs$``, ``$krb5asrep$`` (signature in the first
    # field) or ``user::dom`` (the ``::`` lands so the remainder starts with a
    # colon). A repaired line has a clean leading field and a remainder that is
    # itself a valid bare hash for the mode.
    if first_field.startswith("$krb5"):
        return False
    if "$" in first_field:
        return False
    if remainder.startswith(":"):
        # Pattern ``user::dom:...`` — first_field is the real account but the
        # remainder still starts with the second ``:`` of ``::``; --username
        # leaves ``:dom:...`` which corrupts the NetNTLM hash. Not safe.
        return False
    return True


def write_crack_hashfile(
    path: str,
    pairs: "list[tuple[str | None, str]]",
    *,
    mode: str,
) -> int:
    """Write a ``--username``-safe hashfile for ``mode`` and return line count.

    This is the single, make-it-impossible writer for crack hashfiles. Every
    caller that materialises hashes for ADscan cracking should route through it
    so a bare (un-parseable-under-``--username``) file can never be produced.

    Args:
        path: Destination hashfile path.
        pairs: ``(username, raw_hash)`` tuples. ``username`` may be ``None`` /
            empty; for modes that need a prepend the SUPPLIED username wins when
            present (the caller knows the real principal, incl. domain fallback),
            otherwise the embedded username is extracted from the raw hash,
            falling back to a safe placeholder. For modes that are already
            field-shaped (timeroast), the raw hash is written verbatim.
        mode: hashcat mode string (e.g. ``"5600"``).

    Returns:
        Number of de-duplicated lines written.
    """
    rule = _HASHCAT_USERNAME_RULES.get(mode, {})
    needs_prepend = bool(rule.get("needs_prepend"))
    extractor = rule.get("extractor")
    seen: set[str] = set()
    lines: list[str] = []
    for supplied_user, raw_hash in pairs:
        # An AES AS-REP captured before 15.0.1 is re-cut into the shape
        # hashcat 32100/32200 loads; every other line is returned unchanged.
        raw_hash = normalize_asrep_aes(raw_hash or "")
        if not raw_hash:
            continue
        if needs_prepend and _line_is_username_safe_for_mode(raw_hash, mode) is False:
            supplied = (supplied_user or "").strip()
            embedded = extractor(raw_hash) if callable(extractor) else None
            username = supplied or embedded or _HASHCAT_UNKNOWN_USERNAME
            line = f"{_sanitize_username_field(username)}:{raw_hash}"
        else:
            line = raw_hash
        if line in seen:
            continue
        seen.add(line)
        lines.append(line)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("".join(f"{line}\n" for line in lines))
    return len(lines)


def _preflight_fix_crack_hashfile(
    shell: CrackingShell,
    *,
    hash_file: str,
    mode: str,
) -> int:
    """Repair bare hash lines in-place so hashcat ``--username`` can parse them.

    Mode-aware pre-flight (Layer 2). For each line that is NOT already
    ``--username``-safe for ``mode`` it tries, in order:

    1. Extract the embedded username from the hash and prepend it.
    2. If extraction fails, prompt the operator (interactive) for the username.
    3. In non-interactive / CI mode it cannot prompt, so it prepends a
       deterministic placeholder and logs a LOUD warning (never hangs, never
       silently drops the hash).

    Lines that already parse are left untouched (conservative). Returns the
    number of lines that were auto-fixed.
    """
    rule = _HASHCAT_USERNAME_RULES.get(mode)
    if rule is None or not rule.get("needs_prepend"):
        return 0
    if not hash_file or not os.path.exists(hash_file):
        return 0
    try:
        with open(hash_file, "r", encoding="utf-8") as handle:
            raw_lines = handle.read().splitlines()
    except OSError as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0

    extractor = rule.get("extractor")
    non_interactive = bool(getattr(shell, "auto", False)) or is_non_interactive(
        shell=shell
    )
    fixed_count = 0
    recut_count = 0
    placeholder_count = 0
    out_lines: list[str] = []
    for line in raw_lines:
        stripped = normalize_asrep_aes(line)
        if not stripped:
            continue
        recut = stripped != line.strip()
        if recut:
            # A pre-15.0.1 AES AS-REP line, re-cut so hashcat loads it.
            recut_count += 1
        if _line_is_username_safe_for_mode(stripped, mode):
            out_lines.append(stripped)
            fixed_count += int(recut)
            continue
        embedded = extractor(stripped) if callable(extractor) else None
        username = (embedded or "").strip()
        if not username:
            if non_interactive:
                username = _HASHCAT_UNKNOWN_USERNAME
                placeholder_count += 1
                marked_hash = mark_sensitive(stripped[:24] + "…", "hash")
                print_warning(
                    "Could not extract a username from a hash line and cannot "
                    f"prompt in non-interactive mode; using placeholder "
                    f"'{_HASHCAT_UNKNOWN_USERNAME}' so it still cracks: {marked_hash}"
                )
            else:
                from adscan_core.rich_output import prompt_ask

                marked_hash = mark_sensitive(stripped[:24] + "…", "hash")
                answer = _prompt_events.ask_as("cracking.preflight_fix_crack_hashfile", prompt_ask)(
                    f"Username for hash {marked_hash} (blank = "
                    f"'{_HASHCAT_UNKNOWN_USERNAME}')",
                    default=_HASHCAT_UNKNOWN_USERNAME,
                )
                username = (answer or "").strip() or _HASHCAT_UNKNOWN_USERNAME
        out_lines.append(f"{_sanitize_username_field(username)}:{stripped}")
        fixed_count += 1

    if fixed_count:
        try:
            with open(hash_file, "w", encoding="utf-8") as handle:
                handle.write("".join(f"{ln}\n" for ln in out_lines))
        except OSError as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_warning(
                "Failed to rewrite the repaired hash file; cracking may fail to "
                "parse the original bare lines."
            )
            return 0
        suffix = (
            f" ({placeholder_count} with placeholder username)"
            if placeholder_count
            else ""
        )
        if recut_count:
            suffix += f" ({recut_count} AES AS-REP line(s) rewritten into the shape hashcat loads)"
        print_info(
            f"[cracking] Pre-flight repaired {fixed_count} bare hash line(s) for "
            f"hashcat --username (mode {mode}){suffix}."
        )
    return fixed_count


def _detect_hashcat_format_error(combined_output: str) -> bool:
    """Return True when hashcat reported a parse/FORMAT error (Layer 3).

    A format error means hashcat could not load the hashes at all — distinct
    from "wordlist exhausted / no candidate matched". The most common cause in
    ADscan is a ``--username``-unsafe line (see ``_HASHCAT_FORMAT_ERROR_MARKERS``).
    """
    lowered = (combined_output or "").lower()
    if any(marker in lowered for marker in _HASHCAT_FORMAT_ERROR_MARKERS):
        return True
    # ``Parsing Hashes: 0/N`` with no successful parse is also a format error.
    if (
        re.search(r"parsing hashes:\s*0/\d+", lowered)
        and "parsed hashes:" not in lowered
    ):
        return True
    return False


def _render_cracking_preflight(
    shell: CrackingShell,
    *,
    domain: str,
    hash_type: str,
    hash_description: str,
    hashcat_mode: str,
    backend_label: str,
    backend_is_gpu: bool,
    wordlist_name: str,
    hash_count: int,
    failed_retry: bool,
    rules_path: str | None = None,
    runtime_seconds: int | None = None,
) -> None:
    """Render a premium pre-flight panel before hashcat starts.

    Shows the operator the inputs at a glance, the compute mode, and a brief
    note on what to expect while waiting. Uses tabular layout over paragraph
    copy so eyes can scan the row that changed since the last attempt. When a
    hashcat rule file is in play (targeted custom wordlist) the chosen rules and
    the interactive runtime cap are surfaced too.
    """
    table = Table(
        show_header=False,
        show_edge=False,
        box=None,
        padding=(0, 1),
        expand=False,
    )
    table.add_column("label", style=f"bold {COLOR_STEEL}", no_wrap=True)
    table.add_column("value", overflow="fold")

    marked_domain = mark_sensitive(domain, "domain")
    backend_style = COLOR_SAGE if backend_is_gpu else COLOR_AMBER
    backend_glyph = "▲" if backend_is_gpu else "△"
    backend_value = (
        f"[{backend_style}]{backend_glyph} {backend_label}[/{backend_style}]"
    )

    count_text = (
        f"[bold]{hash_count}[/bold] hash{'es' if hash_count != 1 else ''}"
        if hash_count > 0
        else "[dim]unknown[/dim]"
    )

    table.add_row("Domain", marked_domain)
    table.add_row("Hash type", f"{hash_description} [dim](mode {hashcat_mode})[/dim]")
    table.add_row("Hashes queued", count_text)
    table.add_row("Wordlist", wordlist_name)
    if rules_path:
        from rich.markup import escape as _rich_escape

        rules_label = _rich_escape(os.path.basename(str(rules_path)))
        cap_suffix = (
            f" [dim](cap {int(runtime_seconds)}s)[/dim]"
            if runtime_seconds is not None and int(runtime_seconds) > 0
            else ""
        )
        table.add_row("Rules", f"{rules_label}{cap_suffix}")
    table.add_row("Compute", backend_value)
    if failed_retry:
        table.add_row("Mode", f"[{COLOR_AMBER}]retry with a different wordlist[/]")

    if backend_is_gpu:
        eta_hint = "Hashcat will stream progress and ETA. Press q in the hashcat window for status."
    else:
        eta_hint = (
            "CPU mode is slower than GPU. Consider a focused wordlist or relaunch with "
            "GPU passthrough for production workloads."
        )

    body = Group(
        table,
        Text(""),
        Text.from_markup(f"[{COLOR_MUTED}]{_GLYPH_INFO} {eta_hint}[/]"),
    )

    print_panel(
        body,
        title=f"[bold]Hash Cracking[/bold] [{COLOR_MUTED}]· preparing[/]",
        title_align="left",
        border_style=COLOR_STEEL,
        box=rich.box.ROUNDED,
        padding=(1, 2),
    )


def _render_custom_wordlist_summary(
    *,
    domain: str,
    base_count: int,
    literal_count: int,
    combined_count: int,
    date_band: "list[int]",
    language_line: str = "",
) -> None:
    """Render a premium summary of a freshly-built targeted custom wordlist.

    Shown BEFORE the crack so the operator sees what was mined from this
    environment: how many base (rule-fodder) seed words, the whenCreated-seeded
    date band, how many pre-expanded calendar candidates, and the combined line
    count hashcat will consume. The chosen rules + hashcat mode are surfaced by
    the downstream pre-flight panel (they depend on the per-hash etype).
    """
    table = Table(
        show_header=False,
        show_edge=False,
        box=None,
        padding=(0, 1),
        expand=False,
    )
    table.add_column("label", style=f"bold {COLOR_STEEL}", no_wrap=True)
    table.add_column("value", overflow="fold")

    if date_band:
        low, high = date_band[0], date_band[-1]
        band_text = f"{low}" if low == high else f"{low}–{high}"
        band_value = f"{band_text} [dim]({len(date_band)} year(s), from whenCreated + recent)[/dim]"
    else:
        band_value = "[dim]none seeded[/dim]"

    table.add_row("Domain", mark_sensitive(domain, "domain"))
    table.add_row(
        "Base words mined",
        f"[bold]{base_count}[/bold] [dim](seed words for rule mangling)[/dim]",
    )
    table.add_row("Date band", band_value)
    table.add_row(
        "Pre-expanded",
        f"[bold]{literal_count}[/bold] [dim]calendar/literal candidate(s)[/dim]",
    )
    table.add_row(
        "Total candidates",
        f"[bold]{combined_count}[/bold] [dim]line(s) before rule mangling[/dim]",
    )
    if language_line:
        table.add_row(
            "Language",
            escape(language_line.removeprefix("Password language: ")),
        )

    body = Group(
        table,
        Text(""),
        Text.from_markup(
            f"[{COLOR_MUTED}]{_GLYPH_INFO} Mined from data already collected for this "
            f"environment. Hashcat rules multiply these candidates further.[/]"
        ),
    )
    print_panel(
        body,
        title=f"[bold]Targeted Custom Wordlist[/bold] [{COLOR_MUTED}]· mined from this environment[/]",
        title_align="left",
        border_style=COLOR_SAGE,
        box=rich.box.ROUNDED,
        padding=(1, 2),
    )


def _build_targeted_custom_wordlist(
    shell: CrackingShell, *, domain: str | None
) -> str | None:
    """Build a targeted wordlist mined from this environment; return its path.

    Thin wrapper over the shared builder
    :func:`custom_wordlist_service.build_targeted_crack_wordlist` (the same one
    the unattended crack path uses): it decides the locale packs through
    :func:`password_locale_selection.resolve_password_locale_packs`, builds the
    merged ``custom_targeted.txt``, records which language the candidates
    covered for the report, and shows the operator what was mined.

    Returns the combined wordlist path, or ``None`` on any failure so the caller
    falls back to a generic list (never aborts the crack).
    """
    resolved_domain = str(domain or "").strip()
    if not resolved_domain:
        print_warning_debug(
            "[cracking] targeted custom wordlist requested without a domain; "
            "cannot mine environment words."
        )
        return None

    from adscan_internal.services import custom_wordlist_service as cwl
    from adscan_internal.services.environment_language_profile import (
        offer_detected_languages,
    )
    from adscan_internal.services.password_locale_selection import (
        record_language_coverage,
        resolve_password_locale_packs,
        selection_for_profile,
    )

    workspace_dir = str(getattr(shell, "current_workspace_dir", None) or os.getcwd())
    try:
        objects = cwl.inventory_records(workspace_dir, resolved_domain)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        objects = []

    try:
        domain_data = dict(
            (getattr(shell, "domains_data", {}) or {}).get(resolved_domain, {}) or {}
        )
    except Exception:  # noqa: BLE001
        domain_data = {}

    selection = resolve_password_locale_packs(shell, resolved_domain, objects=objects)
    # Interactive pick: a language the policy leaves out but the directory shows
    # is offered for this run (default No); the policy itself is never changed.
    offered = offer_detected_languages(shell, resolved_domain, selection.profile)
    if offered is not selection.profile:
        selection = selection_for_profile(offered)

    try:
        result = cwl.build_targeted_crack_wordlist(
            workspace_dir=workspace_dir,
            domain=resolved_domain,
            domain_data=domain_data,
            language_packs=selection.packs,
            objects=objects,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning_debug(
            f"[cracking] targeted custom wordlist build failed: {type(exc).__name__}: {exc}"
        )
        return None

    if result is None:
        print_warning_debug(
            "[cracking] targeted custom wordlist produced no candidates "
            "(no inventory / no mined words)."
        )
        return None

    record_language_coverage(shell, resolved_domain, selection, result.language_packs)
    _render_custom_wordlist_summary(
        domain=resolved_domain,
        base_count=result.base_count,
        literal_count=result.literal_count,
        combined_count=result.combined_count,
        date_band=list(result.date_band),
        language_line=selection.operator_line(),
    )
    return str(result.path)


def crack_captured_netntlm(
    shell: CrackingShell,
    *,
    domain: str,
    captures: list[dict[str, Any]],
) -> None:
    """Crack captured NetNTLM (v1/v2) responses with the existing hashcat path.

    Reuses :func:`run_cracking` end-to-end — wordlist resolution (CI-safe),
    backend selection, the pre-flight panel, ``hashcat`` invocation, the
    potfile ``--show`` extraction, and the credential feed-back via
    ``shell.add_credential``. NOTHING about hashcat is reimplemented here; this
    helper only materialises the captured ``fullhash`` tokens into per-version
    hash files and dispatches each batch with the CORRECT mode:

    * ``NTLMv1`` → ``hash_type="NTLMv1"`` → ``hashcat -m 5500``
    * ``NTLMv2`` → ``hash_type="NTLMv2"`` → ``hashcat -m 5600``

    The version is taken from each capture's ``ntlm_version`` (already the real
    value classified from the wire by the listener — never assumed). Captures of
    mixed versions in one session are split into separate batches so each runs
    under its own mode.

    Args:
        shell: Active session shell (workspace dir, ``add_credential``, run env).
        domain: Domain the captures belong to (drives the cracking output dir).
        captures: List of capture dicts as persisted in
            ``domains_data[domain]["captured_netntlm"]`` — each with at least a
            ``fullhash`` and ``ntlm_version``.
    """
    # Group hashes by their canonical NetNTLM version so each batch runs under
    # the right hashcat mode. Empty / malformed captures are skipped.
    #
    # Each line is materialised as ``username:<fullhash>`` (the bare sAMAccountName
    # prepended with a colon) to match the kerberoast/asrep convention consumed by
    # :func:`_extract_hash_users` ("hash file formatted as user:hash"). hashcat is
    # always invoked with ``--username`` (see :func:`_build_hashcat_cmd`), which
    # strips the first colon-field of every line before parsing the hash. A bare
    # NetNTLMv2 line (``user::domain:challenge:ntproof:blob``) would have its
    # leading ``user`` stripped, leaving ``:domain:...`` -> "Token length exception"
    # -> "No hashes loaded". Prepending the username gives ``--username`` a field to
    # strip, so the real NetNTLM hash parses AND the cracked plaintext is attributed
    # back to the right account by the ``--show --outfile-format 2`` step.
    batches: dict[str, list[tuple[str, str]]] = {}
    for cap in captures or []:
        cap_dict = cap or {}
        fullhash = str(cap_dict.get("fullhash") or "").strip()
        if not fullhash:
            continue
        # Capture dicts carry the principal under ``user`` (clean_user /
        # sAMAccountName); accept ``username`` too for robustness. A missing /
        # empty username must NOT produce a bare hash line (``--username`` would
        # then strip the first field of the hash itself), so fall back to the
        # capture's domain, then to a literal ``unknown`` placeholder -- either
        # keeps the line a valid ``field:hash`` shape that hashcat can parse.
        username = str(cap_dict.get("user") or cap_dict.get("username") or "").strip()
        if not username:
            username = str(cap_dict.get("domain") or "").strip() or "unknown"
        # A colon or whitespace in the prepended field would shift hashcat's
        # split point; collapse them so the username stays a single clean field.
        username = username.replace(":", "_").replace(" ", "_")
        raw_version = str(cap_dict.get("ntlm_version") or "").strip().lower()
        version = "NTLMv1" if "v1" in raw_version else "NTLMv2"
        batches.setdefault(version, []).append((username, fullhash))

    if not batches:
        print_info("[~] No captured NTLM hashes to crack.")
        return

    cracking_directory = os.path.join(
        shell.current_workspace_dir or os.getcwd(),
        "domains",
        domain,
        "cracking",
    )
    try:
        os.makedirs(cracking_directory, exist_ok=True)
    except OSError as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error("Could not prepare the cracking workspace directory.")
        return

    wordlists_dir = str(get_adscan_home() / "wordlists")

    # One password-recovery step for the whole batch: each version's crack
    # joins it, so a stop ends the versions still to crack as well.
    owner = _crack_run_owner()
    ordered = list(batches.items())
    with _crack_step(unit="hash groups", total=len(ordered)) as crack_run:
        for index, (version, entries) in enumerate(ordered):
            if _crack_stop_pending(crack_run):
                if owner:
                    print_info(
                        "Password recovery stopped by the operator: "
                        f"{len(ordered) - index} of {len(ordered)} captured hash groups "
                        "were not cracked; they stay untested in the credential "
                        "testing record."
                    )
                break
            # Deterministic per-version file the existing potfile/--show step reads.
            hash_file = os.path.join(cracking_directory, f"captured_{version.lower()}.txt")
            mode = "5500" if version == "NTLMv1" else "5600"
            try:
                # Route through the centralized --username-safe writer (Layer 1):
                # it prepends the captured account so the bare ``user::dom:...``
                # NetNTLM hash survives hashcat's --username field-stripping, and it
                # de-dupes while preserving order.
                written = write_crack_hashfile(
                    hash_file,
                    [(username, fullhash) for username, fullhash in entries],
                    mode=mode,
                )
            except OSError as exc:
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_error(f"Could not write the captured {version} hash file.")
                continue

            from adscan_internal.services.credential_harvest_record import (  # noqa: PLC0415
                CAPTURE_SHARE,
            )

            print_info(f"[*] Cracking {written} captured {version} hash(es) (mode {mode}).")
            try:
                run_cracking(
                    shell,
                    hash_type=version,
                    domain=domain,
                    hash_file=hash_file,
                    wordlists_dir=wordlists_dir,
                    failed=False,
                    # These responses were captured by the share bait.
                    capture_origin=CAPTURE_SHARE,
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_error(f"Cracking the captured {version} hash(es) failed.")
                print_exception(show_locals=False, exception=exc)
            if owner and not crack_run.stopped:
                crack_run.progress(done=index + 1)


def _split_roast_hashfile_by_mode(hash_file: str, hash_type: str) -> dict[str, str]:
    """Split a roast hashfile into one per-etype-resolved-mode hashfile.

    A single Kerberoast / AS-REP roast capture can contain hashes of DIFFERENT
    etypes (e.g. one RC4 + one AES256) — common on AES-only domains where the
    krbtgt or service account only has AES keys. hashcat runs ONE mode per
    invocation, so every group must be cracked under its own correct mode.

    Each hash is routed to its mode via :func:`resolve_hashcat_mode_for_hash`
    and re-materialised through the SSOT ``--username``-safe writer
    :func:`write_crack_hashfile` (one file per mode). Returns a mapping of
    ``{hashcat_mode: per_mode_hashfile_path}``. When all hashes resolve to the
    SAME mode (the common single-etype case) the result is a single entry —
    written to a per-mode file so the downstream pipeline is unchanged.

    On any read error or an empty file, returns an empty mapping so the caller
    falls back to the legacy single-file path.
    """
    try:
        raw = Path(hash_file).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {}

    # Each on-disk line may already be ``username:$krb5...`` (materialised by the
    # roasting path) or a bare ``$krb5...`` hash. Recover the raw hash + any
    # supplied username so the per-mode writer keeps the --username prepend.
    by_mode: dict[str, list[tuple[str | None, str]]] = {}
    for line in (ln.strip() for ln in raw.splitlines()):
        if not line:
            continue
        supplied_user: str | None = None
        raw_hash = line
        if not line.startswith("$krb5") and ":" in line:
            head, rest = line.split(":", 1)
            if rest.lstrip().startswith("$krb5"):
                supplied_user = head.strip() or None
                raw_hash = rest.strip()
        mode = resolve_hashcat_mode_for_hash(raw_hash, hash_type)
        by_mode.setdefault(mode, []).append((supplied_user, raw_hash))

    if not by_mode:
        return {}

    # When everything is one mode, keep using the original file path so the
    # common case produces no extra artifacts and the existing tests/paths hold.
    if len(by_mode) == 1:
        only_mode = next(iter(by_mode))
        return {only_mode: hash_file}

    out: dict[str, str] = {}
    for mode, pairs in by_mode.items():
        per_mode_path = f"{hash_file}.m{mode}"
        try:
            write_crack_hashfile(per_mode_path, pairs, mode=mode)
        except OSError as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            continue
        out[mode] = per_mode_path
    return out


def _drop_john_tiers_already_covered(
    shell: CrackingShell,
    *,
    domain: str,
    hash_file: str,
    mode: str,
    effort: str,
    tiers: Sequence[Any],
) -> "tuple[list[Any], bool]":
    """Drop the John ladder tiers the credential-testing ledger already covers.

    Returns the tiers still to run and whether EVERY tier was already covered.
    The one gate the hashcat inline lane, the background job and the NT lane all
    pass (``credential_ledger_state.covered_tier_indexes``), applied here so the
    John CPU fallback cannot re-crack an unchanged hash a previous route tested.
    Best-effort: the whole ladder runs on any failure (the safe side).
    """
    try:
        from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
            covered_tier_indexes,
        )

        pairs = [
            (str(getattr(t, "base_path", "")), getattr(t, "rule_path", None))
            for t in tiers
        ]
        covered = covered_tier_indexes(
            shell, domain, hash_file=hash_file, mode=mode, tiers=pairs, effort=effort
        )
        if not covered:
            return list(tiers), False
        remaining = [t for i, t in enumerate(tiers) if i not in covered]
        if remaining:
            print_info_debug(
                f"[cracking] John CPU fallback: {len(covered)} ladder tier(s) "
                f"already tested these unchanged hashes; running {len(remaining)} remaining."
            )
            return remaining, False
        return [], True
    except Exception as exc:  # noqa: BLE001 — the ladder runs whole on any failure
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return list(tiers), False


def _maybe_run_john_cpu_fallback(
    shell: CrackingShell,
    *,
    hash_type: str,
    hashcat_mode: str,
    hash_description: str,
    domain: str,
    hash_file: str,
    wordlists_dir: str,
    failed: bool,
) -> bool:
    """Attempt a Windows-only John (CPU) crack when hashcat has no device.

    Returns ``True`` when John handled the crack (the caller must ``return`` and
    not fall through to the honest-degrade panel), ``False`` when there is no
    usable John fallback (unsupported mode, or John/its ``--format`` unavailable)
    so the caller renders today's honest no_device/binary_absent degrade path
    unchanged. Best-effort: never raises.

    Provenance parity: a recovered credential is persisted with the SAME
    credential origin the hashcat path records
    (:func:`cracking_job._credential_origin_for_mode`), so the roast/NetNTLM
    finding reads identically whether hashcat or John did the crack.

    Effort parity: John now walks the SAME effort-tier ladder hashcat walks
    (:func:`cracking_wordlist_policy.resolve_effort`), dispatched through the
    capability-driven engine selector, instead of a single flat wordlist.
    """
    from adscan_internal.services.cracking.engine_selection import (
        run_effort_ladder,
        select_crack_engine,
    )
    from adscan_internal.services.cracking.hash_kind import resolve_kind_for_mode
    from adscan_internal.services.cracking.john_engine import JohnEngine
    from adscan_internal.services.cracking_wordlist_policy import (
        EffortTier,
        resolve_effort,
    )

    kind = resolve_kind_for_mode(hashcat_mode)
    if kind is None:
        return False
    if not pal_tools.capability_available("cracking_cpu").available:
        return False
    john_path = JohnArtifactCrackingService.resolve_john_path()
    if not john_path:
        return False

    # Resolve the SAME effort-tier ladder the hashcat path uses instead of a
    # single flat wordlist. As with the legacy ``resolve_cracking_wordlist``
    # path, a missing base file is warned-but-not-filtered — John runs against it
    # and honestly recovers nothing — so behaviour matches the old single-wordlist
    # fallback. No tiers at all -> honest degrade (return False).
    from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
        resolve_effort_or_default,
        shell_wordlist_profile,
    )

    workspace_type = shell_wordlist_profile(shell)
    effort = resolve_effort_or_default(shell)
    tiers = resolve_effort(
        effort,
        workspace_type=workspace_type,
        domain=domain,
        wordlists_dir=wordlists_dir,
        benchmark=load_cached_benchmark(),
    )
    if not tiers:
        return False

    # The credential-testing ledger: drop the ladder tiers that already ran to
    # completion against every account of this file at its current password, and
    # skip the lane entirely when every tier is covered. Without this, the John
    # CPU fallback was the one offline crack lane that recorded its passes
    # (``_record_john_lane_attempts``) but never consulted the ledger before
    # running, so the same unchanged hash was re-cracked on every route that
    # reached it — the exact per-lane repetition the hashcat inline lane, the
    # background job and the NT lane already prevent. Best-effort: the ladder
    # runs whole on any failure.
    tiers, _all_covered_john = _drop_john_tiers_already_covered(
        shell, domain=domain, hash_file=hash_file, mode=hashcat_mode, effort=effort, tiers=tiers
    )
    if _all_covered_john:
        print_info(
            "CPU cracking with John the Ripper: every pass was already run to "
            "completion against these unchanged hashes; skipping the repeat."
        )
        return True
    for tier in tiers:
        if tier.base_path and not os.path.exists(tier.base_path):
            print_warning(
                f"Wordlist not found at {mark_sensitive(tier.base_path, 'path')}. "
                "John may recover nothing; continuing anyway."
            )

    # A GPU-present misconfiguration would resolve hashcat here; this fallback is
    # John-only (the caller reached it because hashcat has no device), so require
    # a JohnEngine and degrade honestly otherwise.
    engine = select_crack_engine(shell=shell, command_executor=shell.run_command)
    if not isinstance(engine, JohnEngine):
        return False

    print_info(
        "Hashcat found no usable compute device; falling back to CPU cracking "
        "with John the Ripper."
    )
    total_hashes = _count_hashes_in_file(hash_file)
    recovering_tier: EffortTier | None = None
    stopped = False
    try:
        # The same stoppable step the hashcat crack runs in: a stop ends the
        # John pass in flight (gracefully, so the pinned pot is read back and
        # anything already recovered is kept), starts no further tier, and the
        # scan continues.
        with _crack_step() as crack_step:
            from adscan_internal.services.cracking.recovered_tier import (  # noqa: PLC0415
                engine_round,
                merge_recovered_first,
                run_recovered_rounds,
            )

            # The engagement's own recovered passwords first (the reuse pass),
            # through the same engine, then the ladder for what is left.
            recovered_first = run_recovered_rounds(
                shell,
                domain=domain,
                hash_file=hash_file,
                effort=effort,
                crack_round=engine_round(
                    engine,
                    hash_file=hash_file,
                    hash_kind=kind.value,
                    effort=effort,
                    stop_check=crack_step.should_stop,
                ),
                stop_check=crack_step.should_stop,
            )
            result = merge_recovered_first(
                recovered_first,
                run_effort_ladder(
                    engine,
                    tiers,
                    hash_file,
                    kind.value,
                    stop_check=crack_step.should_stop,
                ),
            )
        stopped = crack_step.stopped
        creds: dict[str, str] = dict(result.recovered)
        recovering_tier = next((t for t in tiers if t.name == result.tier_name), None)
        if creds:
            from adscan_internal.services.context_crack_attribution import (  # noqa: PLC0415
                record_context_crack_attribution,
            )

            record_context_crack_attribution(
                shell,
                domain,
                tier_by_account=getattr(result, "recovered_tiers", None) or {},
                secrets=creds,
            )
        from adscan_internal.services.corpus_tier_attribution import (  # noqa: PLC0415
            record_kaonashi_tier_attribution,
        )

        record_kaonashi_tier_attribution(
            shell,
            domain,
            tier_by_account=getattr(result, "recovered_tiers", None) or {},
            ran_tiers=getattr(result, "tiers_ran", ()) or (),
        )
        from adscan_internal.services.context_crack_attribution import (  # noqa: PLC0415
            record_crack_passes,
        )

        record_crack_passes(
            shell,
            domain,
            tier_by_account=getattr(result, "recovered_tiers", None) or {},
            ran_tiers=getattr(result, "tiers_ran", ()) or (),
            sources_by_account=getattr(result, "recovered_sources", None) or {},
        )
        # What this lane tried, per account: the credential testing coverage and
        # the cross-scan ledger, exactly as the hashcat lanes record it.
        _record_john_lane_attempts(
            shell,
            domain,
            hash_file=hash_file,
            hash_type=hash_type,
            hashcat_mode=hashcat_mode,
            tiers=tiers,
            result=result,
            effort=effort,
            stopped=stopped,
        )
        # Now that an attempt actually ran, refine the coverage declaration with
        # the cracker class and rule effort it used, in vendor-neutral prose. The
        # pre-run seam stamped only the corpus data gap; this states the strength
        # of the attempt on the record. Best-effort (see the recorder).
        record_cracking_coverage_for_domain(
            shell,
            domain,
            wordlists_dir=wordlists_dir,
            engine=result.engine,
            ruleset=result.ruleset,
        )
    except Exception as exc:  # noqa: BLE001 -- John fallback is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        creds = {}

    from adscan_internal.services.background_jobs.cracking_job import (
        _credential_origin_for_mode,
    )

    origin = _credential_origin_for_mode(hashcat_mode)
    if creds:
        wordlist_name = (
            os.path.basename(recovering_tier.base_path)
            if recovering_tier and recovering_tier.base_path
            else None
        )
        _render_cracked_credentials_panel(
            shell,
            creds=creds,
            hash_type=hash_type,
            hash_description=hash_description,
            wordlist_name=wordlist_name,
            total_hashes=total_hashes,
        )
        for username, password in creds.items():
            if not password:
                continue
            shell.add_credential(domain, username, password, credential_origin=origin)
    elif not stopped:
        print_warning(
            "CPU cracking with John the Ripper did not recover any credentials "
            "for this capture."
        )
    if stopped:
        print_info(_CRACK_STOPPED_NOTICE)
    return True


def run_cracking(
    shell: CrackingShell,
    *,
    hash_type: str,
    domain: str,
    hash_file: str,
    wordlists_dir: str,
    failed: bool = False,
    mode_override: str | None = None,
    rules_path: str | None = None,
    runtime_seconds: int | None = None,
    capture_origin: str = "",
) -> None:
    """High-level cracking entrypoint used by the CLI shell.

    ``capture_origin`` names where a NetNTLM response came from
    (``credential_harvest_record.CAPTURE_*``) when the caller knows it; it rides
    a background hand-off so the job's result reaches the right attack step.

    For Kerberoast / AS-REP roast captures the hashes may span MULTIPLE etypes
    (RC4 + AES), each requiring a different hashcat mode. This entrypoint groups
    the hashes by their etype-resolved mode and runs the single-mode pipeline
    once per group, so AES tickets are cracked under 19600/19700/32100/32200
    instead of being silently rejected by the RC4-only mode. ``mode_override``
    is set internally on the per-group recursion to force that group's mode.

    ``rules_path`` (hashcat ``-r``) and ``runtime_seconds`` (``--runtime``) are
    OPTIONAL and default to no rules / no cap, so the default crack behaviour is
    unchanged; a caller (e.g. a custom-wordlist adapter) opts in via
    :func:`select_rules_for_crack`. Both are forwarded through the per-etype
    recursion and into the hashcat command.
    """
    if hash_type == "timeroast" and not _ensure_timeroast_hashcat_support(shell):
        return

    # Belt-and-braces: never launch hashcat on an empty/absent hashfile. An
    # empty hashfile makes hashcat exit with "hashfile is empty or corrupt"
    # (RC 255); this early return protects EVERY caller from that and from the
    # downstream "crack with another wordlist?" re-prompt loop.
    if _count_hashes_in_file(hash_file) <= 0:
        print_info("No hashes to crack — skipping (hashfile is empty or absent).")
        return

    # There are hashes and a crack is about to run, so the deliverable must be
    # able to state how strong the attempt was. Absent corpora are a data gap;
    # without this, an empty recovered-credentials section reads as proof that
    # every password held. Idempotent + best-effort (see the recorder).
    # On Windows the audit corpus is a separate download: fetch it once first
    # (no-op elsewhere, and after the first call of the session), so the
    # coverage recorded next reflects what this crack actually has.
    ensure_audit_wordlist_before_crack(shell, wordlists_dir)
    record_cracking_coverage_for_domain(shell, domain, wordlists_dir=wordlists_dir)

    # Build the domain's targeted list (its own words and the locale packs it
    # calls for) before anything cracks, so both crackers run it first: the
    # John ladder reaches it through resolve_effort, the hashcat inline crack
    # through the unattended pre-pass below. Once per capture (the per-etype
    # recursion passes mode_override); a no-op for the lab wordlist profile.
    if mode_override is None:
        from adscan_internal.services.password_locale_selection import (  # noqa: PLC0415
            ensure_targeted_crack_wordlist,
        )

        ensure_targeted_crack_wordlist(shell, domain)

    # Mixed-etype dispatch: only for the roast hash types, only on the top-level
    # call (mode_override unset). Split the capture into per-mode hashfiles and
    # crack each group under its correct mode. A single-mode capture stays on the
    # original file (no extra artifacts) — the common case is unchanged.
    if mode_override is None and hash_type in _KRB_ETYPE_HASHCAT_MODES:
        groups = _split_roast_hashfile_by_mode(hash_file, hash_type)
        if len(groups) > 1:
            print_info_debug(
                "[cracking] mixed-etype roast capture: "
                f"{len(groups)} hashcat mode group(s) -> "
                f"{', '.join(sorted(groups))}"
            )
            # One password-recovery step for the whole capture: each group's
            # crack joins it, so a stop ends the remaining groups as well.
            owner = _crack_run_owner()
            with _crack_step(unit="hash groups", total=len(groups)) as crack_run:
                ordered = list(groups.items())
                for index, (group_mode, group_file) in enumerate(ordered):
                    if _crack_stop_pending(crack_run):
                        if owner:
                            print_info(
                                "Password recovery stopped by the operator: "
                                f"{len(ordered) - index} of {len(ordered)} hash groups "
                                "of this capture were not cracked; they stay untested "
                                "in the credential testing record."
                            )
                        break
                    run_cracking(
                        shell,
                        hash_type=hash_type,
                        domain=domain,
                        hash_file=group_file,
                        wordlists_dir=wordlists_dir,
                        failed=failed,
                        mode_override=group_mode,
                        rules_path=rules_path,
                        runtime_seconds=runtime_seconds,
                    )
                    if owner and not crack_run.stopped:
                        crack_run.progress(done=index + 1)
            return
        if len(groups) == 1:
            # Single etype across the whole capture — force that exact mode so an
            # all-AES capture does not fall back to the RC4 default.
            mode_override = next(iter(groups))

    hashcat_mode, hash_description = _resolve_hashcat_mode_and_description(
        hash_type, mode_override=mode_override
    )
    if hashcat_mode != "Unknown":
        not_held = _hash_file_not_held_by_recovery(
            shell,
            hash_type=hash_type,
            domain=domain,
            hash_file=hash_file,
            hashcat_mode=hashcat_mode,
            capture_origin=capture_origin,
        )
        if not_held is None:
            return
        hash_file = not_held
    backend_selection = (
        _select_hashcat_backend(shell)
        if hashcat_mode != "Unknown"
        else HashcatBackendSelection(args=(), label="N/A", is_available=True)
    )
    if hashcat_mode != "Unknown" and not backend_selection.is_available:
        # Windows-only CPU fallback: on a hardened Windows host there is often no
        # OpenCL/CUDA runtime so hashcat cannot see a device (or is absent), but
        # John cracks roast/NetNTLM/NT on pure CPU. This fires ONLY when
        # is_windows() is True and John + a supported --format are available;
        # every Linux/degrade path below stays byte-identical.
        if is_windows() and _maybe_run_john_cpu_fallback(
            shell,
            hash_type=hash_type,
            hashcat_mode=hashcat_mode,
            hash_description=hash_description,
            domain=domain,
            hash_file=hash_file,
            wordlists_dir=wordlists_dir,
            failed=failed,
        ):
            return
        if backend_selection.unavailable_reason == _HASHCAT_UNAVAILABLE_BINARY_ABSENT:
            # hashcat is not installed / not runnable — do NOT point the operator
            # at `hashcat -I` or GPU drivers; the fix is to install hashcat.
            print_error("Hashcat is not installed or not available on this system.")
            print_panel(
                f"[{COLOR_AMBER}]{_GLYPH_FAILED} {escape(_hashcat_binary_absent_guidance())}[/]\n\n"
                f"[bold]Next:[/bold] install hashcat and re-run the cracking step.",
                title=(
                    f"[bold]Cracking cannot start[/bold] "
                    f"[{COLOR_MUTED}]· hashcat not available[/]"
                ),
                title_align="left",
                border_style=COLOR_CRIMSON,
            )
        else:
            # hashcat is present but exposed no usable compute device — the
            # `hashcat -I` / GPU-driver guidance is the right next step here.
            print_error("Hashcat could not find a usable compute device for cracking.")
            print_panel(
                f"[{COLOR_AMBER}]{_GLYPH_FAILED} {escape(_hashcat_no_device_guidance())}[/]\n\n"
                f"[bold]Next:[/bold] verify hashcat sees a device with [code]hashcat -I[/code], "
                f"then re-run the cracking step.",
                title=(
                    f"[bold]Cracking cannot start[/bold] "
                    f"[{COLOR_MUTED}]· no compute device[/]"
                ),
                title_align="left",
                border_style=COLOR_CRIMSON,
            )
        print_info_debug(
            "hashcat -I output (first 40 lines):\n"
            + "\n".join(backend_selection.probe_output.splitlines()[:40])
        )
        _stamp_roast_crack_not_run(
            shell,
            hash_type=hash_type,
            domain=domain,
            hash_file=hash_file,
            reason_code="crack_engine_unavailable",
        )
        return

    # Interactive audit path: offer the benchmark-driven effort selector. A
    # background tier short-circuits here (a job now owns the crack); an inline
    # choice hands back a preselected wordlist (+ optional rules/runtime) so the
    # rest of this function runs unchanged. Every other path (CTF, CI/non-
    # interactive, failed-retry) returns None and keeps the legacy resolution.
    effort_dispatch = _maybe_dispatch_audit_effort(
        shell,
        hash_type=hash_type,
        hashcat_mode=hashcat_mode,
        domain=domain,
        hash_file=hash_file,
        wordlists_dir=wordlists_dir,
        failed=failed,
        capture_origin=capture_origin,
    )
    if effort_dispatch is not None and effort_dispatch.dispatched_background:
        return
    if effort_dispatch is not None and effort_dispatch.rules_path is not None:
        rules_path = effort_dispatch.rules_path
    if effort_dispatch is not None and effort_dispatch.runtime_seconds is not None:
        runtime_seconds = effort_dispatch.runtime_seconds

    def _crack_with_wordlist(
        wordlist: str,
        rules_path: str | None,
        runtime_seconds: int | None,
        *,
        report_no_match: bool = True,
    ) -> dict | None:
        """One hashcat pass of this capture against ``wordlist``; its result."""
        wordlist_name = os.path.basename(wordlist) if wordlist else "N/A"
        hash_count = _count_hashes_in_file(hash_file)
        backend_is_gpu = "GPU" in backend_selection.label

        # Mode-aware rule ladder: the big rule list on fast RC4/NTLM modes for a
        # SMALL targeted custom wordlist, best64 on the 20-40x-slower AES roast
        # modes regardless of wordlist size — each bounded by an interactive
        # --runtime cap (see select_rules_for_crack's policy). This must run for
        # EVERY wordlist, not only a targeted custom one: the AES-roast branch is
        # documented to apply "regardless of wordlist size" precisely because a
        # rules-mangled attack against the large bundled base wordlist is the
        # common case, not the exception — gating the call behind
        # _is_targeted_custom_wordlist made that branch unreachable for the
        # standard bundled wordlist, leaving an AES-roast base-wordlist crack with
        # NEITHER rules NOR a runtime cap (parity gap, fixed here). Only skip when
        # the caller already passed explicit rules/runtime (e.g. a scanner).
        if rules_path is None and runtime_seconds is None and hashcat_mode != "Unknown":
            rules_path, runtime_seconds = select_rules_for_crack(
                hashcat_mode, wordlist_is_custom=_is_targeted_custom_wordlist(wordlist)
            )

        if hashcat_mode != "Unknown" and wordlist:
            # The credential testing ledger: this exact pass (list and rules
            # content, mode) already ran to completion against every account in
            # the file at its current password. Skipped, and said so; the reuse
            # pass still verifies a password an earlier scan recovered.
            from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
                crack_pass_covered_for_hash_file,
            )

            if crack_pass_covered_for_hash_file(
                shell,
                domain,
                hash_file=hash_file,
                mode=hashcat_mode,
                wordlist=wordlist,
                rules=rules_path,
            ):
                return None

        announce_line = format_chosen_wordlist_line(
            wordlist_path=wordlist, rules_path=rules_path
        )
        if announce_line:
            print_info(announce_line)

        _render_cracking_preflight(
            shell,
            domain=domain,
            hash_type=hash_type,
            hash_description=hash_description,
            hashcat_mode=hashcat_mode,
            backend_label=backend_selection.label,
            backend_is_gpu=backend_is_gpu,
            wordlist_name=wordlist_name,
            hash_count=hash_count,
            failed_retry=failed,
            rules_path=rules_path,
            runtime_seconds=runtime_seconds,
        )

        # hashcat is ALWAYS invoked with --username (see _build_hashcat_cmd), so
        # every hash line must be shaped ``field:hash``. Repair any bare line for
        # this mode BEFORE building the command (Layer 2 of the --username
        # guardrail). Conservative: lines that already parse are left untouched.
        command = None
        if hashcat_mode != "Unknown":
            try:
                _preflight_fix_crack_hashfile(shell, hash_file=hash_file, mode=hashcat_mode)
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_warning_debug(
                    f"[cracking] hashfile pre-flight repair failed (continuing): {exc}"
                )
            command = _build_hashcat_cmd(
                hash_file,
                wordlist,
                hashcat_mode,
                shell,
                rules_path=rules_path,
                runtime_seconds=runtime_seconds,
            )

        if hashcat_mode != "Unknown":
            print_info_debug(
                f"[cracking] hashcat backend selected: {backend_selection.label}"
            )
        if command:
            marked_command = command
            try:
                marked_hash = mark_sensitive(hash_file, "path")
                marked_wordlist = mark_sensitive(wordlist, "path")
                marked_command = marked_command.replace(hash_file, marked_hash).replace(
                    wordlist,
                    marked_wordlist,
                )
            except Exception:  # noqa: BLE001
                pass
            print_warning_debug(f"Command: {marked_command}")

        wordlist_name_for_telemetry = _wordlist_telemetry_label(wordlist)

        attempt_template = build_cracking_attempt(
            tool="hashcat",
            crack_type=hash_type,
            wordlist_name=wordlist_name_for_telemetry,
            wordlist_path=wordlist,
            hash_file=hash_file,
            result="started",
            cracked_count=0,
        )
        previous_attempt = find_matching_attempt(
            shell,
            domain=domain,
            attempt=attempt_template,
        )
        if previous_attempt:
            # NOTE: this is the OLDER, epoch-blind ``cracking_history`` inventory
            # (keyed by tool + wordlist + hash-file CONTENT), now SUBORDINATE to
            # the credential-testing ledger. The ledger's per-pass coverage gate
            # (``crack_pass_covered_for_hash_file`` above) is the single authority
            # on "was this pass already run": it keys on the account's password
            # epoch, so it correctly RE-TESTS a changed password that this coarse
            # content match would wrongly flag as a repeat. Reaching here means
            # the ledger already decided the pass is worth running, so no prompt
            # and no skip is raised from the history — it stays only as the
            # ``cracking_history`` report record (``register_cracking_attempt``
            # below). A debug note keeps the signal for diagnostics.
            marked_wordlist = mark_sensitive(
                wordlist_name_for_telemetry or wordlist or "N/A", "path"
            )
            print_info_debug(
                "[cracking] cracking_history has a prior matching attempt but the "
                "credential-testing ledger did not cover this pass (changed password "
                "or pre-ledger workspace); running it. "
                f"type={hash_type} wordlist={marked_wordlist} "
                f"previous_result={previous_attempt.get('result')} "
                f"previous_timestamp={previous_attempt.get('timestamp')}"
            )

        try:
            properties = {
                "hash_type": normalize_hash_type_for_telemetry(hash_type),
                "scan_mode": getattr(shell, "scan_mode", None),
                "retry": failed,
                "workspace_type": getattr(shell, "type", None),
                "auto_mode": getattr(shell, "auto", False),
                "wordlist": wordlist_name_for_telemetry,
            }
            properties.update(build_lab_event_fields(shell=shell, include_slug=True))
            telemetry.capture("cracking_started", properties)
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

        if hash_type in {"asreproast", "kerberoast"}:
            try:
                from adscan_internal.services.attack_graph_service import (
                    update_roast_entry_edge_status,
                )

                from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
                    clear_crack_not_run,
                )

                users = _extract_hash_users(hash_file)
                # A pass is starting: these hashes are no longer "not run".
                clear_crack_not_run(shell, domain, users)
                for user in users:
                    update_roast_entry_edge_status(
                        shell,
                        domain,
                        roast_type=hash_type,
                        status="attempted",
                        username=user,
                        wordlist=wordlist_name_for_telemetry,
                    )
            except Exception as exc:  # pragma: no cover
                telemetry.capture_exception(exc)
                print_exception(exception=exc)

        # Live current-operation telemetry — surface the cracking step on the
        # platform's live operation strip. hashcat runs blocking and streams to its
        # own window, so there is no per-hash loop to throttle here: one "started"
        # event (0 of N) and one "completed" event (recovered of N) is enough to
        # show the step advance without flooding. No secret reaches the event: only
        # hash counts + the domain. Client-safe, vendor-neutral label.
        def _emit_cracking_progress(*, current: int, done: bool = False) -> None:
            try:
                from adscan_internal.cli.ci_events import (  # noqa: PLC0415
                    emit_operation_progress,
                )

                emit_operation_progress(
                    operation="credential_cracking",
                    label="Credential cracking",
                    phase="quick_credential_wins",
                    phase_label="Quick Credential Wins",
                    current=current,
                    total=hash_count or None,
                    detail=domain or None,
                    done=done,
                )
            except Exception:  # noqa: BLE001 -- telemetry must not abort cracking
                pass

        _emit_cracking_progress(current=0)

        result = execute_cracking(
            shell,
            command=command or "",
            hash_type=hash_type,
            domain=domain,
            hash=hash_file,
            wordlist_name=wordlist_name_for_telemetry,
            mode_override=mode_override,
            runtime_seconds=runtime_seconds,
            report_no_match=report_no_match,
            wordlist_path=wordlist,
            rules_path=rules_path,
        )
        # The cracking step finished — mark this terminal tick done so the platform's
        # live strip clears the operation instead of freezing on the recovered count.
        _emit_cracking_progress(
            current=int((result or {}).get("cracked_count") or 0), done=True
        )
        # The pass and its recoveries are both recorded now: refresh the
        # domain's credential testing block (what was tried, per account).
        from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
            record_credential_testing_for_domain,
        )

        record_credential_testing_for_domain(shell, domain)
        register_cracking_attempt(
            shell,
            domain=domain,
            attempt=build_cracking_attempt(
                tool="hashcat",
                crack_type=hash_type,
                wordlist_name=wordlist_name_for_telemetry,
                wordlist_path=wordlist,
                hash_file=hash_file,
                result=str((result or {}).get("status") or "unknown"),
                cracked_count=int((result or {}).get("cracked_count") or 0),
            ),
        )
        return result

    # Unattended pre-pass: the targeted list first, then the default wordlist.
    # An unattended scan (``adscan ci``, the platform) never sees the effort
    # selector, so without this its main crack ran the default wordlist alone
    # and never the environment's own words nor a locale pack. The pass is
    # small and runs under the custom-list rule and its runtime cap; hashes it
    # recovers are not attacked again.
    targeted_wordlist = (
        _unattended_targeted_wordlist(shell, domain=domain, hashcat_mode=hashcat_mode)
        if effort_dispatch is None and not failed
        else None
    )
    run_reuse_pass = not failed and hashcat_mode != "Unknown"
    planned_passes = [
        name
        for name, planned in (
            ("recovered-password", run_reuse_pass),
            ("targeted-list", bool(targeted_wordlist)),
            ("wordlist", True),
        )
        if planned
    ]

    # Every pass of this capture runs inside ONE password-recovery step: each
    # pass's own crack step joins it, so a stop (Ctrl+C "Stop this step", a
    # platform Skip step, a skipped phase) ends the passes still to come, not
    # only the one in flight, and the step is answered "applied" only once
    # nothing of this capture runs any more.
    owner = _crack_run_owner()
    passes_done: list[str] = []
    with _crack_step(unit="cracking passes", total=len(planned_passes)) as crack_run:

        def _pass_done(name: str) -> None:
            # A pass the stop cut short was attempted (it is not listed as not
            # run) but does not count as completed in the "N of M" statement.
            passes_done.append(name)
            if owner and not crack_run.stopped:
                crack_run.progress(done=len(passes_done))

        def _stop_before_next_pass() -> bool:
            if not _crack_stop_pending(crack_run):
                return False
            if owner:
                _announce_crack_passes_not_run(
                    [name for name in planned_passes if name not in passes_done]
                )
            return True

        # The reuse pass leads every crack: the passwords this engagement already
        # holds (and their patterns rolled to each account's date) run before any
        # wordlist, in at most two bounded rounds. Not on a retry, which already
        # ran it. Hashes it recovers are not attacked again.
        if run_reuse_pass:
            from adscan_internal.services.cracking.recovered_tier import (  # noqa: PLC0415
                recovered_rule_path,
                run_recovered_rounds,
            )
            from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
                resolve_effort_or_default,
            )

            reuse_effort = resolve_effort_or_default(shell)
            reuse_rule = recovered_rule_path(reuse_effort)

            def _reuse_round(path: str, seconds: int) -> dict:
                from adscan_internal.services.cracking.recovered_tier import (  # noqa: PLC0415
                    RoundRecovery,
                )

                outcome = _crack_with_wordlist(path, reuse_rule, seconds, report_no_match=False)
                recovered = (outcome or {}).get("recovered") if isinstance(outcome, dict) else None
                carried = (outcome or {}).get("carried") if isinstance(outcome, dict) else None
                return RoundRecovery(recovered or {}, carried or ())

            reuse = run_recovered_rounds(
                shell,
                domain=domain,
                hash_file=hash_file,
                effort=reuse_effort,
                crack_round=_reuse_round,
                stop_check=crack_run.should_stop,
            )
            _pass_done("recovered-password")
            if reuse.recovered and len(reuse.recovered) >= _count_hashes_in_file(hash_file):
                print_info_debug(
                    "[cracking] the recovered-password pass recovered every hash; "
                    "skipping the wordlists."
                )
                return

        if _stop_before_next_pass():
            return
        if targeted_wordlist:
            targeted_result = _crack_with_wordlist(
                targeted_wordlist, rules_path, runtime_seconds, report_no_match=False
            )
            _pass_done("targeted-list")
            recovered = (
                int(targeted_result.get("cracked_count") or 0)
                if isinstance(targeted_result, dict)
                else 0
            )
            if recovered and recovered >= _count_hashes_in_file(hash_file):
                print_info_debug(
                    "[cracking] the targeted list recovered every hash; skipping the "
                    "default wordlist."
                )
                return

        if _stop_before_next_pass():
            return
        wordlist = resolve_cracking_wordlist(
            shell=shell,
            hash_type=hash_type,
            domain=domain,
            wordlists_dir=wordlists_dir,
            failed=failed,
            preselected_wordlist=(
                effort_dispatch.wordlist if effort_dispatch is not None else None
            ),
        )
        _crack_with_wordlist(wordlist, rules_path, runtime_seconds)
        _pass_done("wordlist")
        _continue_unattended_crack_in_background(
            shell,
            hash_type=hash_type,
            hashcat_mode=hashcat_mode,
            domain=domain,
            hash_file=hash_file,
            capture_origin=capture_origin,
            failed=failed,
        )


def _continue_unattended_crack_in_background(
    shell: CrackingShell,
    *,
    hash_type: str,
    hashcat_mode: str,
    domain: str,
    hash_file: str,
    capture_origin: str,
    failed: bool,
) -> str | None:
    """Hand the accounts an unattended inline crack did not recover to a background job.

    The inline passes (reuse, targeted list, default wordlist) are the fast tier
    of an unattended real-world crack and keep running in the scan flow. With a
    ``balanced`` or ``thorough`` policy, the accounts they left unrecovered go to
    ONE background job at that effort, which drops the passes the credential
    ledger already records as run (spec 2026-12-09, section 3.2). The attack
    step then reads ``crack_pending``, and what the job leaves untried at the
    end of the session stays in the workspace's recovery job store.

    Returns the job id, or ``None`` when nothing is handed over: an interactive
    run (its effort selector decides), the lab wordlist profile, a ``fast``
    policy, a retry, an unknown mode, or every account already recovered.
    """
    if failed or not hashcat_mode or hashcat_mode == "Unknown":
        return None
    if not (bool(getattr(shell, "auto", False)) or is_non_interactive(shell=shell)):
        return None
    if (
        policy_settings.policy_setting(shell, policy_settings.CRACKING_WORDLIST)
        != policy_settings.CRACKING_WORDLIST_REAL_WORLD
    ):
        return None
    effort = str(policy_settings.policy_setting(shell, policy_settings.CRACKING_EFFORT) or "").strip().lower()
    if effort not in (policy_settings.CRACKING_EFFORT_BALANCED, policy_settings.CRACKING_EFFORT_THOROUGH):
        return None
    try:
        held = {
            str(user).strip().casefold()
            for user in (
                ((getattr(shell, "domains_data", None) or {}).get(domain) or {}).get("credentials") or {}
            )
        }
        with open(hash_file, encoding="utf-8", errors="replace") as handle:
            remaining = [
                line.strip()
                for line in handle
                if line.strip()
                and ":" in line
                and line.split(":", 1)[0].strip().casefold() not in held
            ]
        if not remaining:
            return None
        continuation = f"{hash_file}.continuation"
        with open(continuation, "w", encoding="utf-8") as handle:
            handle.write("".join(f"{line}\n" for line in remaining))
        user = remaining[0].split(":", 1)[0].strip()
        job_id = _ensure_enqueue_cracking_job()(
            shell,
            domain=domain or "",
            user=user,
            mode=str(hashcat_mode),
            ntlm_version=_ntlm_version_for_hash_type(hash_type),
            hash_file=continuation,
            effort=effort,
            capture_origin=capture_origin
            or _capture_origin_for_hash_type(shell, hash_type, domain, user),
        )
    except Exception as exc:  # noqa: BLE001 - the inline result stands
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    if not job_id:
        return None
    _stamp_roast_hand_off(shell, hash_type=hash_type, domain=domain, hash_file=continuation)
    print_info(
        f"Password recovery continues in the background at {effort} effort for "
        f"{len(remaining)} account(s) the quick pass did not recover."
    )
    return job_id


def _unattended_targeted_wordlist(
    shell: CrackingShell, *, domain: str, hashcat_mode: str
) -> str | None:
    """The domain's targeted list when an unattended real-world crack should run it first.

    ``None`` for an interactive run (the operator chooses the wordlist or the
    effort ladder, which already starts with it), for the lab wordlist profile,
    for an unknown mode, and when the list was not built.
    """
    if not domain or hashcat_mode == "Unknown":
        return None
    if not (bool(getattr(shell, "auto", False)) or is_non_interactive(shell=shell)):
        return None
    if (
        policy_settings.policy_setting(shell, policy_settings.CRACKING_WORDLIST)
        != policy_settings.CRACKING_WORDLIST_REAL_WORLD
    ):
        return None
    try:
        from adscan_internal.services.custom_wordlist_service import (  # noqa: PLC0415
            TARGETED_WORDLIST_NAME,
            custom_wordlist_dir,
        )

        path = custom_wordlist_dir(domain) / TARGETED_WORDLIST_NAME
    except Exception as exc:  # noqa: BLE001 - the default wordlist still runs
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    return str(path) if path.is_file() else None


def resolve_cracking_wordlist(
    *,
    shell: CrackingShell,
    hash_type: str,
    domain: str,
    wordlists_dir: str,
    failed: bool = False,
    preselected_wordlist: str | None = None,
) -> str:
    """Resolve the effective cracking wordlist using workspace-aware UX rules.

    ``preselected_wordlist`` (set by the interactive effort selector — see
    :func:`_maybe_dispatch_audit_effort`) bypasses the wordlist prompt entirely
    and is used as-is (still passed through the host-import + missing-file
    guard), so the effort selector and the legacy prompt share ONE resolution
    tail.
    """
    real_world = (
        policy_settings.policy_setting(shell, policy_settings.CRACKING_WORDLIST)
        == policy_settings.CRACKING_WORDLIST_REAL_WORLD
    )
    should_prompt_wordlist_selector = failed or real_world

    if preselected_wordlist is not None:
        wordlist = preselected_wordlist
    elif should_prompt_wordlist_selector:
        if real_world and not failed:
            print_info(
                "The scan policy uses the real-world wordlists: select a cracking wordlist (rockyou is not forced by default)."
            )
        wordlist = choose_cracking_wordlist(
            shell, hash_type, wordlists_dir, domain=domain
        )
    else:
        from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
            rockyou_path,
        )

        print_info("Using rockyou as the default wordlist.")
        wordlist = rockyou_path(wordlists_dir)

    wordlist = _maybe_import_wordlist_from_host(
        shell,
        domain=domain,
        wordlist_path=wordlist,
    )
    if wordlist and not os.path.exists(wordlist):
        marked_wordlist = mark_sensitive(wordlist, "path")
        print_warning(
            f"Wordlist not found at {marked_wordlist}. Hashcat may fail; continuing anyway."
        )
    return wordlist


def ask_for_cracking(
    shell: CrackingShell,
    hash_type: str,
    domain: str,
    hashes_file: str,
    *,
    confirm: bool = True,
) -> None:
    """Ask the user whether to attempt cracking, honoring auto mode."""

    from rich.prompt import Confirm

    if shell.auto or not confirm:
        run_cracking(
            shell,
            hash_type=hash_type,
            domain=domain,
            hash_file=hashes_file,
            wordlists_dir=str(get_adscan_home() / "wordlists"),
            failed=False,
        )
        return

    marked_domain = mark_sensitive(domain, "domain")
    if _prompt_events.ask_as("cracking.cracking", Confirm.ask)(
        f"Do you want to attempt to crack the {hash_type} hashes for domain {marked_domain}?",
        default=True,
    ):
        run_cracking(
            shell,
            hash_type=hash_type,
            domain=domain,
            hash_file=hashes_file,
            wordlists_dir=str(get_adscan_home() / "wordlists"),
            failed=False,
        )


def run_sync_clock(shell: CrackingShell, domain: str, *, verbose: bool = False) -> bool:
    """Synchronize local system clock with PDC using the service layer.

    Args:
        shell: Shell instance with domain data and helper methods.
        domain: Domain name for clock synchronization.
        verbose: Whether to emit verbose messages.

    Returns:
        True if clock synchronization succeeded, False otherwise.
    """
    if domain not in shell.domains_data:
        marked_domain = mark_sensitive(domain, "domain")
        print_error(f"Domain '{marked_domain}' is not configured.")
        return False

    pdc_ip = shell.domains_data[domain].get("pdc")
    if not pdc_ip:
        marked_domain = mark_sensitive(domain, "domain")
        print_error(f"PDC not configured for domain '{marked_domain}'.")
        return False

    marked_domain = mark_sensitive(domain, "domain")
    marked_pdc = mark_sensitive(pdc_ip, "ip")
    print_operation_header(
        "Clock Synchronization",
        details={
            "Domain": domain,
            "PDC": pdc_ip,
            "Method": "NTP / RPC",
        },
        icon="🕐",
    )

    # Delegate to the single physical-sync implementation
    # (``do_sync_clock_with_pdc`` → ``sync_clock_with_pdc`` → SSOT
    # ``ensure_clock_synced_fresh``). This collapses the previously divergent
    # ``KerberosTicketService.sync_clock_with_pdc`` callback variant so there is
    # exactly one physical-sync code path.
    success = bool(shell.do_sync_clock_with_pdc(domain, verbose=verbose))

    if success:
        print_success_verbose(f"Clock synchronized successfully with PDC {marked_pdc}")
    else:
        print_warning(f"Failed to synchronize clock with PDC {marked_pdc}")

    return success


def _build_spray_dashboard() -> ProgressDashboard:
    """Indeterminate password-spraying dashboard (kerbrute stdout is opaque).

    kerbrute's spray subprocess is blocking and exposes no parseable live
    stream, so a determinate X/N bar would require a guessed (lying) ETA.
    Indeterminate mode shows a spinner + elapsed so the operator can see the
    spray is alive and avoid Ctrl+C-ing a working run.
    """
    return ProgressDashboard(
        ProgressDashboardConfig(
            title="Password Spraying",
            total=None,  # indeterminate -- spinner + elapsed (no per-try stream)
            unit="attempts",
        )
    )


def _estimate_spray_candidate_count(command: str) -> int:
    """Best-effort count of spray candidates for the patience notice.

    kerbrute embeds the users-file path as a positional argument; a single
    password is sprayed against every user, so the user count is the natural
    scale (users x passwords collapses to the user count for one password).
    The command is parsed best-effort: the first existing file argument is
    treated as the users file and its non-empty lines are counted. Returns 0
    on any failure so the notice simply stays silent.

    Args:
        command: Full kerbrute spray command string.

    Returns:
        Number of candidate usernames, or 0 when it cannot be determined.
    """
    try:
        for token in shlex.split(command):
            if not token or token.startswith("-"):
                continue
            if os.path.isfile(token):
                with open(token, encoding="utf-8", errors="ignore") as handle:
                    return sum(1 for line in handle if line.strip())
    except (OSError, ValueError):
        return 0
    return 0


def _run_spray_with_dashboard(run_spray: "Any") -> Any:
    """Run the blocking kerbrute spray under an indeterminate dashboard.

    ``run_spray`` is a zero-arg callable that executes the blocking spray and
    returns its result dict. It runs in a single worker thread so the dashboard
    spinner + elapsed can tick while kerbrute blocks. The thread is always
    joined (the ``with`` on the pool blocks until the future resolves), so it
    never leaks; ``fut.result()`` re-raises any worker exception, preserving the
    caller's error handling exactly.

    FAIL-SAFE: if the dashboard cannot be built / driven, the blocking call is
    still executed directly so the spray always runs and the result handling is
    never skipped. ``call_started`` distinguishes a dashboard/LiveSession setup
    failure (fall back to a plain call) from a failure raised by ``run_spray``
    itself (must propagate -- never re-run the spray).

    Args:
        run_spray: Zero-arg callable performing the blocking spray.

    Returns:
        Whatever ``run_spray`` returns (the spray result dict).
    """
    import concurrent.futures
    import time as _time

    try:
        dashboard = _build_spray_dashboard()
    except Exception:  # noqa: BLE001 -- dashboard build must never block the scan
        return run_spray()

    def _safe_update(dash: "ProgressDashboard") -> None:
        try:
            dash.update()
        except Exception:  # noqa: BLE001 -- a render error must not abort the run
            pass

    call_started = False
    try:
        with dashboard.live_session():
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                fut = pool.submit(run_spray)
                call_started = True
                while not fut.done():
                    _safe_update(dashboard)
                    _time.sleep(0.25)
                result = fut.result()  # re-raises worker exceptions here
                _safe_update(dashboard)
                return result
    except Exception:  # noqa: BLE001
        if call_started:
            # ``run_spray`` (or its worker plumbing) raised -- propagate to the
            # caller's existing try/except. Do NOT re-run the spray.
            raise
        # Dashboard / LiveSession failed before the call started -- fall back to
        # a plain blocking call so the spray still completes.
        return run_spray()


def run_password_spraying(
    shell: CrackingShell,
    command: str,
    domain: str,
) -> None:
    """Execute password spraying command using the service layer.

    Args:
        shell: Shell instance with domain data and helper methods.
        domain: Domain name for spraying operation.
        command: Full kerbrute command string to execute.
    """
    from adscan_core.output._state import is_debug_mode

    # Upfront patience notice -- threshold-gated on the candidate count. Silent
    # for small lists; a single line under non-interactive runs. Never blocks.
    try:
        maybe_show_patience_notice(
            PatienceNoticeConfig(
                operation="Password spraying",
                unit="candidate usernames",
                threshold=500,
                env_var="ADSCAN_PATIENCE_THRESHOLD_SPRAY",
            ),
            count=_estimate_spray_candidate_count(command),
            non_interactive=is_non_interactive(shell),
        )
    except Exception:  # noqa: BLE001 -- notice must never abort the spray
        pass

    # Create executor that uses shell.run_command
    def executor(cmd: str, timeout: int | None) -> Any:
        from adscan_internal.subprocess_env import command_string_needs_clean_env

        use_clean_env = command_string_needs_clean_env(cmd)
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(
            f"[spray] Executing spraying command with "
            f"use_clean_env={use_clean_env} on domain {marked_domain}"
        )

        return shell.run_command(
            cmd,
            timeout=timeout,
            shell=True,
            capture_output=True,
            text=True,
            use_clean_env=use_clean_env,
        )

    service = CredentialService()

    # Indeterminate live dashboard. The blocking spray runs in a worker thread
    # so the spinner + elapsed tick while kerbrute blocks; LiveSession falls
    # back to inline logging on non-TTY/CI itself. FAIL-SAFE: a render error
    # never aborts the run -- the helper falls back to a direct blocking call
    # and the result handling below is unchanged.
    def _run_spray() -> Any:
        return service.execute_password_spraying(
            command=command,
            domain=domain,
            executor=executor,
            scan_id=None,
        )

    result = _run_spray_with_dashboard(_run_spray)

    # Process results and display to user
    if result["returncode"] != 0:
        print_error(
            f"Password spraying command failed with return code: {result['returncode']}"
        )
        print_warning_debug(
            f"[spray] Debug context: returncode={result['returncode']}, "
            f"stdout_len={len(result['stdout'])}, stderr_len={len(result['stderr'])}"
        )

        output_lines = result["stdout"].splitlines() if result["stdout"] else []
        if output_lines:
            print_warning("Command output (last 20 lines):")
            for line in output_lines[-20:]:
                print_info_verbose(f"  {line}")

        if result["stderr"]:
            print_warning_debug("[spray] Error output:")
            for line in result["stderr"].splitlines():
                clean_line = strip_ansi_codes(line)
                print_info_debug(f"[spray][stderr] {clean_line}")
    elif not result["found_credentials"]:
        print_warning("No valid credentials found.")
        if result["stdout"] and is_debug_mode():
            print_info_verbose("Full command output:")
            for line in result["stdout"].splitlines():
                print_info_verbose(f"  {line}")
        elif result["stdout"]:
            error_lines = [
                line
                for line in result["stdout"].splitlines()
                if "error" in line.lower() or "failed" in line.lower()
            ]
            if error_lines:
                print_warning("Errors detected in output:")
                for line in error_lines[:5]:
                    print_info_verbose(f"  {line}")

    # Process found credentials
    for cred in result["credentials"]:
        username = cred["username"]
        password = cred["password"]
        print_success(f"[!] VALID LOGIN: {username}@{domain}:{password}")
        shell.add_credential(domain, username, password, credential_origin="spray")


def handle_hash_cracking(
    shell: HashCrackingShell, domain: str, user: str, cred: str
) -> tuple[str, bool]:
    """Recover an NT hash's plaintext: breach lookup, then a local attack.

    Both methods are synchronous, so both can answer in this call's return value
    and the caller never has to care which one succeeded.

    The local attack runs only when the breach lookup did NOT answer: it was
    disabled for this session, or it errored. A hash the lookup answered
    negatively is returned as-is, because the shipped local corpus is a subset of
    what the lookup already searched, so re-asking costs the operator time and
    GPU for an answer that came back no against far more data.

    Args:
        shell: Shell instance with cracking helpers and runtime context.
        domain: Domain name for the credential.
        user: Username for the credential.
        cred: NTLM hash to crack.

    Returns:
        Tuple of (credential, is_hash). On a recovery by either method, the
        plaintext and ``False``. Otherwise the original hash and ``True``.
    """
    from adscan_core.credential_origins import is_directory_key_account  # noqa: PLC0415

    if is_directory_key_account(user):
        # A key distribution account's password is a random value the
        # directory generates: no lookup and no local attack can resolve it,
        # so its hash is kept as it is and never leaves the host.
        print_info_debug("hash recovery skipped for a key distribution account (random password)")
        return cred, True
    if not weakpass_allowed(shell):
        # Egress disabled for this context: no external lookup. The hash still
        # gets the STRONGER method, locally and offline, in the background.
        print_info_verbose(
            f"weakpass lookup skipped for user '{mark_sensitive(user, 'user')}' "
            "(external NT-hash lookup disabled for this session); hash saved."
        )
        return _local_nt_crack_single(shell, domain, user, cred)

    try:
        marked_cred = mark_sensitive(cred, "password")
        marked_user = mark_sensitive(user, "user")
        print_info_verbose(f"Attempting to crack NTLM hash for user '{marked_user}'...")
        print_info_debug("Weakpass lookup mode: internal HTTP client")
        service = WeakpassService()
        result = service.lookup_hash(cred)

        if result.used_insecure_tls_fallback:
            print_warning(
                "Weakpass TLS verification failed in this environment. "
                "Falling back to an unverified HTTPS request for this best-effort public lookup."
            )
            print_info_debug(
                f"[weakpass] insecure TLS fallback used for hash {marked_cred}: "
                f"reason={mark_sensitive(str(result.error or 'ssl_verification_failed'), 'error')}"
            )

        if result.password:
            password = result.password
            marked_user = mark_sensitive(user, "user")
            marked_password = mark_sensitive(password, "password")
            print_warning(
                f"Hash cracked successfully for user '{marked_user}'. Password cracked: {marked_password}"
            )
            return password, False

        if result.error:
            print_info_debug(
                f"[weakpass] lookup failed for hash {marked_cred}: "
                f"error={mark_sensitive(result.error, 'error')}"
            )
            # The lookup never answered, so the question is still open. This is
            # the posture rule applied to cracking: an error tells us about our
            # own network, not about the password.
            return _local_nt_crack_single(shell, domain, user, cred)

        marked_user = mark_sensitive(user, "user")
        print_info_verbose(
            f"Could not crack the hash for user '{marked_user}'. Proceeding with the hash."
        )
        # Answered, and the answer was no. The local corpus is a subset of what
        # the breach lookup already searched, so attacking it here would spend
        # the operator's time and GPU to re-ask a question that came back
        # negative against a far larger corpus.
        return cred, True
    except Exception as e:  # pragma: no cover - mirrors legacy best-effort handling
        telemetry.capture_exception(e)
        print_error("An unexpected error occurred during hash cracking.")
        print_exception(show_locals=False, exception=e)

    # Only reached when the lookup raised: same unanswered case as above.
    return _local_nt_crack_single(shell, domain, user, cred)


def _local_nt_crack_single(
    shell: HashCrackingShell, domain: str, user: str, cred: str
) -> tuple[str, bool]:
    """Attack ONE NT hash locally and report the outcome in the seam's shape.

    The single-hash mirror of the batch seam's fold: because the local attack is
    synchronous, a recovery it makes is available right here, and returning it as
    a plaintext is what makes the two recovery methods indistinguishable to every
    caller downstream. Best-effort: anything other than a clean recovery leaves
    the hash exactly as it arrived.
    """
    normalized = str(cred or "").strip().lower()
    dispatch = _dispatch_local_nt_crack(shell, domain, {normalized: user})
    recovered = getattr(dispatch, "recovered", None) or {}
    plaintext = str(recovered.get(normalized) or "")
    if plaintext:
        print_warning(
            f"Password recovered locally for user '{mark_sensitive(user, 'user')}': "
            f"{mark_sensitive(plaintext, 'password')}"
        )
        return plaintext, False
    return cred, True


def handle_hash_cracking_batch(
    shell: HashCrackingShell,
    hashes: list[str],
    *,
    domain: str = "",
    principals: "Mapping[str, str] | None" = None,
) -> dict[str, str]:
    """Recover plaintexts for NT hashes: breach lookup, then a local attack.

    The ONE seam every recovered NT hash flows through, whatever produced it
    (directory replication, a SAM dump, shadow credentials), which is why both
    recovery methods are dispatched from here and not from any producer.

    Two methods, in order of what they can prove. The lookup and the stages of
    the local attack that fit its blocking budget answer in this call; a stage
    that does not fit runs once in the background job and reaches the same
    figures when its result is applied (``local_nt_crack``):

    1. the breach-corpus lookup (when egress is permitted) answers "is this
       exact password already public?"; and
    2. a LOCAL wordlist attack, which answers "is this password weak?" and is the
       stronger method the deliverable's methodology note advertises.

    What they recover in this call is in its return value. The client-facing
    password figures derived from it are brought up to date, at one seam, by a
    recovery the background stage makes later, so they do not depend on which
    lane a recovery came through.

    Args:
        shell: Shell instance with cracking helpers and runtime context.
        hashes: Candidate NT hashes (32 hex chars). Duplicates are allowed.
        domain: The domain these hashes were replicated FROM, which is the one
            the local attack attributes its recoveries to and the one the
            coverage declaration is stamped on. Not the authenticating domain:
            replicating a trusted domain across a forest trust puts those two
            in different realms. Empty falls back to the session's active
            domain.
        principals: Optional ``hash_lower -> sAMAccountName`` attribution. The
            local attack credits a recovery to the real account when it has one,
            so pass it whenever the caller holds the pairs.

    Returns:
        Mapping ``hash_lower -> cracked_password`` for every hash EITHER method
        resolved. A missing entry means neither method recovered that password,
        which is not the same as untested: whether the hash was tested at full
        strength is declared separately, in the coverage block.
    """
    if not hashes:
        return {}

    valid_hashes: list[str] = []
    seen_hashes: set[str] = set()
    for hash_value in hashes:
        candidate = str(hash_value or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{32}", candidate):
            continue
        if candidate in seen_hashes:
            continue
        seen_hashes.add(candidate)
        valid_hashes.append(candidate)

    if not valid_hashes:
        return {}

    def _then_attack_locally(
        from_lookup: dict[str, str],
        *,
        unanswered: "set[str] | None" = None,
    ) -> dict[str, str]:
        """The shared tail: the local attack takes on what is still UNANSWERED.

        One implementation for both branches. The declined-lookup branch used to
        carry its own copy of this dispatch and its own early return, which is
        how the two branches came to disagree about whether a local recovery
        reached the caller at all.

        ``unanswered`` is the set of hashes the breach lookup never gave a verdict
        on, and only those are attacked locally. ``None`` means the lookup did not
        run at all, so every hash is unanswered. A hash the lookup answered
        NEGATIVELY is deliberately NOT attacked: the local corpus is a subset of
        what the lookup already searched, so re-asking spends the operator's time
        and GPU on a question that came back no against a far larger corpus.
        """
        return _recover_locally_and_merge(
            shell,
            domain=domain,
            principals=principals or {},
            valid_hashes=valid_hashes,
            from_lookup=from_lookup,
            unanswered=unanswered,
        )

    if not weakpass_allowed(shell):
        # Egress disabled for this context: nothing recovered externally, so the
        # local attack is the whole of the recovery. It needs no network at all.
        print_info_verbose(
            f"weakpass batch lookup skipped for {len(valid_hashes)} hash(es) "
            "(external NT-hash lookup disabled for this session)."
        )
        return _then_attack_locally({})

    cracked_by_hash: dict[str, str] = {}
    # Defaults to EVERY hash: if the lookup raises before returning, nothing was
    # answered, and an exception must not be read as a negative verdict.
    unanswered: set[str] = set(valid_hashes)
    try:
        print_info_verbose(
            f"Attempting batch NTLM crack for {len(valid_hashes)} hash(es)..."
        )
        print_info_debug(
            f"Weakpass batch lookup mode: internal HTTP client "
            f"(workers={max(4, min(32, len(valid_hashes)))})"
        )
        service = WeakpassService()
        results = service.lookup_hashes(
            valid_hashes,
            max_workers=max(4, min(32, len(valid_hashes))),
        )

        insecure_fallback_used = any(
            result.used_insecure_tls_fallback for result in results.values()
        )
        if insecure_fallback_used and service.consume_tls_fallback_notice():
            print_warning(
                "Weakpass TLS verification failed in this environment. "
                "Falling back to unverified HTTPS requests for this best-effort public lookup."
            )

        for hash_key, result in results.items():
            if result.password:
                cracked_by_hash[hash_key] = result.password

        error_results = {
            hash_key: result
            for hash_key, result in results.items()
            if getattr(result, "error", None)
        }
        tls_failed_count = sum(
            1
            for result in results.values()
            if getattr(result, "tls_verification_failed", False)
        )
        fallback_count = sum(
            1
            for result in results.values()
            if getattr(result, "used_insecure_tls_fallback", False)
        )
        # Answered = the lookup returned a result for it AND that result carries
        # no error. Everything else stays unanswered: an error and a hash the
        # service never returned at all are both "we do not know".
        unanswered = {
            h
            for h in valid_hashes
            if h not in results or getattr(results[h], "error", None)
        }
        missing_result_count = max(len(valid_hashes) - len(results), 0)
        if error_results or tls_failed_count or fallback_count or missing_result_count:
            print_info_debug(
                "[weakpass] batch diagnostics: "
                f"requested={len(valid_hashes)} returned={len(results)} "
                f"cracked={len(cracked_by_hash)} errors={len(error_results)} "
                f"tls_failed={tls_failed_count} insecure_fallback={fallback_count} "
                f"missing_results={missing_result_count}"
            )
        for hash_key, result in list(error_results.items())[:10]:
            print_info_debug(
                f"[weakpass] batch lookup failed for hash {mark_sensitive(hash_key, 'password')}: "
                f"error={mark_sensitive(str(result.error), 'error')}"
            )
        if len(error_results) > 10:
            print_info_debug(
                f"[weakpass] {len(error_results) - 10} additional batch lookup error(s) omitted."
            )

        print_info_verbose(
            f"Batch NTLM crack finished: {len(cracked_by_hash)}/{len(valid_hashes)} hash(es) cracked."
        )
    except Exception as e:  # pragma: no cover - mirrors existing best-effort handling
        telemetry.capture_exception(e)
        print_error("An unexpected error occurred during batch hash cracking.")
        print_exception(show_locals=False, exception=e)

    # Only what the lookup never ANSWERED goes to the local attack: the hashes it
    # errored on, and any it returned no result for at all. A hash it answered
    # negatively is left alone (see ``_then_attack_locally``).
    return _then_attack_locally(cracked_by_hash, unanswered=unanswered)


def _recover_locally_and_merge(
    shell: Any,
    *,
    domain: str,
    principals: "Mapping[str, str]",
    valid_hashes: "Sequence[str]",
    from_lookup: dict[str, str],
    unanswered: "set[str] | None" = None,
) -> dict[str, str]:
    """Attack whatever the lookup left, merge the result, declare both methods.

    The shared tail of :func:`handle_hash_cracking_batch`, reached identically
    whether the breach lookup ran or was declined, so the two branches cannot
    disagree about whether a local recovery reaches the caller.

    Whatever the blocking stages of the local attack recovered is already in
    hand here, and merging it gives the caller its figures for those stages. A
    stage that did not fit the blocking budget runs in the background job; its
    recoveries are folded into the same figures when its result is applied
    (``local_nt_crack.record_local_nt_crack_outcome``).
    """
    merged = dict(from_lookup)
    _record_breach_lookup_passes(
        shell,
        domain=domain,
        principals=principals,
        from_lookup=from_lookup,
        lookup_ran=unanswered is not None,
    )
    unresolved = [h for h in valid_hashes if h not in merged]
    if unanswered is not None:
        unresolved = [h for h in unresolved if h in unanswered]
    if not unresolved:
        # Nothing is open. Returning here is what keeps the consent panel and
        # the time budget off the screen entirely when the breach lookup already
        # answered every hash, which is the case on a healthy network.
        return merged
    dispatch = _dispatch_local_nt_crack(shell, domain, principals, hashes=unresolved)
    local_recovered = getattr(dispatch, "recovered", None) or {}
    for hash_key, plaintext in local_recovered.items():
        if plaintext and hash_key not in merged:
            merged[hash_key] = plaintext
    if local_recovered:
        print_info_verbose(
            f"Local password recovery resolved {len(local_recovered)} of "
            f"{len(unresolved)} remaining hash(es)."
        )

    # Declare the METHOD, not just the result. A hash whose ONLY treatment was
    # the breach-corpus lookup has not been tested at full strength, and without
    # this the coverage block kept claiming "every recovered hash was tested
    # against the audit wordlist", the bounded-computation doctrine inverted: a
    # weaker method reported as a stronger one. A hash the local attack took on
    # is NOT in that class, so it is subtracted here, and the two classes are
    # declared separately at the one seam both run from.
    _record_breach_lookup_coverage(
        shell,
        lookup_only_hashes=max(len(valid_hashes) - dispatch.attacked, 0),
        recovered=len(merged),
    )
    return merged


def _record_breach_lookup_passes(
    shell: Any,
    *,
    domain: str,
    principals: "Mapping[str, str]",
    from_lookup: "Mapping[str, str]",
    lookup_ran: bool,
) -> None:
    """Credit the breach lookup's recoveries to the general-list pass.

    The lookup answers from a public corpus of known passwords, so a hit is the
    same client statement as one from the generic wordlist: the password is on
    a general list. Recorded BEFORE the local attack, so the first pass to
    recover an account keeps the credit. Names and pass tokens only.
    """
    target = str(domain or getattr(shell, "domain", "") or "")
    if not target or not (lookup_ran or from_lookup):
        return
    from adscan_core.reporting.recovery_passes import PASS_GENERIC  # noqa: PLC0415
    from adscan_internal.services.context_crack_attribution import (  # noqa: PLC0415
        record_crack_passes,
    )

    record_crack_passes(
        shell,
        target,
        tier_by_account={
            str(principals.get(hash_key) or ""): PASS_GENERIC
            for hash_key in from_lookup
            if principals.get(hash_key)
        },
        ran_passes=(PASS_GENERIC,) if lookup_ran else (),
    )


def _dispatch_local_nt_crack(
    shell: Any,
    domain: str,
    principals: "Mapping[str, str]",
    *,
    hashes: "Sequence[str] | None" = None,
) -> Any:
    """Hand NT hashes to the local, offline wordlist attack. Best-effort.

    The single place in this module that reaches the local-cracking dispatcher,
    so the single-hash seam and the batch seam can never diverge on whether a
    local attack runs, under which mode, or how its coverage is declared.

    Deliberately passes no ``effort``: the dispatcher then resolves one through
    the shared effort selector, which is what puts this lane on the rule-aware,
    benchmark-capped ladder instead of the legacy flat wordlist list, and which
    asks the operator with real per-tier estimates when there is an operator to
    ask. The call BLOCKS for the duration of the attack.

    Args:
        shell: The active session.
        domain: Domain the hashes belong to; empty falls back to the session's
            active domain (the batch seam is reached from callers that do not
            all carry one).
        principals: ``hash_lower -> sAMAccountName`` attribution.
        hashes: The hashes to attack; defaults to the keys of ``principals``.

    Returns:
        The dispatcher's ``LocalNtCrackDispatch``, or a falsy stand-in when the
        dispatcher could not be reached at all.
    """
    from adscan_internal.services.cracking.local_nt_crack import (  # noqa: PLC0415
        LocalNtCrackDispatch,
        dispatch_local_nt_crack,
    )

    try:
        candidates = list(hashes) if hashes is not None else list(principals.keys())
        if not candidates:
            return LocalNtCrackDispatch()
        resolved_domain = str(domain or "").strip() or _active_domain(shell)
        return dispatch_local_nt_crack(
            shell,
            domain=resolved_domain,
            hashes=candidates,
            principals=principals,
        )
    except Exception as exc:  # noqa: BLE001 — a dispatch failure never breaks recovery
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return LocalNtCrackDispatch()


def _active_domain(shell: Any) -> str:
    """Resolve the session's active domain for a caller that carries none.

    Prefers ``shell.domain``; falls back to the single domain in
    ``domains_data`` when there is exactly one, which is the common case and
    unambiguous. With several domains collected and no domain supplied it
    returns ``""`` rather than guessing: attributing a replicated hash to the
    wrong realm would misplace both the recovery and its coverage declaration.
    """
    try:
        active = str(getattr(shell, "domain", "") or "").strip()
        if active:
            return active
        domains = [
            str(name).strip()
            for name in (getattr(shell, "domains_data", None) or {})
            if str(name or "").strip()
        ]
        return domains[0] if len(domains) == 1 else ""
    except Exception:  # noqa: BLE001 — an unreadable shell yields no domain
        return ""


def _record_breach_lookup_coverage(
    shell: Any, *, lookup_only_hashes: int, recovered: int
) -> None:
    """Persist the breach-lookup-only hash class into every in-scope domain's coverage.

    Routed through the ONE merge-preserving coverage writer, so the local-attack
    class the dispatcher recorded moments earlier is carried through instead of
    being overwritten by this write (the two classes answer different questions
    and must both survive).

    Best-effort and idempotent: a report is never failed over its own coverage
    note.
    """
    if lookup_only_hashes <= 0:
        return
    try:
        from adscan_internal.services.wordlist_service import (  # noqa: PLC0415
            record_cracking_coverage_for_domain,
        )

        domains = [
            str(name).strip()
            for name in (getattr(shell, "domains_data", None) or {})
            if str(name or "").strip()
        ]
        for domain in domains:
            record_cracking_coverage_for_domain(
                shell,
                domain,
                breach_lookup_only_hashes=lookup_only_hashes,
                breach_lookup_recovered=recovered,
            )
    except Exception as exc:  # noqa: BLE001 — coverage persistence is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def do_cracking(shell: CrackingShell, args: str) -> None:
    """
    Command to crack Active Directory hashes.

    Usage:
        cracking <type> <domain> <hash>
        cracking --type <type> -d <domain> --hash <hash>

    Where:
    - <type> is the type of hash to crack (asreproast, kerberoast, NTLMv2)
    - <domain> is the Active Directory domain of the hash
    - <hash> is the hash (or hash file path) to crack

    Both forms are permanently supported. In the flag form, a value starting
    with "-" needs the "=" spelling: --hash=-oddvalue

    This command uses hashcat to crack the hash with the wordlist selected by the user.
    """
    from adscan_internal.cli.repl_args import ReplArgumentParser, parse_command_args

    usage = "cracking <type> <domain> <hash>  |  cracking --type <type> -d <domain> --hash <hash>"
    parser = ReplArgumentParser(prog="cracking", add_help=False)
    parser.add_argument("--type", dest="hash_type", required=True)
    parser.add_argument("-d", "--domain", required=True)
    parser.add_argument("--hash", dest="hash_file", required=True)

    namespace = parse_command_args(
        tokens_source=args,
        legacy_field_order=("hash_type", "domain", "hash_file"),
        parser=parser,
        usage=usage,
    )
    if namespace is None:
        return
    shell.cracking(namespace.hash_type, namespace.domain, namespace.hash_file)


def run_cracking_history(
    shell: CrackingShell,
    *,
    domain: str,
    recent_limit: int = 20,
) -> None:
    """Render recent cracking attempts stored in workspace history."""
    from adscan_internal.services.cracking_history_service import get_cracking_history

    history = get_cracking_history(shell)
    domain_entry = history.get(domain, {}) if isinstance(history, dict) else {}
    attempts = (
        domain_entry.get("attempts", []) if isinstance(domain_entry, dict) else []
    )
    if not isinstance(attempts, list) or not attempts:
        marked_domain = mark_sensitive(domain, "domain")
        print_panel(
            f"[{COLOR_AMBER}]No cracking history found for {marked_domain}.[/]",
            title="Cracking History",
            border_style=COLOR_AMBER,
        )
        return

    limited_attempts = attempts[-max(1, int(recent_limit)) :]
    table = Table(
        title="Cracking History",
        show_header=True,
        header_style=f"bold {COLOR_STEEL}",
        box=rich.box.ROUNDED,
    )
    table.add_column("#", style="dim", justify="right", width=4)
    table.add_column("Tool", style=COLOR_STEEL)
    table.add_column("Type", style="bold")
    table.add_column("Wordlist", style="white", overflow="fold")
    table.add_column("Result", style="bold")
    table.add_column("Cracked", style=COLOR_SAGE, justify="right")
    table.add_column("Targets", style="white", overflow="fold")
    table.add_column("When", style="dim")

    for idx, attempt in enumerate(reversed(limited_attempts), start=1):
        if not isinstance(attempt, dict):
            continue
        target_users = attempt.get("target_users") or []
        artifact_paths = attempt.get("artifact_paths") or []
        targets = ", ".join(str(user) for user in target_users[:3] if str(user).strip())
        if not targets and artifact_paths:
            targets = ", ".join(
                str(path) for path in artifact_paths[:2] if str(path).strip()
            )
        if len(target_users) > 3:
            targets = f"{targets}, +{len(target_users) - 3} more"
        elif not targets:
            targets = "-"

        wordlist = str(
            attempt.get("wordlist_name") or attempt.get("wordlist_path") or "-"
        )
        result = str(attempt.get("result") or "unknown")
        result_style, result_glyph = {
            "success": (COLOR_SAGE, _GLYPH_CRACKED),
            "no_match": (COLOR_AMBER, _GLYPH_FAILED),
            "error": (COLOR_CRIMSON, _GLYPH_FAILED),
        }.get(result, ("white", _GLYPH_INFO))
        table.add_row(
            str(idx),
            str(attempt.get("tool") or "-"),
            str(attempt.get("crack_type") or "-"),
            mark_sensitive(wordlist, "path"),
            f"[{result_style}]{result_glyph} {result}[/{result_style}]",
            str(int(attempt.get("cracked_count") or 0)),
            mark_sensitive(targets, "user"),
            str(attempt.get("timestamp") or "-"),
        )

    print_operation_header(
        "Cracking History",
        details={
            "Domain": domain,
            "Entries": str(len(attempts)),
            "Showing": str(min(len(attempts), max(1, int(recent_limit)))),
        },
        icon="🧾",
    )
    shell.console.print(table)


def _render_cracked_credentials_panel(
    shell: CrackingShell,
    *,
    creds: dict[str, str],
    hash_type: str,
    hash_description: str,
    wordlist_name: str | None,
    total_hashes: int,
) -> None:
    """Render the 'moment of value' panel when one or more hashes crack.

    The panel deliberately uses a celebratory framing (star glyph, sage rows,
    crimson border on the title for visceral feedback) without leaning on color
    alone, so it still reads under NO_COLOR.
    """
    cracked_count = len(creds)
    coverage = f"{cracked_count}/{total_hashes}" if total_hashes else f"{cracked_count}"
    title_markup = (
        f"[bold {COLOR_SAGE}]{_GLYPH_CRACKED} Cracked Credentials[/] "
        f"[{COLOR_MUTED}]· {coverage} · {hash_description}[/]"
    )

    table = Table(
        show_header=True,
        header_style=f"bold {COLOR_STEEL}",
        box=rich.box.ROUNDED,
        expand=False,
        padding=(0, 1),
    )
    table.add_column("", width=2, no_wrap=True)
    table.add_column("Username", style=COLOR_STEEL, overflow="fold")
    table.add_column("Password", style=f"bold {COLOR_SAGE}", overflow="fold")

    for username, password in creds.items():
        marked_username = mark_sensitive(username, "user")
        marked_password = mark_sensitive(password, "password")
        table.add_row(
            f"[{COLOR_SAGE}]{_GLYPH_CRACKED}[/]",
            marked_username,
            marked_password,
        )

    next_lines = []
    if hash_type in {"kerberoast", "asreproast"}:
        next_lines.append(
            f"[bold]Next:[/bold] use these credentials with [code]use {hash_type}[/code] "
            "or move directly to authenticated enumeration."
        )
    elif hash_type == "timeroast":
        next_lines.append(
            "[bold]Next:[/bold] machine account passwords unlock silver tickets and "
            "RBCD primitives against the corresponding host."
        )
    elif "NTLMv1" in hash_type or "NTLMv2" in hash_type:
        next_lines.append(
            "[bold]Next:[/bold] try the cracked passwords across the domain "
            "with password spraying, watching for reused credentials."
        )
    if wordlist_name:
        next_lines.append(
            f"[{COLOR_MUTED}]{_GLYPH_INFO} Wordlist used: {wordlist_name}[/]"
        )

    body_items: list[Any] = [table]
    if next_lines:
        body_items.append(Text(""))
        body_items.extend(Text.from_markup(line) for line in next_lines)

    print_panel(
        Group(*body_items),
        title=title_markup,
        title_align="left",
        border_style=COLOR_SAGE,
        box=rich.box.HEAVY,
        padding=(1, 2),
    )


def _render_credential_harvest_for_crack(
    shell: CrackingShell,
    *,
    domain: str,
    hash_type: str,
    creds: dict[str, str],
    hash_file: str,
) -> None:
    """Build + persist + render HarvestedPrincipal records for a crack success.

    Runs on the foreground REPL thread only (``execute_cracking`` is never
    called from a background thread). Best-effort — a classification or
    rendering failure here never blocks the credential from having already
    been persisted by the caller's ``add_credential`` step above.

    Every cracked secret is left cleartext on the operator's terminal (the
    shared harvest panel marks the principal fields itself); only the
    ``username`` is interpolated here, and the shared panel handles masking.
    """
    from datetime import UTC, datetime

    from adscan_internal.cli.widgets.credential_harvest_panel import (
        build_credential_harvest_panel,
    )
    from adscan_internal.services.captured_credential_policy import classify_principal
    from adscan_internal.services.credential_harvest_classification import (
        classify_harvested_principal_tier,
        classify_harvested_principals_reach,
    )
    from adscan_internal.services.credential_harvest_record import HarvestedPrincipal
    from adscan_internal.services.credential_harvest_store import append_harvest_records
    from adscan_internal.services.high_value import normalize_samaccountname

    if not creds:
        return
    source = _harvest_source_for_hash_type(hash_type)
    ntlm_version = (
        "v2" if "NTLMv2" in hash_type else "v1" if "NTLMv1" in hash_type else ""
    )
    usernames = list(creds.keys())
    reach_by_user = classify_harvested_principals_reach(
        shell, domain=domain, usernames=usernames
    )
    records: list[HarvestedPrincipal] = []
    for username in usernames:
        account_type = classify_principal(
            username, getattr(shell, "domains_data", None), domain
        )
        tier = classify_harvested_principal_tier(
            shell, domain=domain, username=username, account_type=account_type
        )
        # ``tier`` / ``reach`` may be None (UNDETERMINED — no membership/graph
        # data at capture time); persist None so the row renders "Unknown" /
        # "Not assessed" rather than a false Tier 2 / Standard reach. It is
        # re-derived to the real tier once collection populates the graph.
        reach = reach_by_user.get(normalize_samaccountname(username))
        records.append(
            HarvestedPrincipal(
                domain=domain,
                username=username,
                source=source,
                account_type=account_type,
                ntlm_version=ntlm_version,
                crack_status="cracked",
                privilege_tier=tier.value if tier is not None else None,
                compromise_reach=reach.value if reach is not None else None,
                hash_file=hash_file,
                captured_at=datetime.now(UTC).replace(microsecond=0).isoformat(),
            )
        )
    if not records:
        return
    # Persist + render the classified harvest ALWAYS (interactive or CI) — the
    # tier/reach/status records feed the web/artefact ingestion regardless of
    # session mode.
    append_harvest_records(shell, records)
    console = getattr(shell, "console", None)
    if console is not None:
        console.print(build_credential_harvest_panel(records))
    # No separate add-credential + attack-path pivot is offered here for this
    # SEQUENTIAL (blocking `fast`) crack: the crack-success loop below calls
    # ``add_credential`` with its DEFAULTS (the single new-credential SSOT,
    # pwned-aware), which already computes what each cracked principal reaches
    # (the canonical per-credential ``ask_for_user_privs`` search when the domain
    # is not yet pwned, and nothing once it is). A separate harvest offer here
    # was a pure duplicate of that work, so it was removed. (BACKGROUND cracks,
    # drained at scan-end / between phases, keep their batch pivot — pwned-gated —
    # because that pivot's batch params are wanted for the not-pwned case.)


def _render_cracking_format_error_panel(
    *,
    hash_type: str,
    hash_description: str,
    hashcat_mode: str,
    hash_file: str,
) -> None:
    """Render a DISTINCT, loud panel when hashcat could not PARSE the hashfile.

    This is the Layer 3 verdict surface. A format error is fundamentally
    different from "no match": hashcat never loaded any hash, so reporting a
    generic no-crack would be misleading. The panel names the likely cause (a
    ``--username`` formatting issue: every line must be ``username:hash``) and
    points at the file so the operator can act.
    """
    marked_file = mark_sensitive(hash_file, "path")
    body = Group(
        Text.from_markup(
            f"[{COLOR_CRIMSON}]{_GLYPH_FAILED}[/] "
            f"[bold]{hash_description}[/bold] "
            f"[{COLOR_MUTED}]· hash file could not be parsed[/]"
        ),
        Text(""),
        Text.from_markup(
            f"[bold]Diagnosis:[/bold] hashcat could not parse the hash file for "
            f"mode {hashcat_mode} — this is a FORMAT error, not a failed crack. "
            f"No password was even attempted."
        ),
        Text.from_markup(
            f"[{COLOR_MUTED}]{_GLYPH_INFO} Cracking always runs with --username, "
            f"so every line must be shaped [code]username:hash[/code]. A bare hash "
            f"line has its first token stripped and stops parsing.[/]"
        ),
        Text.from_markup(f"[{COLOR_MUTED}]{_GLYPH_INFO} Hash file: {marked_file}[/]"),
        Text(""),
        Text.from_markup(
            "[bold]Next:[/bold] re-run cracking — ADscan auto-repairs bare lines "
            "before launching hashcat. If this persists, the file may contain a "
            "hash that does not match the selected mode."
        ),
    )
    print_panel(
        body,
        title=f"[bold]Hash Cracking[/bold] [{COLOR_MUTED}]· format error[/]",
        title_align="left",
        border_style=COLOR_CRIMSON,
        box=rich.box.ROUNDED,
        padding=(1, 2),
    )


def _render_cracking_failure_panel(
    *,
    hash_type: str,
    hash_description: str,
    wordlist_name: str | None,
    cause: str,
    total_hashes: int,
    runtime_seconds: int | None = None,
) -> None:
    """Render a clear verdict panel when nothing cracked.

    The body separates the diagnosis from the next action so the operator can
    decide whether to relaunch with a different wordlist or escalate the
    problem to the underlying tooling.

    ``runtime_seconds`` is the ``--runtime`` cap the run carried, so a truncated
    run can say how long it actually got instead of implying the search
    completed.
    """
    capped_label = "Run aborted at its time cap — candidate space not exhausted"
    if (
        cause == "runtime_capped"
        and runtime_seconds is not None
        and int(runtime_seconds) > 0
    ):
        capped_label = (
            f"Run aborted at the {int(runtime_seconds)}s time cap — "
            "candidate space not exhausted"
        )
    cause_label = {
        "exhausted": "Wordlist exhausted without a match",
        "runtime_capped": capped_label,
        "no_device": "No usable hashcat compute device",
        "hash_format": "Hash format did not match the selected mode",
        "runtime": "Hashcat hit a fatal runtime error",
        "out_of_memory": "Insufficient GPU/host memory for the attack",
        "input_unusable": "Hashcat could not use one of its input files",
        "command_error": "Hashcat rejected the crack command",
        "error": "Hashcat stopped with an error before finishing",
        "unknown": "Hashcat finished without recovering any password",
    }.get(cause, "Hashcat finished without recovering any password")

    diag_lines: list[str] = [
        f"[bold]Diagnosis:[/bold] {cause_label}.",
    ]
    coverage = (
        f"{total_hashes} hash{'es' if total_hashes != 1 else ''}"
        if total_hashes
        else "the hash file"
    )
    if wordlist_name:
        diag_lines.append(
            f"[{COLOR_MUTED}]{_GLYPH_INFO} Wordlist used: {wordlist_name} "
            f"against {coverage}.[/]"
        )

    next_text = _next_action_for_failure(
        cause, hash_type, runtime_seconds=runtime_seconds
    )
    diag_lines.append("")
    diag_lines.append(f"[bold]Next:[/bold] {next_text}")

    body = Group(
        Text.from_markup(
            f"[{COLOR_CRIMSON}]{_GLYPH_FAILED}[/] "
            f"[bold]{hash_description}[/bold] "
            f"[{COLOR_MUTED}]· not cracked[/]"
        ),
        Text(""),
        *(Text.from_markup(line) for line in diag_lines),
    )
    border = (
        COLOR_CRIMSON
        if cause
        in {
            "no_device",
            "runtime",
            "hash_format",
            "out_of_memory",
            "input_unusable",
            "command_error",
            "error",
        }
        else COLOR_AMBER
    )
    print_panel(
        body,
        title=f"[bold]Hash Cracking[/bold] [{COLOR_MUTED}]· no match[/]",
        title_align="left",
        border_style=border,
        box=rich.box.ROUNDED,
        padding=(1, 2),
    )


def _cover_wide_character_candidates(
    shell: CrackingShell,
    *,
    domain: str,
    mode: str,
    hash_file: str,
    wordlist_path: str,
    rules_path: str | None,
    runtime_seconds: int | None,
    already: list[str],
) -> list[str]:
    """Cover the wide-character candidates a hashcat 7.1.x pass dropped.

    Runs the shared cover (``hashcat_wide_char.run_wide_character_followup``),
    which does nothing on hashcat 8.0.0 or later, and returns the extra
    ``account:password`` lines John recovered for accounts the pass did not.
    When the candidates had to be left untried, the coverage gap is recorded for
    the report and the operator is told why. Never raises.
    """
    try:
        from adscan_internal.services.cracking.hashcat_wide_char import (  # noqa: PLC0415
            run_wide_character_followup,
            wide_untried_operator_line,
        )
        from adscan_internal.services.hashcat_service import (  # noqa: PLC0415
            encode_hashcat_plain,
        )

        followup = run_wide_character_followup(
            shell.run_command,
            mode=mode,
            hash_file=hash_file,
            wordlist=wordlist_path,
            rules_path=rules_path,
            runtime_seconds=runtime_seconds,
        )
        if followup.untried_cause:
            print_warning(wide_untried_operator_line(followup.untried_cause))
            record_cracking_coverage_for_domain(
                shell, domain, wide_character_untried=True
            )
        seen = {line.split(":", 1)[0].strip().lower() for line in already}
        extra: list[str] = []
        for user, secret in followup.recovered.items():
            if not user or not secret or user.strip().lower() in seen:
                continue
            seen.add(user.strip().lower())
            extra.append(f"{user}:{encode_hashcat_plain(secret)}")
        return extra
    except Exception as exc:  # noqa: BLE001 - a best-effort addition to a finished pass
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return []


def _apply_foreground_crack_outcome(
    shell: CrackingShell,
    *,
    domain: str,
    hash_type: str,
    hashcat_mode: str,
    accounts: set[str],
    recovered: dict[str, str],
    wordlist: str,
) -> None:
    """Hand a foreground crack's result to the shared crack-outcome seam.

    The same seam the background drain uses, so a step moves the same way
    whichever lane cracked its hash. The mode is the concrete one this pass ran
    under; a pass whose mode could not be resolved falls back to the hash type's
    family. The capture origin is not declared here: the seam resolves it from
    the capture provenance. Best-effort, never raises.
    """
    from adscan_internal.services.cracking.crack_outcome import (  # noqa: PLC0415
        CrackOutcome,
        apply_crack_outcome,
        crack_family,
    )

    mode = str(hashcat_mode or "")
    if not crack_family(mode):
        mode = _HASH_TYPE_MODES.get(str(hash_type or "").strip().lower(), "")
    apply_crack_outcome(
        shell,
        CrackOutcome(
            domain=domain,
            mode=mode,
            accounts=tuple(sorted(accounts, key=str.lower)),
            recovered=recovered,
            wordlist=wordlist,
            ntlm_version=_ntlm_version_for_hash_type(hash_type) or "",
        ),
    )


def _record_credential_testing_pass(
    shell: CrackingShell,
    domain: str,
    *,
    hash_type: str,
    hash_file: str,
    wordlist: str | None,
    rules_path: str | None,
    truncated: bool,
    mode: str | None = None,
) -> None:
    """Record one crack pass that ran, per account in ``hash_file``.

    The client pass is named from the real wordlist file (the same mapping the
    recovery attribution uses), so a pass that ran and recovered nothing is
    still on the record for every account it tested. Best-effort.
    """
    try:
        from adscan_core.reporting.recovery_passes import pass_for_wordlist  # noqa: PLC0415
        from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
            record_offline_crack_attempt,
        )

        crack_pass = pass_for_wordlist(wordlist or "")
        if not crack_pass:
            return
        accounts = _extract_hash_users(hash_file)
        record_offline_crack_attempt(
            shell,
            domain,
            accounts=accounts,
            hash_type=hash_type,
            crack_pass=crack_pass,
            truncated=truncated,
            rules=bool(rules_path),
        )
        if wordlist and mode and mode != "Unknown":
            from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
                record_crack_passes,
            )

            record_crack_passes(
                shell,
                domain,
                accounts=accounts,
                mode=mode,
                passes=[(wordlist, rules_path, not truncated)],
            )
    except Exception as exc:  # noqa: BLE001 - coverage never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _record_john_lane_attempts(
    shell: CrackingShell,
    domain: str,
    *,
    hash_file: str,
    hash_type: str,
    hashcat_mode: str,
    tiers: Sequence[Any],
    result: Any,
    effort: str,
    stopped: bool,
) -> None:
    """Record what the John (CPU) lane tried, per account, like the hashcat lanes.

    The tiers that ran become their client passes in the credential testing
    coverage (an account recovered at a tier is credited only the tiers up to
    it), and the ladder tiers whose files are known go to the cross-scan ledger.
    A stop cut the last tier short. Best-effort.
    """
    try:
        from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
            record_crack_passes as record_ledger_crack_passes,
        )
        from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
            record_crack_ladder_attempts,
            record_credential_testing_for_domain,
        )

        ran = [str(name) for name in (getattr(result, "tiers_ran", ()) or ()) if str(name or "").strip()]
        if not ran:
            return
        accounts = _extract_hash_users(hash_file)
        record_crack_ladder_attempts(
            shell,
            domain,
            accounts=accounts,
            hash_type=hashcat_mode or hash_type,
            ran_methods=ran,
            recovered_method_by_account=getattr(result, "recovered_tiers", None) or {},
            stopped=stopped,
            recovered_accounts=list(getattr(result, "recovered", None) or {}),
        )
        pending = list(ran)
        ladder: list[tuple[str, str | None]] = []
        for tier in tiers or ():
            name = str(getattr(tier, "name", "") or "")
            base = str(getattr(tier, "base_path", "") or "")
            if name in pending and base:
                pending.remove(name)
                ladder.append((base, getattr(tier, "rule_path", None) or None))
        if ladder:
            record_ledger_crack_passes(
                shell,
                domain,
                accounts=accounts,
                mode=hashcat_mode,
                passes=[
                    (wordlist, rules, not (stopped and index == len(ladder) - 1))
                    for index, (wordlist, rules) in enumerate(ladder)
                ],
                effort=effort,
            )
        record_credential_testing_for_domain(shell, domain)
    except Exception as exc:  # noqa: BLE001 - coverage never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _traced_sources(
    creds: dict,
    *,
    wordlist: str,
    rules_path: str | None,
    command: str | None,
    debug_path: str,
    debug_start: int,
) -> dict:
    """The published list each of ``creds`` came from, read from this pass's trace.

    Only when the wordlist is known and the command actually asked for a trace
    (a rule file and ``--debug-mode``) or ran without rules (the list's words as
    written). ``{}`` otherwise, and on any failure: the trace never fails a crack.
    """
    if not creds or not wordlist or not os.path.isfile(wordlist):
        return {}
    traced = "--debug-mode" in str(command or "")
    if rules_path and not traced:
        return {}
    try:
        from adscan_internal.services.cracking.word_sources import (  # noqa: PLC0415
            attribute_recoveries,
            read_debug_entries,
        )

        return attribute_recoveries(
            creds,
            wordlist=wordlist,
            rules_used=bool(rules_path),
            entries=read_debug_entries(debug_path, debug_start) if rules_path else (),
        )
    except Exception as exc:  # noqa: BLE001 - the trace never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def execute_cracking(
    shell: CrackingShell,
    command: str,
    hash_type: str,
    domain: str,
    hash: str,
    wordlist_name: str | None = None,
    mode_override: str | None = None,
    runtime_seconds: int | None = None,
    report_no_match: bool = True,
    wordlist_path: str | None = None,
    rules_path: str | None = None,
) -> dict[str, object]:
    """Execute the cracking command and process results.

    ``wordlist_path`` / ``rules_path`` are the wordlist and rule file baked into
    ``command``. When given, a hashcat release that drops wide-character
    candidates (7.1.x) has them covered by John after the pass, or declared
    untried (:func:`_cover_wide_character_candidates`). Omitted, nothing changes.

    ``report_no_match`` is ``False`` for a pass another pass follows (the
    unattended targeted pre-pass): a hash it does not recover is not reported
    as failed, nor does it trigger the no-match follow-ups (the
    another-wordlist offer, the pre-authentication Kerberoast), since the next
    pass still attacks it. Recovered hashes are processed exactly as always.

    ``mode_override`` forces the resolved hashcat mode for this run (used by the
    per-etype roast grouping in :func:`run_cracking` so the ``--show`` pass uses
    the SAME mode the cracking command used — an AES roast group must read back
    under 19700/32200, not the RC4 default).

    ``runtime_seconds`` mirrors the ``--runtime`` cap baked into ``command`` (see
    :func:`_build_hashcat_cmd`): it widens the subprocess timeout so the process
    is not killed before hashcat's own cap elapses, and it lets a clean
    runtime-limit abort be treated as non-fatal. It is ``None`` (unchanged
    behaviour) unless a caller opts into rules-based cracking.
    """
    from adscan_internal.cli.tools_env import maybe_wrap_hashcat_for_container
    from adscan_internal.services.hashcat_coordination import CrackPriority, hashcat_slot

    hashcat_mode, hash_description = _resolve_hashcat_mode_and_description(
        hash_type, mode_override=mode_override
    )
    total_hashes = _count_hashes_in_file(hash)
    initial_failure_cause = "unknown"
    # Set when the crack's long step was stopped (operator menu, platform
    # skip-step or an abort). A stopped crack is a step-scoped gap, never a
    # cracking failure, so the no-match branches return early instead of showing
    # a failure panel or re-prompting for another wordlist.
    operator_stopped = False
    # Where this pass's trace starts in the debug file beside the pot, so only
    # what THIS pass wrote is read back (cracking.word_sources).
    from adscan_internal.services.cracking.potfile import hashcat_debug_path  # noqa: PLC0415
    from adscan_internal.services.cracking.word_sources import debug_file_size  # noqa: PLC0415

    debug_path = hashcat_debug_path(hash)
    debug_start = debug_file_size(debug_path)
    # Where this pass's pot lines start: its --show also reads back what an
    # earlier pass, an earlier run or the rate probe recovered, and only what
    # the pot gained during this pass is credited to it.
    from adscan_internal.services.cracking.potfile import hashcat_pot_mark  # noqa: PLC0415

    pot_mark = hashcat_pot_mark(hash)

    try:
        # First phase: execute the initial cracking command
        if command:
            cracking_cmd = maybe_wrap_hashcat_for_container(command)
            # When hashcat carries its own --runtime cap, widen the subprocess
            # timeout past that cap (+60s buffer) so the process is not killed
            # before hashcat aborts cleanly and writes any recovered creds.
            subprocess_timeout = 300
            if runtime_seconds is not None and int(runtime_seconds) > 0:
                subprocess_timeout = max(300, int(runtime_seconds) + 60)
            # Serialize this real crack against every other hashcat launch (a
            # concurrent crack, or the best-effort benchmark warm-up) via the
            # shared single-instance slot. block=True: the interactive crack is
            # a real crack — it never collides with hashcat's single-instance
            # lock, and the warm-up yields to it.
            # priority=SCAN_FLOW: the scan is standing still for this crack, so
            # it takes the device ahead of an opportunistic background crack,
            # which gives the device back on this demand. The wait is BOUNDED
            # for the same reason — a scan that writes nothing must never sit
            # behind another crack indefinitely (that was the 38-minute stall);
            # on a refusal the crack does not run and says so.
            # The crack is a stoppable long step of the scan control plane, so a
            # Ctrl+C "Stop this step and keep what it found" (interactive), a
            # platform skip-step control file (``adscan ci``) or an ``abort_scan``
            # ends THIS crack and nothing else: the remaining steps and phases run
            # on. ``abort_check=step.should_stop`` makes the stop cooperative —
            # hashcat flushes its potfile on the graceful terminate, so the
            # ``--show`` pass below still harvests anything recovered before the
            # stop — and the streaming launch (forced by ``on_line``) puts the
            # child in its own process group, detached from the terminal's Ctrl+C,
            # so the key press no longer kills hashcat out from under the engine.
            with hashcat_slot(
                block=True,
                timeout=_SCAN_FLOW_SLOT_WAIT_SECONDS,
                priority=CrackPriority.SCAN_FLOW,
            ) as crack_slot, _crack_step() as crack_step:
                if not crack_slot:
                    # Another crack still holds the one cracking device. Running
                    # anyway would abort on hashcat's own single-instance lock,
                    # so nothing is launched and the caller hears that the pass
                    # did not run (never that it ran and found nothing).
                    print_warning(_CRACK_DEVICE_BUSY_NOTICE)
                    return {"status": "device_busy", "cracked_count": 0}
                # stdin=DEVNULL: detach hashcat from the operator's TTY. With an
                # inherited terminal on stdin a real crack goes INTERACTIVE — it
                # starts its own keypress/menu thread ([s]tatus [p]ause [b]ypass
                # [c]heckpoint [f]inish [q]uit =>) and races the prompt_toolkit
                # REPL for terminal input, stealing keystrokes and hanging the
                # session on Ctrl+C (the child never sees it as a real signal
                # while it owns the tty's raw-mode input). This mirrors the fix
                # already applied to the streaming crack path in
                # command_runner.py::CommandRunner._run_streaming — a non-TTY
                # stdin makes hashcat fully non-interactive without affecting
                # its output (this call already reads --status via stdout/stderr
                # capture, not the interactive UI).
                # untrusted_output: hashcat's own progress/status chatter is raw
                # tool output, not operator-authored content — suppress
                # run_command's routine debug-preview panel so it doesn't
                # pollute the session recording; the failure-classification
                # logic below reads the full stdout/stderr directly (unaffected
                # by this flag) and prints its own targeted diagnostics.
                # on_line + abort_check: the streaming path is what carries the
                # cooperative stop; the sink discards each line (this call reads
                # the whole result after the process exits, not incrementally).
                completed_process_initial = shell.run_command(
                    cracking_cmd,
                    timeout=subprocess_timeout,
                    stdin=subprocess.DEVNULL,
                    untrusted_output=True,
                    on_line=_crack_stream_noop,
                    abort_check=crack_step.should_stop,
                )

            if completed_process_initial is None:
                print_error("Cracking command failed to execute.")
                return {"status": "error", "cracked_count": 0}

            combined_output = (
                (completed_process_initial.stdout or "")
                + "\n"
                + (completed_process_initial.stderr or "")
            )
            initial_stderr = completed_process_initial.stderr or ""
            # The operator (or the platform, or an abort) stopped this crack step.
            # The streaming runner terminated hashcat gracefully, so the potfile
            # holds anything cracked before the stop; the ``--show`` pass below
            # still harvests it. A stop is NOT a failure — skip the failure
            # classification and the "try another wordlist?" re-prompt, and return
            # a step-scoped ``stopped`` so the caller (and the scan) moves on.
            # ``is True`` on purpose: a test double returning a MagicMock must not
            # read as aborted (only the real streaming result sets a real bool).
            operator_stopped = (
                getattr(completed_process_initial, "_adscan_aborted", False) is True
            )
            if operator_stopped:
                initial_failure_cause = "operator_stopped"
                print_info(_CRACK_STOPPED_NOTICE)
            # A clean --runtime abort exits with code 4 (see the exit-code block
            # at the top of this module); when we set the cap ourselves that is
            # expected (not a failure) and the potfile still holds any creds
            # recovered before the cap, so treat it as non-fatal.
            runtime_capped_abort = (
                int(completed_process_initial.returncode or 0)
                == _HASHCAT_RUNTIME_ABORT_EXIT_CODE
            )
            if runtime_capped_abort:
                initial_failure_cause = "runtime_capped"
                cap_note = (
                    f" ({int(runtime_seconds)}s)"
                    if runtime_seconds is not None and int(runtime_seconds) > 0
                    else ""
                )
                print_info_debug(
                    f"hashcat reached the --runtime cap{cap_note}; the candidate "
                    "space was NOT exhausted. Checking the potfile for "
                    "credentials recovered before the cap."
                )
            if (
                not runtime_capped_abort
                and not operator_stopped
                and not _is_nonfatal_hashcat_exit_code(
                    completed_process_initial.returncode
                )
            ):
                # A concurrent/leftover hashcat instance holds the single-
                # instance lock. ADscan's own runs use a unique --session so
                # they never collide, so this means an EXTERNAL hashcat is
                # running. Report it cleanly and skip — never dump the raw
                # rc=255 error. The operator can re-run this hash set once the
                # other instance finishes.
                if _HASHCAT_ALREADY_RUNNING_TEXT in combined_output:
                    print_warning(
                        "Another password-cracking run is already active on this host, "
                        "so this hash set was skipped. Re-run the cracking step once the "
                        "current run finishes."
                    )
                    return {"status": "skipped_already_running", "cracked_count": 0}
                print_warning(
                    f"Initial cracking command may have failed. Return code: {completed_process_initial.returncode}"
                )
                # Compact the stderr first: hashcat's multi-line status/setup screen
                # is progress noise that would flood the recording verbatim.
                compact_initial_stderr = _compact_hashcat_stderr(initial_stderr)
                if compact_initial_stderr and not _is_benign_hashcat_stderr(
                    initial_stderr
                ):
                    print_error(f"Error output:\n{compact_initial_stderr}")
                elif compact_initial_stderr:
                    print_info_debug(
                        "Non-fatal hashcat stderr during initial cracking run:\n"
                        f"{compact_initial_stderr}"
                    )
                if _HASHCAT_NO_DEVICE_TEXT in combined_output:
                    print_warning(
                        "Hashcat could not find a usable compute device (CUDA/OpenCL backend). "
                        "This can happen in containers/VMs with limited GPU or OpenCL support."
                    )
                    print_warning(_hashcat_no_device_guidance())
                    try:
                        probe_cmd = maybe_wrap_hashcat_for_container("hashcat -I")
                        # untrusted_output: suppress run_command's own routine
                        # preview of the device banner — the code below already
                        # prints an intentional, capped (40-line) diagnostic dump
                        # of this exact output, so this only removes a duplicate.
                        probe = shell.run_command(
                            probe_cmd, timeout=30, untrusted_output=True
                        )
                        if probe is None:
                            raise RuntimeError("hashcat -I probe returned no result")
                        probe_out = (probe.stdout or "") + "\n" + (probe.stderr or "")
                        print_info_debug(
                            "hashcat -I output (first 40 lines):\n"
                            + "\n".join(probe_out.splitlines()[:40])
                        )
                    except Exception:
                        print_info_debug(
                            "hashcat -I probe failed while diagnosing devices."
                        )
                    return {"status": "unavailable", "cracked_count": 0}
                if _is_fatal_hashcat_runtime_error(combined_output):
                    print_warning(
                        "Hashcat hit a fatal runtime error before cracking could begin."
                    )
                    return {"status": "error", "cracked_count": 0}
            elif completed_process_initial.returncode == _HASHCAT_EXHAUSTED_EXIT_CODE:
                initial_failure_cause = "exhausted"
                print_info_debug(
                    "hashcat finished with exit code 1 (candidate space exhausted). "
                    "Checking the potfile for recovered credentials."
                )
                compact_exhausted_stderr = _compact_hashcat_stderr(initial_stderr)
                if compact_exhausted_stderr and not _is_benign_hashcat_stderr(
                    initial_stderr
                ):
                    print_info_debug(
                        "hashcat emitted additional stderr during the exhausted run:\n"
                        f"{compact_exhausted_stderr}"
                    )
            # Record failure cause hint for the no-match panel later.
            cause_from_output = _classify_hashcat_failure(
                combined_output,
                completed_process_initial.returncode,
            )
            if cause_from_output != "unknown":
                initial_failure_cause = cause_from_output

            # Layer 3 — hard FORMAT-error detection. A parse error means hashcat
            # never loaded the hashes (NOT "wordlist exhausted / no match"), so
            # the silent "no match" path below would be misleading. Surface a
            # distinct, loud panel and return FORMAT_ERROR so this class can
            # never again be confused with a genuine no-crack.
            if _detect_hashcat_format_error(combined_output):
                _render_cracking_format_error_panel(
                    hash_type=hash_type,
                    hash_description=hash_description,
                    hashcat_mode=hashcat_mode,
                    hash_file=hash,
                )
                return {"status": "format_error", "cracked_count": 0}

            # The pass RAN against every hash in the file: record it per account
            # for the client's credential testing coverage, cut short or not.
            _record_credential_testing_pass(
                shell,
                domain,
                hash_type=hash_type,
                hash_file=hash,
                wordlist=wordlist_path or wordlist_name,
                rules_path=rules_path,
                truncated=bool(runtime_capped_abort or operator_stopped),
                mode=str(hashcat_mode) if wordlist_path else None,
            )

        # Second phase: hashcat --show to extract cracked passwords
        file_name = f"cracked_{hash_type}.txt"
        cracking_directory = os.path.join(
            shell.current_workspace_dir or os.getcwd(),
            "domains",
            domain,
            "cracking",
        )
        os.makedirs(cracking_directory, exist_ok=True)
        file_path = os.path.join(cracking_directory, file_name)

        from adscan_internal.services.cracking.potfile import (  # noqa: PLC0415
            hashcat_potfile_args,
        )

        show_argv = ["hashcat"]
        if hashcat_mode != "Unknown":
            show_argv.extend(["-m", hashcat_mode])
        show_argv.extend(
            [
                *hashcat_potfile_args(hash),
                "--username",
                "--outfile-format",
                "2",
                hash,
                "--show",
            ]
        )
        show_cmd = " ".join(shlex.quote(str(a)) for a in show_argv)
        show_cmd = maybe_wrap_hashcat_for_container(show_cmd)
        print_info_debug(f"Executing hashcat show command: {show_cmd}")
        # The --show read is a second hashcat launch — serialize it too so it
        # never collides with a concurrent crack or the benchmark warm-up.
        # stdin=DEVNULL for the same reason as the crack invocation above: any
        # hashcat launch inheriting a TTY on stdin can start its interactive
        # keypress listener and race the REPL for input.
        # untrusted_output=True: ``--show`` output is ``username:password``
        # pairs in CLEARTEXT — the pattern-sanitizer has no structural marker
        # to redact an arbitrary plaintext password by, so this is exactly the
        # "arbitrary content the sanitizer cannot redact" case the flag exists
        # for. Suppressing run_command's own debug-preview here keeps the
        # cracked secret out of the session recording; the operator still sees
        # it on screen via the existing mark_sensitive-wrapped display below.
        # Same priority and bound as the crack above: this read is part of the
        # same scan-flow step, and a potfile lookup must not be the thing that
        # parks a scan behind somebody else's crack. A refusal leaves the result
        # ``None``, which the existing branch below already reports as a --show
        # that did not run.
        with hashcat_slot(
            block=True,
            timeout=_SCAN_FLOW_SLOT_WAIT_SECONDS,
            priority=CrackPriority.SCAN_FLOW,
        ) as show_slot:
            completed_process_show = (
                shell.run_command(
                    show_cmd,
                    timeout=300,
                    stdin=subprocess.DEVNULL,
                    untrusted_output=True,
                )
                if show_slot
                else None
            )

        # Layer 3 (continued) — the --show pass is a second hashcat invocation
        # over the same file; a parse error here is the same FORMAT class. Catch
        # it so it is never silently downgraded to "no match".
        if completed_process_show is not None:
            show_combined = (
                (completed_process_show.stdout or "")
                + "\n"
                + (completed_process_show.stderr or "")
            )
            if _detect_hashcat_format_error(show_combined):
                _render_cracking_format_error_panel(
                    hash_type=hash_type,
                    hash_description=hash_description,
                    hashcat_mode=hashcat_mode,
                    hash_file=hash,
                )
                return {"status": "format_error", "cracked_count": 0}

        if completed_process_show is None:
            print_warning("'hashcat --show' command failed to execute.")
        elif completed_process_show.returncode != 0:
            print_warning(
                f"'hashcat --show' command may have failed. Return code: {completed_process_show.returncode}"
            )
            # Compact the stderr: the '--show' pass also prints the hashcat
            # status/setup screen, which would flood the recording verbatim.
            compact_show_stderr = _compact_hashcat_stderr(
                completed_process_show.stderr or ""
            )
            if compact_show_stderr and not _is_benign_hashcat_stderr(
                completed_process_show.stderr
            ):
                print_error(f"Error output:\n{compact_show_stderr}")
            elif compact_show_stderr:
                print_info_debug(
                    f"Non-fatal hashcat stderr during '--show':\n{compact_show_stderr}"
                )
        elif completed_process_show.stderr:
            compact_show_stderr = _compact_hashcat_stderr(completed_process_show.stderr)
            if not compact_show_stderr:
                pass
            elif _is_benign_hashcat_stderr(completed_process_show.stderr):
                print_info_debug(
                    f"Non-fatal hashcat stderr during '--show':\n{compact_show_stderr}"
                )
            else:
                print_warning_debug(
                    f"Unexpected hashcat stderr during '--show':\n{compact_show_stderr}"
                )

        show_stdout = ""
        if completed_process_show is not None and completed_process_show.stdout:
            show_stdout = completed_process_show.stdout.strip()
        show_lines = []
        if show_stdout:
            for line in show_stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                if ":" not in line:
                    continue
                if line.startswith("NOTE:") or line.lower().startswith("hash-mode"):
                    continue
                if line.lower().startswith("do not report"):
                    continue
                left = line.split(":", 1)[0].strip()
                if not left or " " in left:
                    continue
                show_lines.append(line)
        if wordlist_path and not operator_stopped and hashcat_mode != "Unknown":
            show_lines.extend(
                _cover_wide_character_candidates(
                    shell,
                    domain=domain,
                    mode=hashcat_mode,
                    hash_file=hash,
                    wordlist_path=wordlist_path,
                    rules_path=rules_path,
                    runtime_seconds=runtime_seconds,
                    already=show_lines,
                )
            )
        try:
            with open(file_path, "w", encoding="utf-8") as handle:
                for line in show_lines:
                    handle.write(line + "\n")
        except OSError as exc:
            telemetry.capture_exception(exc)
            print_error("Failed to write hashcat cracked output file.")
            print_exception(show_locals=False, exception=exc)

        # Third phase: extract and display credentials
        if os.path.exists(file_path) and os.path.getsize(file_path) > 1:
            service = HashcatCrackingService()
            result = service.extract_creds_from_hash(file_path)
            if result and result.has_credentials():
                creds = result.credentials
                # Telemetry: track successful hash cracking
                try:
                    properties = {
                        "hash_type": normalize_hash_type_for_telemetry(hash_type),
                        "credentials_cracked": len(creds),
                        "scan_mode": getattr(shell, "scan_mode", None),
                        "workspace_type": shell.type,
                        "auto_mode": shell.auto,
                        "wordlist": _wordlist_telemetry_label(wordlist_name),
                    }
                    properties.update(
                        build_lab_event_fields(shell=shell, include_slug=True)
                    )
                    telemetry.capture("hash_cracked", properties)
                    # Track victory for session summary (Hormozi: Give:Ask ratio)
                    if hasattr(shell, "_session_victories"):
                        shell._session_victories.append("hash_cracked")
                except Exception as e:
                    telemetry.capture_exception(e)
                    print_exception(exception=e)
                try:
                    # Telemetry for real-environment cracking (genuinely environment).
                    if policy_settings.policy_environment(shell) == "real":
                        audit_properties = {
                            "hash_type": normalize_hash_type_for_telemetry(hash_type),
                            "wordlist": _wordlist_telemetry_label(wordlist_name),
                            "hashes_cracked": len(creds),
                            "scan_mode": getattr(shell, "scan_mode", None),
                            "workspace_type": getattr(shell, "type", None),
                            "auto_mode": getattr(shell, "auto", False),
                        }
                        audit_properties.update(
                            build_lab_event_fields(shell=shell, include_slug=True)
                        )
                        telemetry.capture(
                            "audit_wordlist_cracked",
                            audit_properties,
                        )
                except Exception as exc:  # pragma: no cover - telemetry best effort
                    telemetry.capture_exception(exc)
                    print_exception(exception=exc)

                # Which client pass recovered these accounts, BEFORE the graph
                # edges below are written, so each crack-resolved step carries
                # its ``crack_pass``. Named from the real wordlist file (the
                # telemetry label buckets every custom list together).
                carried_creds: dict[str, str] = {}
                try:
                    from adscan_core.reporting.recovery_passes import (  # noqa: PLC0415
                        pass_for_wordlist,
                    )
                    from adscan_internal.services.context_crack_attribution import (  # noqa: PLC0415
                        record_crack_passes,
                    )

                    from adscan_internal.services.cracking.potfile import (  # noqa: PLC0415
                        accounts_potted_since,
                        split_by_pass,
                    )

                    own_creds, carried_creds = split_by_pass(
                        dict(creds), accounts_potted_since(hash, pot_mark, creds)
                    )
                    crack_pass = pass_for_wordlist(wordlist_path or wordlist_name)
                    if crack_pass:
                        record_crack_passes(
                            shell,
                            domain,
                            tier_by_account={user: crack_pass for user in own_creds},
                            ran_passes=(crack_pass,),
                            secrets=own_creds,
                            sources_by_account=_traced_sources(
                                own_creds,
                                wordlist=wordlist_path or "",
                                rules_path=rules_path,
                                command=command,
                                debug_path=debug_path,
                                debug_start=debug_start,
                            ),
                        )
                    from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
                        mark_offline_recovered,
                    )

                    mark_offline_recovered(shell, domain, list(creds), hash_type=hash_type)
                except Exception as exc:  # noqa: BLE001 - attribution never fails a crack
                    telemetry.capture_exception(exc)
                    print_exception(exception=exc)

                _render_cracked_credentials_panel(
                    shell,
                    creds=creds,
                    hash_type=hash_type,
                    hash_description=hash_description,
                    wordlist_name=wordlist_name,
                    total_hashes=total_hashes,
                )
                try:
                    _render_credential_harvest_for_crack(
                        shell,
                        domain=domain,
                        hash_type=hash_type,
                        creds=creds,
                        hash_file=file_path,
                    )
                except Exception as exc:  # noqa: BLE001
                    telemetry.capture_exception(exc)
                    print_exception(exception=exc)
                # Persist credentials after displaying them
                attempted_users = set(_extract_hash_users(hash))
                # The attack step each crack resolves (the roast edge, the
                # poisoning or NetNTLMv1 acquisition) moves through the one
                # crack-outcome seam the background drain also uses, BEFORE the
                # credentials are added, so the search add_credential chains
                # into already sees the step as proven.
                _apply_foreground_crack_outcome(
                    shell,
                    domain=domain,
                    hash_type=hash_type,
                    hashcat_mode=hashcat_mode,
                    accounts=attempted_users,
                    recovered=dict(creds),
                    wordlist=wordlist_name,
                )
                for username, password in creds.items():
                    # Centralized metadata: a cracked TGS/AS-REP is by
                    # definition a kerberoastable / asrep-roastable principal.
                    # Tag it so the privilege-role picker can rank it.
                    cred_metadata = None
                    try:
                        from adscan_internal.services.credentials import (
                            CredentialKind,
                            CredentialMetadata,
                        )

                        if hash_type in ("kerberoast", "asreproast"):
                            # Cracked roast hashes are always cleartext
                            # passwords; record secret_kind so downstream
                            # consumers don't have to infer it.
                            cred_metadata = CredentialMetadata(
                                secret_kind=CredentialKind.PASSWORD,
                            )
                    except Exception as exc:  # noqa: BLE001
                        telemetry.capture_exception(exc)
                        print_exception(exception=exc)

                    shell.add_credential(
                        domain,
                        username,
                        password,
                        metadata=cred_metadata,
                        credential_origin=hash_type,
                    )
                # ``recovered`` stays in memory with the caller (the reuse pass
                # feeds it to its second round); it is never persisted from here.
                carried_accounts = sorted(str(u).strip().casefold() for u in carried_creds)
                return {
                    "status": "success",
                    "cracked_count": len(creds),
                    "recovered": dict(creds),
                    # Read back from the pot, not recovered by this pass.
                    "carried": carried_accounts,
                }
            else:
                if operator_stopped:
                    return {"status": "stopped", "cracked_count": 0}
                if not report_no_match:
                    return {"status": "no_match", "cracked_count": 0}
                _render_cracking_failure_panel(
                    hash_type=hash_type,
                    hash_description=hash_description,
                    wordlist_name=wordlist_name,
                    cause=initial_failure_cause,
                    total_hashes=total_hashes,
                    runtime_seconds=runtime_seconds,
                )
                return {"status": "no_match", "cracked_count": 0}
        else:
            if operator_stopped:
                return {"status": "stopped", "cracked_count": 0}
            if not report_no_match:
                return {"status": "no_match", "cracked_count": 0}
            # Telemetry: track failed hash cracking
            try:
                properties = {
                    "hash_type": normalize_hash_type_for_telemetry(hash_type),
                    "scan_mode": getattr(shell, "scan_mode", None),
                    "workspace_type": shell.type,
                    "auto_mode": shell.auto,
                    "wordlist": _wordlist_telemetry_label(wordlist_name),
                }
                properties.update(
                    build_lab_event_fields(shell=shell, include_slug=True)
                )
                telemetry.capture("hash_not_cracked", properties)
            except Exception as e:
                telemetry.capture_exception(e)
                print_exception(exception=e)

            _render_cracking_failure_panel(
                hash_type=hash_type,
                hash_description=hash_description,
                wordlist_name=wordlist_name,
                cause=initial_failure_cause,
                total_hashes=total_hashes,
                runtime_seconds=runtime_seconds,
            )
            _apply_foreground_crack_outcome(
                shell,
                domain=domain,
                hash_type=hash_type,
                hashcat_mode=hashcat_mode,
                accounts=set(_extract_hash_users(hash)),
                recovered={},
                wordlist=wordlist_name,
            )
            from adscan_internal.interaction import (
                is_non_interactive as _is_non_interactive,
            )

            _non_interactive = _is_non_interactive(shell)
            if hash_type == "asreproast":
                marked_domain = mark_sensitive(domain, "domain")
                if not _non_interactive and _prompt_events.ask_as("cracking.execute_cracking.crack_asreproast_hashes_domain", Confirm.ask)(
                    f"Do you want to crack the asreproast hashes for domain {marked_domain} with another wordlist?",
                    default=False,
                ):
                    shell.cracking("asreproast", domain, hash, failed=True)
            if (
                hash_type == "asreproast"
                and not is_authenticated_state(shell.domains_data[domain]["auth"])
            ):
                shell.ask_for_kerberoast_preauth(domain, shell.username or "")
            if hash_type == "kerberoast":
                marked_domain = mark_sensitive(domain, "domain")
                if not _non_interactive and _prompt_events.ask_as("cracking.execute_cracking.crack_kerberoast_hashes_domain", Confirm.ask)(
                    f"Do you want to crack the kerberoast hashes for domain {marked_domain} with another wordlist?",
                    default=False,
                ):
                    shell.cracking("kerberoast", domain, hash, failed=True)
            if hash_type == "timeroast":
                marked_domain = mark_sensitive(domain, "domain")
                if not _non_interactive and _prompt_events.ask_as("cracking.execute_cracking.crack_timeroast_hashes_domain", Confirm.ask)(
                    f"Do you want to crack the timeroast hashes for domain {marked_domain} with another wordlist?",
                    default=False,
                ):
                    shell.cracking("timeroast", domain, hash, failed=True)
    except Exception as e:
        telemetry.capture_exception(e)
        print_error("Error executing hashcat.")
        print_exception(show_locals=False, exception=e)
        return {"status": "error", "cracked_count": 0}

    return {"status": "no_match", "cracked_count": 0}


__all__ = [
    "CrackingShell",
    "HashCrackingShell",
    "ask_for_cracking",
    "dispatch_cracking_effort",
    "choose_cracking_wordlist",
    "format_chosen_wordlist_line",
    "run_cracking",
    "do_cracking",
    "execute_cracking",
    "run_sync_clock",
    "run_password_spraying",
    "handle_hash_cracking",
]
