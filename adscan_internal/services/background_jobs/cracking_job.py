"""Cracking as a background job (auto-crack captured hashes off the scan flow).

Runs against ANY supported hashcat mode — NetNTLMv1/v2 (5500/5600), Kerberoast
(13100 + AES 19600/19700) and AS-REP roast (18200 + AES 32100/32200) — walking
the wordlist tiers in order and running hashcat non-interactively per tier. On a
match: ``shell.add_credential`` for every cracked principal + a 'cracked'
JobResult; on exhaustion: an 'uncracked' JobResult. NEVER prints/prompts.

The runtime keys on an explicit hashcat ``mode`` string (not the old NetNTLM-only
``ntlm_version`` assumption). ``ntlm_version`` is still accepted as a
backward-compatible way to derive the NetNTLM mode for existing callers.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import threading
import time
from datetime import UTC, datetime
from typing import Any, Callable, Optional

from adscan_core import telemetry
from adscan_core.rich_output import print_info_debug
from adscan_internal.rich_output import mark_sensitive
from adscan_internal.services.background_jobs.results_bus import (
    JobResult,
    JobResultSink,
)
from adscan_internal.services.cracking.hash_kind import HashKind, hashcat_mode_for
from adscan_internal.services.cracking_wordlist_policy import RECOVERED_TIER_NAME, EffortTier
from adscan_internal.services.credentials.credential_origin import (
    ORIGIN_ASREPROAST,
    ORIGIN_KERBEROAST,
    ORIGIN_NTLMV1_CAPTURE_CRACK,
    ORIGIN_NTLMV2_CAPTURE_CRACK,
    ORIGIN_OFFLINE_CRACK,
)
from adscan_core.rich_output import print_exception

# NetNTLM hashcat modes (fixed per protocol version, unlike the etype-dependent
# Kerberoast/AS-REP modes): 5500 = NetNTLMv1, 5600 = NetNTLMv2. Mirrors
# adscan_internal.cli.cracking's _HASHCAT_MODE_DESCRIPTIONS mapping.
_NTLM_V1_MODE = "5500"
_NTLM_V2_MODE = "5600"

# The NT-hash mode (1000). Unlike every other mode here it does not come from a
# network capture: the hash was already recovered (directory replication, a SAM
# dump, shadow credentials) and the crack is a purely offline transform of
# material ADscan already held.
_NT_MODE = hashcat_mode_for(HashKind.NT)

# hashcat modes grouped by human-readable hash family, for the JobResult labels.
# Roast modes span RC4 + the two AES etypes (same $krb5*$ shape).
_KERBEROAST_MODES = {"13100", "19600", "19700"}
_ASREP_MODES = {"18200", "32100", "32200"}


def _hashcat_mode_for_version(version: str) -> str:
    """Return the fixed hashcat mode for a captured NetNTLM version."""
    normalized = str(version or "").strip().lower()
    if normalized in {"v1", "ntlmv1", "netntlmv1"}:
        return _NTLM_V1_MODE
    return _NTLM_V2_MODE


def _resolve_runtime_mode(mode: Optional[str], ntlm_version: str) -> str:
    """Resolve the concrete hashcat mode string the runtime should crack under.

    An explicit ``mode`` wins (any hashcat mode — roast or NetNTLM); when it is
    absent the mode is derived from the legacy ``ntlm_version`` so existing
    NetNTLM callers keep working byte-for-byte.
    """
    if mode is not None and str(mode).strip():
        return str(mode).strip()
    return _hashcat_mode_for_version(ntlm_version)


def _credential_origin_for_mode(mode: str) -> str:
    """Return the credential-origin slug for the technique behind a crack mode.

    A crack does not itself reach the domain — it resolves material some earlier
    technique already recovered — so the origin recorded is that technique
    (roasting, or a captured network authentication), which is what the client
    report has to name. ``add_credential`` separately appends the offline-crack
    acquisition as DERIVED, so both facts survive.
    """
    m = str(mode or "").strip()
    if m in _KERBEROAST_MODES:
        return ORIGIN_KERBEROAST
    if m in _ASREP_MODES:
        return ORIGIN_ASREPROAST
    if m == _NTLM_V1_MODE:
        return ORIGIN_NTLMV1_CAPTURE_CRACK
    if m == _NTLM_V2_MODE:
        return ORIGIN_NTLMV2_CAPTURE_CRACK
    if m == _NT_MODE:
        # No technique was run against the environment to produce this
        # plaintext: an NT hash ADscan already held was resolved offline. That
        # is exactly what ORIGIN_OFFLINE_CRACK means, and it is already
        # classified DERIVED rather than EXECUTED, so the deliverable credits
        # the recovery without crediting ADscan with an attack it never made.
        return ORIGIN_OFFLINE_CRACK
    return ""


def _mode_label(mode: str) -> str:
    """Human-readable hash-family label for a hashcat mode, for JobResults."""
    m = str(mode or "").strip()
    if m == _NTLM_V1_MODE:
        return "NetNTLMv1"
    if m == _NTLM_V2_MODE:
        return "NetNTLMv2"
    if m in _KERBEROAST_MODES:
        return "Kerberoast"
    if m in _ASREP_MODES:
        return "AS-REP"
    if m == _NT_MODE:
        return "NT hash"
    from adscan_internal.services.cracking.office_hash_shapes import (  # noqa: PLC0415
        OFFICE_DOCUMENT_MODES,
    )

    if m in OFFICE_DOCUMENT_MODES:
        return "Office document"
    return f"mode {m}" if m else "hash"


# The non-interactive equivalent of hashcat's interactive "s" status key: emit a
# machine-readable JSON status object every N seconds so a running crack's
# progress / ETA can be surfaced without the (blocking) interactive prompt.
_STATUS_TIMER_SECONDS = "5"

# A status callback the runtime supplies so a crack pass can hand back the last
# parsed hashcat status (progress / ETA) for the in-progress harvest row.
StatusSink = Callable[[dict], None]

# A callback the runtime supplies so a crack pass can report whether it currently
# HOLDS the single-instance hashcat slot: ``True`` the moment it acquires the
# slot (hashcat is running), ``False`` on release. Lets ``snapshot()`` tell a
# crack that is actually running hashcat apart from one that is alive but WAITING
# behind another crack for the slot (queued) — WITHOUT touching the slot
# mechanics; it only OBSERVES this runtime's own hold.
SlotStateSink = Callable[[bool], None]


# ── background-crack responsiveness via resource ISOLATION ────────────────────
#
# A BACKGROUND crack runs on a worker thread WHILE the operator keeps driving the
# interactive REPL. hashcat at normal OS priority on ALL OpenCL devices (the GPU
# AND every CPU core) saturates the CPU, so prompt_toolkit's input loop is starved
# and keystrokes lag/drop. The fix is RESOURCE ISOLATION — physically leaving the
# input-bound REPL something to run on — NOT throttling the crack's speed:
#   * ``-D 2``           — GPU-only device selection when a usable GPU is present,
#     so EVERY CPU core stays free for the REPL. On a GPU host this alone keeps the
#     REPL responsive regardless of the crack's workload, so the crack runs at FULL
#     GPU speed. Omitted on CPU-only hosts (hashcat must use the CPU there; the core
#     reservation below carries the guarantee).
#   * ``taskset -c 0-N`` — on a GPU-less host, PIN hashcat to all-but-N CPU cores so
#     N cores are PHYSICALLY free for the REPL. This is the SOLE background-crack
#     responsiveness mechanism on GPU-less hosts: the OS runs the input-bound REPL
#     on the reserved cores hashcat cannot touch, so the crack runs at (near-)full
#     speed on the rest. The reservation SCALES with host size (see
#     ``_repl_reserved_cores``) so a tiny VM is never over-reserved and a large host
#     never starves the REPL. It is the hard guarantee for the CPU-only hosts that
#     are the majority of ADscan environments (VMs / containers without GPU
#     passthrough).
#   * ``nice -n 19``     — cheap scheduling insurance: lowest OS priority (an
#     unprivileged user can RAISE its own niceness) so the interactive foreground
#     wins any CPU tie. A soft lever ON TOP of the isolation above, not a throttle.
#
# Deliberately NO ``-w`` workload profile is forced: hashcat runs at its DEFAULT
# (``-w 2``, balanced). The old ``-w 1`` "Low" throttle cost ~15% crack speed to buy
# responsiveness the isolation above ALREADY provides for free (GPU-free CPU / a
# reserved-core REPL), so it was redundant and is dropped — full speed AND responsive.
#
# CRITICAL: isolation is scoped to BACKGROUND cracks ONLY. A FOREGROUND/blocking
# crack (the operator is watching, the REPL is blocked, nothing concurrent to
# protect) runs at FULL speed — no nice, no device/core restriction — because
# faster completion is strictly better when there is no interactivity to starve.
# The separate interactive foreground path (cli/cracking.py::execute_cracking)
# already runs full-speed and is deliberately left untouched.
_BACKGROUND_NICENESS = "19"
# hashcat --opencl-device-types numbering: 1=CPU, 2=GPU, 3=FPGA. The benchmark
# (services/cracking_benchmark) already runs ``hashcat -b -D 2`` for its GPU
# measurement, so ``-D 2`` selecting a GPU-type device is proven on this build.
_GPU_DEVICE_TYPE = "2"
# Cores physically reserved for the interactive REPL when a background crack (or
# the benchmark warm-up) must run on the CPU (no usable GPU). The count SCALES with
# host size (``_repl_reserved_cores``): 1 core on small hosts (≤ the threshold) so a
# tiny VM keeps most of its cores for the crack, 2 on larger hosts where sparing an
# extra core costs the (already deprioritised) crack nothing but keeps a busy REPL
# smooth. Below a hard floor no reservation is applied at all (pinning would starve
# the crack more than the REPL lag it would prevent).
_REPL_RESERVED_CORES_SMALL = 1
_REPL_RESERVED_CORES_LARGE = 2
# At/under this core count a host is "small" and reserves only 1 core.
_SMALL_HOST_CORE_THRESHOLD = 8


def _repl_reserved_cores(cpu_count: int) -> int:
    """Cores to reserve for the REPL, scaled by host size.

    Small hosts (``cpu_count <= _SMALL_HOST_CORE_THRESHOLD``) reserve a single
    core so a tiny VM keeps the bulk of its cores for the crack; larger hosts
    reserve two, which a busy REPL benefits from and an already-deprioritised
    background crack never misses.
    """
    if cpu_count <= _SMALL_HOST_CORE_THRESHOLD:
        return _REPL_RESERVED_CORES_SMALL
    return _REPL_RESERVED_CORES_LARGE


# Crack subprocess bounding. A crack must run until it cracks the hash, exhausts
# its wordlist x rules keyspace, or is stopped — it must NEVER be killed while it
# is legitimately working. The old fixed 300s cap aborted a thorough-tier crack
# (combined_audit_base x a 10k-rule file, ~15-25 min on a mid-range GPU) at ~22%,
# so the hash never cracked. Instead of an elapsed cap (fixed OR benchmark-
# derived — both kill a legit crack that runs slower than expected, e.g. under
# GPU thermal throttling), the crack is bounded by an OUTPUT-SILENCE watchdog:
# with ``--status-json --status-timer`` a healthy hashcat emits a status line
# every few seconds REGARDLESS of progress speed, so "no output at all for the
# silence window" reliably means wedged while a steadily-progressing multi-hour
# crack is never touched. The window has generous margin over the 5s status
# cadence and the initial autotune gap ("Starting autotune. Please be patient…").
_CRACK_SILENCE_TIMEOUT_SECONDS = 120.0
# The ``--show`` completion pass is a quick potfile lookup, not a crack, so a
# short overall timeout is correct there.
_SHOW_PASS_TIMEOUT_SECONDS = 300
# Headroom added to a capped crack's subprocess timeout. ``--runtime`` makes
# hashcat stop and flush of its OWN accord; the subprocess timeout exists only so
# a hashcat that ignores or outlives its own limit is still bounded, so it must
# sit ABOVE the cap rather than racing it. Mirrors cli/cracking.py's convention.
_RUNTIME_CAP_TIMEOUT_HEADROOM_SECONDS = 60
# How long a SCAN-FLOW crack waits for the cracking device before it declares a
# coverage gap and lets the scan move on. The scan writes nothing while it
# waits, so this is the whole point of the bound (an unbounded wait behind a
# background crack froze a scan for 38 minutes). Generous enough to absorb the
# yield handshake — a background pass that has to stop gracefully flushes its
# potfile first, and the pre-pass gate keeps the next one from taking the slot
# back — without ever putting the scan's clock in another crack's hands.
_SCAN_FLOW_SLOT_WAIT_SECONDS = 120.0
# How many times a background tier is re-run after its own wait for the
# cracking device expired (``DEVICE_UNAVAILABLE``). Past the bound the tier is
# declared cut short, which is honest, instead of silently credited.
#
# A YIELD (``DEVICE_YIELDED``: the pass gave the device back to a crack a scan
# flow was waiting on) is NOT counted here. The re-run resumes from the
# position the pass had reached, so a yield costs no candidate, and the re-run
# waits inside the pass seam (``wait_for_scan_flow_clear``) until the flow is
# done with the device, so the loop never spins. A scan in another workspace
# cracks in bursts (one short crack per hash type and domain); a fixed yield
# count ended a 30-minute ladder after 35 seconds of such bursts and reported
# every tier as untried (release gate 15.1.0, 2026-12-10). Only a stop ends a
# tier that keeps yielding.
_TIER_DEVICE_ATTEMPTS = 3


def _utc_now_iso() -> str:
    """Now, as a UTC ISO timestamp (an absolute instant an operator reads)."""
    return datetime.now(UTC).replace(microsecond=0).isoformat()


#: Whether a ladder walked every candidate it was meant to (``complete``) or
#: ended before that (``incomplete``: an operator or session stop, a tier the
#: scan flow kept taking the device from, or a tier that ended in an error).
#: Carried on the terminal result as ``candidates``; a recovery that resolved
#: every hash is complete, since nothing was left to try.
CANDIDATES_COMPLETE = "complete"
CANDIDATES_INCOMPLETE = "incomplete"


def ladder_terminal_state(*, candidates: str, engine_failed: bool) -> str:
    """The registry state a finished ladder ends in.

    ``done`` when it walked its candidates (whether or not it recovered
    anything), ``failed`` when no tier could run at all because the cracker
    errored, ``stopped`` when it ended before finishing its candidates. This
    is what lets ``jobs`` tell "finished, nothing recovered" from "stopped
    before it finished".
    """
    if candidates == CANDIDATES_COMPLETE:
        return "done"
    if engine_failed:
        return "failed"
    return "stopped"


def _discard_crack_line(_line: str) -> None:
    """Drop one streamed cracker output line.

    Streaming is what carries the cooperative stop, so a pass that must stay
    stoppable (a background pass yielding to the scan flow) streams even when
    nobody asked for live status. Mirrors ``cli/cracking._crack_stream_noop``.
    """


def _compose_abort_checks(
    *checks: Optional[Callable[[], bool]],
) -> Optional[Callable[[], bool]]:
    """One predicate that is True when ANY of ``checks`` is.

    Returns ``None`` when every check is ``None``, so a caller that composed
    nothing is byte-identical to one that passed nothing. A check that raises
    is treated as "do not stop": a broken predicate must never end a crack.
    """
    present = [check for check in checks if check is not None]
    if not present:
        return None
    if len(present) == 1:
        return present[0]

    def _any_stop() -> bool:
        for check in present:
            try:
                if bool(check()):
                    return True
            except Exception:  # noqa: BLE001 -- a broken predicate never stops a crack
                continue
        return False

    return _any_stop


def _nice_prefix() -> list[str]:
    """Return a ``nice -n 19`` argv prefix, or ``[]`` when ``nice`` is absent.

    Degrades gracefully: if ``nice`` is not on PATH in the runtime image the
    crack still launches (just without the low-priority hint). Never raises.
    """
    try:
        if shutil.which("nice"):
            return ["nice", "-n", _BACKGROUND_NICENESS]
    except Exception as exc:  # noqa: BLE001 — the priority hint is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return []


def _gpu_only_device_args() -> list[str]:
    """Return ``["-D", "2"]`` when a usable GPU is KNOWN present, else ``[]``.

    Reuses the benchmark's already-collected device info
    (:func:`cracking_benchmark.detect_gpu_present`) — it runs NO new
    ``hashcat -I`` probe. Best-effort and conservative: ``-D 2`` is added ONLY on
    a definitive GPU signal (the benchmark proved ``hashcat -b -D 2`` selects a
    working device on this machine), so it can never leave the crack with no
    device to run on. When GPU presence is UNKNOWN (no benchmark yet) or the host
    is CPU-only, ``-D`` is omitted so hashcat still runs on the CPU — the
    ``taskset`` core reservation + ``nice`` keep it responsive there.
    """
    try:
        from adscan_internal.services.cracking_benchmark import (  # noqa: PLC0415
            detect_gpu_present,
        )

        if detect_gpu_present() is True:
            return ["-D", _GPU_DEVICE_TYPE]
    except Exception as exc:  # noqa: BLE001 — GPU detection is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return []


def _cpu_reservation_prefix() -> list[str]:
    """Return a ``taskset -c 0-<N-reserved-1>`` argv prefix reserving the top CPU
    cores for the interactive REPL, or ``[]`` when it should not / cannot apply.

    This is the SOLE background-crack responsiveness mechanism on a GPU-less host:
    hashcat is PINNED to all-but-``_repl_reserved_cores(N)`` cores, leaving those
    cores physically free so the OS runs the input-bound REPL there while the crack
    saturates the rest at (near-)full speed. It matters most on the CPU-only hosts
    that are the majority of ADscan environments (VMs / containers with no GPU
    passthrough), and it replaces the old ``-w 1`` throttle — isolation gives
    responsiveness AND full crack speed, where the throttle traded ~15% speed away.

    Applies ONLY when NO usable GPU is present (``detect_gpu_present()`` is not
    ``True`` — CPU-only OR unknown). With a GPU the crack runs ``-D 2`` GPU-only
    and leaves the CPU free already, so pinning cores is pointless there. The
    reservation count SCALES with host size via :func:`_repl_reserved_cores` (1
    core on small hosts, 2 on larger). Degrades gracefully to ``[]`` (``nice``
    remains the soft lever) when ``taskset`` is absent from PATH, when
    ``os.cpu_count()`` is unknown, or when the host is too small to spare the
    reservation and still leave hashcat at least two cores (never over-reserve a
    tiny VM). Never raises — a best-effort responsiveness guarantee must not break
    a crack.
    """
    try:
        from adscan_internal.services.cracking_benchmark import (  # noqa: PLC0415
            detect_gpu_present,
        )

        if detect_gpu_present() is True:
            return []  # a GPU frees the CPU via -D 2; no core reservation needed.
        if not shutil.which("taskset"):
            return []
        cpu_count = os.cpu_count() or 0
        reserved = _repl_reserved_cores(cpu_count)
        # Never over-reserve a tiny VM: only pin when hashcat still keeps at least
        # two cores after the reservation (below that, pinning starves the crack
        # more than the REPL lag it would prevent; nice alone carries it).
        if cpu_count - reserved < 2:
            return []
        # Reserve the top ``reserved`` cores: pin to cores 0..(N-reserved-1).
        last_usable_core = cpu_count - reserved - 1
        return ["taskset", "-c", f"0-{last_usable_core}"]
    except Exception as exc:  # noqa: BLE001 — core reservation is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return []


def _method_label(wordlist: str, rules_path: Optional[str]) -> str:
    """Human-readable method for a crack tier: wordlist basename (+ rule name).

    Returns e.g. ``"combined_audit_base.txt"`` for a bare wordlist tier, or
    ``"combined_audit_base.txt + best64"`` when a rules file is applied (the
    rule's own extension is dropped for compactness). Empty when no wordlist.
    """
    base = os.path.basename(str(wordlist or "")).strip()
    if not base:
        return ""
    rule = os.path.basename(str(rules_path or "")).strip()
    if rule:
        rule_name = os.path.splitext(rule)[0] or rule
        return f"{base} + {rule_name}"
    return base


def parse_hashcat_status_json(line: str) -> "Optional[dict[str, Any]]":
    """Parse one hashcat ``--status-json`` line into ``{progress_pct, eta_seconds}``.

    hashcat with ``--status-json`` emits a JSON object per ``--status-timer``
    tick carrying ``progress`` (a ``[current, total]`` keyspace position) and
    ``estimated_stop`` (a Unix epoch). Returns
    ``{"progress_pct": float|None, "eta_seconds": int|None}`` or ``None`` when
    the line is not a parseable status object or carries neither field.
    Best-effort: never raises — a malformed line yields ``None`` so the caller
    falls back to a plain ``cracking …`` display.
    """
    text = str(line or "").strip()
    if not text or text[0] != "{":
        return None
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    progress_pct: Optional[float] = None
    prog = data.get("progress")
    if isinstance(prog, (list, tuple)) and len(prog) == 2:
        try:
            current = float(prog[0])
            total = float(prog[1])
            if total > 0:
                progress_pct = max(0.0, min(100.0, 100.0 * current / total))
        except (TypeError, ValueError):
            progress_pct = None
    eta_seconds: Optional[int] = None
    stop = data.get("estimated_stop")
    if isinstance(stop, (int, float)) and not isinstance(stop, bool):
        eta_seconds = max(0, int(stop) - int(time.time()))
    if progress_pct is None and eta_seconds is None:
        return None
    parsed: dict[str, Any] = {"progress_pct": progress_pct, "eta_seconds": eta_seconds}
    # hashcat's own resume position: how many words of the base list it has
    # finished with (every rule applied), counted from the START of the list
    # even when the run began with ``--skip`` (measured 2026-11-30 on 7.x: a
    # run started at ``--skip 1000000`` reported 1102912). It trails the live
    # progress, so resuming from it re-tries a little and skips nothing.
    restore = data.get("restore_point")
    if isinstance(restore, int) and not isinstance(restore, bool) and restore > 0:
        parsed["restore_point"] = restore
    return parsed


def format_progress_pct(progress_pct: "Optional[float]") -> str:
    """Format a 0-100 progress fraction as ``"33%"`` (``""`` when unknown)."""
    if not isinstance(progress_pct, (int, float)):
        return ""
    return f"{int(progress_pct)}%"


def format_eta_seconds(eta_seconds: "Optional[int]") -> str:
    """Format a remaining-seconds estimate as ``"~4m left"`` (``""`` when unknown)."""
    if not isinstance(eta_seconds, (int, float)):
        return ""
    seconds = int(eta_seconds)
    if seconds < 0:
        return ""
    if seconds < 60:
        return f"~{seconds}s left"
    minutes = seconds // 60
    if minutes < 60:
        return f"~{minutes}m left"
    hours = minutes // 60
    return f"~{hours}h {minutes % 60}m left"


def _make_status_line_handler(status_sink: StatusSink) -> Callable[[str], None]:
    """Return a per-line handler that parses hashcat ``--status-json`` LIVE.

    Wired into ``shell.run_command(..., on_line=...)`` so each status line is
    parsed the moment hashcat emits it (every ``--status-timer`` tick), handing
    a valid ``{progress_pct, eta_seconds}`` to ``status_sink`` — this is what
    gives the in-progress harvest row hashcat's REAL live ETA/progress instead
    of only a post-completion value. The handler NEVER prints (it runs on the
    crack's incremental reader, potentially a background thread) and never
    raises — a malformed / non-status line yields no update rather than breaking
    the crack.
    """

    def _on_line(line: str) -> None:
        try:
            parsed = parse_hashcat_status_json(line)
            if parsed is not None:
                status_sink(parsed)
        except Exception as exc:  # noqa: BLE001 — live status parsing is best-effort
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    return _on_line


def _emit_last_status(crack_result: Any, status_sink: StatusSink) -> None:
    """Parse the crack's captured stdout for status-json lines; emit the last.

    A post-completion backstop for the LIVE streaming handler
    (:func:`_make_status_line_handler`): if the incremental reader was
    unavailable (e.g. a shell whose ``run_command`` does not accept ``on_line``)
    the accumulated stdout is re-parsed here so the last known status is still
    surfaced. Best-effort: any parse failure is swallowed so a crack never
    breaks on unparseable status output.
    """
    try:
        text = getattr(crack_result, "stdout", "") or ""
        last: "Optional[dict[str, Any]]" = None
        for line in text.splitlines():
            parsed = parse_hashcat_status_json(line)
            if parsed is not None:
                last = parsed
        if last is not None:
            status_sink(last)
    except Exception as exc:  # noqa: BLE001 — status parsing is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _hashcat_backend_no_device(shell: Any) -> bool:
    """Return whether hashcat is present but exposed no usable compute device.

    Best-effort probe reusing the interactive backend selector so the two paths
    agree on "hashcat cannot run here". Any failure resolves to ``False`` (assume
    a device is available) so a probe error never suppresses a real hashcat crack.
    """
    try:
        from adscan_internal.cli.cracking import (  # noqa: PLC0415
            _HASHCAT_UNAVAILABLE_NO_DEVICE,
            _select_hashcat_backend,
        )

        selection = _select_hashcat_backend(shell)
        return (not selection.is_available) and (
            selection.unavailable_reason == _HASHCAT_UNAVAILABLE_NO_DEVICE
        )
    except Exception as exc:  # noqa: BLE001 -- probe is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _run_john_cpu_tier(
    shell: Any,
    hash_file: str,
    wordlist: str,
    mode: str,
    *,
    source_sink: Optional[Callable[[dict], None]] = None,
) -> dict:
    """Run one John (CPU) crack pass for the background path via the shared engine.

    The background analog of the interactive Windows-only John fallback: crack a
    multi-principal roast/NetNTLM capture on pure CPU when hashcat has no device.
    Routes through the capability-driven selector so BOTH the background and the
    interactive paths dispatch John through the SAME
    :class:`~adscan_internal.services.cracking.john_engine.JohnEngine` behind one
    selector — no per-path John command construction. Returns ``{username:
    password}`` for every recovered principal (empty on no match / unsupported
    mode / John unavailable). Never raises.
    """
    from adscan_internal.services.cracking.engine_selection import (  # noqa: PLC0415
        select_crack_engine,
    )
    from adscan_internal.services.cracking.hash_kind import (  # noqa: PLC0415
        resolve_kind_for_mode,
    )
    from adscan_internal.services.cracking.john_engine import JohnEngine  # noqa: PLC0415

    kind = resolve_kind_for_mode(mode)
    if kind is None:
        return {}
    run_command = getattr(shell, "run_command", None)
    if run_command is None:
        return {}
    # This branch is only reached when hashcat has no device, so the selector
    # resolves to John (never hashcat here). Guard the type so a GPU-present
    # misconfiguration degrades to a no-op rather than re-dispatching hashcat.
    engine = select_crack_engine(shell=shell, command_executor=run_command)
    if not isinstance(engine, JohnEngine):
        return {}
    tier = EffortTier(
        name=_method_label(wordlist, None),
        base_path=wordlist,
        rule_path=None,
        device_class="cpu",
    )
    try:
        result = engine.run(tier, hash_file, hash_kind=kind.value)
        sources = dict(getattr(result, "recovered_sources", None) or {})
        if source_sink is not None and sources:
            source_sink(sources)
        return dict(result.recovered)
    except Exception as exc:  # noqa: BLE001 -- John fallback is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def _run_hashcat_tier(
    shell: Any,
    hash_file: str,
    wordlist: str,
    mode: str,
    *,
    rules_path: Optional[str] = None,
    status_sink: Optional[StatusSink] = None,
    slot_state_sink: Optional[SlotStateSink] = None,
    background: bool = False,
    runtime_seconds: Optional[int] = None,
    failure_sink: Optional[Callable[[str], None]] = None,
    source_sink: Optional[Callable[[dict], None]] = None,
    found_sink: Optional[Callable[[frozenset], None]] = None,
    abort_check: Optional[Callable[[], bool]] = None,
    device_sink: Optional[Callable[[str], None]] = None,
    skip_words: Optional[int] = None,
) -> dict:
    """Run one crack pass, dispatching hashcat vs the Windows-only John fallback.

    On Windows, when hashcat is present but exposes no compute device AND the
    mode has a supported John ``--format``, this runs a John CPU tier instead of
    dead-ending on an empty hashcat result. Every other host (Linux, or Windows
    with a usable device / an unsupported mode) runs the hashcat tier exactly as
    before — the Linux path is byte-identical.

    The PAL ``cracking_gpu`` capability is consulted FIRST (symmetric with the
    ``cracking_cpu`` consult on the John path): when GPU cracking is not
    available on this platform, hashcat is never shelled — the crack routes to
    John on Windows (supported mode) or degrades honestly (empty result)
    elsewhere, without invoking ``_run_hashcat_tier_impl``.
    """
    from adscan_core.pal.platform import is_windows  # noqa: PLC0415
    from adscan_internal.cli.cracking import (  # noqa: PLC0415
        cracking_gpu_capability_available,
    )

    gpu_unavailable = not cracking_gpu_capability_available()

    # No usable hashcat here: either the PAL says GPU cracking is unavailable, or
    # a Windows host has hashcat but no compute device. In both cases route to
    # John on Windows for a supported mode; otherwise degrade honestly WITHOUT
    # shelling hashcat.
    if gpu_unavailable or (is_windows() and _hashcat_backend_no_device(shell)):
        if is_windows():
            from adscan_internal.services.cracking.hash_kind import (  # noqa: PLC0415
                resolve_kind_for_mode,
            )

            if resolve_kind_for_mode(mode) is not None:
                return _run_john_cpu_tier(shell, hash_file, wordlist, mode, source_sink=source_sink)
        if gpu_unavailable:
            # Non-Windows (or an unsupported mode on Windows) with no GPU
            # capability: honest degrade — never probe/shell hashcat.
            return {}
    return _run_hashcat_tier_impl(
        shell,
        hash_file,
        wordlist,
        mode,
        rules_path=rules_path,
        status_sink=status_sink,
        slot_state_sink=slot_state_sink,
        background=background,
        runtime_seconds=runtime_seconds,
        failure_sink=failure_sink,
        source_sink=source_sink,
        found_sink=found_sink,
        abort_check=abort_check,
        device_sink=device_sink,
        skip_words=skip_words,
    )


def _run_hashcat_tier_impl(
    shell: Any,
    hash_file: str,
    wordlist: str,
    mode: str,
    *,
    rules_path: Optional[str] = None,
    status_sink: Optional[StatusSink] = None,
    slot_state_sink: Optional[SlotStateSink] = None,
    background: bool = False,
    runtime_seconds: Optional[int] = None,
    abort_check: Optional[Callable[[], bool]] = None,
    rule_rung: Optional[int] = None,
    failure_sink: Optional[Callable[[str], None]] = None,
    wide_untried_sink: Optional[Callable[[str], None]] = None,
    source_sink: Optional[Callable[[dict], None]] = None,
    tier_name: str = "",
    found_sink: Optional[Callable[[frozenset], None]] = None,
    device_sink: Optional[Callable[[str], None]] = None,
    skip_words: Optional[int] = None,
) -> dict:
    """Run one hashcat tier: the hashcat pass, then the wide-character cover.

    The pass itself is :func:`_run_hashcat_pass`. On a hashcat release that drops
    3- and 4-byte UTF-8 candidates (7.1.x) for an affected mode, the wordlist's
    wide-character candidates are then run through John for the same hash file
    (``hashcat_wide_char.run_wide_character_followup``) and what it recovers is
    merged in. With hashcat 8.0.0 or later the cover does nothing.

    ``failure_sink`` hears a short cause when the hashcat pass ended in an error
    rather than an orderly exit, so a caller can tell "tested, nothing found"
    from "never properly tested". ``wide_untried_sink`` hears a
    ``WIDE_UNTRIED_*`` token when wide candidates had to be left untried, which
    the caller declares as a coverage gap. Both are optional; omitted, the
    return value is the whole contract, exactly as before.

    ``source_sink`` hears ``{account: source record}`` for the recoveries this
    tier can trace to the list that held them (``cracking.word_sources``):
    hashcat's debug output for the hashcat pass, an as-written match for what
    the wide-character cover recovered. Tokens only; never a password.

    ``found_sink`` hears the casefolded accounts this TIER recovered (the
    hashcat pass's own pot lines plus the wide-character cover). The returned
    mapping also carries what was already in the pot; only ``found_sink``'s
    accounts may be credited to this tier, and only they are traced.
    """
    from adscan_internal.services.cracking.hashcat_wide_char import (  # noqa: PLC0415
        run_wide_character_followup,
    )
    from adscan_internal.services.cracking.potfile import hashcat_debug_path  # noqa: PLC0415
    from adscan_internal.services.cracking.word_sources import debug_file_size  # noqa: PLC0415

    debug_path = hashcat_debug_path(hash_file)
    debug_start = debug_file_size(debug_path) if (source_sink is not None and rules_path) else 0
    found_reports: list[frozenset] = []
    creds = _run_hashcat_pass(
        shell,
        hash_file,
        wordlist,
        mode,
        rules_path=rules_path,
        status_sink=status_sink,
        slot_state_sink=slot_state_sink,
        background=background,
        runtime_seconds=runtime_seconds,
        abort_check=abort_check,
        failure_sink=failure_sink,
        found_sink=found_reports.append,
        device_sink=device_sink,
        skip_words=skip_words,
    )
    # What THIS pass recovered; ``None`` when the pass could not tell (no pot
    # was read), in which case everything it read is its own, as before.
    found_here: Optional[set[str]] = set(found_reports[-1]) if found_reports else None
    own_creds = (
        dict(creds)
        if found_here is None
        else {u: s for u, s in creds.items() if str(u).strip().casefold() in found_here}
    )
    if source_sink is not None and own_creds:
        _emit_tier_sources(
            source_sink,
            own_creds,
            wordlist=wordlist,
            rules_path=rules_path,
            debug_path=debug_path,
            debug_start=debug_start,
            tier_name=tier_name,
        )
    run_command = getattr(shell, "run_command", None)
    if run_command is None:
        if found_sink is not None and found_here is not None:
            found_sink(frozenset(found_here))
        return creds
    stopped = False
    if abort_check is not None:
        try:
            stopped = bool(abort_check())
        except Exception:  # noqa: BLE001 - a broken predicate never stops the cover
            stopped = False
    if stopped:
        if found_sink is not None and found_here is not None:
            found_sink(frozenset(found_here))
        return creds
    followup = run_wide_character_followup(
        run_command,
        mode=str(mode or "").strip(),
        hash_file=hash_file,
        wordlist=wordlist,
        rules_path=rules_path,
        rule_rung=rule_rung,
        runtime_seconds=runtime_seconds,
        abort_check=abort_check,
    )
    wide_new: dict[str, str] = {}
    for user, secret in followup.recovered.items():
        if secret and user not in creds:
            creds[user] = secret
            wide_new[user] = secret
    if source_sink is not None and wide_new:
        # John traced nothing: only a password the list holds as written is credited.
        _emit_tier_sources(
            source_sink, wide_new, wordlist=wordlist, rules_path=rules_path, exact_only=True, tier_name=tier_name
        )
    if followup.untried_cause and wide_untried_sink is not None:
        wide_untried_sink(followup.untried_cause)
    if found_sink is not None and found_here is not None:
        found_sink(frozenset(found_here | {str(u).strip().casefold() for u in wide_new}))
    return creds


def _emit_tier_sources(
    source_sink: Callable[[dict], None],
    creds: dict,
    *,
    wordlist: str,
    rules_path: Optional[str],
    debug_path: str = "",
    debug_start: int = 0,
    exact_only: bool = False,
    tier_name: str = "",
) -> None:
    """Trace a tier's recoveries to their list and hand the records to ``source_sink``.

    Best-effort: a trace that cannot be read leaves the recovery unattributed
    and never fails the crack.
    """
    try:
        from adscan_internal.services.cracking.word_sources import (  # noqa: PLC0415
            attribute_recoveries,
            read_debug_entries,
        )

        entries = read_debug_entries(debug_path, debug_start) if (rules_path and debug_path) else []
        records = attribute_recoveries(
            creds,
            wordlist=wordlist,
            rules_used=bool(rules_path),
            entries=entries,
            exact_only=exact_only,
            tier_name=tier_name,
        )
        print_info_debug(
            f"crack-sources: wordlist={os.path.basename(str(wordlist))} traced={len(records)} "
            f"of {len(creds)} debug_entries={len(entries)}"
        )
        if records:
            source_sink(records)
    except Exception as exc:  # noqa: BLE001 — the trace never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _hashcat_pass_failure(crack_result: Any) -> str:
    """Why a hashcat crack ended in an error, or ``""`` for an orderly exit.

    Orderly: cracked (0), exhausted (1), the three abort reasons (2, 3, 4) and a
    cooperative stop. Anything else, hashcat 8.0.0's named codes included (-2 a
    wrong attack command, -12 a file it cannot use, seen as 254 and 244), means
    the candidate set was not walked, so it must not be read as "nothing found".
    """
    if crack_result is None:
        return "not_run"
    if getattr(crack_result, "_adscan_aborted", False) is True:
        return ""
    from adscan_internal.cli.cracking import (  # noqa: PLC0415
        _is_nonfatal_hashcat_exit_code,
    )

    returncode = getattr(crack_result, "returncode", 0)
    try:
        if _is_nonfatal_hashcat_exit_code(returncode):
            return ""
    except (TypeError, ValueError):
        return ""
    return f"exit_{returncode}"


def _run_hashcat_pass(
    shell: Any,
    hash_file: str,
    wordlist: str,
    mode: str,
    *,
    rules_path: Optional[str] = None,
    status_sink: Optional[StatusSink] = None,
    slot_state_sink: Optional[SlotStateSink] = None,
    background: bool = False,
    runtime_seconds: Optional[int] = None,
    abort_check: Optional[Callable[[], bool]] = None,
    failure_sink: Optional[Callable[[str], None]] = None,
    found_sink: Optional[Callable[[frozenset], None]] = None,
    device_sink: Optional[Callable[[str], None]] = None,
    skip_words: Optional[int] = None,
) -> dict:
    """Run one hashcat pass against ``hash_file`` with ``wordlist`` under ``mode``.

    ``mode`` is the hashcat mode string passed straight to ``-m`` (5500/5600 for
    NetNTLM, 13100/18200 and their AES variants for roast). Returns a
    ``{username: password}`` mapping of matches (empty on no match or any
    failure). Never prints/prompts — this runs inside a background thread.

    Note on the real API: ``HashcatCrackingService`` does NOT execute hashcat
    itself (it has no ``crack(...)`` method) — it only post-processes an
    already-produced ``hashcat --show`` output file via
    ``extract_creds_from_hash(file_path) -> HashcatCrackingResult`` (a
    ``.credentials`` mapping). So this helper runs hashcat directly via
    ``shell.run_command`` (the SAME ``-m <mode> --username ... --show
    --outfile-format 2`` shape used by the interactive path in
    ``cli/cracking.py::execute_cracking``) and then hands the ``--show`` output
    to the service's parser — reusing the parsing logic without reimplementing
    it, and without pulling in the interactive path's Rich panels/prompts.

    ``rules_path``, when set, is passed as hashcat ``-r <rules_path>`` — the
    same convention as the interactive path's ``select_rules_for_crack`` /
    ``execute_cracking`` (``cli/cracking.py``). Effort-tier callers
    (``cracking_wordlist_policy.resolve_effort``) resolve a rule file for the
    ``balanced``/``thorough`` tiers; the legacy bare-wordlist tiers never set
    this.

    ``background`` gates the isolation levers. When ``True`` (a BACKGROUND crack
    running on a worker thread WHILE the operator drives the REPL) the crack is
    launched isolated — GPU-only ``-D 2`` (or a ``taskset`` core reservation on a
    GPU-less host) + ``nice`` — so it never starves the interactive input loop,
    yet runs at hashcat's DEFAULT workload (full speed; no ``-w`` throttle). When
    ``False`` (a FOREGROUND/blocking crack: the operator is watching, the REPL is
    blocked, nothing concurrent to protect) the crack runs at FULL speed with none
    of those levers, because faster completion is strictly better with no
    interactivity to starve.

    ``runtime_seconds``, when set, becomes hashcat ``--runtime=<n>``: hashcat
    stops of its own accord after that many seconds with everything it cracked
    already flushed to the potfile, so the ``--show`` pass below still recovers
    it. ``None`` (every background caller, and the default) runs UNCAPPED, which
    is the invariant a job off the scan flow depends on: a legitimate long crack
    must never be cut off. Only a BLOCKING caller, which is spending the
    operator's own wall clock, passes a budget.

    ``abort_check``, when set, is polled while the crack streams and stops it
    GRACEFULLY as soon as it returns ``True``, returning everything recovered up
    to that point (hashcat writes each recovery to its potfile as it happens, so
    the ``--show`` pass below still reads them). This is how a blocking caller
    acts on the crack's own live ETA rather than watching a pass it already knows
    will not finish run on to a truncation. Forwarded only when a ``status_sink``
    is present, because the abort rides the same streaming path the ticks do.

    ``found_sink``, when set, hears the casefolded accounts THIS pass recovered.
    The returned mapping is the whole ``--show`` read, which also carries what an
    earlier tier, an earlier run or the achieved-rate probe put in the pot; only
    the accounts whose hash the pot gained during this pass were found by it
    (``potfile.accounts_potted_since``). A caller that credits recoveries to a
    pass credits these and nothing else.

    ``device_sink``, when set, hears why the one cracking device kept this pass
    from walking its candidate set (``hashcat_coordination.DEVICE_YIELDED`` when
    a background pass gave the device back to a crack the scan flow was waiting
    on, ``DEVICE_UNAVAILABLE`` when this pass's own bounded wait for it
    expired). Neither is an engine failure and neither is "tested, nothing
    found": a caller retries the tier or declares the gap. Omitted, the return
    value is the whole contract, exactly as before.

    ``skip_words``, when set, becomes hashcat ``--skip=<n>``: the pass starts
    after the first ``n`` words of the wordlist (with every rule), which is how
    a pass that was cut short resumes instead of starting over. The caller owns
    the claim that those words were already tried against EVERY hash in
    ``hash_file`` (``credential_ledger_state.resume_points_for_hash_file``).
    ``None`` / ``0`` (the default) starts from the first word.
    """
    from adscan_internal.services.hashcat_coordination import (  # noqa: PLC0415
        DEVICE_UNAVAILABLE,
        DEVICE_YIELDED,
        CrackPriority,
        hashcat_slot,
        should_yield_to_scan_flow,
        unique_crack_session_name,
        wait_for_scan_flow_clear,
    )
    from adscan_internal.services.hashcat_service import (  # noqa: PLC0415
        HashcatCrackingService,
    )

    run_command = getattr(shell, "run_command", None)
    if run_command is None:
        return {}

    mode = str(mode or "").strip()
    show_file = f"{hash_file}.show"
    try:
        rules_args = ["-r", rules_path] if rules_path else []
        # --status --status-json --status-timer N: the non-interactive equivalent
        # of the interactive "s" key — hashcat emits a machine-readable JSON
        # status object every N seconds so a running crack's progress + ETA can
        # be parsed (see parse_hashcat_status_json) and surfaced in the harvest
        # row. Harmless to the crack itself; ignored when unparseable.
        status_args = [
            "--status",
            "--status-json",
            "--status-timer",
            _STATUS_TIMER_SECONDS,
        ]
        # Isolation applies ONLY to a BACKGROUND crack (the operator is driving
        # the REPL while this runs on a worker thread). A FOREGROUND/blocking
        # crack (background=False) runs at FULL speed — no launch prefix, no
        # device/core restriction — because there is no concurrent interactivity
        # to protect and faster completion is strictly better. See the module
        # comment block above the constants for why each lever matters. NB: no
        # ``-w`` workload profile is ever forced — the background crack runs at
        # hashcat's DEFAULT workload (full speed); responsiveness comes from the
        # resource isolation below (GPU-free CPU / a reserved-core REPL), not from
        # throttling the crack.
        #
        # Order: taskset (core reservation) → nice (priority) → hashcat, all as
        # command-string prefixes so clean-env / hashcat_slot / streaming
        # (on_line, silence_timeout) / telemetry are untouched.
        if background:
            launch_prefix = [*_cpu_reservation_prefix(), *_nice_prefix()]
            device_args = _gpu_only_device_args()
        else:
            launch_prefix = []
            device_args = []
        # A per-run session name (not the default ``hashcat``) so a leftover
        # lock from a killed prior run — or a concurrent ADscan cracking
        # process — never aborts this launch with "Already an instance
        # '<...>' running on pid N" (exit 255). Only the crack acquires the
        # session lock; the ``--show`` potfile read below does not, so it needs
        # no session name.
        session_args = ["--session", unique_crack_session_name()]
        # A blocking caller's wall-clock budget, handed to hashcat as its OWN
        # graceful limit rather than enforced by killing the process: hashcat
        # flushes its potfile on a --runtime stop, so the --show pass below still
        # recovers every password it found before the cap. Absent (the default,
        # and every background caller) the crack runs uncapped.
        capped_runtime = (
            int(runtime_seconds)
            if runtime_seconds is not None and int(runtime_seconds) > 0
            else 0
        )
        runtime_args = [f"--runtime={capped_runtime}"] if capped_runtime else []
        skip_from = int(skip_words) if skip_words is not None and int(skip_words) > 0 else 0
        skip_args = [f"--skip={skip_from}"] if skip_from else []
        # The pot beside the hash file, inside the workspace; the --show read
        # below names the same one.
        # With a rule file, hashcat also traces each recovery (list word, rule,
        # plaintext) to the debug file beside the pot, which is how the report
        # names the published list a password came from (cracking.word_sources).
        from adscan_internal.services.cracking.potfile import (  # noqa: PLC0415
            accounts_potted_since,
            hashcat_debug_args,
            hashcat_pot_mark,
            hashcat_potfile_args,
        )

        pot_mark = 0
        crack_argv = [
            *launch_prefix,
            "hashcat",
            "-m",
            mode,
            "--username",
            *session_args,
            *hashcat_potfile_args(hash_file),
            *hashcat_debug_args(hash_file, rules_path),
            *status_args,
            *device_args,
            *runtime_args,
            *skip_args,
            *rules_args,
            hash_file,
            wordlist,
        ]
        crack_cmd = " ".join(shlex.quote(str(a)) for a in crack_argv)
        # The --show pass is a quick potfile lookup (no kernels), so it only
        # inherits the launch prefix (taskset/nice) — not the device flags — and
        # only when the crack itself was launched with isolation.
        show_argv = [
            *launch_prefix,
            "hashcat",
            "-m",
            mode,
            *hashcat_potfile_args(hash_file),
            "--username",
            "--outfile-format",
            "2",
            hash_file,
            "--show",
        ]
        show_cmd = " ".join(shlex.quote(str(a)) for a in show_argv)
        # STREAM the crack: a per-line handler parses each --status-json tick the
        # moment hashcat emits it (via run_command's on_line streaming mode) and
        # feeds it to the runtime, so the in-progress harvest row shows hashcat's
        # REAL live ETA/progress — not just a value read after the crack exits.
        # on_line is only passed when a status_sink is present, so a shell whose
        # run_command predates the streaming param (or a test double) is
        # unaffected; the completion / clean-env / hashcat_slot / telemetry paths
        # are identical to the blocking run.
        # No overall elapsed cap on the crack (``timeout=None``): a legitimate
        # long crack must run to completion. When streaming (the production path,
        # a status_sink is always supplied) the crack is instead bounded by an
        # output-SILENCE watchdog — killed only if hashcat emits nothing at all
        # for the silence window, which reliably means wedged while a
        # steadily-progressing crack keeps emitting --status-json ticks.
        # stdin=DEVNULL: belt-and-suspenders — the streaming path
        # (_run_streaming, used whenever ``on_line`` is set below) already
        # forces a non-TTY stdin internally, but this also covers the rare
        # case where ``status_sink`` is None and the call falls through to the
        # blocking path, which otherwise inherits the operator's real TTY and
        # can go interactive exactly like the foreground crack in
        # cli/cracking.py::execute_cracking.
        # untrusted_output=True: suppress run_command's own raw stdout/stderr
        # debug-preview for this hashcat launch (progress/status chatter is
        # tool noise, not operator content) so it doesn't flood the debug log.
        crack_kwargs: dict[str, Any] = {
            "timeout": None,
            "stdin": subprocess.DEVNULL,
            "untrusted_output": True,
        }
        if capped_runtime:
            # Above the cap, never racing it: --runtime is what stops the crack,
            # and this only bounds a hashcat that outlives its own limit.
            crack_kwargs["timeout"] = (
                capped_runtime + _RUNTIME_CAP_TIMEOUT_HEADROOM_SECONDS
            )
        # Which real-crack class this pass belongs to, resolved ONCE at the one
        # seam every hashcat crack passes through. ``background`` is exactly the
        # fact the priority turns on: it is True for a crack running on a worker
        # thread with nothing waiting on it, and False for a crack the
        # synchronous scan flow is standing still for (the offline
        # password-recovery step reaches here through ``HashcatEngine``, the
        # interactive and ``adscan ci`` cracks through ``cli/cracking``). So the
        # two callers inherit the priority instead of each declaring it.
        priority = (
            CrackPriority.BACKGROUND if background else CrackPriority.SCAN_FLOW
        )
        # A background pass gives the device back to a scan-flow crack: it stops
        # GRACEFULLY (the cracker flushes its potfile, so everything recovered
        # before the yield is still read back by the --show pass below) and the
        # pass is reported as cut short, never as a pass that found nothing.
        yielded_to_scan_flow = False

        def _stop_for_scan_flow() -> bool:
            nonlocal yielded_to_scan_flow
            if should_yield_to_scan_flow(priority):
                yielded_to_scan_flow = True
                return True
            return False

        pass_abort: Optional[Callable[[], bool]] = abort_check
        if priority is CrackPriority.BACKGROUND:
            pass_abort = _compose_abort_checks(abort_check, _stop_for_scan_flow)
        if status_sink is not None:
            crack_kwargs["on_line"] = _make_status_line_handler(status_sink)
            crack_kwargs["silence_timeout"] = _CRACK_SILENCE_TIMEOUT_SECONDS
            if pass_abort is not None:
                crack_kwargs["abort_check"] = pass_abort
        elif priority is CrackPriority.BACKGROUND:
            # The yield has to work whether or not this caller wanted live
            # ticks: the abort rides the streaming path, so a background pass
            # with no status sink streams into a discarding line handler rather
            # than becoming unyieldable (and so holding the scan flow off for
            # the whole of its candidate set, which is the defect this fixes).
            crack_kwargs["on_line"] = _discard_crack_line
            crack_kwargs["silence_timeout"] = _CRACK_SILENCE_TIMEOUT_SECONDS
            crack_kwargs["abort_check"] = pass_abort
        # Hold a background pass back BEFORE asking for the slot while a
        # scan-flow crack wants the device: stopping the pass in flight is
        # useless if the next one takes the slot straight back (the in-process
        # mutex is not fair). A scan-flow caller returns from this at once.
        if not wait_for_scan_flow_clear(priority, abort_check=abort_check):
            return {}
        # Serialize the real crack + its --show read against every other
        # hashcat launch (a concurrent crack, or the best-effort benchmark
        # warm-up) via the shared single-instance slot. block=True: a real
        # crack never collides with hashcat's single-instance lock. The
        # scan-flow wait is BOUNDED — the scan writes nothing while it waits,
        # so a refusal is declared as a coverage gap rather than hung on;
        # a background crack, with nothing waiting on it, waits as long as
        # it takes.
        slot_timeout = (
            None
            if priority is CrackPriority.BACKGROUND
            else _SCAN_FLOW_SLOT_WAIT_SECONDS
        )
        with hashcat_slot(
            block=True, timeout=slot_timeout, priority=priority
        ) as slot:
            if not slot:
                # Another crack still holds the device and the bounded wait
                # expired. Launching anyway would abort on hashcat's own
                # single-instance lock, so this pass did not run and says so.
                print_info_debug(
                    f"crack-pass: mode={mode} the cracking device was still in "
                    "use when this pass's wait for it expired; nothing was run"
                )
                if device_sink is not None:
                    device_sink(DEVICE_UNAVAILABLE)
                return {}
            # We now HOLD the single-instance slot: hashcat is about to run. Mark
            # this runtime as holding it so snapshot() reports "cracking" (not
            # "queued") for the duration, and clear the mark on release. This only
            # OBSERVES the hold — the slot mechanics are untouched.
            if slot_state_sink is not None:
                slot_state_sink(True)
            try:
                # Recorded while holding the slot, so no other hashcat appends
                # between the mark and this crack.
                pot_mark = hashcat_pot_mark(hash_file)
                crack_result = run_command(crack_cmd, **crack_kwargs)
                # stdin=DEVNULL for the same TTY-hijack reason as the crack
                # invocation above; untrusted_output=True because ``--show``
                # output is ``username:password`` pairs in CLEARTEXT — the
                # pattern-sanitizer has no structural marker to redact an
                # arbitrary plaintext password by, so leaving this unset would
                # leak the recovered secret into the debug/telemetry preview.
                show_result = run_command(
                    show_cmd,
                    timeout=_SHOW_PASS_TIMEOUT_SECONDS,
                    stdin=subprocess.DEVNULL,
                    untrusted_output=True,
                )
            finally:
                if slot_state_sink is not None:
                    slot_state_sink(False)
        # Backstop: if the shell's run_command did not support streaming, re-parse
        # the accumulated stdout for the last status so the row still updates.
        if status_sink is not None and crack_result is not None:
            _emit_last_status(crack_result, status_sink)
        # The yield is reported BEFORE the failure classification and separately
        # from it: a cooperative stop is an orderly exit as far as hashcat is
        # concerned, so ``_hashcat_pass_failure`` returns "" for it and the pass
        # would otherwise read as "ran, found nothing" — a false coverage claim
        # about a candidate set that was never walked.
        if yielded_to_scan_flow:
            print_info_debug(
                f"crack-pass: mode={mode} gave the cracking device back to a "
                "crack the scan flow was waiting on; this pass was cut short"
            )
            if device_sink is not None:
                device_sink(DEVICE_YIELDED)
        failure = _hashcat_pass_failure(crack_result)
        if failure:
            print_info_debug(
                f"crack-pass: mode={mode} hashcat ended in an error ({failure}); "
                "the candidate set was not walked"
            )
            if failure_sink is not None:
                failure_sink(failure)
        if show_result is None:
            # crack-show: the --show completion pass returned no result object —
            # a match written to the potfile would then be invisible to the parse.
            print_info_debug(
                f"crack-show: mode={mode} show_result=None (no matches parsed)"
            )
            return {}
        show_output = getattr(show_result, "stdout", "") or ""
        if not show_output.strip():
            print_info_debug(
                f"crack-show: mode={mode} empty --show output "
                f"(exit={getattr(show_result, 'returncode', '?')}) — no matches parsed"
            )
            return {}

        with open(show_file, "w", encoding="utf-8") as handle:
            handle.write(show_output)

        service = HashcatCrackingService(shell)
        result = service.extract_creds_from_hash(show_file)
        creds = dict(result.credentials or {}) if result is not None else {}
        # crack-show: the pivotal diagnostic for "the crack cracked but nothing was
        # harvested" — how many non-empty --show lines vs how many creds the parser
        # extracted. A non-zero line count with zero creds pinpoints a parse
        # mismatch (the naive user:pass split vs the real --username --show shape).
        nonempty_lines = sum(1 for ln in show_output.splitlines() if ln.strip())
        marked_users = ", ".join(mark_sensitive(u, "user") for u in creds)
        carried = 0
        # ``None``: no pot was read, so there is nothing to tell apart and
        # nothing is reported (the caller then credits what it read).
        found_here = (
            accounts_potted_since(hash_file, pot_mark, creds) if found_sink is not None else None
        )
        if found_sink is not None and found_here is not None:
            found_sink(found_here)
            carried = sum(1 for u in creds if str(u).strip().casefold() not in found_here)
        print_info_debug(
            f"crack-show: mode={mode} show_lines={nonempty_lines} "
            f"parsed_creds={len(creds)} carried_from_pot={carried} users={marked_users}"
        )
        return creds
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}
    finally:
        try:
            if os.path.exists(show_file):
                os.remove(show_file)
        except OSError as exc:  # noqa: BLE001 — cleanup is best-effort
            telemetry.capture_exception(exc)
            print_exception(exception=exc)


#: The method label a C1 (per-account context) recovery is credited under. It
#: names the context tier (``is_context_tier``), so the foreground drain's
#: attribution credits the recovery to the client's own context.
_CONTEXT_ACCOUNT_METHOD = "context_account"


def _spray_queue_candidates(runtime: "CrackingJobRuntime") -> dict[str, list[tuple[str, str]]]:
    """Each hash account's own spray-queue candidates (``{}`` when none or on failure)."""
    try:
        from adscan_internal.cli.cracking import _extract_hash_users  # noqa: PLC0415
        from adscan_internal.cli.spray_queue import queue_candidates_for_accounts  # noqa: PLC0415

        return queue_candidates_for_accounts(
            runtime.shell, runtime.domain, list(dict.fromkeys(_extract_hash_users(runtime.hash_file)))
        )
    except Exception as exc:  # noqa: BLE001 - the reuse pass runs without the dedup
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def _run_recovered_pass(runtime: "CrackingJobRuntime") -> Any:
    """Run the recovered-password tier through the shared engine (``None`` on failure).

    On the job thread: it reads the session's credential store in memory and
    writes nothing to the workspace state; its secret wordlist lives inside the
    workspace and is removed before this returns.

    The pass also carries each account's own spray-queue candidates (a few per
    account). When the round ends having run in full, those are fingerprinted
    here (keyed, never plaintext) onto ``runtime.covered_candidates`` so the
    foreground drain records them and the spray does not send them again.
    """
    try:
        from adscan_internal.services.cracking.context_account_crack import (  # noqa: PLC0415
            _default_engine,
        )
        from adscan_internal.services.cracking.hash_kind import (  # noqa: PLC0415
            resolve_kind_for_mode,
        )
        from adscan_internal.services.cracking.recovered_tier import (  # noqa: PLC0415
            RoundStatus,
            engine_round,
            run_recovered_rounds,
        )

        kind = resolve_kind_for_mode(runtime.mode)
        engine = _default_engine(runtime.shell)
        if kind is None or engine is None:
            return None
        effort = str(runtime.max_effort or "").strip().lower() or "balanced"
        queue_candidates = _spray_queue_candidates(runtime)
        status = RoundStatus()
        result = run_recovered_rounds(
            runtime.shell,
            domain=runtime.domain,
            hash_file=runtime.hash_file,
            effort=effort,
            crack_round=engine_round(
                engine,
                hash_file=runtime.hash_file,
                hash_kind=kind.value,
                effort=effort,
                stop_check=runtime._stop.is_set,
                status=status,
            ),
            stop_check=runtime._stop.is_set,
            queue_candidates=queue_candidates,
            round_status=status,
        )
        if result.covered:
            from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
                fingerprint_crack_candidates,
            )

            runtime.covered_candidates = fingerprint_crack_candidates(
                runtime.shell, runtime.domain, result.covered
            )
            result.covered = {}
        return result
    except Exception as exc:  # noqa: BLE001 - the reuse pass never blocks the ladder
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _run_context_account_pass(runtime: "CrackingJobRuntime") -> Any:
    """Run the per-account context crack (C1) and record its coverage gap.

    Returns the :class:`ContextAccountCrackResult` (``None`` on any failure, so
    the generic ladder always runs). Best-effort: C1 never fails a crack.
    """
    try:
        from adscan_internal.services.cracking.context_account_crack import (  # noqa: PLC0415
            run_context_account_crack,
        )

        effort = str(runtime.max_effort or "").strip().lower() or "balanced"
        result = run_context_account_crack(
            runtime.shell,
            domain=runtime.domain,
            hash_file=runtime.hash_file,
            mode=runtime.mode,
            effort=effort,
            stop_check=runtime._stop.is_set,
        )
        if result.accounts_not_reached > 0:
            try:
                from adscan_internal.services.wordlist_service import (  # noqa: PLC0415
                    record_cracking_coverage_for_domain,
                )

                record_cracking_coverage_for_domain(
                    runtime.shell,
                    runtime.domain,
                    context_accounts_not_reached=result.accounts_not_reached,
                )
            except Exception as exc:  # noqa: BLE001 — coverage write is best-effort
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
        return result
    except Exception as exc:  # noqa: BLE001 — C1 never blocks the generic ladder
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _normalize_tiers(
    wordlist_tiers: Optional[list[str]], effort_tiers: Optional[list[EffortTier]]
) -> list[tuple[str, Optional[str]]]:
    """Adapt either the legacy flat wordlist-path list or the newer
    rule-aware EffortTier ladder into a single (wordlist, rules_path) tuple
    sequence the crack loop walks. Callers that resolved an effort
    (services/cracking_wordlist_policy.resolve_effort) pass effort_tiers;
    everything else keeps passing wordlist_tiers, so existing callers (and
    their tests) are unaffected — this function is purely additive."""
    if effort_tiers:
        return [(t.base_path, t.rule_path) for t in effort_tiers]
    return [(w, None) for w in (wordlist_tiers or [])]


class CrackingJobRuntime:
    """Live cracking worker; implements the JobRuntime protocol."""

    def __init__(
        self,
        shell: Any,
        *,
        domain: str,
        user: str,
        hash_file: str,
        mode: Optional[str] = None,
        ntlm_version: str = "",
        wordlist_tiers: Optional[list[str]] = None,
        effort_tiers: Optional[list[EffortTier]] = None,
        background: bool = False,
        max_effort: str = "",
        sink: JobResultSink,
        job_id: str,
        capture_origin: str = "",
        tier_hash_files: Optional[list[Optional[str]]] = None,
    ) -> None:
        self.shell = shell
        self.domain = domain
        self.user = user
        #: ``{account: [[fingerprint, category]]}`` the reuse pass covered in full.
        self.covered_candidates: dict[str, list[list[str]]] = {}
        # The concrete hashcat mode this job cracks under (any supported mode).
        # ``ntlm_version`` is retained for backward compatibility / labels and
        # is used to derive the mode when ``mode`` is not given explicitly.
        self.ntlm_version = str(ntlm_version or "")
        self.mode = _resolve_runtime_mode(mode, self.ntlm_version)
        self.hash_file = hash_file
        # Where the hash came from (``credential_harvest_record.CAPTURE_*``),
        # declared by the launcher, else implied by the mode. It rides every
        # result so the drain hands the outcome to the right attack step: a
        # NetNTLM response from a share bait is not a poisoning capture.
        from adscan_internal.services.cracking.crack_outcome import (  # noqa: PLC0415
            default_capture_origin,
        )

        self.capture_origin = str(capture_origin or "").strip().lower() or default_capture_origin(
            self.mode
        )
        self.tiers: list[tuple[str, Optional[str]]] = _normalize_tiers(
            wordlist_tiers, effort_tiers
        )
        # Per-tier estimated seconds for THIS mode, aligned with self.tiers, so
        # snapshot() can compute a live ETA/progress from wall-clock vs the
        # benchmark estimate. Only the EffortTier ladder carries estimates; the
        # legacy bare-wordlist path has none (ETA then degrades to "cracking …").
        if effort_tiers:
            self._tier_estimates: list[Optional[float]] = [
                t.estimated_seconds_per_mode.get(self.mode) for t in effort_tiers
            ]
        else:
            self._tier_estimates = [None] * len(self.tiers)
        # Where each tier RESUMES (words of its base list an earlier, cut-short
        # run of the same pass already walked against every hash of this file),
        # aligned with self.tiers. Resolved on the foreground thread when the
        # job is queued; ``None`` starts the tier from the first word.
        # The file each tier runs against, aligned with self.tiers: only the
        # accounts that still owe that pass (``cracking_enqueue``), so a pass
        # another scan finished is never run, or recorded, again for them.
        # ``None`` runs ``hash_file``.
        self._tier_hash_files: list[Optional[str]] = list(tier_hash_files or [])
        self._tier_skips: list[Optional[int]] = (
            [getattr(t, "skip_words", None) for t in effort_tiers]
            if effort_tiers
            else [None] * len(self.tiers)
        )
        # The cracker's last reported resume position inside the tier running
        # now (``0`` until it reports one). Read when a stop cuts the tier, so
        # the next run of this pass continues from there. Guarded by _live_lock.
        self._tier_restore_point = 0
        # Live in-flight tier state (method + wall-clock start + estimate) and the
        # last parsed hashcat status, both read by snapshot() for the harvest row.
        self._live_lock = threading.Lock()
        self._live: dict[str, Any] = {}
        self._last_status: dict[str, Any] = {}
        # Whether this crack currently HOLDS the single-instance hashcat slot
        # (hashcat running) vs is alive-but-waiting for it (queued behind another
        # crack). Set True on slot acquire / False on release by _on_slot_state;
        # read by snapshot() to report the crack's phase. Guarded by _live_lock.
        self._holds_slot = False
        # Foreground vs background routing (Phase 2). A BACKGROUND crack (the
        # off-flow job launched via ``enqueue_cracking_job``) must NOT
        # auto-``add_credential`` + chain auth-enum from a worker thread — it
        # hands the recovered secret to the scan-end harvest review, where the
        # operator decides. A FOREGROUND crack (``background=False``, the
        # default — the operator is watching) keeps today's auto-add behaviour.
        self.background = bool(background)
        # Highest effort tier this crack ladder attempts, stamped on the emitted
        # JobResult so the harvest record can gate escalation to strictly higher
        # tiers. Empty for a legacy/basic wordlist pass.
        self.max_effort = str(max_effort or "")
        self.sink = sink
        self.job_id = job_id
        self.cracked = 0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        # Guards the worker-thread completion guarantee (see _run_crack_tiers):
        # every exit path emits EXACTLY ONE terminal JobResult. Set the moment a
        # cracked / uncracked result is emitted so the crash failsafe never
        # double-emits after a normal completion.
        self._terminal_emitted = False
        # Whether a pass of this job has handed the one cracking device back to
        # a crack the scan flow is waiting on and the job has not yet started
        # its next pass (it waits for the flow to finish). Guarded by
        # _live_lock. Each hand-back is kept in ``yield_events`` as
        # ``{"at", "method", "resumed_at"}`` (UTC ISO), so the job's record,
        # its live snapshot and its final result all say how often and for how
        # long the job gave way.
        self._yielded = False
        self.yield_events: list[dict[str, Any]] = []
        # Index (into ``self.tiers``) of the ladder tier running now, ``None``
        # before the ladder's first tier (the reuse and context passes).
        self._current_tier_index: Optional[int] = None

    def start(self) -> bool:
        self._thread = threading.Thread(
            target=_run_crack_tiers,
            args=(self,),
            name=f"job-cracking-{self.user}",
            daemon=True,
        )
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def snapshot(self) -> dict[str, Any]:
        method, progress_pct, eta_seconds = self._live_progress_eta()
        with self._live_lock:
            holds_slot = self._holds_slot
        # "cracking" = this runtime holds the hashcat slot (hashcat is running).
        # "queued"   = alive but not holding it — waiting behind another crack for
        #              the single-instance slot, or not yet started a tier. The
        #              view renders "queued" so a waiting crack no longer reads as
        #              a false "cracking".
        # "yielded"  = it handed the device back to a crack the scan flow is
        #              waiting on, and resumes once the flow is done with it.
        with self._live_lock:
            yielded = self._yielded
            yield_events = [dict(event) for event in self.yield_events]
        if yielded:
            phase = "yielded"
        else:
            phase = "cracking" if holds_slot else "queued"
        snap: dict[str, Any] = {
            "cracked": self.cracked,
            "user": self.user,
            "phase": phase,
        }
        if yield_events:
            snap["yields"] = len(yield_events)
            snap["yield_events"] = yield_events
        if method:
            snap["method"] = method
        if progress_pct is not None:
            snap["progress_pct"] = progress_pct
        if eta_seconds is not None:
            snap["eta_seconds"] = eta_seconds
        return snap

    def remaining_seconds_estimate(self) -> Optional[int]:
        """Seconds this crack still needs, from measured figures only, else ``None``.

        The running tier's remaining time (hashcat's own status tick, else its
        calibrated estimate) plus the calibrated estimate of every tier after it.
        ``None`` when any of those is unknown, or before the ladder's first tier
        started: a remaining time is stated only when it was measured, never
        guessed.
        """
        index = self._current_tier_index
        if index is None:
            return None
        _method, _progress, eta_seconds = self._live_progress_eta()
        if eta_seconds is None:
            return None
        later = list(self._tier_estimates[index + 1 :])
        if any(value is None for value in later):
            return None
        return int(eta_seconds + sum(float(value) for value in later))

    def is_alive(self) -> bool:
        return bool(self._thread is not None and self._thread.is_alive())

    def _emit_terminal_result(self, result: "JobResult") -> None:
        """Emit the crack's ONE terminal JobResult through the sink.

        Records that a terminal result has been emitted so the worker-thread
        completion guarantee in :func:`_run_crack_tiers` never appends a second
        (failsafe) terminal result after a normal cracked / uncracked emit. The
        result MUST already carry ``terminal=True`` — the sink transitions the
        job out of ``registry.active()`` on it.
        """
        self._terminal_emitted = True
        self._persist_recovery_to_outbox(result)
        # crack-complete: greppable, --debug-only. Confirms the runtime DID emit a
        # terminal result, its status, and (background) whether a secret rode along
        # — the first checkpoint when diagnosing a "cracked credential vanished".
        try:
            detail = result.detail if isinstance(result.detail, dict) else {}
            users = detail.get("users") if isinstance(detail.get("users"), list) else []
            print_info_debug(
                "crack-complete: emitting terminal result "
                f"job_id={self.job_id} status={detail.get('status')} "
                f"user={mark_sensitive(str(detail.get('user') or ''), 'user')} "
                f"secret_present={bool(detail.get('secret'))} "
                f"user_count={len(users)}"
            )
        except Exception as exc:  # noqa: BLE001 — a debug log must never break the emit
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
        self.sink(result)

    def _persist_recovery_to_outbox(self, result: "JobResult") -> None:
        """Write a background recovery to the workspace outbox before it reaches the bus.

        The bus result lives in memory until the foreground drains it; the
        outbox entry is on disk, so a session that ends before its drain loses
        no recovered password (spec 2026-12-09 section 1). The drain applies
        the entry through the same path and marks it applied. Best-effort and
        silent: this runs on the worker thread.
        """
        detail = result.detail if isinstance(result.detail, dict) else None
        if not (self.background and detail and detail.get("status") == "cracked" and detail.get("secrets")):
            return
        from adscan_internal.services.password_recovery.results import (  # noqa: PLC0415
            persist_recovery,
        )

        outbox_id = persist_recovery(
            self.shell, job_id=str(result.job_id), scope=str(result.scope),
            summary=str(result.summary), detail=detail,
        )
        if outbox_id:
            detail["outbox_id"] = outbox_id

    # ── live in-flight tier tracking (for the in-progress harvest row) ────────

    def _begin_tier(self, method: str, estimate: Optional[float]) -> None:
        with self._live_lock:
            self._live = {
                # monotonic: a benchmark elapsed measured across the mid-scan DC
                # clock step would jump; this is an in-memory reuse-only value.
                "started": time.monotonic(),
                "method": method,
                "estimate": float(estimate) if estimate else None,
            }
            self._last_status = {}
            self._tier_restore_point = 0

    def _on_tier_status(self, status: dict) -> None:
        if not isinstance(status, dict):
            return
        with self._live_lock:
            self._last_status = dict(status)
            reached = status.get("restore_point")
            if isinstance(reached, int) and not isinstance(reached, bool):
                self._tier_restore_point = max(self._tier_restore_point, reached)

    def tier_restore_point(self) -> int:
        """The resume position the tier running now last reported (``0`` if none)."""
        with self._live_lock:
            return int(self._tier_restore_point or 0)

    def _on_slot_state(self, held: bool) -> None:
        """Record whether this crack now HOLDS the single-instance hashcat slot.

        Called by :func:`_run_hashcat_tier` with ``True`` the moment the slot is
        acquired (hashcat is running) and ``False`` on release. Snapshot() reads
        this to report ``"cracking"`` (holds it) vs ``"queued"`` (alive but
        waiting behind another crack). Does NOT touch the slot mechanics — it
        only observes this runtime's own hold. On acquire the benchmark wall-
        clock is (re)started so a long queue wait never inflates the pre-first-
        tick progress estimate. Thread-safe.
        """
        resumed = False
        with self._live_lock:
            self._holds_slot = bool(held)
            if held and self._live:
                # monotonic (see _begin_tier): step-immune in-memory benchmark clock.
                self._live["started"] = time.monotonic()
            if held and self._yielded:
                # Taking the device again after handing it back IS the resume:
                # the flow's crack is done and this job's next pass starts now.
                self._yielded = False
                if self.yield_events:
                    self.yield_events[-1]["resumed_at"] = _utc_now_iso()
                resumed = True
        if resumed:
            self._emit_progress("resumed")

    def _on_device_yield(self, method: str) -> None:
        """Record that a pass handed the cracking device back to the scan flow.

        Called on the worker thread by the ladder each time a pass of this job
        gives way. The job turns ``yielded`` in the registry (and in its live
        snapshot) until its next pass takes the device again, and the operator
        is told through the results bus: this thread never prints.
        """
        with self._live_lock:
            self._yielded = True
            self.yield_events.append(
                {"at": _utc_now_iso(), "method": str(method or ""), "resumed_at": None}
            )
        self._emit_progress("yielded")

    def _yield_detail(self) -> dict[str, Any]:
        """The yield history every result of this job carries (empty when none)."""
        with self._live_lock:
            events = [dict(event) for event in self.yield_events]
        if not events:
            return {}
        return {"yields": len(events), "yield_events": events}

    def _emit_progress(self, status: str) -> None:
        """Report a live change (``yielded`` or ``resumed``) through the sink.

        A live result, never terminal: the sink moves the job to ``yielded`` or
        back to ``running`` and queues a notification the foreground renders.
        Best-effort: a sink failure never breaks the crack.
        """
        if self._terminal_emitted:
            return
        detail: dict[str, Any] = {
            "status": status,
            "user": self.user,
            "domain": self.domain,
            "mode": self.mode,
        }
        detail.update(self._yield_detail())
        if status == "yielded":
            summary = (
                f"Password recovery for {mark_sensitive(self.user, 'user')} paused: "
                "the scan is using the cracking device"
            )
            state = "yielded"
        else:
            summary = f"Password recovery for {mark_sensitive(self.user, 'user')} resumed"
            state = "running"
        try:
            self.sink(
                JobResult(
                    job_id=self.job_id,
                    kind="cracking",
                    scope=self.user,
                    summary=summary,
                    detail=detail,
                    terminal=False,
                    state=state,
                )
            )
        except Exception as exc:  # noqa: BLE001 — progress reporting never breaks a crack
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    def _end_tier(self) -> None:
        with self._live_lock:
            self._live = {}
            self._last_status = {}

    def _live_progress_eta(
        self,
    ) -> "tuple[str, Optional[float], Optional[int]]":
        """Return ``(method, progress_pct, eta_seconds)`` for the running tier.

        Fallback order (best-effort — any missing input yields ``None`` so the
        row shows a plain ``cracking …``):

        1. **The live hashcat ``--status-json`` tick** (real, benchmark-
           independent) — now streamed in the moment hashcat emits it, so it is
           preferred as soon as the first tick arrives.
        2. **The benchmark wall-clock estimate** (elapsed vs the tier's estimated
           seconds) — the pre-first-tick fallback for the effort-tier ladder.
        3. Neither → ``None`` (plain ``cracking …``).
        """
        with self._live_lock:
            live = dict(self._live)
            last = dict(self._last_status)
        method = str(live.get("method") or "")
        started = live.get("started")
        estimate = live.get("estimate")
        progress_pct: Optional[float] = None
        eta_seconds: Optional[int] = None
        # 1) Live hashcat status first — the ground-truth progress/ETA the KDC-
        #    independent crack itself reports each --status-timer tick.
        if last:
            lp = last.get("progress_pct")
            le = last.get("eta_seconds")
            if isinstance(lp, (int, float)) and lp < 100:
                progress_pct = float(lp)
            if isinstance(le, (int, float)):
                eta_seconds = int(le)
        # 2) Before any tick has arrived, fall back to the benchmark estimate.
        if (
            progress_pct is None
            and eta_seconds is None
            and isinstance(started, (int, float))
            and isinstance(estimate, (int, float))
            and estimate > 0
        ):
            elapsed = max(0.0, time.monotonic() - started)
            progress_pct = max(0.0, min(100.0, 100.0 * elapsed / estimate))
            eta_seconds = max(0, int(estimate - elapsed))
        return method, progress_pct, eta_seconds


def _run_crack_tiers(runtime: "CrackingJobRuntime") -> None:
    """Thread body: walk the tiers, stop on first match, emit a result.

    Wrapped in ``background_console_context`` so the hashcat ``run_command``
    DEBUG chatter emitted on this worker thread never paints the live console
    or collides with an interactive prompt — it is telemetered + deferred for
    the foreground to flush.

    Completion guarantee: the ladder normally emits EXACTLY ONE terminal
    JobResult (cracked or uncracked) via ``_emit_terminal_result``. If any
    unhandled exception escapes the ladder before that emit, this wrapper emits
    a terminal ``failed`` result instead — so the job ALWAYS leaves
    ``registry.active()`` (never wedged "running" forever) and the failure
    surfaces on the foreground drain instead of vanishing silently. This is the
    structural backstop for the "crack finished but the job hung + the
    credential disappeared" class of bug: a worker thread that dies without
    emitting used to leave the job stuck running with nothing persisted.
    """
    from adscan_core.rich_output import background_console_context  # noqa: PLC0415

    with background_console_context(f"cracking-{runtime.user}"):
        try:
            _run_crack_tiers_impl(runtime)
        except Exception as exc:  # noqa: BLE001 — never let a worker thread die silently
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            if not runtime._terminal_emitted:
                # crack-complete: the ladder crashed before emitting its terminal
                # result — emit a terminal ``failed`` so the job leaves active()
                # and the operator sees the crack did not complete cleanly.
                try:
                    print_info_debug(
                        "crack-complete: ladder raised before terminal emit "
                        f"job_id={runtime.job_id} user={runtime.user} error={exc}"
                    )
                except Exception as log_exc:  # noqa: BLE001
                    telemetry.capture_exception(log_exc)
                    print_exception(exception=log_exc)
                runtime._end_tier()
                runtime._emit_terminal_result(
                    JobResult(
                        job_id=runtime.job_id,
                        kind="cracking",
                        scope=runtime.user,
                        summary=(
                            f"{_mode_label(runtime.mode)} for "
                            f"{mark_sensitive(runtime.user, 'user')} did not complete"
                        ),
                        detail={
                            "status": "failed",
                            "user": runtime.user,
                            "mode": runtime.mode,
                            "capture_origin": runtime.capture_origin,
                            "version": runtime.ntlm_version,
                            "max_effort": runtime.max_effort,
                            "hash_file": runtime.hash_file,
                            "candidates": CANDIDATES_INCOMPLETE,
                        },
                        terminal=True,
                        state="failed",
                    )
                )


def _persist_matches(runtime: "CrackingJobRuntime", matches: dict) -> list[str]:
    """Route every cracked principal, foreground vs background; return the users.

    A roast hashfile can carry MANY principals in ONE hashcat pass, so this
    credits every match rather than just the job's primary user (the old
    NetNTLM single-user assumption).

    Routing (Phase 2):

    * ``runtime.background`` is ``False`` (a FOREGROUND crack — the operator is
      watching): keep today's behaviour — ``add_credential`` for every match,
      ``ui_silent`` + no follow-up prompts, still persisted + verified.
    * ``runtime.background`` is ``True`` (a BACKGROUND job on a worker thread):
      do NOT ``add_credential`` and do NOT chain auth-enum. The recovered
      secrets ride the emitted JobResult to the foreground, which persists a
      harvest record and lets the OPERATOR activate them from the scan-end
      review. This is the hard invariant — a background thread never
      auto-owns a credential nor prints/prompts.
    """
    cracked_users: list[str] = []
    origin = _credential_origin_for_mode(runtime.mode)
    for user, password in matches.items():
        if not password:
            continue
        if not runtime.background:
            try:
                runtime.shell.add_credential(
                    runtime.domain,
                    user,
                    password,
                    ui_silent=True,
                    prompt_for_user_privs_after=False,
                    skip_user_privs_enumeration=True,
                    # A crack runs off the scan flow, not inside an attack step,
                    # so the provenance seam cannot infer it. The origin is the
                    # technique that produced the hash this pass resolved.
                    credential_origin=origin,
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
        cracked_users.append(user)
    return cracked_users


def _distinct_hash_lines(hash_file: str) -> int:
    """How many distinct hashes the job's file holds (the SSOT's count)."""
    from adscan_internal.services.cracking.engine_selection import (  # noqa: PLC0415
        _distinct_hash_lines as count,
    )

    return count(hash_file)


def _run_crack_tiers_impl(runtime: "CrackingJobRuntime") -> None:
    from adscan_internal.services.hashcat_coordination import (  # noqa: PLC0415
        DEVICE_YIELDED,
    )

    label = _mode_label(runtime.mode)
    last_method = ""
    # Tiers hashcat ended in an error instead of an orderly exit. When every tier
    # that ran failed, the hash was never tested, and the terminal result says so
    # rather than reading as a clean "not cracked".
    tiers_ran = 0
    ran_methods: list[str] = []
    # Every ladder tier that ran, as (wordlist, rules), for the credential
    # testing ledger: the drain records each one per account and password
    # epoch, so a later scan can leave out what already ran in full.
    ran_tiers: list[tuple[str, Optional[str], str]] = []
    failed_tiers: list[str] = []
    # Tiers the one cracking device cut short because the scan flow needed it.
    # Kept apart from ``failed_tiers``: nothing failed, and apart from
    # ``ran_tiers``: the candidate set was not walked, so neither "ended in an
    # error" nor "tested and held" is true of them.
    device_cut_tiers: list[str] = []
    all_matches: dict[str, str] = {}
    cracked_methods: dict[str, str] = {}
    # The published list each recovery came from, for the users a tier
    # recovered first (``cracking.word_sources``). Tokens only.
    cracked_sources: dict[str, dict] = {}
    first_wordlist = ""
    first_method = ""
    # Where the last tier that ran had got to when a stop cut it (words of its
    # base list, the cracker's own resume position). The drain records it per
    # account, and the next run of that pass continues from it.
    last_restore_point = 0
    total_hashes = _distinct_hash_lines(runtime.hash_file)
    # C1 — per-account context tier (spec 2026-11-18 §11.5/§11.7). Runs FIRST,
    # for salted modes only: each account is cracked against its own context
    # list (the services it runs, its own name, its site, the organisation's
    # words, its dates) before the generic ladder. Recovered accounts are kept
    # out of the generic tiers by the same all_matches dedup.
    # The reuse pass leads the job: the passwords the engagement already holds
    # (and their patterns rolled to each account's date) before any list.
    reuse = _run_recovered_pass(runtime)
    if reuse is not None and reuse.ran:
        ran_methods.append(RECOVERED_TIER_NAME)
        reuse_new = {u: s for u, s in reuse.recovered.items() if s and u not in all_matches}
        for user in _persist_matches(runtime, reuse_new) if reuse_new else []:
            all_matches[user] = reuse_new[user]
            if user not in reuse.tier_by_account:
                # Read back from the pot, not recovered by the reuse pass.
                continue
            cracked_methods[user] = RECOVERED_TIER_NAME
            if not first_wordlist:
                first_wordlist = RECOVERED_TIER_NAME
                first_method = RECOVERED_TIER_NAME
    from adscan_internal.services.credential_harvest_record import (  # noqa: PLC0415
        CAPTURE_SHARE_DOCUMENT,
    )

    # The per-account context pass builds candidates from an account's own
    # name, services and site; a document's label is none of those.
    context = (
        _run_context_account_pass(runtime)
        if runtime.capture_origin != CAPTURE_SHARE_DOCUMENT
        and not (total_hashes and len(all_matches) >= total_hashes)
        else None
    )
    if context is not None:
        c1_new = {u: s for u, s in context.recovered.items() if s and u not in all_matches}
        for user in _persist_matches(runtime, c1_new) if c1_new else []:
            all_matches[user] = c1_new[user]
            # A template hit inside C1 is reuse, credited as such by C1 itself.
            cracked_methods[user] = (
                context.tier_by_account.get(user) or _CONTEXT_ACCOUNT_METHOD
            )
            if not first_wordlist:
                first_wordlist = _CONTEXT_ACCOUNT_METHOD
                first_method = _CONTEXT_ACCOUNT_METHOD
    for idx, (wordlist, rules_path) in enumerate(runtime.tiers):
        if total_hashes and len(all_matches) >= total_hashes:
            break
        if runtime._stop.is_set():
            break
        if not os.path.exists(wordlist):
            continue
        last_method = _method_label(wordlist, rules_path)
        estimate = (
            runtime._tier_estimates[idx] if idx < len(runtime._tier_estimates) else None
        )
        tiers_ran += 1
        tier_sources: dict[str, dict] = {}
        tier_found: list[frozenset] = []
        # A pass that handed the one cracking device back to a crack the scan
        # flow was waiting on walked no candidate set, so the tier is RE-RUN
        # once the flow is done with the device rather than credited as a pass
        # the hashes held against. The re-run waits inside the pass seam
        # (``wait_for_scan_flow_clear``), so this loop never spins.
        matches: dict = {}
        cut_short_by_device = False
        # Where this tier starts: its queued resume position, then, after it
        # gave the device back to the scan flow, the position it had reached
        # (same pass, same hash file, so nothing is skipped for any hash).
        tier_skip = int(runtime._tier_skips[idx] or 0) if idx < len(runtime._tier_skips) else 0
        tier_file = (
            runtime._tier_hash_files[idx] if idx < len(runtime._tier_hash_files) else None
        ) or runtime.hash_file
        unavailable_attempts = 0
        yields_this_tier = 0
        while True:
            device_events: list[str] = []
            tier_sources = {}
            tier_found = []
            runtime._current_tier_index = idx
            runtime._begin_tier(last_method, estimate)
            try:
                matches = _run_hashcat_tier(
                    runtime.shell,
                    tier_file,
                    wordlist,
                    runtime.mode,
                    rules_path=rules_path,
                    status_sink=runtime._on_tier_status,
                    slot_state_sink=runtime._on_slot_state,
                    background=runtime.background,
                    failure_sink=failed_tiers.append,
                    source_sink=tier_sources.update,
                    found_sink=tier_found.append,
                    # Stopping the job stops the pass it is in, not only the
                    # ladder between tiers: the stop is what ends this retry
                    # loop, and the cracker flushes its potfile on the way out.
                    abort_check=runtime._stop.is_set,
                    device_sink=device_events.append,
                    # Resume an earlier cut-short run of this exact pass. Only
                    # passed when there is a position to resume from.
                    **({"skip_words": tier_skip} if tier_skip else {}),
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                matches = {}
            if not device_events:
                break
            tier_skip = max(tier_skip, runtime.tier_restore_point())
            if DEVICE_YIELDED in device_events:
                yields_this_tier += 1
                runtime._on_device_yield(last_method)
            else:
                unavailable_attempts += 1
            if runtime._stop.is_set() or unavailable_attempts >= _TIER_DEVICE_ATTEMPTS:
                cut_short_by_device = True
                print_info_debug(
                    f"crack-tier: {last_method} cut short after giving the cracking "
                    f"device to the scan flow {yields_this_tier} time(s) and finding it "
                    f"unavailable {unavailable_attempts} time(s) "
                    f"({'stopped' if runtime._stop.is_set() else 'device unavailable'})"
                )
                break
            print_info_debug(
                f"crack-tier: {last_method} resumes from position {tier_skip} once "
                "the cracking device is free"
            )
        if cut_short_by_device:
            device_cut_tiers.append(last_method)
        else:
            # Only a tier that walked its candidate set is recorded as having
            # run: the credential-testing coverage reads this list to say which
            # passes a hash was tested against, and a pass cut short never
            # earned that claim.
            ran_methods.append(last_method)
            ran_tiers.append((wordlist, rules_path, tier_file))
            last_restore_point = max(runtime.tier_restore_point(), tier_skip)
        # A tier that recovers some hashes settles only those: the stronger
        # tiers still run for the rest (the potfile keeps a recovered hash out of
        # them), and the job ends once every hash is recovered or the ladder is
        # walked. Only the users this tier recovered for the first time are
        # persisted, so a later tier's potfile read never re-adds one.
        new_matches = {
            user: secret
            for user, secret in (matches or {}).items()
            if secret and user not in all_matches
        }
        newly_cracked = _persist_matches(runtime, new_matches) if new_matches else []
        # The John fallback reports no found set: everything it read is its own.
        found_by_tier: frozenset = tier_found[-1] if tier_found else frozenset()
        for user in newly_cracked:
            all_matches[user] = new_matches[user]
            if tier_found and str(user).strip().casefold() not in found_by_tier:
                # Already in the pot when this tier began: harvested, not credited.
                continue
            cracked_methods[user] = last_method
            if tier_sources.get(user):
                cracked_sources[user] = tier_sources[user]
            if not first_wordlist:
                first_wordlist = os.path.basename(wordlist)
                first_method = last_method
        if total_hashes and len(all_matches) >= total_hashes:
            break
    if all_matches:
        cracked_users = list(all_matches)
        runtime.cracked = len(cracked_users)
        primary = runtime.user if runtime.user in cracked_users else cracked_users[0]
        extra = len(cracked_users) - 1
        summary = f"Cracked {label} for {mark_sensitive(primary, 'user')}"
        if extra > 0:
            summary += f" (+{extra} more)"
        # A BACKGROUND crack did NOT add_credential — carry the recovered
        # secret(s) to the foreground so the harvest record (and the
        # operator's scan-end activation) can use them. Cleartext at rest
        # in the workspace registry, exactly like domains_data; never
        # printed (the cracking notification line omits it).
        detail = {
            "status": "cracked",
            "user": primary,
            "users": cracked_users,
            "domain": runtime.domain,
            "wordlist": first_wordlist,
            "method": first_method,
            # The tier that recovered each user, for the context attribution.
            "methods": dict(cracked_methods),
            # The published list each recovery came from (tokens only).
            "sources": dict(cracked_sources),
            # Every tier that ran, so a tier that ran and found nothing is not
            # mistaken for one that never ran (the Kaonashi tier's coverage).
            "ran_methods": list(ran_methods),
            "ran_tiers": [[w, r, f] for w, r, f in ran_tiers],
            # A stop ended the ladder early: the last tier that ran did not
            # finish, so the credential testing coverage records it as cut
            # short rather than as a pass the hash held against. A tier the
            # scan flow took the cracking device from counts the same way: it
            # walked no candidate set either.
            "stopped": bool(runtime._stop.is_set() or device_cut_tiers),
            # How far the last tier had walked when a stop cut it, so the next
            # run of that pass resumes there instead of starting over.
            "restore_point": last_restore_point if runtime._stop.is_set() else 0,
            # Keyed fingerprints of the spray-queue candidates the reuse pass
            # ran in full (never a password); the drain records them.
            "covered_candidates": dict(runtime.covered_candidates),
            "mode": runtime.mode,
            "capture_origin": runtime.capture_origin,
            "version": runtime.ntlm_version,
            "max_effort": runtime.max_effort,
            "hash_file": runtime.hash_file,
        }
        if runtime.background:
            detail["secret"] = str(all_matches.get(primary) or "")
            detail["secrets"] = {u: str(all_matches.get(u) or "") for u in cracked_users}
        candidates = (
            CANDIDATES_COMPLETE
            if (total_hashes and len(all_matches) >= total_hashes)
            or not (runtime._stop.is_set() or device_cut_tiers or failed_tiers)
            else CANDIDATES_INCOMPLETE
        )
        detail["candidates"] = candidates
        detail.update(runtime._yield_detail())
        runtime._end_tier()
        # Terminal emit: ``terminal=True`` transitions the job to a terminal
        # registry state at the sink, so a finished crack LEAVES
        # ``registry.active()`` instead of lingering as "running".
        runtime._emit_terminal_result(
            JobResult(
                job_id=runtime.job_id,
                kind="cracking",
                scope=runtime.user,
                summary=summary,
                detail=detail,
                terminal=True,
                state=ladder_terminal_state(candidates=candidates, engine_failed=False),
            )
        )
        return
    runtime._end_tier()
    # Terminal emit: every tier is exhausted with no match — the ladder is done.
    # ``terminal=True`` marks the job terminal at the sink (same rationale as the
    # cracked emit above), so an uncracked crack does not linger in active().
    # Not one tier walked its candidate set: every tier that got a turn either
    # ended in an error or had the cracking device taken by the scan flow. The
    # hashes were never tested, and reporting that as a test that found nothing
    # is the false negative this whole verdict exists to prevent.
    never_tested = tiers_ran > 0 and (len(failed_tiers) + len(device_cut_tiers)) >= tiers_ran
    summary = f"{label} for {mark_sensitive(runtime.user, 'user')} not cracked"
    if never_tested:
        cause = (
            "the scan needed the cracking device"
            if device_cut_tiers and not failed_tiers
            else "the password-recovery run ended in an error"
        )
        summary = (
            f"{label} for {mark_sensitive(runtime.user, 'user')} not tested: {cause}"
        )
    detail = {
        "status": "uncracked",
        "user": runtime.user,
        "domain": runtime.domain,
        "ran_methods": list(ran_methods),
        "ran_tiers": [[w, r, f] for w, r, f in ran_tiers],
        "stopped": bool(runtime._stop.is_set() or device_cut_tiers),
        "restore_point": last_restore_point if runtime._stop.is_set() else 0,
        "covered_candidates": dict(runtime.covered_candidates),
        "method": last_method,
        "mode": runtime.mode,
        "capture_origin": runtime.capture_origin,
        "version": runtime.ntlm_version,
        "max_effort": runtime.max_effort,
        "hash_file": runtime.hash_file,
    }
    if never_tested:
        detail["engine_failed"] = True
    candidates = (
        CANDIDATES_INCOMPLETE
        if (runtime._stop.is_set() or device_cut_tiers or failed_tiers)
        else CANDIDATES_COMPLETE
    )
    if candidates == CANDIDATES_INCOMPLETE and not never_tested:
        # Some tiers ran, but the ladder ended before trying every candidate:
        # "not cracked" alone would read as a password that held.
        summary = (
            f"{label} for {mark_sensitive(runtime.user, 'user')} not cracked; "
            "stopped before trying every candidate"
        )
    detail["candidates"] = candidates
    detail.update(runtime._yield_detail())
    runtime._emit_terminal_result(
        JobResult(
            job_id=runtime.job_id,
            kind="cracking",
            scope=runtime.user,
            summary=summary,
            detail=detail,
            terminal=True,
            state=ladder_terminal_state(
                candidates=candidates,
                engine_failed=bool(never_tested and failed_tiers and not device_cut_tiers),
            ),
        )
    )
