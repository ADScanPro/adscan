"""REPL surface for the cracking hardware benchmark (``benchmark`` command).

Manual re-run path for the cracking-effort engine's benchmark cache -- see
``services/cracking_benchmark.py`` for the automatic lazy-fallback-on-first-
crack path, which every effort-aware consumer already goes through.
"""

from __future__ import annotations

from typing import Any, Optional

from rich.table import Table
from rich.text import Text

from adscan_core import telemetry
from adscan_internal import get_console, print_error, print_info, print_success
from adscan_internal.rich_output import BRAND_COLORS
from adscan_internal.services.cracking_benchmark import (
    BENCHMARK_MODES,
    get_or_run_benchmark,
)
from adscan_core.rich_output import print_exception

# Human-readable label for each hashcat mode ADscan benchmarks -- keeps the
# table readable without forcing the operator to memorize hashcat mode IDs.
_MODE_LABELS: dict[str, str] = {
    "5600": "NetNTLMv2",
    "5500": "NetNTLMv1",
    "13100": "Kerberoast",
    "18200": "AS-REP Roasting",
    "1000": "NT (directory hash)",
}


def _format_rate(value: float | None) -> str:
    """Render a measured H/s rate, or 'n/a' when the device class was not measured."""
    if not value:
        return "n/a"
    return f"{value:,.0f} H/s"


def _format_ratio(gpu: float | None, cpu: float | None) -> str:
    """Render the GPU/CPU speed-up ratio, or 'n/a' when either side is missing."""
    if not gpu or not cpu:
        return "n/a"
    return f"{gpu / cpu:,.1f}x"


def build_benchmark_table(rates: dict[str, dict[str, float]] | None) -> Table:
    """Build the per-mode GPU vs CPU hardware benchmark table.

    Pure function (no I/O, no printing) so it is directly unit-testable: given
    a benchmark rates dict shaped like
    ``services.cracking_benchmark.get_or_run_benchmark``'s return value,
    returns a Rich ``Table`` ready to render via ``get_console().print(table)``.
    A ``None``/empty ``rates`` still returns a table with every cell set to
    'n/a' -- callers decide separately whether to print an error instead of
    the table (see ``handle_benchmark_command``).
    """
    table = Table(
        title=Text("Cracking Hardware Benchmark", style=f"bold {BRAND_COLORS['info']}"),
        show_header=True,
        header_style=f"bold {BRAND_COLORS['info']}",
        show_lines=False,
    )
    table.add_column("Mode", style="bold")
    table.add_column("GPU H/s", justify="right")
    table.add_column("CPU H/s", justify="right")
    table.add_column("GPU/CPU ratio", justify="right", style="dim")

    rates = rates or {}
    for mode in BENCHMARK_MODES:
        row = rates.get(mode) or {}
        gpu = row.get("gpu")
        cpu = row.get("cpu")
        label = _MODE_LABELS.get(mode, mode)
        table.add_row(
            f"{mode} ({label})",
            _format_rate(gpu),
            _format_rate(cpu),
            _format_ratio(gpu, cpu),
        )
    return table


def show_crack_time_estimates(shell: Any) -> None:
    """Print the crack-time table (mode x effort level) for this machine.

    Reads the set the last calibration wrote (a changed machine reads
    stale). Runs no hashcat.
    """
    from adscan_core import crack_time_estimate as cte  # noqa: PLC0415
    from adscan_internal.cli.crack_time_table import (  # noqa: PLC0415
        build_crack_time_renderable,
    )
    from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
        shell_wordlist_profile,
        wordlist_profile,
    )

    estimate_set = cte.load_estimate_set()
    try:
        profile = wordlist_profile(shell_wordlist_profile(shell))
    except Exception:  # noqa: BLE001 -- no active policy: the audit wordlist
        profile = cte.WORDLIST_REAL_WORLD
    view = cte.crack_time_view(
        estimate_set,
        wordlist_profile=profile,
        status=cte.load_calibration_status(),
        host_gpu=cte.load_host_gpu_observation(),
    )
    get_console().print(build_crack_time_renderable(view))
    if estimate_set is None:
        print_info(
            "Run `benchmark calibrate` to measure this machine (about half an hour, "
            "in the background)."
        )


def start_crack_time_calibration(
    shell: Any, *, if_needed: bool = False, pass_minutes: Optional[int] = None, remeasure: bool = False
) -> None:
    """Measure this machine for the crack-time estimates.

    Interactive: a background job (the scan and the prompt never wait); the
    result is announced at the next prompt. Non-interactive (``adscan execute
    benchmark -- calibrate``, the platform's worker): runs to completion here,
    because the process ends when the verb returns.

    ``pass_minutes``: one bounded pass of a chained measurement (the appliance's
    automatic one, whose worker runs the next pass). Unattended only: in the
    REPL the measurement already runs in the background and holds nothing up.
    """
    from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415

    if is_non_interactive(shell):
        from adscan_internal.services.crack_time_calibration import (  # noqa: PLC0415
            run_crack_time_calibration,
        )

        if pass_minutes:
            print_info(
                f"Measuring this machine for the crack-time estimates, one pass of at "
                f"most {int(pass_minutes)} minutes (any real crack goes first)..."
            )
        else:
            print_info(
                "Measuring this machine for the crack-time estimates (about half an "
                "hour; any real crack goes first)..."
            )
        outcome = run_crack_time_calibration(
            shell,
            if_needed=if_needed,
            pass_seconds=float(pass_minutes) * 60 if pass_minutes else None,
            remeasure=bool(remeasure and pass_minutes),
        )
        if outcome.continues:
            # One pass of a chain ended with hash types left (its budget, or it
            # stepped aside for an assessment). Not a failure even when nothing
            # was measured yet: the platform's worker queues the next pass.
            print_info(outcome.message)
            return
        if outcome.ran and outcome.estimate_set is None:
            print_error(outcome.message)
            try:
                from adscan_internal.cli.execute import set_verb_exit_code  # noqa: PLC0415

                set_verb_exit_code(shell, 1)
            except Exception:  # noqa: BLE001 -- exit-code reporting is best-effort
                pass
            return
        if not outcome.complete:
            # Stopped part-way with hash types measured and saved. Not a
            # success and not a failure, so neither glyph, and exit 0: the
            # measured types are in use and running it again finishes the rest.
            print_info(outcome.message)
            return
        print_success(outcome.message)
        return

    from adscan_internal.services.background_jobs.crack_calibration_job import (  # noqa: PLC0415
        launch_crack_calibration_job,
    )

    if pass_minutes:
        print_info(
            "`--pass-minutes` bounds an unattended measurement; here it runs in the "
            "background without one, and holds nothing up."
        )
    _job_id, started = launch_crack_calibration_job(shell, if_needed=if_needed)
    if started:
        print_info(
            "Measuring this machine in the background (about half an hour). Keep "
            "working; the result appears at the prompt when it finishes. `benchmark "
            "estimates` shows the table."
        )
    else:
        print_info("A measurement of this machine is already running.")


def _pass_minutes_token(tokens: list[str]) -> tuple[Optional[int], bool]:
    """``--pass-minutes N`` / ``--pass-minutes=N`` -> ``(minutes, ok)``."""
    for index, token in enumerate(tokens):
        value: Optional[str] = None
        if token == "--pass-minutes":
            value = tokens[index + 1] if index + 1 < len(tokens) else ""
        elif token.startswith("--pass-minutes="):
            value = token.split("=", 1)[1]
        if value is None:
            continue
        try:
            minutes = int(value)
        except ValueError:
            return None, False
        return (minutes, True) if minutes > 0 else (None, False)
    return None, True


def handle_benchmark_command(shell: Any, args: str) -> None:
    """Usage: benchmark [refresh | estimates | calibrate [--if-needed] [--pass-minutes N] [--remeasure]]

    benchmark            Show the cached benchmark, running it once if none
                          exists yet (or if the cache is stale/fingerprint-
                          mismatched).
    benchmark refresh    Force a fresh measurement even if the cache is warm.
    benchmark estimates  Show how long each effort level takes per hash type
                          on this machine.
    benchmark calibrate  Re-measure this machine for those estimates, as a
                          background job (``--if-needed``: only when none
                          exists or the hardware, hashcat or driver changed,
                          or a stopped measurement left hash types to measure).
                          ``--pass-minutes N``: unattended, one pass of at most
                          N minutes of a measurement continued by later passes
                          (the platform's worker runs them); implies
                          ``--if-needed``. ``--remeasure`` (with
                          ``--pass-minutes``): the first pass of a re-measure
                          of every hash type, continued by later passes.
    """
    tokens = str(args or "").strip().lower().split()
    action = tokens[0] if tokens else ""
    if action in {"estimates", "estimate", "times"}:
        show_crack_time_estimates(shell)
        return
    if action in {"calibrate", "recalibrate", "measure"}:
        pass_minutes, ok = _pass_minutes_token(tokens[1:])
        if not ok:
            print_error("`--pass-minutes` takes a whole number of minutes greater than 0.")
            try:
                from adscan_internal.cli.execute import set_verb_exit_code  # noqa: PLC0415

                set_verb_exit_code(shell, 2)
            except Exception:  # noqa: BLE001 -- exit-code reporting is best-effort
                pass
            return
        start_crack_time_calibration(
            shell,
            if_needed="--if-needed" in tokens[1:] or pass_minutes is not None,
            pass_minutes=pass_minutes,
            remeasure="--remeasure" in tokens[1:],
        )
        return
    force = action in {"refresh", "force", "-f"}
    print_info(
        "Running the hashcat hardware benchmark (GPU + CPU, one pass per "
        "cracking mode)... this can take up to a couple of minutes."
        if force
        else "Checking the cracking hardware benchmark cache..."
    )

    try:
        rates = get_or_run_benchmark(shell, force=force)
    except Exception as exc:  # noqa: BLE001 -- a REPL command must never crash the shell
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(f"Benchmark failed: {exc}")
        return

    if not rates or not any(rates.get(mode) for mode in BENCHMARK_MODES):
        print_error(
            "Could not measure or load a hardware benchmark (no hashcat "
            "device rates available -- hashcat may not be installed, or no "
            "GPU/CPU backend responded). Cracking effort tiers will default "
            "to the safe 'fast' tier until this succeeds."
        )
        return

    print_success("Hardware benchmark ready:")
    get_console().print(build_benchmark_table(rates))

    has_gpu = any((rates.get(mode) or {}).get("gpu") for mode in BENCHMARK_MODES)
    if not has_gpu:
        print_info(
            "No GPU backend was detected -- rates above are CPU-only. "
            "Cracking effort tiers auto-downgrade the rule keyspace on "
            "CPU-only hardware to stay within each tier's time budget."
        )
