"""``adscan recover``: resume a workspace's password recovery in the foreground (PRO).

Spec ``2026-12-09-password-recovery-service.md`` section 9. A plain ``adscan ci``
never waits for its cracks: what they left untried stays in the workspace's job
store, and this command runs it (``services.password_recovery.recover``) inside
a scan-control long step, holding the workspace's engagement history because it
applies each recovery as it lands.

* ``--account NAME`` (repeatable) narrows the run; ``--effort`` raises the effort
  (never lowers it); ``--resume`` includes jobs someone stopped.
* ``--stop`` asks a running recovery of the workspace to stop; ``--status`` lists
  the jobs. Neither loads the workspace.

Exit codes: 0 every selected job settled, 3 jobs left (stopped or cut short),
2 a user error or a refusal, 1 a failure. PRO only
(``adscan_core.cli_catalog.PRO_ONLY_COMMANDS``); the REPL verb ``recover`` is
the Community way to resume in a session.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from adscan_core import password_recovery_store as prs
from adscan_core import telemetry
from adscan_core.engagement_history_lock import (
    HOLDER_PASSWORD_RECOVERY,
    EngagementHistoryBusy,
    claim_engagement_history,
)
from adscan_core.paths import get_workspaces_dir
from adscan_core.rich_output import (
    mark_sensitive,
    print_error,
    print_exception,
    print_info,
    print_table,
)
from adscan_internal.cli.enterprise_license_gate import ensure_license_allows_new_scan

_EFFORTS = prs.EFFORT_ORDER


def add_recover_subparser(subparsers: Any) -> argparse.ArgumentParser:
    """Register the container ``adscan recover`` subparser (RECOVER_PASSTHROUGH)."""
    parser = subparsers.add_parser(
        "recover",
        help="Resume the password recovery a scan left in a workspace.",
        description=(
            "Run the password recovery a scan left untried in a workspace, in the foreground, "
            "until every wordlist and rule of its effort has been tried or you stop it. Each "
            "recovered password is applied to the workspace as it lands. Exits 0 when nothing "
            "is left, 3 when accounts are left to try."
        ),
    )
    parser.add_argument("--workspace", "-w", default="", metavar="NAME", help="Workspace name. Required.")
    parser.add_argument(
        "--account", action="append", default=[], dest="accounts", metavar="NAME",
        help="Only this account. Repeatable.",
    )
    parser.add_argument(
        "--effort", choices=_EFFORTS, default="",
        help="Raise the effort of the selected accounts (never lowers it).",
    )
    parser.add_argument("--resume", action="store_true", help="Include accounts whose recovery was stopped.")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--stop", action="store_true", help="Ask a running recovery of this workspace to stop.")
    action.add_argument("--status", action="store_true", help="List the workspace's recovery jobs.")
    # The platform's password recovery service (a systemd unit on the appliance,
    # the compose service ``recovery`` in the PRO console) starts the engine with
    # this; a person never types it, so it stays out of the help.
    action.add_argument("--serve", action="store_true", help=argparse.SUPPRESS)
    return parser


def _store_shell(workspace: Path) -> Any:
    """A minimal stand-in carrying the workspace, for the store-only actions."""
    return argparse.Namespace(current_workspace_dir=str(workspace))


def _print_status(workspace: Path) -> None:
    from adscan_internal.services.password_recovery import recover as runner  # noqa: PLC0415

    rows = runner.status_rows(_store_shell(workspace))
    if not rows:
        print_info("This workspace has no password recovery jobs.")
        return
    from rich.table import Table  # noqa: PLC0415

    table = Table(title="Password recovery")
    for column in ("Domain", "Account", "Hash", "State", "Effort", "Tier 0"):
        table.add_column(column)
    for r in rows:
        table.add_row(
            mark_sensitive(r["domain"], "domain"),
            mark_sensitive(r["account"], "user"),
            r["kind"],
            r["state"] + (f" ({r['stop_reason']})" if r["stop_reason"] else ""),
            r["effort"] or "-",
            "yes" if r["tier0"] else "",
        )
    print_table(table)


def _prepare_shell(deps: Any, workspace: Path) -> Any:
    from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415
    from adscan_internal.workspaces.session import activate_workspace  # noqa: PLC0415

    shell = deps.create_shell(deps.console, deps.resolve_license_mode(False))
    shell.session_command_type = "recover"
    if is_non_interactive():
        from adscan_internal.services.scan_controls import stamp_unattended_entry  # noqa: PLC0415

        stamp_unattended_entry(shell, "recover")
        shell.auto = True
    shell.ensure_workspaces_dir()
    activate_workspace(shell, workspaces_dir=shell.workspaces_dir, workspace_name=workspace.name)
    shell.load_workspace_data(str(workspace))
    return shell


def run_recover_command(args: argparse.Namespace, deps: Any) -> int:
    """``adscan recover`` (container). See the module docstring for the exit codes."""
    from adscan_internal.services.password_recovery import recover as runner  # noqa: PLC0415
    from adscan_internal.services.password_recovery import routing  # noqa: PLC0415
    from adscan_internal.services.password_recovery import service  # noqa: PLC0415

    if getattr(args, "serve", False):
        return _run_service(deps)
    if not str(getattr(args, "workspace", "") or "").strip():
        print_error("Name the workspace: adscan recover -w <workspace>.")
        return 2
    workspace = get_workspaces_dir() / str(args.workspace)
    if not workspace.is_dir():
        print_error(f"No workspace named '{mark_sensitive(str(args.workspace), 'workspace')}'.")
        return 2
    if getattr(args, "stop", False):
        runner.request_stop(_store_shell(workspace))
        print_info("Asked the password recovery of this workspace to stop.")
        return 0
    if getattr(args, "status", False):
        _print_status(workspace)
        return 0
    if routing.service_owner_declared() or service.machine_lock_held():
        print_error(
            "The password recovery service runs this machine's cracks; it resumes the workspaces "
            "the platform manages on its own."
        )
        return 2
    if not ensure_license_allows_new_scan("recover"):
        from adscan_internal.cli.enterprise_license_gate import (  # noqa: PLC0415
            LICENSE_BLOCKED_EXIT_CODE,
        )

        return LICENSE_BLOCKED_EXIT_CODE
    try:
        claim = claim_engagement_history(workspace, holder=HOLDER_PASSWORD_RECOVERY)
    except EngagementHistoryBusy as exc:
        print_error(
            f"Password recovery did not start: {exc}. Run it again once that has finished."
        )
        return 2
    except OSError as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error("Password recovery did not start: the workspace's engagement history could not be locked.")
        return 1
    try:
        shell = _prepare_shell(deps, workspace)
        result = runner.run_store_recovery(
            shell,
            accounts=list(getattr(args, "accounts", None) or []),
            effort=str(getattr(args, "effort", "") or ""),
            resume=bool(getattr(args, "resume", False)),
        )
        runner.print_outcome(result)
        if result.recovered:
            print_info(
                "Generate the next report version with `adscan deliver -w "
                f"{mark_sensitive(workspace.name, 'workspace')}`."
            )
        return result.exit_code
    except Exception as exc:  # noqa: BLE001 - one command, one exit code
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error("Password recovery failed; what it had not finished stays in the workspace for the next run.")
        return 1
    finally:
        claim.release()


#: How often an idle service checks whether the crack-time measurement is due.
_CALIBRATION_CHECK_SECONDS = 900


def _make_calibrate(deps: Any) -> Any:
    """The service's lowest-priority work: the measurement of this machine (spec 5.4 step 5, 8.2).

    Two triggers. The console's Re-measure, which the platform's worker hands
    over as a request file (``cte.service_calibration_request``): run as soon as
    the service is idle. Otherwise one bounded pass when due (no measurement,
    a hardware change, or a chain with hash types left), checked at most every
    :data:`_CALIBRATION_CHECK_SECONDS` unless a chain is under way. The
    console's Stop arrives as the yield request with the operator reason: the
    pass ends and the measurement is recorded as stopped, never failed.
    """
    import time  # noqa: PLC0415

    from adscan_internal.services import crack_time_calibration as ctc  # noqa: PLC0415
    from adscan_core import crack_time_estimate as cte  # noqa: PLC0415
    from adscan_internal.services.password_recovery import service  # noqa: PLC0415

    last = {"at": None}

    def calibrate(stop_event: Any) -> None:
        now = time.monotonic()
        try:
            request = cte.service_calibration_request()
            status = cte.load_calibration_status() or {}
            chain_open = status.get("state") == cte.CALIBRATION_RUNNING and cte.calibration_passes_remaining(status)
            due = last["at"] is None or now - last["at"] >= _CALIBRATION_CHECK_SECONDS
            if request is None and not chain_open:
                if not due or status.get("state") == cte.CALIBRATION_RUNNING:
                    # Not due yet, or a one-shot measurement is under way elsewhere:
                    # two measurements on one device would both be wrong.
                    return
            last["at"] = now
            if request is not None:
                cte.clear_service_calibration_request()
                cte.clear_calibration_yield_request()
            elif cte.calibration_yield_reason() == cte.YIELD_REASON_OPERATOR:
                # A Stop with no pass running: the measurement stays stopped.
                cte.clear_calibration_yield_request()
                return
            shell = deps.create_shell(deps.console, deps.resolve_license_mode(False))
            ctc.run_crack_time_calibration(
                shell,
                if_needed=True,
                pass_seconds=float(service.QUANTUM_SECONDS),
                stop_check=stop_event.is_set,
                remeasure=bool((request or {}).get("remeasure")),
            )
            if cte.calibration_yield_reason() == cte.YIELD_REASON_OPERATOR:
                after = cte.load_calibration_status() or {}
                cte.clear_calibration_yield_request()
                cte.write_calibration_status(
                    cte.CALIBRATION_STOPPED,
                    message="The measurement was stopped before it finished.",
                    started_at=after.get("started_at"),
                )
        except Exception as exc:  # noqa: BLE001 - the measurement is best-effort; recovery goes on
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    return calibrate


def _run_service(deps: Any) -> int:
    """``adscan recover --serve``: the machine's password recovery service (spec 5.1)."""
    from adscan_internal.services.password_recovery import service  # noqa: PLC0415

    def make_shell(root: Path) -> Any:
        return _prepare_shell(deps, root)

    return service.serve(
        workspaces_dir=get_workspaces_dir(), make_shell=make_shell, calibrate=_make_calibrate(deps)
    )


def run_repl_recover(shell: Any, arg: str) -> None:
    """The REPL verb ``recover`` (Community): launch the workspace's open jobs in this session."""
    import shlex  # noqa: PLC0415

    from adscan_internal.services.password_recovery import recover as runner  # noqa: PLC0415

    parser = argparse.ArgumentParser(prog="recover", add_help=False)
    parser.add_argument("--account", action="append", default=[], dest="accounts")
    parser.add_argument("--effort", choices=_EFFORTS, default="")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--status", action="store_true")
    try:
        args = parser.parse_args(shlex.split(str(arg or "")))
    except (SystemExit, ValueError):
        print_error("Usage: recover [--account NAME ...] [--effort fast|balanced|thorough] [--resume] [--status]")
        return
    workspace = str(getattr(shell, "current_workspace_dir", "") or "")
    if not workspace:
        print_error("Select a workspace first.")
        return
    if args.status:
        _print_status(Path(workspace))
        return
    result = runner.run_store_recovery(
        shell, accounts=args.accounts, effort=args.effort, resume=args.resume, background=True
    )
    if not result.selected:
        print_info("There is no password recovery left to run in this workspace.")
        return
    print_info(
        f"Password recovery resumed in the background for {result.selected} "
        f"account{'s' if result.selected != 1 else ''}; each password recovered is applied here."
    )


__all__ = ["add_recover_subparser", "run_recover_command", "run_repl_recover"]
