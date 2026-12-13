from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from typing import Any

from adscan_core.lab_context import normalize_lab_name, normalize_lab_provider
from adscan_internal.workspaces.io import write_json_file
from adscan_internal.workspaces.paths import workspace_variables_path


@dataclass(frozen=True)
class WorkspacePaths:
    """Resolved paths for a workspace."""

    root: str
    variables_json: str


def ensure_workspaces_dir(workspaces_dir: str) -> None:
    """Ensure the workspaces directory exists."""
    os.makedirs(workspaces_dir, exist_ok=True)


def list_workspaces(workspaces_dir: str) -> list[str]:
    """List workspace names under the workspaces directory."""
    if not os.path.exists(workspaces_dir):
        return []
    return sorted(
        [
            entry
            for entry in os.listdir(workspaces_dir)
            if os.path.isdir(os.path.join(workspaces_dir, entry))
            and not entry.startswith(".")
        ]
    )


def resolve_workspace_paths(workspaces_dir: str, workspace_name: str) -> WorkspacePaths:
    """Resolve key paths for a workspace."""
    root = os.path.join(workspaces_dir, workspace_name)
    return WorkspacePaths(root=root, variables_json=workspace_variables_path(root))


def create_workspace_dir(workspaces_dir: str, workspace_name: str) -> WorkspacePaths:
    """Create a workspace directory and return its resolved paths."""
    ensure_workspaces_dir(workspaces_dir)
    paths = resolve_workspace_paths(workspaces_dir, workspace_name)
    os.makedirs(paths.root, exist_ok=False)
    return paths


def _report_execution_workspaces_in_use(kept: object) -> None:
    """Tell the operator which execution workspaces were kept, and why.

    A hidden ``.run_*`` directory a scan is still writing into is never removed
    from under the running engine. That decision has to be VISIBLE: a silent
    skip would leave the operator believing the end-of-engagement delete was
    complete when a full copy of the engagement is still on disk.
    """
    names = [str(name) for name in kept] if isinstance(kept, (list, tuple)) else []
    if not names:
        return
    from adscan_core.rich_output import print_instruction, print_warning  # noqa: PLC0415
    from adscan_core.sensitive import mark_sensitive  # noqa: PLC0415

    listed = ", ".join(mark_sensitive(name, "workspace") for name in names)
    print_warning(
        f"{len(names)} scan working director{'y' if len(names) == 1 else 'ies'} "
        f"of this workspace could not be removed because a scan still appears "
        f"to be writing into them: {listed}"
    )
    print_instruction(
        "They still hold this engagement's data. Let that scan finish, then "
        "delete the workspace again to remove them."
    )


def _close_graph_stores_under(root: str) -> None:
    """Close every graph store this process holds under ``root`` before a delete.

    An open store whose directory is deleted keeps writing into an unlinked
    database (``graph_runtime.close_graph_stores_under``). Best-effort: a delete
    never fails on it.
    """
    try:
        from adscan_internal.services.graph_runtime import (  # noqa: PLC0415
            close_graph_stores_under,
        )

        close_graph_stores_under(root)
    except Exception:  # noqa: BLE001 - best-effort; never block the delete
        pass


def delete_workspace_dir(workspaces_dir: str, workspace_name: str) -> WorkspacePaths:
    """Delete a workspace and everything ADscan keeps about it elsewhere.

    The directory holds the engagement (credentials, graph, reports, logs); the
    artifacts kept outside it and keyed to it are removed too, so deleting the
    workspace leaves nothing of the client's environment behind: its lock file,
    the targeted cracking wordlists of domains no other workspace holds, its
    lines in the pre-workspace REPL history, and the hidden ``.run_*`` execution
    workspaces each of its scans wrote into (siblings of this directory, each
    holding a full copy of the engagement). See
    ``adscan_core.workspace_residue``. When a web console is installed on this
    machine, its database records of the workspace are removed too, through a
    notice the console acts on (``adscan_core.console_deletion_notice``).
    """
    from adscan_core.workspace_residue import (  # noqa: PLC0415
        purge_workspace_residue,
        workspace_domains,
    )

    # Whatever this process logs from here on (in another workspace's logs,
    # the dev trace, the outside-workspace log) names a token, never the
    # workspace that is going away.
    from adscan_core.telemetry import forget_workspace_name  # noqa: PLC0415

    forget_workspace_name(workspace_name)
    paths = resolve_workspace_paths(workspaces_dir, workspace_name)
    domains = workspace_domains(paths.root)
    _close_graph_stores_under(paths.root)
    # Ticket and password-recovery files this process holds in memory for the
    # workspace (appliance) go with it, unsealed copies included.
    from adscan_core.workspace_runtime_files import discard as discard_runtime_files  # noqa: PLC0415

    discard_runtime_files(paths.root)
    shutil.rmtree(paths.root)
    purged = purge_workspace_residue(
        workspace_name,
        workspace_root=paths.root,
        domains=domains,
        workspaces_dir=workspaces_dir,
    )
    _report_execution_workspaces_in_use(purged.get("execution_workspaces_in_use"))
    _notify_console_of_deletion(workspaces_dir, workspace_name)
    return paths


def _notify_console_of_deletion(workspaces_dir: str, workspace_name: str) -> None:
    """Tell a web console on this machine to remove its records of the workspace.

    The console's database holds what it ingested from the workspace, and this
    process cannot reach it. When a console is installed it leaves a notice the
    console acts on, now if it is running or at its next start
    (``adscan_core.console_deletion_notice``). No console, no notice.
    """
    from adscan_core.console_deletion_notice import record_workspace_deletion  # noqa: PLC0415

    record_workspace_deletion(workspaces_dir, workspace_name)


def _release_workspace_logs() -> None:
    try:
        from adscan_core.logging_config import update_workspace_logging  # noqa: PLC0415

        update_workspace_logging(None)
    except Exception:  # noqa: BLE001 — best-effort; never block the delete
        pass


def trim_workspace_to_logs(workspace_dir: str) -> WorkspacePaths:
    """Remove everything from a workspace except its ``logs/`` folder.

    For a run that created its own workspace and FAILED: the logs are the only
    record of why, so they stay, inside the workspace, and nothing else does
    (credentials, hashes, graph, reports). The operator deletes the workspace
    once the logs are read, which also clears its residue elsewhere.
    """
    from adscan_core.workspace_residue import (  # noqa: PLC0415
        purge_workspace_residue,
        workspace_domains,
    )

    _release_workspace_logs()
    root = os.path.abspath(workspace_dir)
    workspaces_dir, name = os.path.dirname(root), os.path.basename(root)
    domains = workspace_domains(root)
    _close_graph_stores_under(root)
    for entry in os.listdir(root):
        if entry == "logs":
            continue
        target = os.path.join(root, entry)
        if os.path.isdir(target) and not os.path.islink(target):
            shutil.rmtree(target)
        else:
            os.remove(target)
    purge_workspace_residue(
        name, workspace_root=root, domains=domains, workspaces_dir=workspaces_dir
    )
    return resolve_workspace_paths(workspaces_dir, name)


def delete_workspace_at(workspace_dir: str) -> WorkspacePaths:
    """Delete the workspace at ``workspace_dir`` (the end of an ephemeral run).

    For a run that created its own workspace (``ci``, ``execute``, ``doctor``):
    the log files are released first (a file with an open handle cannot be
    deleted on Windows, and every later line must stop going to it), then the
    workspace goes through :func:`delete_workspace_dir`, residue included.
    """
    _release_workspace_logs()
    root = os.path.abspath(workspace_dir)
    return delete_workspace_dir(os.path.dirname(root), os.path.basename(root))


def finish_ephemeral_workspace(
    workspace_dir: str, *, failed: bool, keep_failure_logs: bool = True
) -> str:
    """End-of-run disposal of a workspace a run created for itself.

    A successful run deletes it. A failed run keeps only its ``logs/`` (see
    :func:`trim_workspace_to_logs`) so the operator can see why it failed, and
    is told where they are and how to remove them, unless the caller says its
    output already is the record (``keep_failure_logs=False``: a connection
    check, whose matrix or JSON document says what failed).

    Either way the workspace is RETIRED for the rest of the process
    (:func:`adscan_core.workspace_freeze.retire_workspace`): the shutdown that
    follows (autosave, change-ledger flush, graph export) must not write the
    deleted directory back.

    Returns:
        ``"deleted"`` or ``"kept_logs"``.
    """
    from adscan_core.workspace_freeze import retire_workspace  # noqa: PLC0415

    if not failed or not keep_failure_logs:
        delete_workspace_at(workspace_dir)
        retire_workspace(workspace_dir)
        return "deleted"
    trim_workspace_to_logs(workspace_dir)
    retire_workspace(workspace_dir)
    from adscan_core.rich_output import print_instruction, print_warning  # noqa: PLC0415
    from adscan_core.sensitive import mark_sensitive  # noqa: PLC0415

    root = os.path.abspath(workspace_dir)
    name = mark_sensitive(os.path.basename(root), "workspace")
    from adscan_core.ephemeral_workspace import (  # noqa: PLC0415
        UNDECLARED_RETENTION_SECONDS,
        is_ephemeral_workspace_name,
    )

    if is_ephemeral_workspace_name(os.path.basename(root)):
        # A hidden throwaway is in no workspace list, so it cannot be deleted
        # by name from the shell: a later run removes it once it has sat idle.
        days = UNDECLARED_RETENTION_SECONDS // 86400
        print_warning(
            "The run failed: its logs are kept at "
            f"{mark_sensitive(os.path.join(root, 'logs'), 'path')} so you can see why. "
            f"They are removed automatically after {days} days without use."
        )
        return "kept_logs"
    print_warning(
        f"The run failed: workspace '{name}' was emptied except for its logs, "
        f"kept at {mark_sensitive(os.path.join(root, 'logs'), 'path')} so you can see why."
    )
    print_instruction(
        f"Delete it from the ADscan shell once you have read them: workspace delete {name}"
    )
    return "kept_logs"


def write_initial_workspace_variables(
    *,
    workspace_name: str,
    workspace_path: str,
    workspace_type: str | None,
    lab_provider: str | None = None,
    lab_name: str | None = None,
    lab_name_whitelisted: bool | None = None,
) -> dict[str, Any]:
    """Create and persist a new workspace variables.json file.

    This mirrors the historical schema in adscan.py and is safe to evolve behind
    a stable API for both CLI and future web orchestration.
    """
    variables: dict[str, Any] = {
        "hosts": None,
        "pdc": None,
        "pdc_hostname": None,
        "dcs": [],
        "interface": None,
        "username": None,
        "password": None,
        "domain": None,
        "domains": [],
        "dns": None,
        "hash": None,
        "myip": None,
        "myip_source": None,
        "base_dn": None,
        "current_workspace": workspace_name,
        "current_workspace_dir": workspace_path,
        "current_domain": None,
        "current_domain_dir": None,
        "domain_path": None,
        "auto": False,
        # Telemetry preference is left UNSET (no key) so a new workspace inherits
        # the global default live — it is not frozen to a boolean at creation,
        # which would let it shadow a later global change (opt-out or opt-in).
        "type": workspace_type,
        "lab_provider": normalize_lab_provider(lab_provider),
        "lab_name": normalize_lab_name(lab_name),
        "lab_name_whitelisted": lab_name_whitelisted,
        "lab_confirmation_state": "manual" if lab_provider or lab_name else None,
    }

    write_json_file(workspace_variables_path(workspace_path), variables)
    return variables


__all__ = [
    "WorkspacePaths",
    "create_workspace_dir",
    "delete_workspace_at",
    "finish_ephemeral_workspace",
    "trim_workspace_to_logs",
    "delete_workspace_dir",
    "ensure_workspaces_dir",
    "list_workspaces",
    "resolve_workspace_paths",
    "write_initial_workspace_variables",
]
