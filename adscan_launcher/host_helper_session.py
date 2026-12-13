"""Lifecycle of the ``adscan web up`` session host-helper (host side).

The interface ``adscan web`` (Task 10) and the PRO worker container (Task 8)
call. The shared contract (paths, marker, allowed operations, the read-only
status for the backend) is :mod:`adscan_core.host_helper_session`.

* :func:`start_session_helper` -- ``adscan web up``. Idempotent: a RUNNING
  session is reused without a prompt; a stale one is replaced. Otherwise one
  ``sudo`` prompt, in the terminal, starts a detached root helper that serves
  until ``adscan web down`` or the next reboot.
* :func:`session_helper_status` -- ``adscan web status`` and the worker. With
  ``probe=True`` it sends a signed ping with the session's scan token, so
  RUNNING means "a helper of this boot answered and holds the token".
* :func:`stop_session_helper` -- ``adscan web down``. Asks the helper to stop
  through the owner-only control channel (no second ``sudo``), restores the
  host clock if a scan left it stepped, and removes the marker.
* :func:`lease_for_run` -- the launcher's ``ci``/``execute`` path. Says whether
  this run reuses the session helper (and with which socket directory and
  token), spawns its own exactly as before, or runs without one.

Mounts for the worker container: ``<adscan home>`` at its identical host path
(the spec's W2 shape) and the socket directory the marker records, also at its
identical host path (it is short and outside the home, because ``sun_path``
holds 107 bytes; :func:`adscan_core.host_helper_session.session_socket_dir`).
A run reusing the session mounts that directory (``RunLease.socket_dir``, read
from the marker) at ``/run/adscan`` in its scan container, so the engine's
fixed ``/run/adscan/host-helper.sock`` is the session socket.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from adscan_core.host_helper_session import (
    CONTROL_TOKEN_FILENAME,
    HelperState,
    HelperStatus,
    MarkerError,
    SessionMarker,
    SessionMode,
    SessionPaths,
    current_boot_id,
    default_session_paths,
    marker_status,
    read_marker,
    session_mode_from_env,
    session_supported,
    socket_path_is_valid,
)

#: Launcher commands that reuse a running session helper from a terminal
#: (``auto`` mode). Interactive ``start`` keeps its own helper: it needs the
#: desktop operations a session helper does not serve.
SESSION_REUSE_COMMANDS: frozenset[str] = frozenset({"ci", "execute"})

_READY_TIMEOUT_SECONDS = 8.0
_STOP_TIMEOUT_SECONDS = 10.0
_PING_TIMEOUT_SECONDS = 2.0
_SUDO_TIMEOUT_SECONDS = 180


class LeaseKind(str, Enum):
    """How one launcher run gets its host-helper."""

    #: Use the running session helper: no spawn, no prompt.
    REUSE = "reuse"
    #: Spawn a per-run helper through ``sudo``, as every terminal run did.
    SPAWN = "spawn"
    #: Worker mode with no usable session helper: run without one (the engine
    #: falls back to the in-memory Kerberos offset; PKINIT needs the helper).
    WITHOUT = "without"


@dataclass(frozen=True)
class RunLease:
    """The decision :func:`lease_for_run` returns to the launcher."""

    kind: LeaseKind
    status: HelperStatus
    #: Host directory to mount at ``/run/adscan`` (``REUSE`` only).
    socket_dir: Path | None = None
    #: Token the scan container signs its requests with (``REUSE`` only).
    scan_token: str = ""


# ── private helpers ──────────────────────────────────────────────────────────


def reclaim_empty_foreign_dir(path: Path) -> bool:
    """Remove ``path`` when it is an EMPTY directory another user created in a directory we own.

    After a reboot Docker restarts the console's containers before the operator
    runs ``adscan web up`` and, with a bind mount whose source is missing,
    creates it as root. Nothing of ours is in such a directory, and removing an
    entry needs only write access to its parent, so no privilege is involved.
    Every property is proven first: a real directory (never a symlink), not
    ours, empty, and its parent is ours and closed to others, so we only ever
    remove a name inside a place we alone control. Returns True when removed.
    """
    try:
        st = os.lstat(path)
        parent = os.lstat(path.parent)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid == os.getuid():
        return False
    if parent.st_uid != os.getuid() or parent.st_mode & 0o022:
        return False
    try:
        if os.listdir(path):
            return False
        os.rmdir(path)
    except OSError:
        return False
    return True


def _ensure_private_dir(path: Path) -> None:
    """Create ``path`` 0700, and refuse one that is a symlink or not ours.

    The root helper re-checks the same properties before it binds anything. An
    empty directory a container runtime left root-owned is recovered first
    (:func:`reclaim_empty_foreign_dir`); one that holds something is refused
    with what to do about it.
    """
    reclaim_empty_foreign_dir(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise OSError(f"{path} is not a directory")
    if st.st_uid != os.getuid():
        raise OSError(
            f"{path} is not owned by the current user and is not empty; "
            f"check it holds nothing of yours, then remove it (sudo rm -r {path}) and run `adscan web up` again"
        )
    if st.st_mode & 0o077:
        os.chmod(path, 0o700)


def _control_token_path(paths: SessionPaths) -> Path | None:
    """Where the control token lives: outside ``<adscan home>``, owner-only.

    The worker container mounts ``<adscan home>``; the operator's runtime
    directory (``$XDG_RUNTIME_DIR``, a per-user tmpfs) is not mounted, so a
    process in the worker can use the session but cannot stop it. ``None`` when
    no such place exists: ``stop`` then falls back to ``sudo kill``.
    """
    home_key = hashlib.sha256(str(paths.root.resolve()).encode()).hexdigest()[:12]
    name = f"{CONTROL_TOKEN_FILENAME}.{home_key}"
    runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    candidates = []
    if runtime:
        candidates.append(Path(runtime))
    candidates.append(Path.home() / ".local" / "state" / "adscan")
    adscan_home = paths.root.parent.parent.resolve()
    for base in candidates:
        try:
            resolved = base.resolve()
        except OSError:
            continue
        if resolved == adscan_home or adscan_home in resolved.parents:
            continue
        return base / name
    return None


def _write_control_token(paths: SessionPaths, token: str) -> None:
    target = _control_token_path(paths)
    if target is None:
        return
    try:
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = target.with_name(target.name + f".{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.write(fd, token.encode())
        finally:
            os.close(fd)
        os.replace(tmp, target)
    except OSError:
        return


def _read_control_token(paths: SessionPaths) -> str:
    target = _control_token_path(paths)
    if target is None:
        return ""
    try:
        st = os.lstat(target)
        if stat.S_ISLNK(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            return ""
        return target.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _remove_control_token(paths: SessionPaths) -> None:
    target = _control_token_path(paths)
    if target is not None:
        try:
            target.unlink()
        except OSError:
            pass


def _remove_session_files(paths: SessionPaths, marker: SessionMarker | None = None) -> None:
    """Remove the marker and the socket (operator-owned; audit and log are kept).

    The socket is the one ``marker`` recorded when there is one (it may not be
    where a new session would bind), and the default place otherwise.
    """
    targets = [paths.marker, paths.socket]
    if marker is not None and socket_path_is_valid(marker.socket):
        targets.append(Path(marker.socket))
    for path in targets:
        try:
            if os.path.lexists(path):
                path.unlink()
        except OSError:
            pass


def _pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _probe(paths: SessionPaths, marker: SessionMarker) -> bool:
    """A signed ping with the marker's scan token: True when the helper answers it."""
    from adscan_launcher.host_privileged_helper import (  # noqa: PLC0415
        HostHelperError,
        host_helper_client_request,
    )

    try:
        live = paths.with_marker_socket(marker)
    except MarkerError:
        return False
    if not live.socket.exists():
        return False
    try:
        resp = host_helper_client_request(
            str(live.socket),
            op="ping",
            payload={},
            timeout_seconds=_PING_TIMEOUT_SECONDS,
            token=marker.scan_token,
        )
    except (HostHelperError, OSError):
        return False
    return bool(resp.ok)


def _resolve_self_executable() -> str:
    try:
        candidate = Path(sys.argv[0]).expanduser()
        if candidate.is_file():
            return str(candidate.resolve())
    except (OSError, IndexError):
        pass
    return shutil.which("adscan") or "adscan"


def _session_helper_argv(paths: SessionPaths) -> list[str]:
    """The root helper's command line, before the ``sudo`` prefix.

    Mirrors the per-run helper launch: a Python install runs an inline import
    with ``PYTHONPATH`` pointing at this package (root may not see the
    operator's site-packages); a frozen binary runs its own hidden subcommand.
    No secret is ever placed on the command line (``/proc/*/cmdline`` is world
    readable); the tokens travel in the environment ``sudo`` preserves.
    """
    if getattr(sys, "frozen", False):
        return [
            _resolve_self_executable(),
            "host-helper",
            "--socket",
            str(paths.socket),
            "--session-marker",
            str(paths.marker),
        ]
    package_root = str(Path(__file__).resolve().parent.parent)
    entry = (
        "from adscan_launcher.host_privileged_helper import run_session_helper as _run;"
        "import sys;"
        "raise SystemExit(_run(sys.argv[1], sys.argv[2]))"
    )
    return [
        "env",
        f"PYTHONPATH={package_root}",
        "PYTHONDONTWRITEBYTECODE=1",
        str(sys.executable or "python3"),
        "-B",
        "-c",
        entry,
        str(paths.socket),
        str(paths.marker),
    ]


def _launch_root_helper(paths: SessionPaths, *, env_updates: dict[str, str]) -> tuple[int, str]:
    """Run the root helper through ``sudo`` in the foreground; it detaches itself."""
    from adscan_core.interaction import is_non_interactive  # noqa: PLC0415
    from adscan_launcher.host_privileged_helper import (  # noqa: PLC0415
        SESSION_CONTROL_TOKEN_ENV,
        SESSION_ID_ENV,
        SESSION_REPLACE_PID_ENV,
    )

    env = os.environ.copy()
    env.update(env_updates)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    argv = _session_helper_argv(paths)
    if os.geteuid() != 0:
        preserve = ",".join(
            ["CONTAINER_SHARED_TOKEN", SESSION_CONTROL_TOKEN_ENV, SESSION_ID_ENV, SESSION_REPLACE_PID_ENV]
        )
        prefix = ["sudo", f"--preserve-env={preserve}"]
        if is_non_interactive():
            prefix.append("-n")
        argv = prefix + argv
    try:
        proc = subprocess.run(  # noqa: S603
            argv,
            env=env,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=_SUDO_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return proc.returncode, (proc.stderr or proc.stdout or "").strip()


# ── public interface ─────────────────────────────────────────────────────────


def session_helper_status(*, paths: SessionPaths | None = None, probe: bool = True) -> HelperStatus:
    """The session helper's state; ``probe`` sends a signed ping.

    Works on the host and inside the worker container (it uses the boot id and
    the socket, never a pid, which differs across pid namespaces).
    """
    paths = paths or default_session_paths()
    base = marker_status(paths)
    if base.state is not HelperState.RUNNING or not probe:
        return base
    try:
        marker = read_marker(paths)
    except MarkerError as exc:
        return HelperStatus(HelperState.STALE, f"session marker not trusted: {exc}")
    if marker is None:
        return HelperStatus(HelperState.NOT_RUNNING, "no web session helper is running")
    if not _probe(paths, marker):
        return HelperStatus(
            HelperState.STALE,
            "the session helper does not answer",
            session_id=marker.session_id,
            started_at=marker.started_at,
            socket=marker.socket,
        )
    return HelperStatus(
        HelperState.RUNNING,
        "a web session helper is running",
        session_id=marker.session_id,
        started_at=marker.started_at,
        socket=marker.socket,
        verified=True,
    )


def start_session_helper(*, paths: SessionPaths | None = None) -> HelperStatus:
    """Start (or reuse) the session helper; at most one ``sudo`` prompt.

    Idempotent: a RUNNING session (answered a signed ping) is returned as is.
    A stale one (earlier boot, dead or silent helper, untrusted marker) is
    replaced; when its helper is still alive on this boot the new root helper
    stops it first, after checking from its command line that it IS a session
    helper of this marker. Never raises.
    """
    if not session_supported():
        return HelperStatus(HelperState.UNSUPPORTED, "the web session helper needs Linux")
    paths = paths or default_session_paths()
    try:
        _ensure_private_dir(paths.root)
        _ensure_private_dir(paths.socket_dir)
    except OSError as exc:
        return HelperStatus(HelperState.NOT_RUNNING, f"cannot prepare the session directory: {exc}")

    current = session_helper_status(paths=paths, probe=True)
    if current.state is HelperState.RUNNING:
        return current

    replace_pid = 0
    try:
        marker = read_marker(paths)
    except MarkerError:
        marker = None
        _remove_session_files(paths)
    if marker is not None:
        if marker.boot_id == current_boot_id() and _pid_alive(marker.pid):
            replace_pid = marker.pid
        else:
            _remove_session_files(paths, marker)

    from adscan_core.sudo_utils import sudo_validate  # noqa: PLC0415
    from adscan_launcher.host_privileged_helper import (  # noqa: PLC0415
        SESSION_CONTROL_TOKEN_ENV,
        SESSION_ID_ENV,
        SESSION_REPLACE_PID_ENV,
    )

    if os.geteuid() != 0 and not sudo_validate():
        return HelperStatus(
            HelperState.NOT_RUNNING,
            "sudo authorization is required to start the session helper",
        )
    scan_token = secrets.token_urlsafe(48)
    control_token = secrets.token_urlsafe(48)
    session_id = secrets.token_hex(8)
    _write_control_token(paths, control_token)
    rc, detail = _launch_root_helper(
        paths,
        env_updates={
            "CONTAINER_SHARED_TOKEN": scan_token,
            SESSION_CONTROL_TOKEN_ENV: control_token,
            SESSION_ID_ENV: session_id,
            SESSION_REPLACE_PID_ENV: str(replace_pid),
        },
    )
    if rc != 0:
        _remove_control_token(paths)
        return HelperStatus(
            HelperState.NOT_RUNNING,
            f"the session helper did not start: {detail or f'exit {rc}'}",
        )
    deadline = time.monotonic() + _READY_TIMEOUT_SECONDS
    status = HelperStatus(HelperState.NOT_RUNNING, "the session helper did not become ready")
    while time.monotonic() < deadline:
        status = session_helper_status(paths=paths, probe=True)
        if status.state is HelperState.RUNNING and status.session_id == session_id:
            return status
        time.sleep(0.15)
    return HelperStatus(HelperState.NOT_RUNNING, f"the session helper did not become ready ({status.reason})")


def stop_session_helper(*, paths: SessionPaths | None = None) -> HelperStatus:
    """Stop the session helper and clear its marker; never raises.

    Asks the helper to stop over the control channel (no ``sudo``); it releases
    the clock (restoring it when no live run still holds it) and removes its
    marker and socket. When the control token is gone (a runtime directory
    cleared by a logout) and the helper is alive on this boot, falls back to
    ``sudo kill`` of the pid the marker names, after checking from its command
    line that it is a session helper.
    """
    if not session_supported():
        return HelperStatus(HelperState.UNSUPPORTED, "the web session helper needs Linux")
    paths = paths or default_session_paths()
    try:
        marker = read_marker(paths)
    except MarkerError:
        marker = None
    if marker is None or marker.boot_id != current_boot_id():
        _remove_session_files(paths, marker)
        _remove_control_token(paths)
        return HelperStatus(HelperState.NOT_RUNNING, "no web session helper is running")

    from adscan_launcher.host_privileged_helper import (  # noqa: PLC0415
        HostHelperError,
        _is_session_helper_process,
        host_helper_client_request,
    )

    control_token = _read_control_token(paths)
    live_socket = Path(marker.socket) if socket_path_is_valid(marker.socket) else None
    if control_token and live_socket is not None and live_socket.exists():
        try:
            host_helper_client_request(
                str(live_socket),
                op="session_shutdown",
                payload={},
                timeout_seconds=_PING_TIMEOUT_SECONDS,
                token=control_token,
            )
        except (HostHelperError, OSError):
            pass
    deadline = time.monotonic() + _STOP_TIMEOUT_SECONDS
    while time.monotonic() < deadline and _pid_alive(marker.pid):
        time.sleep(0.15)

    if _is_session_helper_process(marker.pid, paths.marker):
        argv = ["kill", "-TERM", str(marker.pid)]
        if os.geteuid() != 0:
            argv = ["sudo", *argv]
        try:
            subprocess.run(argv, check=False, timeout=_SUDO_TIMEOUT_SECONDS)  # noqa: S603
        except (OSError, subprocess.TimeoutExpired):
            pass
        deadline = time.monotonic() + _STOP_TIMEOUT_SECONDS
        while time.monotonic() < deadline and _pid_alive(marker.pid):
            time.sleep(0.15)
    if _is_session_helper_process(marker.pid, paths.marker):
        return HelperStatus(
            HelperState.STALE,
            "the session helper did not stop",
            session_id=marker.session_id,
            started_at=marker.started_at,
            socket=marker.socket,
        )
    _remove_session_files(paths, marker)
    _remove_control_token(paths)
    return HelperStatus(HelperState.NOT_RUNNING, "the web session helper stopped")


def lease_for_run(*, command_name: str, paths: SessionPaths | None = None) -> RunLease:
    """Decide how a run obtains its helper; never raises.

    * ``off``: spawn, as before.
    * ``auto`` (a terminal): ``ci``/``execute`` reuse a session helper that
      answered a signed ping; everything else, and every run when no session
      is running, spawns exactly as before.
    * ``require`` (the PRO worker): reuse, or run WITHOUT a helper. Never
      spawns, so never prompts.
    """
    mode = session_mode_from_env()
    idle = HelperStatus(HelperState.NOT_RUNNING, "session helper not consulted")
    if mode is SessionMode.OFF:
        return RunLease(LeaseKind.SPAWN, idle)
    if mode is SessionMode.AUTO and command_name not in SESSION_REUSE_COMMANDS:
        return RunLease(LeaseKind.SPAWN, idle)
    fallback = LeaseKind.WITHOUT if mode is SessionMode.REQUIRE else LeaseKind.SPAWN
    try:
        paths = paths or default_session_paths()
        status = session_helper_status(paths=paths, probe=True)
        if status.state is HelperState.RUNNING:
            marker = read_marker(paths)
            if marker is not None:
                return RunLease(
                    LeaseKind.REUSE,
                    status,
                    socket_dir=paths.with_marker_socket(marker).socket_dir,
                    scan_token=marker.scan_token,
                )
        return RunLease(fallback, status)
    except Exception as exc:  # noqa: BLE001 — a lease decision never breaks a run
        return RunLease(fallback, HelperStatus(HelperState.STALE, f"session helper check failed: {exc}"))


__all__ = (
    "LeaseKind",
    "RunLease",
    "SESSION_REUSE_COMMANDS",
    "lease_for_run",
    "session_helper_status",
    "start_session_helper",
    "stop_session_helper",
)
