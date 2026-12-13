"""One privileged host-helper per ``adscan web up`` session: the shared contract.

Why this exists
---------------
Every ``adscan ci`` / ``adscan start`` started from a terminal starts its own
privileged host-helper through ``sudo`` (the helper steps the host clock for
PKINIT and mounts CIFS shares, ``adscan_launcher/host_privileged_helper.py``).
A run launched from the PRO web console has no terminal to prompt in, so
``adscan web up`` starts ONE helper for the session (one ``sudo`` prompt, in
the operator's terminal), every run the console launches during that session
reuses it, and ``adscan web down`` stops it. A reboot ends the session: the
helper is a plain process, nothing re-starts it, and the marker it left is
recognised as stale by its boot id. Nothing is written to ``/etc/sudoers.d``
and no binary is setuid.

What lives here
---------------
This module is the dependency-light half of the contract (stdlib only, no
launcher or engine import), so the launcher, the PRO worker container and the
web backend all read the same definitions:

* :class:`SessionPaths`: where the session lives under ``<adscan home>/run``.
* :class:`SessionMarker`: the marker the helper writes once its socket is
  bound (owner-only, it carries the scan token).
* :data:`SESSION_SCAN_OPS` / :data:`SESSION_CONTROL_OPS`: the only operations a
  session helper serves (least privilege: what a scan needs today, nothing
  generic).
* :func:`marker_status`: a read-only, probe-free reading of the session state
  for a surface that must not talk to the helper (the web backend).
* :data:`SESSION_MODE_ENV`: how a launcher invocation chooses between reusing
  the session helper and spawning its own.

The lifecycle (start, probe, stop, lease for a run) is in
``adscan_launcher/host_helper_session.py``; the server side is the session mode
of ``adscan_launcher/host_privileged_helper.py``.

Layout (all owned by the operator; the helper refuses anything else)::

    <adscan home>/run/web-session/            0700
        session.json                          0600  marker (scan token inside)
        audit.jsonl                           0600  one line per request
        helper.log                            0600  helper stdout/stderr

    <short socket dir>/                       0700  mounted at /run/adscan in scans
        host-helper.sock                      0600  the Unix socket (no TCP)

The socket is NOT under ``<adscan home>``: a Unix socket path is limited to
107 bytes (``sun_path``), and an ADscan home can be longer than that leaves
room for. Its directory is short, private and per home
(:func:`session_socket_dir`): ``$XDG_RUNTIME_DIR/adscan-web-<hash>`` (a
per-user tmpfs) or, without one, ``/tmp/adscan-web-<uid>-<hash>``, created 0700
and refused when it is a symlink or not the operator's. The marker records the
socket's path, and every reader (the probe, the stop, the run lease and its
``/run/adscan`` mount, the worker's mount of it) takes it from the marker, never
recomputes it: a reader in another environment (the worker container) would
compute another place.

Linux only: the PRO edition and the web console are Linux-only, and the helper
authenticates callers with ``SO_PEERCRED``.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any

#: Bumped on a breaking change of the marker shape. A marker of another schema
#: is stale (the next ``adscan web up`` replaces it).
SESSION_SCHEMA = 1

WEB_SESSION_DIRNAME = "web-session"
MARKER_FILENAME = "session.json"
AUDIT_FILENAME = "audit.jsonl"
LOG_FILENAME = "helper.log"
#: Prefix of the per-home socket directory (see :func:`session_socket_dir`).
SOCKET_DIRNAME = "adscan-web"
#: Usable bytes of ``sockaddr_un.sun_path`` on Linux (108 with the NUL).
SUN_PATH_MAX = 107
#: Same name the per-run helper uses, so the engine's fixed
#: ``/run/adscan/host-helper.sock`` resolves unchanged in a scan container.
SOCKET_FILENAME = "host-helper.sock"

#: Launcher-only environment variable choosing how a launcher invocation gets
#: its helper. Never forwarded into a scan container.
#:
#: * unset / ``auto``: a terminal run. ``ci`` and ``execute`` reuse a RUNNING
#:   session helper; anything else, or no valid session, spawns its own helper
#:   exactly as before (the session feature changes nothing when no session
#:   exists).
#: * ``require``: the PRO worker container. Never spawns and never prompts
#:   (there is no terminal); reuses a RUNNING session helper, otherwise the run
#:   proceeds without one and says so (the in-memory Kerberos offset still
#:   applies; PKINIT needs the helper).
#: * ``off``: always spawn a per-run helper, ignoring any session.
SESSION_MODE_ENV = "ADSCAN_HOST_HELPER_SESSION"


class SessionMode(str, Enum):
    """How a launcher invocation obtains its host-helper."""

    AUTO = "auto"
    REQUIRE = "require"
    OFF = "off"


def session_mode_from_env(environ: dict[str, str] | None = None) -> SessionMode:
    """Read :data:`SESSION_MODE_ENV`; an unknown value reads as ``auto``."""
    env = os.environ if environ is None else environ
    raw = str(env.get(SESSION_MODE_ENV, "") or "").strip().lower()
    for mode in SessionMode:
        if raw == mode.value:
            return mode
    return SessionMode.AUTO


#: Operations a session helper serves to a scan (signed with the scan token).
#: The host clock (PKINIT needs the physical step), its NTP service, and the
#: CIFS share mount the share review can fall back to. The per-run helper's
#: desktop operations (opening files, the RDP client, the file picker, workspace
#: import) and its Docker listing are deliberately absent: a run launched from
#: the console has no desktop, and nothing generic ("run a command") exists.
SESSION_SCAN_OPS: frozenset[str] = frozenset(
    {
        "ping",
        "timedatectl_set_ntp",
        "timedatectl_restore_ntp",
        "restore_system_time",
        "ntpdate",
        "net_time_set",
        "ntp_query",
        "net_time_query",
        "net_time_zone_query",
        "set_system_time",
        "cifs_mount_share",
        "cifs_unmount_share",
    }
)

#: A session helper serves runs that may assess different domains at once (a
#: console scan and a terminal ``adscan ci`` reusing the session). The host has
#: ONE clock, so while one run holds it stepped to its domain controller,
#: another run may share the hold only when it needs the same clock: the same
#: domain controller, or a time within this many seconds of where the clock
#: already is (the engine's in-tolerance band,
#: ``adscan_internal.services.dc_time._CLOCK_TOLERANCE_SECONDS``, under which it
#: never steps; locked equal by a test). Any other step is refused with
#: :data:`CLOCK_HELD_ELSEWHERE`, and the engine falls back to its in-memory skew
#: correction. A run with no session never meets this rule.
CLOCK_SHARE_TOLERANCE_SECONDS = 120

#: The stable code that starts the message of a refused clock step. The engine
#: keys on it to say why it could not step and what that costs (PKINIT).
CLOCK_HELD_ELSEWHERE = "clock_held_by_another_run"

#: Operations only the session's owner may ask for (signed with the control
#: token, which never enters ``<adscan home>`` and so never reaches the worker
#: container or a scan).
SESSION_CONTROL_OPS: frozenset[str] = frozenset({"session_shutdown"})

#: The control token lives outside ``<adscan home>`` (the worker container
#: mounts that tree) in the operator's runtime directory.
CONTROL_TOKEN_FILENAME = "adscan-web-session.control"


def _home_key(adscan_home: Path) -> str:
    try:
        resolved = Path(adscan_home).expanduser().resolve()
    except OSError:
        resolved = Path(adscan_home).expanduser().absolute()
    return hashlib.sha256(str(resolved).encode("utf-8")).hexdigest()[:12]


def _usable_runtime_dir(runtime_dir: str, uid: int) -> Path | None:
    """``$XDG_RUNTIME_DIR`` when it is an absolute directory private to ``uid``."""
    if not runtime_dir or not os.path.isabs(runtime_dir):
        return None
    try:
        st = os.lstat(runtime_dir)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return None
    if st.st_uid != uid or st.st_mode & 0o077:
        return None
    return Path(runtime_dir)


def session_socket_dir(
    adscan_home: Path,
    *,
    runtime_dir: str | None = None,
    uid: int | None = None,
) -> Path:
    """The short, private directory a NEW session binds its socket in.

    ``$XDG_RUNTIME_DIR/adscan-web-<hash>`` when the runtime directory is the
    operator's and private, else ``/tmp/adscan-web-<uid>-<hash>``; ``<hash>``
    is derived from the resolved ADscan home, so two homes never share a
    socket. Only the session START calls this; everything else reads the path
    the marker recorded. The directory itself is created and checked (0700,
    the operator's, not a symlink) by the launcher and again by the root helper.
    """
    uid = os.getuid() if uid is None else uid
    key = _home_key(adscan_home)
    runtime = os.environ.get("XDG_RUNTIME_DIR", "") if runtime_dir is None else runtime_dir
    base = _usable_runtime_dir(runtime.strip(), uid)
    if base is not None:
        candidate = base / f"{SOCKET_DIRNAME}-{key}"
        if len(str(candidate / SOCKET_FILENAME)) <= SUN_PATH_MAX:
            return candidate
    return Path("/tmp") / f"{SOCKET_DIRNAME}-{uid}-{key}"  # noqa: S108 — owner-only, checked on use


def socket_path_is_valid(socket: str | Path) -> bool:
    """A socket path a marker may name: absolute, short enough, our file name."""
    text = str(socket)
    return (
        os.path.isabs(text)
        and len(text) <= SUN_PATH_MAX
        and Path(text).name == SOCKET_FILENAME
        and ".." not in Path(text).parts
    )


@dataclass(frozen=True)
class SessionPaths:
    """Where one ADscan home keeps its web-session helper.

    ``socket_dir``/``socket`` are where a NEW session binds; a running session's
    socket is the one its marker names (:meth:`with_marker_socket`).
    """

    root: Path
    marker: Path
    audit: Path
    log: Path
    socket_dir: Path
    socket: Path

    @classmethod
    def for_home(cls, adscan_home: Path, *, socket_dir: Path | None = None) -> "SessionPaths":
        root = Path(adscan_home) / "run" / WEB_SESSION_DIRNAME
        socket_dir = socket_dir if socket_dir is not None else session_socket_dir(Path(adscan_home))
        return cls(
            root=root,
            marker=root / MARKER_FILENAME,
            audit=root / AUDIT_FILENAME,
            log=root / LOG_FILENAME,
            socket_dir=socket_dir,
            socket=socket_dir / SOCKET_FILENAME,
        )

    def with_marker_socket(self, marker: "SessionMarker") -> "SessionPaths":
        """These paths with the socket the marker recorded (raises MarkerError)."""
        if not socket_path_is_valid(marker.socket):
            raise MarkerError("marker names an invalid socket path")
        sock = Path(marker.socket)
        return SessionPaths(
            root=self.root,
            marker=self.marker,
            audit=self.audit,
            log=self.log,
            socket_dir=sock.parent,
            socket=sock,
        )


def default_session_paths() -> SessionPaths:
    """The session paths of the current ADscan home (``ADSCAN_HOME`` aware)."""
    from adscan_core.paths import get_adscan_home_dir  # noqa: PLC0415

    return SessionPaths.for_home(get_adscan_home_dir())


class HelperState(str, Enum):
    """The session helper's state as a surface reports it."""

    #: A marker for this boot and (when probed) a helper that answered a signed
    #: ping with the marker's token.
    RUNNING = "running"
    #: No marker: no ``adscan web up`` session on this machine.
    NOT_RUNNING = "not_running"
    #: A marker that cannot be trusted: another boot, a dead helper, a helper
    #: that does not answer or does not hold the token, an unreadable or
    #: tampered marker. Never reused; the next ``adscan web up`` replaces it.
    STALE = "stale"
    #: This host cannot run a session helper (not Linux).
    UNSUPPORTED = "unsupported"


class MarkerError(ValueError):
    """The marker exists but must not be trusted (shape, owner or mode)."""


@dataclass(frozen=True)
class SessionMarker:
    """What the session helper writes once its socket is bound and listening."""

    schema: int
    session_id: str
    pid: int
    boot_id: str
    started_at: str
    operator_uid: int
    socket: str
    scan_token: str

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, indent=2) + "\n"

    @classmethod
    def from_mapping(cls, data: Any) -> "SessionMarker":
        if not isinstance(data, dict):
            raise MarkerError("marker is not an object")
        try:
            marker = cls(
                schema=int(data["schema"]),
                session_id=str(data["session_id"]),
                pid=int(data["pid"]),
                boot_id=str(data["boot_id"]),
                started_at=str(data["started_at"]),
                operator_uid=int(data["operator_uid"]),
                socket=str(data["socket"]),
                scan_token=str(data["scan_token"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise MarkerError(f"marker is malformed: {exc}") from exc
        if marker.schema != SESSION_SCHEMA:
            raise MarkerError(f"marker schema {marker.schema} is not {SESSION_SCHEMA}")
        if not marker.session_id or not marker.scan_token or marker.pid <= 0:
            raise MarkerError("marker is missing its session id, token or pid")
        return marker


@dataclass(frozen=True)
class HelperStatus:
    """The session helper's state, safe to show (never carries a token)."""

    state: HelperState
    reason: str
    session_id: str = ""
    started_at: str = ""
    socket: str = ""
    #: True when this reading talked to the helper (signed ping answered).
    verified: bool = False

    def public_dict(self) -> dict[str, Any]:
        """The JSON shape a status command or the web backend serves."""
        return {
            "state": self.state.value,
            "reason": self.reason,
            "session_id": self.session_id,
            "started_at": self.started_at,
            "socket": self.socket,
            "verified": self.verified,
        }


def current_boot_id() -> str:
    """The kernel boot id (identical inside a container), or ``""``."""
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except OSError:
        return ""


def session_supported() -> bool:
    """A session helper needs Linux (``SO_PEERCRED``, the boot id, ``sudo``)."""
    return sys.platform.startswith("linux")


def _check_private_file(path: Path, *, expected_uid: int) -> None:
    """Refuse a marker that is a symlink, not ours, or readable by others."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise MarkerError("marker is not a regular file")
    if st.st_uid != expected_uid:
        raise MarkerError(f"marker is owned by uid {st.st_uid}, not {expected_uid}")
    if st.st_mode & 0o077:
        raise MarkerError(f"marker mode {oct(st.st_mode & 0o777)} is not owner-only")


def read_marker(paths: SessionPaths, *, expected_uid: int | None = None) -> SessionMarker | None:
    """Read the marker, or ``None`` when there is no session.

    Raises :class:`MarkerError` when a marker exists but must not be trusted:
    malformed, another schema, a symlink, owned by another user, or readable by
    group or others (the file carries the scan token).
    """
    uid = os.getuid() if expected_uid is None else expected_uid
    try:
        _check_private_file(paths.marker, expected_uid=uid)
    except FileNotFoundError:
        return None
    try:
        fd = os.open(paths.marker, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            raw = handle.read(65_536)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise MarkerError(f"marker is unreadable: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise MarkerError("marker is not JSON") from exc
    marker = SessionMarker.from_mapping(data)
    if marker.operator_uid != uid:
        raise MarkerError("marker names another operator")
    return marker


def marker_status(paths: SessionPaths | None = None, *, boot_id: str | None = None) -> HelperStatus:
    """Read the session state from the marker alone (never talks to the helper).

    For a surface that must not hold the token or touch the socket (the web
    backend's scan form). ``verified`` is always False here: a RUNNING reading
    means "a marker for this boot exists", and the run itself still verifies
    the helper before using it.
    """
    if not session_supported():
        return HelperStatus(HelperState.UNSUPPORTED, "the web session helper needs Linux")
    paths = paths or default_session_paths()
    try:
        marker = read_marker(paths)
    except MarkerError as exc:
        return HelperStatus(HelperState.STALE, f"session marker not trusted: {exc}")
    if marker is None:
        return HelperStatus(HelperState.NOT_RUNNING, "no web session helper is running")
    current = current_boot_id() if boot_id is None else boot_id
    if not current or marker.boot_id != current:
        return HelperStatus(
            HelperState.STALE,
            "the session helper belongs to an earlier boot",
            session_id=marker.session_id,
            started_at=marker.started_at,
            socket=marker.socket,
        )
    if not socket_path_is_valid(marker.socket) or not Path(marker.socket).exists():
        return HelperStatus(
            HelperState.STALE,
            "the session helper's socket is gone",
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
    )


__all__ = (
    "AUDIT_FILENAME",
    "CONTROL_TOKEN_FILENAME",
    "HelperState",
    "HelperStatus",
    "LOG_FILENAME",
    "MARKER_FILENAME",
    "MarkerError",
    "SESSION_CONTROL_OPS",
    "SESSION_MODE_ENV",
    "SESSION_SCAN_OPS",
    "CLOCK_HELD_ELSEWHERE",
    "CLOCK_SHARE_TOLERANCE_SECONDS",
    "SESSION_SCHEMA",
    "SOCKET_DIRNAME",
    "SUN_PATH_MAX",
    "session_socket_dir",
    "socket_path_is_valid",
    "SOCKET_FILENAME",
    "SessionMarker",
    "SessionMode",
    "SessionPaths",
    "WEB_SESSION_DIRNAME",
    "current_boot_id",
    "default_session_paths",
    "marker_status",
    "read_marker",
    "session_mode_from_env",
    "session_supported",
)
