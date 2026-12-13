"""Host-side privileged helper for ADscan Docker mode.

This module provides a small, auditable interface for executing a limited set
of privileged host operations (currently time synchronization) on behalf of the
ADscan container runtime.

Why this exists:
  - Containers share the host kernel clock; there is no safe way to "fix Kerberos
    clock skew" purely inside an unprivileged container.
  - Many container images do not run systemd, so `timedatectl`/`systemctl` are
    unavailable inside the container.
  - We do NOT want to run the ADscan container in `--privileged` mode.

Approach:
  - The host launcher starts this helper via `sudo` and exposes a Unix domain
    socket to the container via a bind-mount (e.g., ~/.adscan/run).
  - The container sends signed JSON requests (HMAC) using a shared token
    (`CONTAINER_SHARED_TOKEN`). Requests are validated and mapped to a very small
    command set.

Security notes:
  - This helper intentionally does not accept arbitrary commands.
  - Only IPv4 targets are accepted for NTP sync operations.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from socket import AF_UNIX, SOCK_STREAM, socket
from typing import Any


_MAX_REQUEST_BYTES = 32_768
_DEFAULT_TIMEOUT_SECONDS = 60
_MAX_RDP_SECRET_LEN = 2048

_SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,253}[A-Za-z0-9]$")
_SAFE_DOMAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,253}[A-Za-z0-9]$")
_SAFE_USERNAME_RE = re.compile(r"^[A-Za-z0-9._$@-]{1,256}$")
_SAFE_SHARE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9$._ -]{0,127}$")
# Workspace creation currently allows names with spaces, so the helper must
# accept them too to keep host-file imports consistent with CLI workspaces.
_SAFE_WORKSPACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,127}$")

# Strict ISO 8601 with explicit timezone — used by the privileged ``set_system_time``
# op. Must stay in sync with ``adscan_internal/services/dc_time.py::ISO_8601_STRICT_RE``.
_SAFE_ISO_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?"
    r"(?:Z|[+-]\d{2}:\d{2})$"
)

_CONTAINER_WORKSPACES_DIR = "/opt/adscan/workspaces"


class HostHelperError(RuntimeError):
    """Raised when the host helper cannot process a request."""


@dataclass(frozen=True)
class HostHelperResponse:
    """A structured response from the helper."""

    ok: bool
    returncode: int | None
    stdout: str | None
    stderr: str | None
    message: str | None = None


def _looks_like_ntlm_hash(value: str) -> bool:
    """Return True when value resembles an NTLM hash or LM:NT pair."""
    candidate = value.strip()
    if re.fullmatch(r"[0-9a-fA-F]{32}", candidate):
        return True
    if re.fullmatch(r"[0-9a-fA-F]{32}:[0-9a-fA-F]{32}", candidate):
        return True
    return False


def _get_shared_token() -> str:
    token = os.getenv("CONTAINER_SHARED_TOKEN", "").strip()
    if not token:
        raise HostHelperError("Missing CONTAINER_SHARED_TOKEN")
    return token


def _hmac_sig(token: str, payload: bytes) -> str:
    return hmac.new(token.encode(), payload, sha256).hexdigest()


def _canonical_payload(obj: dict[str, Any]) -> bytes:
    """Serialize dict to canonical JSON bytes for signing."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def _validate_ipv4(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise HostHelperError(f"Invalid IP address: {value}") from exc
    if ip.version != 4:
        raise HostHelperError("Only IPv4 addresses are supported for clock sync")
    return str(ip)


def _validate_host_or_ipv4(value: str) -> str:
    """Validate a host target (IPv4 or hostname/FQDN)."""
    value = (value or "").strip()
    if not value:
        raise HostHelperError("Missing host")
    try:
        return _validate_ipv4(value)
    except HostHelperError:
        pass
    if not _SAFE_HOSTNAME_RE.match(value):
        raise HostHelperError(f"Invalid host: {value}")
    return value


def _invoker_uid_gid() -> tuple[int, int]:
    """Return the invoking user's uid/gid when started via sudo."""
    try:
        sudo_uid = int(os.getenv("SUDO_UID", "0") or "0")
        sudo_gid = int(os.getenv("SUDO_GID", "0") or "0")
    except ValueError:
        sudo_uid = 0
        sudo_gid = 0
    if sudo_uid > 0 and sudo_gid > 0:
        return sudo_uid, sudo_gid
    return os.getuid(), os.getgid()


def _build_invoker_env() -> dict[str, str]:
    """Build env for processes that must run as the invoking user (GUI apps)."""
    env = os.environ.copy()
    home = _invoker_home_dir()
    env["HOME"] = str(home)
    env.setdefault("XDG_CONFIG_HOME", str(home / ".config"))
    env.setdefault("XDG_CACHE_HOME", str(home / ".cache"))
    return env


def _run_detached_as_invoker(
    argv: list[str], *, env: dict[str, str]
) -> HostHelperResponse:
    """Launch a detached process as the invoking (non-root) user."""
    uid, gid = _invoker_uid_gid()
    if uid <= 0:
        return HostHelperResponse(
            ok=False,
            returncode=1,
            stdout=None,
            stderr=None,
            message="Refusing to launch GUI process as root",
        )

    def _preexec() -> None:  # pragma: no cover
        os.setgid(gid)
        os.setuid(uid)
        os.setsid()

    try:
        subprocess.Popen(  # noqa: S603
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            preexec_fn=_preexec,  # noqa: S606
        )
        return HostHelperResponse(ok=True, returncode=0, stdout=None, stderr=None)
    except Exception as exc:  # pragma: no cover
        return HostHelperResponse(
            ok=False,
            returncode=1,
            stdout=None,
            stderr=str(exc),
            message="Failed to launch process",
        )


def _run_capture_as_invoker(
    argv: list[str],
    *,
    env: dict[str, str],
    timeout: int = _DEFAULT_TIMEOUT_SECONDS,
) -> HostHelperResponse:
    """Run a command as the invoking (non-root) user and capture output."""

    uid, gid = _invoker_uid_gid()
    if uid <= 0:
        return HostHelperResponse(
            ok=False,
            returncode=1,
            stdout=None,
            stderr=None,
            message="Refusing to run interactive GUI process as root",
        )

    def _preexec() -> None:  # pragma: no cover
        os.setgid(gid)
        os.setuid(uid)

    try:
        proc = subprocess.run(  # noqa: S603
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
            preexec_fn=_preexec,  # noqa: S606
        )
    except subprocess.TimeoutExpired as exc:
        return HostHelperResponse(
            ok=False,
            returncode=None,
            stdout=getattr(exc, "stdout", None),
            stderr=getattr(exc, "stderr", None),
            message=f"Timeout after {timeout}s",
        )
    except Exception as exc:  # pragma: no cover
        return HostHelperResponse(
            ok=False,
            returncode=None,
            stdout=None,
            stderr=str(exc),
            message="Exception while executing command",
        )

    return HostHelperResponse(
        ok=(proc.returncode == 0),
        returncode=int(proc.returncode),
        stdout=(proc.stdout or None),
        stderr=(proc.stderr or None),
        message=None if proc.returncode == 0 else "Command failed",
    )


def _invoker_home_dir() -> Path:
    """Return the invoking user's home directory (best effort).

    When started via `sudo`, `Path.home()` points to `/root`. Use `SUDO_UID` to
    resolve the original user's home directory instead.
    """
    try:
        sudo_uid = int(os.getenv("SUDO_UID", "0") or "0")
    except ValueError:
        sudo_uid = 0
    if sudo_uid <= 0:
        return Path.home()
    try:
        import pwd

        return Path(pwd.getpwuid(sudo_uid).pw_dir)
    except Exception:  # pragma: no cover
        return Path.home()


def _invoker_adscan_root_dir() -> Path:
    """Return the invoking user's ADscan root directory on host.

    This is intentionally derived from the invoking user rather than `Path.home()`,
    because the helper is frequently started via `sudo` and would otherwise point
    to `/root`.
    """

    return _invoker_home_dir() / ".adscan"


def _safe_resolve_within(base: Path, candidate: Path) -> Path:
    """Resolve candidate and ensure it stays within base (prevents traversal)."""

    base_resolved = base.resolve(strict=False)
    candidate_resolved = candidate.resolve(strict=False)
    if candidate_resolved == base_resolved:
        return candidate_resolved
    if base_resolved not in candidate_resolved.parents:
        raise HostHelperError("Path traversal detected")
    return candidate_resolved


def _translate_container_workspace_path(value: Path) -> Path:
    """Translate container workspace path into host workspace path when needed."""
    try:
        value_resolved = value.resolve(strict=False)
    except OSError:
        value_resolved = value

    container_root = Path(_CONTAINER_WORKSPACES_DIR)
    try:
        rel = value_resolved.relative_to(container_root)
    except ValueError:
        return value_resolved

    host_root = (_invoker_adscan_root_dir() / "workspaces").resolve(strict=False)
    return (host_root / rel).resolve(strict=False)


def _invoker_deliverables_dir() -> Path:
    """The invoker's deliverables folder, resolved by the shared SSOT.

    Same function the launcher used to mount it. Under ``sudo`` the default
    resolves against ``SUDO_USER``'s home, and an ``ADSCAN_DELIVERABLES_DIR``
    override reaches the helper through ``--preserve-env``.
    """
    from adscan_core.deliverable_destination import (  # noqa: PLC0415
        host_deliverables_dir,
    )

    return host_deliverables_dir()


def _resolve_openable_host_path(candidate: Path) -> Path:
    """Map a container path to the host file ``open_file`` may open.

    Security: only files under the invoker's workspaces tree or the invoker's
    deliverables folder (mounted read-write at ``DELIVERABLES_CONTAINER_DIR``)
    are openable, which prevents arbitrary host file exposure from the
    container. The opener runs as the invoking user, never as root.

    Raises:
        HostHelperError: When the path is outside both roots.
    """
    from adscan_core.container_io import DELIVERABLES_CONTAINER_DIR  # noqa: PLC0415

    try:
        relative = candidate.relative_to(DELIVERABLES_CONTAINER_DIR)
    except ValueError:
        relative = None
    if relative is not None:
        deliverables_root = _invoker_deliverables_dir().resolve(strict=False)
        return _safe_resolve_within(deliverables_root, deliverables_root / relative)

    host_path = _translate_container_workspace_path(candidate)
    workspaces_root = (_invoker_adscan_root_dir() / "workspaces").resolve(strict=False)
    return _safe_resolve_within(workspaces_root, host_path)


def _copy_file(src: Path, dst: Path) -> None:
    """Copy a file using streaming reads to avoid `shutil` imports."""

    dst.parent.mkdir(parents=True, exist_ok=True)
    with src.open("rb") as src_handle, dst.open("wb") as dst_handle:
        while True:
            chunk = src_handle.read(1024 * 1024)
            if not chunk:
                break
            dst_handle.write(chunk)


def _unique_destination_path(dst: Path) -> Path:
    """Return a non-existing destination path by adding a numeric suffix."""

    if not dst.exists():
        return dst
    stem = dst.stem
    suffix = dst.suffix
    parent = dst.parent
    for i in range(1, 10_000):
        candidate = parent / f"{stem}_{i}{suffix}"
        if not candidate.exists():
            return candidate
    raise HostHelperError("Could not find an available destination filename")


def _validate_cifs_mount_root(value: str) -> Path:
    """Validate CIFS mount root under invoking user's workspaces tree."""
    if not isinstance(value, str) or not value.strip():
        raise HostHelperError("Missing mount_root")
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise HostHelperError("mount_root must be absolute")
    resolved = _translate_container_workspace_path(path)
    workspaces_root = (_invoker_adscan_root_dir() / "workspaces").resolve(strict=False)
    _safe_resolve_within(workspaces_root, resolved)
    return resolved


def _cifs_mount_metadata_dir(mount_root: Path) -> Path:
    """Return metadata directory used to track CIFS mount identity."""
    return mount_root / ".adscan_mount_metadata"


def _cifs_mount_metadata_path(mount_root: Path, host: str, share: str) -> Path:
    """Return sidecar metadata path for one CIFS mountpoint."""
    safe_host = re.sub(r"[^A-Za-z0-9._-]+", "_", host).strip("._-") or "host"
    safe_share = re.sub(r"[^A-Za-z0-9$._-]+", "_", share).strip("._-") or "share"
    return _cifs_mount_metadata_dir(mount_root) / f"{safe_host}__{safe_share}.json"


def _read_cifs_mount_metadata(metadata_path: Path) -> dict[str, Any] | None:
    """Load persisted CIFS mount metadata if present."""
    if not metadata_path.exists():
        return None
    try:
        raw = json.loads(metadata_path.read_text(encoding="utf-8"))
    except Exception:
        return None
    return raw if isinstance(raw, dict) else None


def _write_cifs_mount_metadata(
    *,
    metadata_path: Path,
    host: str,
    share: str,
    username: str,
    domain: str,
    read_only: bool,
) -> None:
    """Persist CIFS mount identity metadata next to the mount root."""
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": 1,
        "host": host,
        "share": share,
        "username": username,
        "domain": domain,
        "read_only": bool(read_only),
        "updated_at": int(time.time()),
    }
    metadata_path.write_text(
        json.dumps(payload, sort_keys=True, ensure_ascii=False),
        encoding="utf-8",
    )


def _remove_cifs_mount_metadata(metadata_path: Path) -> None:
    """Delete stale CIFS mount metadata sidecar, best effort."""
    try:
        metadata_path.unlink(missing_ok=True)
    except OSError:
        pass


def _cifs_mount_identity_matches(
    metadata: dict[str, Any] | None,
    *,
    username: str,
    domain: str,
    read_only: bool,
) -> bool:
    """Return whether cached CIFS metadata matches requested auth context."""
    if not isinstance(metadata, dict):
        return False
    return (
        str(metadata.get("username", "") or "") == username
        and str(metadata.get("domain", "") or "") == domain
        and bool(metadata.get("read_only", True)) is bool(read_only)
    )


def _validate_cifs_share_name(value: str) -> str:
    """Validate SMB share name for CIFS operations."""
    text = str(value or "").strip()
    if not text or not _SAFE_SHARE_RE.match(text):
        raise HostHelperError("Invalid share")
    return text


def _validate_cifs_username(value: str) -> str:
    """Validate username used for CIFS mount auth."""
    text = str(value or "").strip()
    if not text or len(text) > 256:
        raise HostHelperError("Invalid username")
    return text


def _validate_cifs_password(value: str) -> str:
    """Validate password used for CIFS mount auth."""
    text = str(value or "")
    if len(text) > 4096:
        raise HostHelperError("Password too long")
    return text


def _validate_cifs_domain(value: str | None) -> str:
    """Validate optional domain for CIFS mount auth."""
    text = str(value or "").strip()
    if not text:
        return ""
    if not _SAFE_DOMAIN_RE.match(text):
        raise HostHelperError("Invalid domain")
    return text


def _build_cifs_mount_args(
    *,
    host: str,
    share: str,
    mount_point: Path,
    credentials_file: Path,
    read_only: bool,
) -> list[str]:
    """Build argv for CIFS mount command."""
    options = [
        f"credentials={credentials_file}",
        "vers=3.0",
        "iocharset=utf8",
        "noperm",
    ]
    if read_only:
        options.append("ro")
    else:
        options.append("rw")
    options_arg = ",".join(options)
    mount_cifs_bin = shutil_which("mount.cifs")
    if mount_cifs_bin:
        return [mount_cifs_bin, f"//{host}/{share}", str(mount_point), "-o", options_arg]
    mount_bin = shutil_which("mount")
    if mount_bin:
        return [
            mount_bin,
            "-t",
            "cifs",
            f"//{host}/{share}",
            str(mount_point),
            "-o",
            options_arg,
        ]
    raise HostHelperError("mount/mount.cifs not found")


def _run_cmd(
    argv: list[str], *, timeout: int = _DEFAULT_TIMEOUT_SECONDS
) -> HostHelperResponse:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return HostHelperResponse(
            ok=False,
            returncode=None,
            stdout=getattr(exc, "stdout", None),
            stderr=getattr(exc, "stderr", None),
            message=f"Timeout after {timeout}s",
        )
    except Exception as exc:  # pragma: no cover
        return HostHelperResponse(
            ok=False,
            returncode=None,
            stdout=None,
            stderr=str(exc),
            message="Exception while executing command",
        )

    return HostHelperResponse(
        ok=(proc.returncode == 0),
        returncode=int(proc.returncode),
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


# Host time-sync state as it was before ADscan first turned it off, so the exit
# path restores THAT instead of forcing it on. Kept on tmpfs (/run): it survives
# a helper restart within a session and is gone after a reboot. Values:
# "yes" / "no" (from ``timedatectl show -p NTP --value``) or "unknown".
_NTP_PRIOR_STATE_FILE = Path("/run/adscan-host-helper/ntp-prior-state")


def _read_host_ntp_state() -> str:
    """Return "yes"/"no" for host NTP, or "unknown" when it cannot be read."""
    try:
        proc = subprocess.run(
            ["timedatectl", "show", "-p", "NTP", "--value"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except Exception:  # noqa: BLE001 — best-effort probe
        return "unknown"
    value = (proc.stdout or "").strip().lower()
    return value if proc.returncode == 0 and value in {"yes", "no"} else "unknown"


def _record_host_ntp_prior_state() -> None:
    """Remember the pre-ADscan NTP state once (first disable of the session)."""
    try:
        if _NTP_PRIOR_STATE_FILE.exists():
            return
        _NTP_PRIOR_STATE_FILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _NTP_PRIOR_STATE_FILE.write_text(_read_host_ntp_state(), encoding="utf-8")
    except OSError:
        pass


def _restore_host_ntp_prior_state() -> HostHelperResponse:
    """Put host NTP back the way ADscan found it.

    Nothing recorded means ADscan never turned it off: leave it alone. A host
    whose time sync was already off before ADscan (the delivered appliance, an
    administrator's deliberate choice) stays off. Only "yes", or a state that
    could not be read, re-enables it, which is the previous behaviour.
    """
    try:
        prior = _NTP_PRIOR_STATE_FILE.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return HostHelperResponse(
            True, 0, None, None, "host time sync was not changed; nothing to restore"
        )
    except OSError:
        prior = "unknown"
    try:
        _NTP_PRIOR_STATE_FILE.unlink()
    except OSError:
        pass
    if prior == "no":
        return HostHelperResponse(
            True, 0, None, None, "host time sync was off before ADscan; left off"
        )
    if not shutil_which("timedatectl"):
        return HostHelperResponse(False, 127, None, None, "timedatectl not found")
    return _run_cmd(["timedatectl", "set-ntp", "true"], timeout=30)


# Wall-clock restore after a scan stepped the host clock to a DC (decision D5,
# ``adscan_core/wall_clock.py``). Shared by every helper process on the host;
# tmpfs, so a reboot (which resets the clock from the RTC) clears it.
_CLOCK_BASELINE_FILE = Path("/run/adscan-host-helper/clock-baseline.json")


def _host_license_dir() -> Path:
    """The invoking user's licence directory (where the engine reads the licence)."""
    explicit = os.getenv("ADSCAN_STATE_DIR", "").strip()
    base = Path(explicit) if explicit else _invoker_adscan_root_dir() / "state"
    return base / "license"


def _set_clock_stepped_marker(present: bool) -> None:
    """Tell the licence check the clock is (no longer) DC-aligned. Best-effort."""
    try:
        from adscan_core import enterprise_license

        directory = _host_license_dir()
        if not present:
            enterprise_license.clear_clock_stepped(directory)
            return
        if not directory.is_dir():
            return
        enterprise_license.mark_clock_stepped(directory, by="host-helper")
        try:
            uid, gid = _invoker_uid_gid()
            if uid > 0:
                os.chown(directory / enterprise_license.CLOCK_STEPPED_FILENAME, uid, gid)
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001 — the marker must never break a step
        return


#: The clock holder of the request being served. ``None`` (every per-run
#: helper): the helper itself holds the clock, as it always did, so its exit
#: restores it. A web-session helper serves many runs for days, so it names the
#: CALLER (its pid in the host namespace, from ``SO_PEERCRED``): each run holds
#: the clock on its own, and a run that dies is swept by the helper's timer.
_REQUEST_CLOCK_HOLDER: int | None = None


def _clock_holder_pid() -> int:
    """The pid that holds the clock for the request being served."""
    return _REQUEST_CLOCK_HOLDER if _REQUEST_CLOCK_HOLDER is not None else os.getpid()


#: Web-session mode only: what each live holder stepped the clock to. Keyed by
#: the holder's pid; ``host`` is the domain controller of an ``ntpdate`` /
#: ``net time set`` step, ``None`` for an exact-time step. One process (the
#: session helper) serves every run of the session, so this lives in memory.
_SESSION_CLOCK_HOLDS: dict[int, dict[str, Any]] = {}


def _holder_alive(pid: int) -> bool:
    try:
        from adscan_core import wall_clock

        return wall_clock._pid_alive(pid)  # noqa: SLF001 - the same liveness the baseline uses
    except Exception:  # noqa: BLE001
        return False


def _session_clock_admission(
    holder: int, *, target_host: str | None, target_iso: str | None
) -> HostHelperResponse | None:
    """May ``holder`` step the shared clock? ``None`` = step; a response = answer it.

    Web-session mode only (design: one host clock, many runs). The first holder
    steps freely; another live holder shares the hold when it asks for the same
    domain controller, or for a time within the in-tolerance band of where the
    clock already is (no step is made, it simply joins the hold). Anything else
    is refused with :data:`CLOCK_HELD_ELSEWHERE`, so the second run falls back to
    its in-memory skew correction instead of moving the clock under the first.
    """
    from adscan_core.host_helper_session import CLOCK_HELD_ELSEWHERE, CLOCK_SHARE_TOLERANCE_SECONDS

    for pid in [p for p in _SESSION_CLOCK_HOLDS if p != holder and not _holder_alive(p)]:
        _SESSION_CLOCK_HOLDS.pop(pid, None)
    others = {pid: hold for pid, hold in _SESSION_CLOCK_HOLDS.items() if pid != holder}
    if not others:
        _SESSION_CLOCK_HOLDS[holder] = {"host": target_host}
        return None
    if target_host and any(hold.get("host") == target_host for hold in others.values()):
        _SESSION_CLOCK_HOLDS[holder] = {"host": target_host}
        return None
    if target_iso:
        from datetime import datetime

        try:
            requested = datetime.fromisoformat(target_iso).timestamp()
        except ValueError:
            requested = None
        if requested is not None and abs(requested - time.time()) < CLOCK_SHARE_TOLERANCE_SECONDS:
            try:
                from adscan_core import wall_clock

                wall_clock.register_step_holder(
                    holder, path=_CLOCK_BASELINE_FILE, scan_id=_session_scan_id()
                )
            except Exception:  # noqa: BLE001 - the shared hold still stands without it
                pass
            _SESSION_CLOCK_HOLDS[holder] = {"host": None}
            return HostHelperResponse(
                True, 0, None, None, "host clock already at this time; hold shared with another run"
            )
    return HostHelperResponse(
        False,
        None,
        None,
        None,
        f"{CLOCK_HELD_ELSEWHERE}: another assessment on this machine holds the host clock "
        "for a different domain controller",
    )


def _session_scan_id() -> str:
    """The platform scan this helper serves (the launcher passes it through sudo)."""
    return str(os.environ.get("ADSCAN_SCAN_ID", "") or "").strip()


def _record_clock_change(previous: Any, new: Any, *, restored: bool, scan_ids: Any) -> None:
    """Append the step or the restore to the appliance's clock-change trail.

    The trail the console's option 14 and the start-up correction write, which
    the platform puts in its audit log and the usage report carries (gate T3: a
    scan moved the appliance an hour ahead and back with no record). Only on an
    appliance; never raises, never blocks the clock operation.
    """
    try:
        from adscan_core import appliance_clock_changes

        appliance_clock_changes.record_scan_clock_change(
            previous, new, restored=restored, scan_ids=tuple(scan_ids or ())
        )
    except Exception:  # noqa: BLE001 — the record must never break a step
        return


def _run_clock_step_cmd(
    argv: list[str], *, timeout: int, target_iso: str | None = None, target_host: str | None = None
) -> HostHelperResponse:
    """Run a command that steps the host clock, keeping the restore baseline.

    The first step of any session on the host records the wall clock and the
    elapsed clock BEFORE the step; the restore later sets "that wall clock +
    elapsed", never the DC's time. A step that moved the clock is recorded in
    the appliance's clock-change trail with the scan it served: to
    ``target_iso`` when the command sets an exact time, else to where the clock
    measurably went (``ntpdate``, ``net time set``).
    """
    from datetime import datetime, timezone

    if _REQUEST_CLOCK_HOLDER is not None:
        # Web session: one host clock for every run of the session.
        verdict = _session_clock_admission(
            _REQUEST_CLOCK_HOLDER, target_host=target_host, target_iso=target_iso
        )
        if verdict is not None:
            return verdict
    try:
        from adscan_core import wall_clock

        wall_clock.register_step_holder(
            _clock_holder_pid(), path=_CLOCK_BASELINE_FILE, scan_id=_session_scan_id()
        )
        before = wall_clock.WallClockBaseline.capture()
    except Exception:  # noqa: BLE001 — a missing baseline must not block the step
        wall_clock = None  # type: ignore[assignment]
        before = None
    resp = _run_cmd(argv, timeout=timeout)
    if resp.ok and wall_clock is not None:
        wall_clock.mark_stepped(path=_CLOCK_BASELINE_FILE)
        _set_clock_stepped_marker(True)
        if before is not None:
            previous = before.restored_wall_time()
            try:
                new = datetime.fromisoformat(target_iso) if target_iso else None
            except ValueError:
                new = None
            if new is None:
                new = datetime.fromtimestamp(time.time(), tz=timezone.utc)
            _record_clock_change(
                previous, new, restored=False, scan_ids=(_session_scan_id(),)
            )
    return resp


def _restore_wall_clock(holder: int | None) -> HostHelperResponse:
    """Release ``holder``; restore the wall clock when it was the last one.

    ``holder=None`` (a helper starting, or :func:`restore_stale_clock`) only
    sweeps holders that died, which restores a clock a crashed session left
    stepped. A restore is recorded in the clock-change trail with the scans
    that had joined the baseline.
    """
    from datetime import datetime, timezone

    try:
        from adscan_core import wall_clock
    except Exception:  # noqa: BLE001
        return HostHelperResponse(False, None, None, None, "wall clock restore unavailable")
    if holder is not None:
        _SESSION_CLOCK_HOLDS.pop(holder, None)
    outcome = wall_clock.release_step_holder(holder, path=_CLOCK_BASELINE_FILE)
    if outcome.last_holder:
        _set_clock_stepped_marker(False)
    if outcome.restore_to is None:
        message = (
            "another session still holds the clock"
            if not outcome.last_holder
            else "host clock was not stepped; nothing to restore"
        )
        return HostHelperResponse(True, 0, None, None, message)
    if not shutil_which("date"):
        return HostHelperResponse(False, 127, None, None, "date binary not found")
    stepped_reading = datetime.fromtimestamp(time.time(), tz=timezone.utc)
    resp = _run_cmd(
        ["date", "-u", "-s", wall_clock.format_for_date_command(outcome.restore_to)],
        timeout=10,
    )
    if resp.ok:
        _record_clock_change(
            stepped_reading,
            outcome.restore_to,
            restored=True,
            scan_ids=outcome.scan_ids or (_session_scan_id(),),
        )
    return HostHelperResponse(
        resp.ok, resp.returncode, resp.stdout, resp.stderr, "host clock restored"
        if resp.ok
        else (resp.message or "host clock restore failed"),
    )


def restore_stale_clock() -> HostHelperResponse:
    """Put back a clock a dead session left stepped, and record it (run as root).

    The helper restores the clock when its session ends and sweeps dead holders
    when the next one starts. A session killed outright (SIGKILL, an OOM, a
    killed worker unit) runs neither, and on an appliance the next scan may be
    days away. The worker's engine reaper therefore runs this (``adscan
    host-helper --restore-stale-clock``) at worker start, after it stopped an
    orphaned engine, and from the worker unit's ``ExecStopPost``. A clock a live
    session still holds is left alone.
    """
    return _restore_wall_clock(None)


def _handle_request(req: dict[str, Any]) -> HostHelperResponse:
    op = str(req.get("op") or "").strip()
    if not op:
        return HostHelperResponse(False, None, None, None, "Missing op")

    if op == "ping":
        return HostHelperResponse(True, 0, "pong", None, None)

    if op == "timedatectl_set_ntp":
        value = req.get("value")
        if not isinstance(value, bool):
            return HostHelperResponse(
                False, None, None, None, "Invalid value for timedatectl_set_ntp"
            )
        # Best-effort: timedatectl may not exist; report clearly.
        if not shutil_which("timedatectl"):
            return HostHelperResponse(False, 127, None, None, "timedatectl not found")
        if not value:
            _record_host_ntp_prior_state()
        return _run_cmd(
            ["timedatectl", "set-ntp", "true" if value else "false"], timeout=30
        )

    if op == "timedatectl_restore_ntp":
        return _restore_host_ntp_prior_state()

    if op == "restore_system_time":
        return _restore_wall_clock(_clock_holder_pid())

    if op == "ntpdate":
        host = req.get("host")
        if not isinstance(host, str):
            return HostHelperResponse(
                False, None, None, None, "Invalid host for ntpdate"
            )
        ip = _validate_ipv4(host)
        if not shutil_which("ntpdate") and not shutil_which("ntpdig"):
            return HostHelperResponse(
                False, 127, None, None, "ntpdate/ntpdig not found"
            )
        if shutil_which("ntpdate"):
            return _run_clock_step_cmd(["ntpdate", ip], timeout=60, target_host=ip)
        # ntpdig fallback (ntpsec)
        return _run_clock_step_cmd(["ntpdig", "-gq", ip], timeout=60, target_host=ip)

    if op == "net_time_set":
        host = req.get("host")
        if not isinstance(host, str):
            return HostHelperResponse(
                False, None, None, None, "Invalid host for net_time_set"
            )
        ip = _validate_ipv4(host)
        if not shutil_which("net"):
            return HostHelperResponse(False, 127, None, None, "net not found")
        # `net time set -S <server>` sets local system time based on SMB/RPC.
        return _run_clock_step_cmd(["net", "time", "set", "-S", ip], timeout=120, target_host=ip)

    if op == "ntp_query":
        host = req.get("host")
        if not isinstance(host, str):
            return HostHelperResponse(
                False, None, None, None, "Invalid host for ntp_query"
            )
        ip = _validate_ipv4(host)
        # Prefer ntpdate -q (query only — never sets the clock).
        if shutil_which("ntpdate"):
            return _run_cmd(["ntpdate", "-q", ip], timeout=15)
        if shutil_which("ntpdig"):
            # ntpdig prints the timestamp on stdout and exits without touching
            # the clock when invoked without -S (which would step the clock).
            return _run_cmd(["ntpdig", "-t", "5", ip], timeout=15)
        return HostHelperResponse(
            False, 127, None, None, "ntpdate/ntpdig not found"
        )

    if op == "net_time_query":
        host = req.get("host")
        if not isinstance(host, str):
            return HostHelperResponse(
                False, None, None, None, "Invalid host for net_time_query"
            )
        ip = _validate_ipv4(host)
        if not shutil_which("net"):
            return HostHelperResponse(False, 127, None, None, "net not found")
        # ``net time -S <server>`` (no ``set``) only queries — does not touch
        # the local clock.
        return _run_cmd(["net", "time", "-S", ip], timeout=30)

    if op == "net_time_zone_query":
        host = req.get("host")
        if not isinstance(host, str):
            return HostHelperResponse(
                False, None, None, None, "Invalid host for net_time_zone_query"
            )
        ip = _validate_ipv4(host)
        if not shutil_which("net"):
            return HostHelperResponse(False, 127, None, None, "net not found")
        # ``net time zone -S <server>`` prints the DC's UTC offset in seconds
        # (e.g. ``-14400`` for EDT). Combined with ``net time -S`` it yields
        # a true UTC datetime — without this, the ``net time`` channel would
        # have to assume the DC reports UTC, which is wrong on every DC that
        # is not configured in UTC (very common).
        return _run_cmd(["net", "time", "zone", "-S", ip], timeout=30)

    if op == "set_system_time":
        datetime_iso = req.get("datetime_iso")
        if not isinstance(datetime_iso, str) or not _SAFE_ISO_DATETIME_RE.match(
            datetime_iso
        ):
            return HostHelperResponse(
                False,
                None,
                None,
                None,
                "Invalid datetime_iso (require strict ISO 8601 with timezone)",
            )
        # ``date -u -s`` accepts ISO 8601 directly. ``timedatectl set-time``
        # is preferred when available, but it expects a different syntax —
        # use ``date -u -s`` as the canonical path because it works on both
        # systemd and non-systemd hosts.
        if shutil_which("date"):
            return _run_clock_step_cmd(
                ["date", "-u", "-s", datetime_iso], timeout=10, target_iso=datetime_iso
            )
        return HostHelperResponse(False, 127, None, None, "date binary not found")


    if op == "docker_ps_names_status":
        if not shutil_which("docker"):
            return HostHelperResponse(False, 127, None, None, "docker not found")
        return _run_cmd(
            ["docker", "ps", "--format", "{{.Names}}\t{{.Status}}"], timeout=20
        )

    if op == "docker_ps_names_images_status":
        if not shutil_which("docker"):
            return HostHelperResponse(False, 127, None, None, "docker not found")
        return _run_cmd(
            ["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}"],
            timeout=20,
        )

    if op == "rdp_launch":
        host = req.get("host")
        domain = req.get("domain")
        username = req.get("username")
        password = req.get("password")
        if (
            not isinstance(host, str)
            or not isinstance(domain, str)
            or not isinstance(username, str)
        ):
            return HostHelperResponse(
                False, None, None, None, "Invalid rdp_launch payload"
            )
        if not isinstance(password, str):
            return HostHelperResponse(
                False, None, None, None, "Invalid password for rdp_launch"
            )

        try:
            validated_host = _validate_host_or_ipv4(host)
        except HostHelperError as exc:
            return HostHelperResponse(False, None, None, None, str(exc))

        domain = domain.strip()
        if not domain or not _SAFE_DOMAIN_RE.match(domain):
            return HostHelperResponse(False, None, None, None, "Invalid domain")
        username = username.strip()
        if not username or not _SAFE_USERNAME_RE.match(username):
            return HostHelperResponse(False, None, None, None, "Invalid username")
        if len(password) > _MAX_RDP_SECRET_LEN:
            return HostHelperResponse(False, None, None, None, "Password too long")

        # Ensure a GUI environment exists on the host (X11 or Wayland).
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return HostHelperResponse(
                False,
                2,
                None,
                None,
                "No GUI session detected on host (DISPLAY/WAYLAND_DISPLAY is not set)",
            )

        # Resolve the RDP client on the host.
        rdp_bin = shutil_which("xfreerdp3") or shutil_which("xfreerdp")
        if not rdp_bin:
            return HostHelperResponse(
                False,
                127,
                None,
                None,
                "xfreerdp3/xfreerdp not found on host",
            )

        argv = [
            rdp_bin,
            f"/d:{domain}",
            f"/u:{username}",
            f"/v:{validated_host}",
            "/cert:ignore",
        ]
        # An NT hash is passed as a hash. Sent as /p: it is tried as a literal
        # password and the domain controller counts a failed sign-in against
        # the account (badPwdCount), one step toward locking it out.
        if _looks_like_ntlm_hash(password):
            argv.append(f"/pth:{password}")
        else:
            argv.append(f"/p:{password}")
        return _run_detached_as_invoker(argv, env=_build_invoker_env())

    if op == "open_file":
        path_raw = req.get("path")
        if not isinstance(path_raw, str) or not path_raw:
            return HostHelperResponse(
                False, None, None, None, "Invalid path for open_file"
            )
        try:
            host_path = _resolve_openable_host_path(Path(path_raw))
        except HostHelperError as exc:
            return HostHelperResponse(False, None, None, None, str(exc))
        if not host_path.is_file():
            return HostHelperResponse(
                False, 2, None, None, f"File not found on host: {host_path}"
            )

        # GUI session required on the host.
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return HostHelperResponse(
                False,
                2,
                None,
                None,
                "No GUI session detected on host (DISPLAY/WAYLAND_DISPLAY is not set)",
            )

        # Resolve a desktop opener available on the host. xdg-open is the
        # canonical Linux launcher; gio open is the GNOME fallback.
        opener = shutil_which("xdg-open") or shutil_which("gio")
        if not opener:
            return HostHelperResponse(
                False, 127, None, None, "xdg-open/gio not found on host"
            )

        if opener.endswith("gio"):
            argv = [opener, "open", str(host_path)]
        else:
            argv = [opener, str(host_path)]
        return _run_detached_as_invoker(argv, env=_build_invoker_env())

    if op == "cifs_mount_share":
        host = req.get("host")
        share = req.get("share")
        mount_root = req.get("mount_root")
        username = req.get("username")
        password = req.get("password")
        domain = req.get("domain")
        read_only = req.get("read_only", True)
        if (
            not isinstance(host, str)
            or not isinstance(share, str)
            or not isinstance(mount_root, str)
            or not isinstance(username, str)
            or not isinstance(password, str)
            or not isinstance(read_only, bool)
        ):
            return HostHelperResponse(
                False, None, None, None, "Invalid cifs_mount_share payload"
            )

        try:
            validated_host = _validate_host_or_ipv4(host)
            validated_share = _validate_cifs_share_name(share)
            validated_mount_root = _validate_cifs_mount_root(mount_root)
            validated_username = _validate_cifs_username(username)
            validated_password = _validate_cifs_password(password)
            validated_domain = _validate_cifs_domain(domain if isinstance(domain, str) else "")
        except HostHelperError as exc:
            return HostHelperResponse(False, None, None, None, str(exc))

        mount_point = (
            validated_mount_root / validated_host / validated_share
        ).resolve(strict=False)
        metadata_path = _cifs_mount_metadata_path(
            validated_mount_root,
            validated_host,
            validated_share,
        )
        try:
            _safe_resolve_within(validated_mount_root, mount_point)
        except HostHelperError as exc:
            return HostHelperResponse(False, None, None, None, str(exc))

        mount_point.mkdir(parents=True, exist_ok=True)
        remounted_due_to_identity_change = False
        if os.path.ismount(mount_point):
            metadata = _read_cifs_mount_metadata(metadata_path)
            if _cifs_mount_identity_matches(
                metadata,
                username=validated_username,
                domain=validated_domain,
                read_only=read_only,
            ):
                stdout = json.dumps(
                    {
                        "mount_point": str(mount_point),
                        "already_mounted": True,
                        "mounted_by_helper": False,
                        "reuse_status": "reused_same_identity",
                        "remounted_due_to_identity_change": False,
                    },
                    ensure_ascii=False,
                )
                return HostHelperResponse(
                    True,
                    0,
                    stdout,
                    None,
                    "CIFS share already mounted",
                )

            umount_bin = shutil_which("umount")
            if not umount_bin:
                return HostHelperResponse(
                    False,
                    127,
                    None,
                    None,
                    "umount not found for CIFS remount",
                )
            unmount_result = _run_cmd([umount_bin, "-l", str(mount_point)], timeout=120)
            if not unmount_result.ok:
                return HostHelperResponse(
                    False,
                    unmount_result.returncode,
                    unmount_result.stdout,
                    unmount_result.stderr,
                    "Failed to unmount stale CIFS share before remount",
                )
            _remove_cifs_mount_metadata(metadata_path)
            remounted_due_to_identity_change = True

        if os.path.ismount(mount_point):
            stdout = json.dumps(
                {
                    "mount_point": str(mount_point),
                    "already_mounted": True,
                    "mounted_by_helper": False,
                    "reuse_status": "reused_existing_mount",
                    "remounted_due_to_identity_change": False,
                },
                ensure_ascii=False,
            )
            return HostHelperResponse(
                True,
                0,
                stdout,
                None,
                "CIFS share already mounted",
            )

        credentials_file: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(  # noqa: PTH123
                mode="w",
                prefix="adscan_cifs_",
                suffix=".cred",
                delete=False,
                encoding="utf-8",
            ) as handle:
                credentials_file = Path(handle.name)
                handle.write(f"username={validated_username}\n")
                handle.write(f"password={validated_password}\n")
                if validated_domain:
                    handle.write(f"domain={validated_domain}\n")
            os.chmod(credentials_file, 0o600)

            argv = _build_cifs_mount_args(
                host=validated_host,
                share=validated_share,
                mount_point=mount_point,
                credentials_file=credentials_file,
                read_only=read_only,
            )
            result = _run_cmd(argv, timeout=120)
            if not result.ok:
                return result
            try:
                _write_cifs_mount_metadata(
                    metadata_path=metadata_path,
                    host=validated_host,
                    share=validated_share,
                    username=validated_username,
                    domain=validated_domain,
                    read_only=read_only,
                )
            except Exception as exc:
                umount_bin = shutil_which("umount")
                if umount_bin:
                    _run_cmd([umount_bin, "-l", str(mount_point)], timeout=120)
                _remove_cifs_mount_metadata(metadata_path)
                return HostHelperResponse(
                    False,
                    None,
                    None,
                    str(exc),
                    "Mounted CIFS share but failed to persist metadata",
                )

            stdout = json.dumps(
                {
                    "mount_point": str(mount_point),
                    "already_mounted": False,
                    "mounted_by_helper": True,
                    "reuse_status": (
                        "remounted_due_to_identity_change"
                        if remounted_due_to_identity_change
                        else "mounted_new"
                    ),
                    "remounted_due_to_identity_change": remounted_due_to_identity_change,
                },
                ensure_ascii=False,
            )
            return HostHelperResponse(
                True,
                0,
                stdout,
                result.stderr,
                "CIFS share mounted",
            )
        finally:
            if credentials_file is not None:
                try:
                    credentials_file.unlink(missing_ok=True)
                except OSError:
                    pass

    if op == "cifs_unmount_share":
        mount_point = req.get("mount_point")
        lazy = req.get("lazy", False)
        if not isinstance(mount_point, str) or not isinstance(lazy, bool):
            return HostHelperResponse(
                False, None, None, None, "Invalid cifs_unmount_share payload"
            )
        try:
            validated_mount_point = Path(mount_point).expanduser().resolve(strict=False)
            validated_root = _validate_cifs_mount_root(str(validated_mount_point.parent.parent))
            _safe_resolve_within(validated_root, validated_mount_point)
        except HostHelperError as exc:
            return HostHelperResponse(False, None, None, None, str(exc))

        if not validated_mount_point.exists():
            stdout = json.dumps(
                {
                    "mount_point": str(validated_mount_point),
                    "was_mounted": False,
                    "unmounted": False,
                },
                ensure_ascii=False,
            )
            return HostHelperResponse(
                True,
                0,
                stdout,
                None,
                "Mount path does not exist",
            )

        if not os.path.ismount(validated_mount_point):
            metadata_path = _cifs_mount_metadata_path(
                validated_root,
                validated_mount_point.parent.name,
                validated_mount_point.name,
            )
            _remove_cifs_mount_metadata(metadata_path)
            stdout = json.dumps(
                {
                    "mount_point": str(validated_mount_point),
                    "was_mounted": False,
                    "unmounted": False,
                },
                ensure_ascii=False,
            )
            return HostHelperResponse(
                True,
                0,
                stdout,
                None,
                "Path is not a mountpoint",
            )

        umount_bin = shutil_which("umount")
        if not umount_bin:
            return HostHelperResponse(False, 127, None, None, "umount not found")
        argv = [umount_bin]
        if lazy:
            argv.append("-l")
        argv.append(str(validated_mount_point))
        result = _run_cmd(argv, timeout=60)
        if not result.ok:
            return result
        metadata_path = _cifs_mount_metadata_path(
            validated_root,
            validated_mount_point.parent.name,
            validated_mount_point.name,
        )
        _remove_cifs_mount_metadata(metadata_path)
        stdout = json.dumps(
            {
                "mount_point": str(validated_mount_point),
                "was_mounted": True,
                "unmounted": True,
            },
            ensure_ascii=False,
        )
        return HostHelperResponse(
            True,
            0,
            stdout,
            result.stderr,
            "CIFS share unmounted",
        )

    if op == "import_file_to_workspace":
        workspace = req.get("workspace")
        src_path = req.get("src_path")
        dest_rel_path = req.get("dest_rel_path")
        if (
            not isinstance(workspace, str)
            or not isinstance(src_path, str)
            or not isinstance(dest_rel_path, str)
        ):
            return HostHelperResponse(
                False, None, None, None, "Invalid import_file_to_workspace payload"
            )

        workspace = workspace.strip()
        if not workspace or not _SAFE_WORKSPACE_RE.match(workspace):
            return HostHelperResponse(False, None, None, None, "Invalid workspace")

        src = Path(src_path).expanduser()
        try:
            src_resolved = src.resolve(strict=False)
        except OSError:
            src_resolved = src
        if not src_resolved.is_file():
            return HostHelperResponse(False, 2, None, None, "Source file not found")

        rel = Path(dest_rel_path)
        if rel.is_absolute():
            return HostHelperResponse(
                False, None, None, None, "dest_rel_path must be relative"
            )
        if any(part in {"..", ""} for part in rel.parts):
            return HostHelperResponse(False, None, None, None, "Invalid dest_rel_path")

        workspaces_root = _invoker_adscan_root_dir() / "workspaces"
        workspace_dir = workspaces_root / workspace
        try:
            workspace_dir = _safe_resolve_within(workspaces_root, workspace_dir)
        except HostHelperError as exc:
            return HostHelperResponse(False, None, None, None, str(exc))

        dst = workspace_dir / rel
        try:
            dst = _safe_resolve_within(workspace_dir, dst)
        except HostHelperError as exc:
            return HostHelperResponse(False, None, None, None, str(exc))

        try:
            dst = _unique_destination_path(dst)
            _copy_file(src_resolved, dst)
        except HostHelperError as exc:
            return HostHelperResponse(False, 1, None, None, str(exc))
        except OSError as exc:
            return HostHelperResponse(False, 1, None, str(exc), "Copy failed")

        container_dst = (
            f"{_CONTAINER_WORKSPACES_DIR}/{workspace}/{dst.relative_to(workspace_dir)}"
        )
        stdout = json.dumps(
            {"host_dest": str(dst), "container_dest": container_dst},
            ensure_ascii=False,
        )
        return HostHelperResponse(True, 0, stdout, None, "Imported file into workspace")

    if op == "select_file_gui":
        title = req.get("title")
        initial_dir = req.get("initial_dir")
        width = req.get("width")
        height = req.get("height")
        fullscreen = req.get("fullscreen")
        if title is not None and not isinstance(title, str):
            return HostHelperResponse(False, None, None, None, "Invalid title")
        if initial_dir is not None and not isinstance(initial_dir, str):
            return HostHelperResponse(False, None, None, None, "Invalid initial_dir")
        if width is not None and not isinstance(width, int):
            return HostHelperResponse(False, None, None, None, "Invalid width")
        if height is not None and not isinstance(height, int):
            return HostHelperResponse(False, None, None, None, "Invalid height")
        if fullscreen is not None and not isinstance(fullscreen, bool):
            return HostHelperResponse(False, None, None, None, "Invalid fullscreen")

        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return HostHelperResponse(
                False,
                2,
                None,
                None,
                "No GUI session detected on host (DISPLAY/WAYLAND_DISPLAY is not set)",
            )

        gui_env = _build_invoker_env()

        dialog_title = (title or "Select a file").strip()[:200]
        initial_dir_path = (initial_dir or "").strip()
        safe_width = width if isinstance(width, int) and width > 0 else None
        safe_height = height if isinstance(height, int) and height > 0 else None
        want_fullscreen = bool(fullscreen) if isinstance(fullscreen, bool) else False

        # Prefer common Linux file chooser tools.
        zenity = shutil_which("zenity") or shutil_which("qarma")
        if zenity:
            argv = [zenity, "--file-selection", f"--title={dialog_title}", "--modal"]
            if initial_dir_path:
                # zenity expects a trailing slash to treat it as a directory.
                argv.append(f"--filename={initial_dir_path.rstrip('/')}/")
            if safe_width is not None:
                argv.append(f"--width={safe_width}")
            if safe_height is not None:
                argv.append(f"--height={safe_height}")
            resp = _run_capture_as_invoker(argv, env=gui_env, timeout=600)
            if not resp.ok:
                return resp
            selected = (resp.stdout or "").strip()
            if not selected:
                return HostHelperResponse(False, 3, None, None, "No file selected")
            return HostHelperResponse(True, 0, selected, None, "Selected file")

        yad = shutil_which("yad")
        if yad:
            argv = [yad, "--file", f"--title={dialog_title}", "--center"]
            if initial_dir_path:
                argv.append(f"--filename={initial_dir_path.rstrip('/')}/")
            if safe_width is not None:
                argv.append(f"--width={safe_width}")
            if safe_height is not None:
                argv.append(f"--height={safe_height}")
            if want_fullscreen:
                argv.append("--fullscreen")
            resp = _run_capture_as_invoker(argv, env=gui_env, timeout=600)
            if not resp.ok:
                return resp
            selected = (resp.stdout or "").strip()
            if not selected:
                return HostHelperResponse(False, 3, None, None, "No file selected")
            return HostHelperResponse(True, 0, selected, None, "Selected file")

        kdialog = shutil_which("kdialog")
        if kdialog:
            argv = [kdialog, "--getopenfilename"]
            if initial_dir_path:
                argv.append(initial_dir_path)
            if safe_width is not None and safe_height is not None:
                argv.extend(["--geometry", f"{safe_width}x{safe_height}"])
            resp = _run_capture_as_invoker(argv, env=gui_env, timeout=600)
            if not resp.ok:
                return resp
            selected = (resp.stdout or "").strip()
            if not selected:
                return HostHelperResponse(False, 3, None, None, "No file selected")
            return HostHelperResponse(True, 0, selected, None, "Selected file")

        return HostHelperResponse(
            False,
            127,
            None,
            None,
            "No supported file chooser found on host (zenity/yad/kdialog)",
        )

    return HostHelperResponse(False, None, None, None, f"Unsupported op: {op}")


def shutil_which(cmd: str) -> str | None:
    """Tiny `which` to avoid importing shutil in PyInstaller edge cases."""
    for path in os.getenv("PATH", "").split(os.pathsep):
        candidate = Path(path) / cmd
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def run_host_helper_server(socket_path: str) -> int:
    """Run the host helper server (blocking).

    Args:
        socket_path: Path to a unix domain socket. The parent directory must exist.

    Returns:
        Process exit code.
    """
    token = _get_shared_token()
    sock_path = Path(socket_path).expanduser()
    sock_path.parent.mkdir(parents=True, exist_ok=True)

    # Ensure stale socket is removed.
    try:
        if sock_path.exists():
            sock_path.unlink()
    except OSError:
        pass

    should_stop = False

    def _stop(_signum: int, _frame: Any) -> None:  # pragma: no cover
        nonlocal should_stop
        should_stop = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    server = socket(AF_UNIX, SOCK_STREAM)
    try:
        server.bind(str(sock_path))
        # If started via sudo, ensure the invoking user can access the socket.
        try:
            sudo_uid = int(os.getenv("SUDO_UID", "0") or "0")
            sudo_gid = int(os.getenv("SUDO_GID", "0") or "0")
        except ValueError:
            sudo_uid = 0
            sudo_gid = 0
        if sudo_uid > 0:
            try:
                os.chown(str(sock_path), sudo_uid, sudo_gid)
            except OSError:
                pass
        os.chmod(str(sock_path), 0o660)
        server.listen(5)
        server.settimeout(0.5)
        # A previous session that crashed may have left the clock stepped.
        try:
            _restore_wall_clock(None)
        except Exception:  # noqa: BLE001
            pass

        while not should_stop:
            try:
                conn, _addr = server.accept()
            except OSError:
                continue
            with conn:
                try:
                    raw = conn.recv(_MAX_REQUEST_BYTES)
                    if not raw:
                        continue
                    req = json.loads(raw.decode(errors="replace"))
                    if not isinstance(req, dict):
                        raise HostHelperError("Invalid request object")

                    sig = req.pop("sig", None)
                    if not isinstance(sig, str) or not sig:
                        raise HostHelperError("Missing sig")
                    payload = _canonical_payload(req)
                    expected = _hmac_sig(token, payload)
                    if not hmac.compare_digest(sig, expected):
                        raise HostHelperError("Invalid sig")

                    # Basic replay resistance: require timestamp within window.
                    ts = req.get("ts")
                    if not isinstance(ts, (int, float)):
                        raise HostHelperError("Missing ts")
                    if abs(time.time() - float(ts)) > 120:
                        raise HostHelperError("Request timestamp out of window")

                    resp = _handle_request(req)
                    conn.sendall(json.dumps(resp.__dict__, ensure_ascii=False).encode())
                except Exception as exc:
                    error = HostHelperResponse(
                        ok=False,
                        returncode=None,
                        stdout=None,
                        stderr=str(exc),
                        message="Host helper error",
                    )
                    try:
                        conn.sendall(json.dumps(error.__dict__).encode())
                    except Exception:
                        pass
    finally:
        # Every exit of a session (engine done, crashed or killed) passes here:
        # put the wall clock back unless another session still holds it.
        try:
            _restore_wall_clock(os.getpid())
        except Exception:  # noqa: BLE001
            pass
        try:
            server.close()
        except Exception:
            pass
        try:
            if sock_path.exists():
                sock_path.unlink()
        except Exception:
            pass
    return 0


# ── Web-session mode: one helper per ``adscan web up`` session ────────────────
#
# Contract (paths, marker, allowed operations): adscan_core/host_helper_session.py.
# Lifecycle (start, status, stop, lease): adscan_launcher/host_helper_session.py.

#: Environment the launcher passes through ``sudo`` to a session helper.
SESSION_CONTROL_TOKEN_ENV = "ADSCAN_HELPER_CONTROL_TOKEN"
SESSION_ID_ENV = "ADSCAN_HELPER_SESSION_ID"
SESSION_REPLACE_PID_ENV = "ADSCAN_HELPER_REPLACE_PID"
#: One of these is in the argv of every session helper (the inline Python entry
#: names the function, the frozen binary passes the flag), so a pid is only ever
#: signalled as "the previous session helper" when it is one.
SESSION_ENTRY_MARKS = ("run_session_helper", "--session-marker")

_SESSION_CONNECTION_TIMEOUT_SECONDS = 10.0
_SESSION_SWEEP_INTERVAL_SECONDS = 30.0
_SESSION_AUDIT_MAX_BYTES = 1_048_576


def _peer_credentials(conn: socket) -> tuple[int, int, int] | None:
    """``(pid, uid, gid)`` of the process at the other end (Linux ``SO_PEERCRED``).

    The pid is in the helper's (host) namespace, also for a caller inside a
    container, which is what lets it serve as the caller's clock holder.
    """
    import socket as socket_module
    import struct

    opt = getattr(socket_module, "SO_PEERCRED", None)
    if opt is None:
        return None
    try:
        raw = conn.getsockopt(socket_module.SOL_SOCKET, opt, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
    except (OSError, struct.error):
        return None
    return int(pid), int(uid), int(gid)


def _session_operator_ids() -> tuple[int, int]:
    """The operator who ran ``adscan web up`` (``sudo`` names them)."""
    try:
        uid = int(os.getenv("SUDO_UID", "") or os.getuid())
        gid = int(os.getenv("SUDO_GID", "") or os.getgid())
    except ValueError:
        return os.getuid(), os.getgid()
    return uid, gid


def _check_operator_dir(path: Path, *, operator_uid: int) -> None:
    """Root never works inside a directory the operator could have swapped.

    The directory must be a real directory (not a symlink), owned by the
    operator, and closed to group and others. The launcher creates it that way.
    """
    import stat as stat_module

    st = os.lstat(path)
    if stat_module.S_ISLNK(st.st_mode) or not stat_module.S_ISDIR(st.st_mode):
        raise HostHelperError(f"{path} is not a directory")
    if st.st_uid != operator_uid:
        raise HostHelperError(f"{path} is owned by uid {st.st_uid}, not the operator")
    if st.st_mode & 0o077:
        raise HostHelperError(f"{path} is open to other users")


def _open_operator_file(path: Path, *, operator_ids: tuple[int, int], append: bool) -> int:
    """Open a file for writing as root without following a symlink; hand it to the operator."""
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    flags |= os.O_APPEND if append else os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        uid, gid = operator_ids
        if os.geteuid() == 0:
            os.fchown(fd, uid, gid)
    except OSError:
        os.close(fd)
        raise
    return fd


def _write_session_marker(marker_path: Path, marker_json: str, *, operator_ids: tuple[int, int]) -> None:
    """Write the marker atomically, owner-only, never through a symlink."""
    tmp = marker_path.with_name(f".{marker_path.name}.{os.getpid()}.tmp")
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(
        tmp,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        if os.geteuid() == 0:
            os.fchown(fd, *operator_ids)
        os.write(fd, marker_json.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, marker_path)


def _remove_marker_if_ours(marker_path: Path, *, pid: int) -> None:
    try:
        data = json.loads(marker_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if isinstance(data, dict) and int(data.get("pid") or 0) == pid:
        try:
            os.unlink(marker_path)
        except OSError:
            pass


def _session_audit(audit_path: Path, record: dict[str, Any], *, operator_ids: tuple[int, int]) -> None:
    """Append one audit line: who asked for what, and what the helper did.

    No request arguments are recorded (no host, no share, no credential): the
    line names the operation, the caller's pid and uid, and the verdict. The
    file is bounded (one rotation). Never raises.
    """
    try:
        try:
            if os.lstat(audit_path).st_size > _SESSION_AUDIT_MAX_BYTES:
                os.replace(audit_path, audit_path.with_name(audit_path.name + ".1"))
        except FileNotFoundError:
            pass
        from datetime import datetime, timezone

        line = dict(record)
        line.setdefault("ts", datetime.now(timezone.utc).isoformat())
        try:
            from adscan_core.wall_clock import elapsed_clock

            # Seconds since boot: unaffected by the clock steps this helper makes.
            line.setdefault("elapsed", round(elapsed_clock(), 3))
        except Exception:  # noqa: BLE001
            pass
        fd = _open_operator_file(audit_path, operator_ids=operator_ids, append=True)
        try:
            os.write(fd, (json.dumps(line, sort_keys=True) + "\n").encode())
        finally:
            os.close(fd)
    except Exception:  # noqa: BLE001 — the audit must never break a request
        return


def _pid_cmdline(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        return ""


def _is_session_helper_process(pid: int, marker_path: Path) -> bool:
    """True only for a live session helper of THIS marker (never a reused pid)."""
    if pid <= 1:
        return False
    cmdline = _pid_cmdline(pid)
    if not cmdline or str(marker_path) not in cmdline:
        return False
    return any(mark in cmdline for mark in SESSION_ENTRY_MARKS)


def _replace_previous_session_helper(pid: int, marker_path: Path) -> None:
    """Stop a previous session helper the launcher found unusable."""
    if not _is_session_helper_process(pid, marker_path):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not _is_session_helper_process(pid, marker_path):
            return
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def _sig_matches(token: str, req: dict[str, Any], sig: str) -> bool:
    return bool(token) and hmac.compare_digest(sig, _hmac_sig(token, _canonical_payload(req)))


def _serve_session_connection(
    conn: socket,
    *,
    scan_token: str,
    control_token: str,
    allowed_uids: frozenset[int],
    audit: Any,
) -> bool:
    """Serve one connection. Returns True when the owner asked the helper to stop."""
    global _REQUEST_CLOCK_HOLDER
    from adscan_core.host_helper_session import SESSION_CONTROL_OPS, SESSION_SCAN_OPS

    def _reply(resp: HostHelperResponse) -> None:
        try:
            conn.sendall(json.dumps(resp.__dict__, ensure_ascii=False).encode())
        except OSError:
            pass

    conn.settimeout(_SESSION_CONNECTION_TIMEOUT_SECONDS)
    peer = _peer_credentials(conn)
    peer_pid, peer_uid = (peer[0], peer[1]) if peer else (0, -1)
    if peer is None or peer_uid not in allowed_uids:
        audit({"op": "", "peer_pid": peer_pid, "peer_uid": peer_uid, "verdict": "refused", "reason": "peer"})
        _reply(HostHelperResponse(False, None, None, None, "Caller not allowed"))
        return False
    op = ""
    try:
        raw = conn.recv(_MAX_REQUEST_BYTES)
        if not raw:
            return False
        req = json.loads(raw.decode(errors="replace"))
        if not isinstance(req, dict):
            raise HostHelperError("Invalid request object")
        op = str(req.get("op") or "").strip()
        sig = req.pop("sig", None)
        if not isinstance(sig, str) or not sig:
            raise HostHelperError("Missing sig")
        if _sig_matches(scan_token, req, sig):
            channel, allowed = "scan", SESSION_SCAN_OPS
        elif _sig_matches(control_token, req, sig):
            channel, allowed = "control", SESSION_CONTROL_OPS
        else:
            raise HostHelperError("Invalid sig")
        ts = req.get("ts")
        if not isinstance(ts, (int, float)) or abs(time.time() - float(ts)) > 120:
            raise HostHelperError("Request timestamp out of window")
        if op not in allowed:
            audit({"op": op, "channel": channel, "peer_pid": peer_pid, "peer_uid": peer_uid,
                   "verdict": "refused", "reason": "operation"})
            _reply(HostHelperResponse(False, None, None, None, f"Unsupported op: {op}"))
            return False
        if op == "session_shutdown":
            audit({"op": op, "channel": channel, "peer_pid": peer_pid, "peer_uid": peer_uid,
                   "verdict": "allowed", "ok": True})
            _reply(HostHelperResponse(True, 0, None, None, "session helper stopping"))
            return True
        _REQUEST_CLOCK_HOLDER = peer_pid if peer_pid > 0 else None
        try:
            resp = _handle_request(req)
        finally:
            _REQUEST_CLOCK_HOLDER = None
        audit({"op": op, "channel": channel, "peer_pid": peer_pid, "peer_uid": peer_uid,
               "verdict": "allowed", "ok": bool(resp.ok)})
        _reply(resp)
    except Exception as exc:  # noqa: BLE001 — one bad request never stops the session
        audit({"op": op, "peer_pid": peer_pid, "peer_uid": peer_uid, "verdict": "refused",
               "reason": type(exc).__name__})
        _reply(HostHelperResponse(False, None, None, str(exc), "Host helper error"))
    return False


def _session_marker_names(marker_path: Path, pid: int) -> bool:
    try:
        data = json.loads(marker_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and int(data.get("pid") or 0) == pid


def run_session_helper(socket_path: str, marker_path: str) -> int:
    """Run the ``adscan web up`` session helper (as root, started by one ``sudo``).

    Binds the owner-only Unix socket in the foreground (so a failure shows in
    the operator's terminal), then detaches: the parent writes the marker with
    the daemon's pid and returns, which returns ``sudo``; the daemon serves
    until ``session_shutdown`` (``adscan web down``), a signal, its marker going
    away, or the reboot. Nothing re-starts it.

    Security: callers are authenticated twice, by ``SO_PEERCRED`` (the operator
    or root only) and by an HMAC over the request with the session's scan token
    (or, for ``session_shutdown`` only, the control token). Only
    :data:`~adscan_core.host_helper_session.SESSION_SCAN_OPS` are served to a
    scan. Every request is audited without its arguments.
    """
    import sys as sys_module
    from datetime import datetime, timezone

    from adscan_core.host_helper_session import SESSION_SCHEMA, SessionMarker, current_boot_id

    def _fail(message: str) -> int:
        print(f"adscan host-helper: {message}", file=sys_module.stderr)
        return 2

    if not sys_module.platform.startswith("linux"):
        return _fail("the web session helper needs Linux")
    if os.geteuid() != 0:
        return _fail("the web session helper must run as root (through sudo)")
    scan_token = os.getenv("CONTAINER_SHARED_TOKEN", "").strip()
    control_token = os.getenv(SESSION_CONTROL_TOKEN_ENV, "").strip()
    session_id = os.getenv(SESSION_ID_ENV, "").strip()
    if not scan_token or not session_id:
        return _fail("missing session token or id")
    operator_ids = _session_operator_ids()
    operator_uid = operator_ids[0]
    sock_path = Path(socket_path)
    marker = Path(marker_path)
    session_root = marker.parent
    try:
        _check_operator_dir(session_root, operator_uid=operator_uid)
        _check_operator_dir(sock_path.parent, operator_uid=operator_uid)
    except (OSError, HostHelperError) as exc:
        return _fail(f"refusing the session directory: {exc}")

    try:
        replace_pid = int(os.getenv(SESSION_REPLACE_PID_ENV, "0") or "0")
    except ValueError:
        replace_pid = 0
    if replace_pid > 0:
        _replace_previous_session_helper(replace_pid, marker)

    try:
        if os.path.lexists(sock_path):
            os.unlink(sock_path)
    except OSError as exc:
        return _fail(f"cannot clear the previous socket: {exc}")

    previous_umask = os.umask(0o077)
    server = socket(AF_UNIX, SOCK_STREAM)
    try:
        server.bind(str(sock_path))
        os.chown(sock_path, *operator_ids, follow_symlinks=False)
        os.chmod(sock_path, 0o600)
        server.listen(16)
    except OSError as exc:
        server.close()
        return _fail(f"cannot bind the session socket: {exc}")
    finally:
        os.umask(previous_umask)

    log_fd = _open_operator_file(session_root / "helper.log", operator_ids=operator_ids, append=True)
    child = os.fork()
    if child > 0:
        # Parent: publish the marker naming the daemon, then return to sudo.
        os.close(log_fd)
        server.close()
        record = SessionMarker(
            schema=SESSION_SCHEMA,
            session_id=session_id,
            pid=child,
            boot_id=current_boot_id(),
            started_at=datetime.now(timezone.utc).isoformat(),
            operator_uid=operator_uid,
            socket=str(sock_path),
            scan_token=scan_token,
        )
        try:
            _write_session_marker(marker, record.to_json(), operator_ids=operator_ids)
        except OSError as exc:
            try:
                os.kill(child, signal.SIGTERM)
            except OSError:
                pass
            return _fail(f"cannot write the session marker: {exc}")
        return 0

    # Daemon: its own session, no terminal, stdio to the helper log.
    os.setsid()
    devnull = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull, 0)
    os.dup2(log_fd, 1)
    os.dup2(log_fd, 2)
    os.close(devnull)
    os.close(log_fd)
    my_pid = os.getpid()
    allowed_uids = frozenset({operator_uid, 0})
    audit_path = session_root / "audit.jsonl"

    def _audit(record: dict[str, Any]) -> None:
        _session_audit(audit_path, {"session_id": session_id, **record}, operator_ids=operator_ids)

    should_stop = False

    def _stop(_signum: int, _frame: Any) -> None:  # pragma: no cover
        nonlocal should_stop
        should_stop = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    _audit({"op": "session_start", "peer_pid": my_pid, "peer_uid": 0, "verdict": "allowed", "ok": True})
    exit_code = 0
    try:
        server.settimeout(0.5)
        # A session that crashed may have left the clock stepped.
        _restore_wall_clock(None)
        next_sweep = time.monotonic() + _SESSION_SWEEP_INTERVAL_SECONDS
        while not should_stop:
            if time.monotonic() >= next_sweep:
                next_sweep = time.monotonic() + _SESSION_SWEEP_INTERVAL_SECONDS
                if not _session_marker_names(marker, my_pid):
                    _audit({"op": "session_orphaned", "peer_pid": my_pid, "peer_uid": 0,
                            "verdict": "allowed", "ok": True})
                    break
                if _CLOCK_BASELINE_FILE.exists():
                    # A run that died without restoring: put the clock back
                    # once no live run holds it.
                    _restore_wall_clock(None)
            try:
                conn, _addr = server.accept()
            except OSError:
                continue
            with conn:
                if _serve_session_connection(
                    conn,
                    scan_token=scan_token,
                    control_token=control_token,
                    allowed_uids=allowed_uids,
                    audit=_audit,
                ):
                    should_stop = True
    except Exception as exc:  # noqa: BLE001
        print(f"adscan host-helper: session helper failed: {exc}", file=sys_module.stderr)
        exit_code = 1
    finally:
        try:
            _restore_wall_clock(None)
        except Exception:  # noqa: BLE001
            pass
        try:
            server.close()
        except OSError:
            pass
        try:
            if os.path.lexists(sock_path):
                os.unlink(sock_path)
        except OSError:
            pass
        _remove_marker_if_ours(marker, pid=my_pid)
        _audit({"op": "session_stop", "peer_pid": my_pid, "peer_uid": 0, "verdict": "allowed",
                "ok": exit_code == 0})
    os._exit(exit_code)


def host_helper_client_request(
    socket_path: str,
    *,
    op: str,
    payload: dict[str, Any],
    timeout_seconds: float = 5,
    token: str | None = None,
) -> HostHelperResponse:
    """Send a request to the host helper server and return response.

    ``token`` signs the request instead of ``CONTAINER_SHARED_TOKEN`` (the web
    session's scan or control token, read from its owner-only files).
    """
    path_str = str(socket_path or "").strip()
    if not path_str:
        raise HostHelperError("Invalid host helper socket path")
    sock_path = Path(path_str).expanduser()
    if not sock_path.exists():
        raise HostHelperError(
            f"Host helper socket not found: {sock_path}. "
            "The host helper may not be running."
        )

    token = token or _get_shared_token()
    req: dict[str, Any] = {"op": op, "ts": time.time()}
    req.update(payload)
    sig = _hmac_sig(token, _canonical_payload(req))
    req["sig"] = sig
    data = json.dumps(req, ensure_ascii=False).encode()

    sock = socket(AF_UNIX, SOCK_STREAM)
    sock.settimeout(timeout_seconds)
    try:
        sock.connect(path_str)
        sock.sendall(data)
        resp_raw = sock.recv(_MAX_REQUEST_BYTES)
    except (FileNotFoundError, ConnectionRefusedError, TimeoutError, OSError) as exc:
        raise HostHelperError(
            f"Host helper request failed (socket={sock_path}, op={op}): {exc}"
        ) from exc
    finally:
        try:
            sock.close()
        except Exception:
            pass
    if not resp_raw:
        raise HostHelperError(
            f"Empty response from host helper (socket={sock_path}, op={op})"
        )
    try:
        resp_obj = json.loads(resp_raw.decode(errors="replace"))
    except json.JSONDecodeError as exc:
        raise HostHelperError(
            f"Invalid JSON response from host helper (socket={sock_path}, op={op})"
        ) from exc
    if not isinstance(resp_obj, dict):
        raise HostHelperError("Invalid response")
    return HostHelperResponse(
        ok=bool(resp_obj.get("ok")),
        returncode=resp_obj.get("returncode"),
        stdout=resp_obj.get("stdout"),
        stderr=resp_obj.get("stderr"),
        message=resp_obj.get("message"),
    )
