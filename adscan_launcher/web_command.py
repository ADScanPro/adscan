"""``adscan web``: run the PRO web console on this machine (design § 6.1).

A PRO-only launcher command (``PRO_ONLY_COMMANDS``). It brings up the same web
stack the Enterprise appliance runs, built in the PRO profile, bound to
loopback, for one operator:

* ``up``: checks the PRO licence, resolves the release set of THIS launcher
  version (``adscan/pro-release:<version>``: the digests of the engine and the
  three console images, published together) and pulls by digest whatever is
  missing (never otherwise, so a console works offline once pulled). It
  switches to the set only when every image is present; a failed pull leaves
  the previous set as it was. It writes the first-run secrets, starts the session host-helper
  (one ``sudo`` prompt, in this terminal), starts the stack, waits for it and
  prints the address and, until the operator has set a password, a one-time
  setup link.
* ``down`` / ``restart`` / ``status`` / ``logs`` / ``open``.
* ``reset-admin``: a new one-time setup link (a forgotten password).
* ``purge``: removes the stack, its data and its secrets after a confirmation
  that names them.

Everything the console keeps lives in ``<adscan home>/web``:

    web/.env               0600  secrets, generated once
    web/compose.env        0600  this run's values (images, ports, host user)
    web/release-set.json         the release set the stack runs (engine and
                                 console digests, adscan_core.pro_release_set)
    web/docker-compose.yml       copied from the launcher package at every up
    web/nginx.conf.template      idem
    web/init-db.sql              idem
    web/console/                 mounted into the backend at /opt/adscan/web
        setup-token.json   0600  hash and expiry of the one-time setup token
        operator.json            written by the backend once a password is set
    web/worker/                  the worker's beat schedule

The compose file and its contract test: ``assets/web/docker-compose.yml``,
``tests/unit/launcher/test_pro_web_compose_contract.py``.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import time
import webbrowser
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from importlib import resources
from pathlib import Path
from typing import Any

from adscan_core.rich_output import (
    print_error,
    print_info,
    print_instruction,
    print_success,
    print_warning,
)
from adscan_launcher.host_runtime_contract import (
    HOST_RUNTIME_CONTRACT_ENV,
    encode_contract,
    probe_host_runtime_contract,
)

#: The compose project of the PRO console. Distinct from the appliance's and the
#: development stack's, so the two can never act on each other's containers.
COMPOSE_PROJECT = "adscan-pro-console"

#: Label every console container carries, naming the ADscan home that owns it.
#: ``refuse_foreign_project`` refuses to act on a project whose containers name another home.
HOME_LABEL = "com.adscan.home"

#: Another compose project for a console that must not share containers or
#: volumes with this machine's own PRO console (the live demo builds a throwaway
#: one under its own ADSCAN_HOME). Unset, the project is derived from the ADscan
#: home: ``COMPOSE_PROJECT`` for the default home (so a running console keeps its
#: name), ``COMPOSE_PROJECT-<hash of the home>`` for any other. The first ``up`` with it set records the name in
#: ``web/compose-project``, so later ``status``/``down``/``purge`` on that home act
#: on the same project without the variable, and a different value is refused.
COMPOSE_PROJECT_ENV = "ADSCAN_WEB_COMPOSE_PROJECT"
COMPOSE_PROJECT_FILENAME = "compose-project"
#: Docker Compose's own rule for a project name.
_COMPOSE_PROJECT_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")


class ComposeProjectError(ValueError):
    """The requested compose project cannot be used; the message is the operator line."""

#: Where the console images live: the licence-authorised registry, edition in the
#: repository name (design § 6.6, § 6.16).
WEB_IMAGE_COMPONENTS: tuple[str, ...] = ("backend", "frontend", "worker")

#: Default public port: plain HTTP on 127.0.0.1. Not 80 or 443, which a scan on
#: this host binds (adscan_core/engine_reserved_ports.py).
DEFAULT_PORT = 8080

#: The console's internal loopback ports: a block of its own, so it never
#: collides with a local PostgreSQL (Kali ships one on 5432) or a development
#: web stack. Each can be moved with the environment variable named here.
INTERNAL_PORTS: dict[str, tuple[str, int]] = {
    "postgres": ("ADSCAN_WEB_POSTGRES_PORT", 15432),
    "redis": ("ADSCAN_WEB_REDIS_PORT", 16379),
    "backend": ("ADSCAN_WEB_BACKEND_PORT", 18000),
    "frontend": ("ADSCAN_WEB_FRONTEND_PORT", 13000),
}

#: Environment overrides for development: locally built console images by tag,
#: with no release set and no pinned engine (the worker's launcher then picks
#: the engine as the CLI does). Release testing uses a test VERSION instead
#: (RELEASE_VERSION_ENV), which goes through the release set like a customer.
IMAGE_PREFIX_ENV = "ADSCAN_WEB_IMAGE_PREFIX"
IMAGE_TAG_ENV = "ADSCAN_WEB_IMAGE_TAG"
#: The release-set version to resolve instead of this launcher's, for release
#: testing against a test-named set (``test-pro-web-<sha>``) on the registry.
RELEASE_VERSION_ENV = "ADSCAN_WEB_RELEASE_VERSION"
PORT_ENV = "ADSCAN_WEB_PORT"

#: The release set the running stack was started with (``web/``).
RELEASE_SET_FILENAME = "release-set.json"

#: Every ``ADSCAN_*`` variable this module reads. They belong to the launcher and
#: must never reach a scan container (``LAUNCHER_ONLY_ENV_KEYS``).
LAUNCHER_ENV_KEYS: frozenset[str] = frozenset(
    {
        IMAGE_PREFIX_ENV,
        IMAGE_TAG_ENV,
        RELEASE_VERSION_ENV,
        PORT_ENV,
        COMPOSE_PROJECT_ENV,
        *(env for env, _ in INTERNAL_PORTS.values()),
    }
)

#: Secrets generated once into ``web/.env``.
SECRET_KEYS: tuple[str, ...] = (
    "POSTGRES_PASSWORD",
    "REDIS_PASSWORD",
    "SECRET_KEY",
    "CREDENTIAL_ENCRYPTION_KEY",
    # The single-user password of a console with no operator account. A PRO
    # console signs its operator in against the account the setup link creates
    # and never accepts this value; it is random so the backend's default
    # ("admin") can never be the password of anything.
    "ADMIN_PASSWORD",
)

#: Lifetime of a one-time setup link.
SETUP_TOKEN_TTL = timedelta(hours=24)
SETUP_TOKEN_FILENAME = "setup-token.json"
OPERATOR_FILENAME = "operator.json"
TELEMETRY_DISCLOSED_MARKER = ".telemetry-disclosed"

#: Assets copied from the launcher package to ``web/`` at every ``up``.
ASSET_FILES: tuple[str, ...] = ("docker-compose.yml", "nginx.conf.template", "init-db.sql")

#: Addresses ``--bind`` accepts: loopback only (design § 6.2, § 6.9).
LOOPBACK_BINDS: frozenset[str] = frozenset({"127.0.0.1", "localhost"})

HEALTH_TIMEOUT_SECONDS = 240


# ── Paths and values ──────────────────────────────────────────────────────────


def web_dir() -> Path:
    """``<adscan home>/web``."""
    from adscan_core.paths import get_adscan_home

    return get_adscan_home() / "web"


def console_dir() -> Path:
    """The directory the backend sees at ``/opt/adscan/web``."""
    return web_dir() / "console"


def _launcher_version() -> str:
    from adscan_launcher import __version__

    return str(__version__)


def web_images(version: str | None = None) -> dict[str, str]:
    """The console images for ``version`` by TAG (this launcher's by default).

    What a development override names, and the tags the release publishes next
    to the digests. A customer's ``up`` runs the digests of the release set
    instead (:func:`resolve_console_images`).
    """
    from adscan_core.pro_release_set import PRO_WEB_REPOSITORY_PREFIX
    from adscan_launcher.edition import PRO_REGISTRY_HOST

    prefix = os.getenv(IMAGE_PREFIX_ENV, "").strip() or f"{PRO_REGISTRY_HOST}/{PRO_WEB_REPOSITORY_PREFIX}"
    tag = os.getenv(IMAGE_TAG_ENV, "").strip() or (version or _launcher_version())
    return {component: f"{prefix}{component}:{tag}" for component in WEB_IMAGE_COMPONENTS}


@dataclass(frozen=True)
class ConsoleImages:
    """The images one ``up`` starts: the console's three and the engine its worker runs.

    ``engine`` is the engine digest of the release set, handed to the worker's
    launcher (``ADSCAN_PRO_ENGINE_IMAGE``) so a console-launched assessment runs
    the engine of the console's own release. Empty in development mode.
    """

    web: dict[str, str]
    engine: str
    version: str
    commit: str = ""


def development_override() -> bool:
    """True when the console images are named by a development override (tags, no release set)."""
    return bool(os.getenv(IMAGE_PREFIX_ENV, "").strip() or os.getenv(IMAGE_TAG_ENV, "").strip())


def release_version() -> str:
    """The release-set version ``up`` resolves: this launcher's, unless a test version is named."""
    return os.getenv(RELEASE_VERSION_ENV, "").strip() or _launcher_version()


def read_release_set_label(image: str) -> str:
    """The release-set label of a local image (``docker image inspect``; no container)."""
    from adscan_core.pro_release_set import RELEASE_SET_LABEL
    from adscan_launcher.docker_runtime import run_docker

    proc = run_docker(
        ["docker", "image", "inspect", "--format", f'{{{{index .Config.Labels "{RELEASE_SET_LABEL}"}}}}', image],
        check=False,
        capture_output=True,
        timeout=25,
    )
    return (proc.stdout or "").strip() if proc.returncode == 0 else ""


def _read_cached_release_set(directory: Path, version: str) -> Any | None:
    from adscan_core.pro_release_set import ReleaseSetError, parse_release_set_document

    try:
        document = json.loads((directory / RELEASE_SET_FILENAME).read_text(encoding="utf-8"))
        return parse_release_set_document(document, expected_version=version)
    except (OSError, ValueError, ReleaseSetError):
        return None


def _write_release_set(directory: Path, release: Any) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / RELEASE_SET_FILENAME
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(release.document(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, target)


def _pull_missing(images: list[str]) -> list[str]:
    """Pull each image that is missing locally; return the ones still missing."""
    from adscan_launcher.docker_runtime import ensure_image_pulled, image_exists

    missing: list[str] = []
    for image in images:
        if image_exists(image):
            continue
        print_info(f"Pulling {image}")
        if not ensure_image_pulled(image, stream_output=True):
            missing.append(image)
    return missing


def resolve_console_images(directory: Path | None = None) -> tuple[ConsoleImages | None, list[str]]:
    """The images ``up`` starts, every one present locally, or ``(None, missing)``.

    The release set of :func:`release_version` names the digest of the engine
    and of each console image (design § 6.16). The set is read from the cached
    copy when every image it names is already present (no registry call:
    offline after the first pull, design § 6.10); otherwise its image is pulled
    and its label read, and each missing image is pulled by digest. The cached
    copy is replaced only once EVERY image of the new set is present, so a
    failed pull leaves the previous set, and the stack running it, untouched.

    A development override (:data:`IMAGE_PREFIX_ENV`, :data:`IMAGE_TAG_ENV`)
    names locally built images by tag instead, with no set and no pinned engine.
    """
    from adscan_core.pro_release_set import (
        COMPONENT_ENGINE,
        PRO_WEB_COMPONENTS,
        ReleaseSetError,
        decode_label,
        parse_release_set_document,
        release_set_ref,
    )
    from adscan_launcher.docker_runtime import image_exists
    from adscan_launcher.edition import PRO_REGISTRY_HOST

    base = directory or web_dir()
    if development_override():
        images = web_images()
        missing = _pull_missing([*images.values(), *infrastructure_images()])
        tag = os.getenv(IMAGE_TAG_ENV, "").strip() or _launcher_version()
        return (None if missing else ConsoleImages(web=images, engine="", version=tag)), missing

    version = release_version()
    release = _read_cached_release_set(base, version)
    if release is None or not all(image_exists(ref) for ref in release.refs(PRO_REGISTRY_HOST).values()):
        set_ref = release_set_ref(PRO_REGISTRY_HOST, version)
        if _pull_missing([set_ref]):
            return None, [set_ref]
        try:
            release = parse_release_set_document(decode_label(read_release_set_label(set_ref)), expected_version=version)
        except ReleaseSetError as exc:
            print_error(f"The release set {set_ref} cannot be used: {exc}")
            return None, [set_ref]
    refs = release.refs(PRO_REGISTRY_HOST)
    missing = _pull_missing([*refs.values(), *infrastructure_images()])
    if missing:
        return None, missing
    _write_release_set(base, release)
    return (
        ConsoleImages(
            web={component: refs[component] for component in PRO_WEB_COMPONENTS},
            engine=refs[COMPONENT_ENGINE],
            version=release.version,
            commit=release.commit,
        ),
        [],
    )


def internal_ports() -> dict[str, int]:
    """The console's internal loopback ports, after environment overrides."""
    ports: dict[str, int] = {}
    for name, (env, default) in INTERNAL_PORTS.items():
        raw = os.getenv(env, "").strip()
        ports[name] = int(raw) if raw.isdigit() else default
    return ports


def validate_bind(value: str) -> str | None:
    """Return the nginx bind address for ``value``, or None when refused.

    Loopback only: remote access needs TLS and multi-user sign-in, which the PRO
    console does not have (design § 6.9).
    """
    raw = (value or "").strip()
    if raw in LOOPBACK_BINDS:
        return "127.0.0.1"
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv4Address) and address.is_loopback:
        return str(address)
    return None


def validate_port(port: int) -> str | None:
    """A sentence saying why ``port`` cannot be the console's, or None."""
    from adscan_core.engine_reserved_ports import is_engine_reserved

    if not 1024 <= int(port) <= 65535:
        return f"port {port} is outside 1024-65535"
    if is_engine_reserved(int(port)):
        return f"port {port} is used by the scan engine on this host"
    if int(port) in internal_ports().values():
        return f"port {port} is one of the console's own internal ports"
    return None


# ── Secrets and first-run files ───────────────────────────────────────────────


def _write_private(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` with mode 0600, atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    return values


def ensure_secrets(directory: Path | None = None) -> tuple[Path, bool]:
    """Generate the console's secrets once into ``web/.env`` (0600).

    Returns ``(path, created)``. An existing file is never rewritten, only
    completed with a key a later version added, so the database and the sealed
    credentials stay readable across upgrades.
    """
    path = (directory or web_dir()) / ".env"
    existing = read_env_file(path)
    missing = [key for key in SECRET_KEYS if not existing.get(key)]
    if not missing and path.exists():
        os.chmod(path, 0o600)
        return path, False
    created = not path.exists()
    values = dict(existing)
    for key in missing:
        values[key] = secrets.token_hex(32)
    body = "# ADscan PRO console secrets. Generated once; keep private.\n" + "".join(
        f"{key}={values[key]}\n" for key in values
    )
    _write_private(path, body)
    return path, created


def operator_configured(directory: Path | None = None) -> bool:
    """True once the backend recorded that the operator set a password."""
    return ((directory or console_dir()) / OPERATOR_FILENAME).is_file()


def issue_setup_token(directory: Path | None = None, *, now: datetime | None = None) -> str:
    """Write a new one-time setup token (its hash and expiry); return the token.

    The backend consumes it once (``POST /api/v1/auth/operator/setup``) and
    deletes the file. Issuing a new one replaces the previous.
    """
    token = secrets.token_urlsafe(24)
    issued = now or datetime.now(timezone.utc)
    document = {
        "schema": 1,
        "token_sha256": hashlib.sha256(token.encode("utf-8")).hexdigest(),
        "issued_at": issued.isoformat(),
        "expires_at": (issued + SETUP_TOKEN_TTL).isoformat(),
    }
    _write_private((directory or console_dir()) / SETUP_TOKEN_FILENAME, json.dumps(document) + "\n")
    return token


# ── Docker and compose ────────────────────────────────────────────────────────


@dataclass(frozen=True)
class HostIdentity:
    uid: int
    gid: int
    user: str
    home: Path
    docker_socket_gid: int


def host_identity() -> HostIdentity:
    """The operator the worker runs as, and the group that may use the Docker socket."""
    import getpass

    from adscan_core.paths import get_adscan_home

    try:
        socket_gid = os.stat("/var/run/docker.sock").st_gid
    except OSError:
        socket_gid = os.getgid()
    home = get_adscan_home().parent
    return HostIdentity(
        uid=os.getuid(),
        gid=os.getgid(),
        user=getpass.getuser(),
        home=Path(os.getenv("HOME") or home),
        docker_socket_gid=socket_gid,
    )


def runtime_values(
    *, port: int, bind: str, images: dict[str, str] | None = None, engine: str = ""
) -> dict[str, str]:
    """The values every compose call interpolates (``web/compose.env``).

    ``engine`` is the release set's engine digest the worker's launcher runs
    (empty in development mode: the launcher then picks the engine as the CLI does).
    """
    from adscan_core.paths import get_adscan_home

    identity = host_identity()
    images = images or web_images()
    ports = internal_ports()
    return {
        "ADSCAN_WEB_BACKEND_IMAGE": images["backend"],
        "ADSCAN_WEB_FRONTEND_IMAGE": images["frontend"],
        "ADSCAN_WEB_WORKER_IMAGE": images["worker"],
        "ADSCAN_WEB_ENGINE_IMAGE": engine,
        "ADSCAN_WEB_BIND": bind,
        "ADSCAN_WEB_PORT": str(port),
        "ADSCAN_WEB_POSTGRES_PORT": str(ports["postgres"]),
        "ADSCAN_WEB_REDIS_PORT": str(ports["redis"]),
        "ADSCAN_WEB_BACKEND_PORT": str(ports["backend"]),
        "ADSCAN_WEB_FRONTEND_PORT": str(ports["frontend"]),
        "ADSCAN_UID": str(identity.uid),
        "ADSCAN_GID": str(identity.gid),
        "ADSCAN_HOST_USER": identity.user,
        "ADSCAN_HOST_HOME": str(identity.home),
        "ADSCAN_HOST_ADSCAN_HOME": str(get_adscan_home()),
        "ADSCAN_DOCKER_SOCKET_GID": str(identity.docker_socket_gid),
        "ADSCAN_WEB_SESSION_SOCKET_DIR": str(session_socket_mount_dir()),
        "ADSCAN_WEB_SECRET_HANDOFF_DIR": str(secret_handoff_mount_dir()),
        # The HOST runtime contract for the worker's launcher. `adscan web up`
        # runs ON THE HOST, so it probes the host here; the worker's launcher
        # consumes this instead of probing its own (container) filesystem, so
        # every host-gated engine-run input (ligolo TUN device + NET_ADMIN, the
        # host resolver files, the NVIDIA devices and runtime verdict that
        # decide `--gpus all`) is decided from the host's view. SSOT:
        # adscan_launcher/host_runtime_contract.py.
        HOST_RUNTIME_CONTRACT_ENV: encode_contract(
            probe_host_runtime_contract(include_gpu_runtime=True)
        ),
    }


def _private_operator_dir(path: Path) -> bool:
    """``path`` is a real directory, the operator's, closed to everyone else (created if missing)."""
    import stat as stat_module

    from adscan_launcher.host_helper_session import reclaim_empty_foreign_dir

    # A root-owned empty leftover of a container restart is ours to replace.
    reclaim_empty_foreign_dir(path)
    try:
        path.mkdir(mode=0o700, parents=False, exist_ok=True)
        st = os.lstat(path)
    except OSError:
        return False
    return (
        stat_module.S_ISDIR(st.st_mode)
        and st.st_uid == os.getuid()
        and not st.st_mode & 0o077
    )


def session_socket_mount_dir() -> Path:
    """The host directory the backend and worker mount, at its own path, for the session socket.

    The session helper's socket does not live under the ADscan home (a long
    home would overflow ``sun_path``, :mod:`adscan_core.host_helper_session`),
    so the containers see it only through this mount. It is the directory the
    running session's marker names; with no session yet, the one a new session
    will bind in. Either way it must exist as the operator's private directory
    before Docker mounts it (Docker would create a missing one as root); when it
    cannot be, a private empty directory under the ADscan home stands in, and
    runs go without the helper exactly as when none is running.
    """
    from adscan_core.host_helper_session import MarkerError, SessionPaths, read_marker
    from adscan_core.paths import get_adscan_home

    paths = SessionPaths.for_home(get_adscan_home())
    candidate = paths.socket_dir
    try:
        marker = read_marker(paths)
        if marker is not None:
            candidate = paths.with_marker_socket(marker).socket_dir
    except (MarkerError, OSError):
        pass
    if _private_operator_dir(candidate):
        return candidate
    stand_in = paths.root / "no-socket"
    stand_in.mkdir(mode=0o700, parents=True, exist_ok=True)
    return stand_in


#: Host folder, in memory, the worker hands scan credentials over in.
SECRET_HANDOFF_DIRNAME = "adscan-secret-handoff"
#: The host's memory file system the folder is made in.
SECRET_HANDOFF_SHM_DIR = Path("/dev/shm")


def secret_handoff_mount_dir(shm_dir: Path | None = None) -> Path:
    """The host memory folder the worker writes scan credentials in, mounted at its own path.

    The worker's launcher hands each run's credentials to the engine as files
    the host's Docker mounts (``adscan_core.secret_handoff``), so the folder
    must be the host's, at the same path inside the worker, and in memory so
    nothing reaches a disk. ``/dev/shm/adscan-secret-handoff-<uid>``: memory,
    still there after the operator logs out, emptied at reboot (``adscan web up``
    makes it again). Created private to the operator before Docker mounts it
    (Docker would create a missing one as root). If that name is taken by
    something not private to the operator, a fresh private folder next to it is
    used instead.
    """
    import tempfile

    shm_dir = shm_dir or SECRET_HANDOFF_SHM_DIR
    candidate = shm_dir / f"{SECRET_HANDOFF_DIRNAME}-{os.getuid()}"
    if _private_operator_dir(candidate):
        return candidate
    return Path(tempfile.mkdtemp(prefix=f"{SECRET_HANDOFF_DIRNAME}-{os.getuid()}-", dir=str(shm_dir)))


def write_runtime_values(values: dict[str, str], directory: Path | None = None) -> Path:
    path = (directory or web_dir()) / "compose.env"
    _write_private(path, "".join(f"{key}={value}\n" for key, value in values.items()))
    return path


def install_assets(directory: Path | None = None) -> None:
    """Copy the compose file and its companions from the launcher package."""
    target = directory or web_dir()
    target.mkdir(parents=True, exist_ok=True)
    package = resources.files("adscan_launcher").joinpath("assets", "web")
    for name in ASSET_FILES:
        (target / name).write_bytes(package.joinpath(name).read_bytes())


def default_adscan_home() -> Path:
    """The ADscan home a plain installation uses (no ``ADSCAN_HOME`` override)."""
    from adscan_core.path_utils import get_effective_user_home

    return get_effective_user_home() / ".adscan"


def _home_key(home: Path) -> Path:
    try:
        return home.expanduser().resolve()
    except OSError:
        return home.expanduser().absolute()


def default_compose_project(home: Path | None = None) -> str:
    """The compose project of the console that belongs to ``home``.

    The default home keeps ``COMPOSE_PROJECT``; every other home gets its own project
    (``COMPOSE_PROJECT`` plus a short stable hash of the home path), so two installs
    on one machine never act on each other's containers or database volumes.
    """
    from adscan_core.paths import get_adscan_home

    current = _home_key(home or get_adscan_home())
    if current == _home_key(default_adscan_home()):
        return COMPOSE_PROJECT
    digest = hashlib.sha256(str(current).encode("utf-8")).hexdigest()[:8]
    return f"{COMPOSE_PROJECT}-{digest}"


def compose_project(directory: Path | None = None) -> str:
    """The compose project of the console under ``directory`` (``web/`` by default).

    The single resolver every ``adscan web`` subcommand goes through: the environment
    override, else the name a previous ``up`` recorded, else the project derived from
    the ADscan home (``default_compose_project``). Never falls back to another name on
    a bad value: a purge sent to the wrong project deletes another console's data.

    Raises:
        ComposeProjectError: the override is not a valid project name, or this
            console was started under a different one.
    """
    base = directory or web_dir()
    requested = os.getenv(COMPOSE_PROJECT_ENV, "").strip()
    try:
        recorded = (base / COMPOSE_PROJECT_FILENAME).read_text(encoding="utf-8").strip()
    except OSError:
        recorded = ""
    for value, origin in ((requested, COMPOSE_PROJECT_ENV), (recorded, str(base / COMPOSE_PROJECT_FILENAME))):
        if value and not _COMPOSE_PROJECT_NAME.fullmatch(value):
            raise ComposeProjectError(
                f"{origin} is {value!r}, not a valid compose project name "
                "(lowercase letters, digits, '-' and '_', starting with a letter or digit)."
            )
    if requested and recorded and requested != recorded:
        raise ComposeProjectError(
            f"This console was started as compose project {recorded!r}; {COMPOSE_PROJECT_ENV}={requested!r} "
            "would act on another console. Unset it, or use another ADscan home."
        )
    return requested or recorded or default_compose_project()


def foreign_project_home(project: str) -> str | None:
    """The other ADscan home that owns containers of ``project``, or ``None``.

    Reads the ``HOME_LABEL`` of the project's containers. Containers without the label
    (started by an older launcher) and an unreadable Docker are not a conflict.
    """
    from adscan_core.paths import get_adscan_home

    proc = _run(
        [
            "docker",
            "ps",
            "--all",
            "--filter",
            f"label=com.docker.compose.project={project}",
            "--format",
            '{{.Label "' + HOME_LABEL + '"}}',
        ],
        capture=True,
        timeout=60,
    )
    if proc.returncode != 0:
        return None
    mine = _home_key(get_adscan_home())
    for line in (proc.stdout or "").splitlines():
        owner = line.strip()
        if owner and _home_key(Path(owner)) != mine:
            return owner
    return None


def refuse_foreign_project() -> int | None:
    """Exit code 2 (after the operator line) when the project belongs to another home."""
    project = compose_project()
    owner = foreign_project_home(project)
    if owner is None:
        return None
    print_error(
        f"The compose project {project!r} already runs a console that belongs to another ADscan home ({owner}). "
        f"Nothing was changed. Use a separate project for this home with {COMPOSE_PROJECT_ENV}=<name>."
    )
    return 2


def record_compose_project(directory: Path | None = None) -> None:
    """Pin a non-default project to this console's directory (no file for the default)."""
    base = directory or web_dir()
    project = compose_project(base)
    if project != COMPOSE_PROJECT:
        _write_private(base / COMPOSE_PROJECT_FILENAME, project + "\n")


def compose_argv(*args: str, directory: Path | None = None) -> list[str]:
    base = directory or web_dir()
    return [
        "docker",
        "compose",
        "--project-name",
        compose_project(base),
        "--project-directory",
        str(base),
        "-f",
        str(base / "docker-compose.yml"),
        "--env-file",
        str(base / ".env"),
        "--env-file",
        str(base / "compose.env"),
        *args,
    ]


def _with_sudo_when_docker_needs_it(argv: list[str]) -> list[str]:
    """``argv`` behind ``sudo`` when this user cannot reach Docker (the rule ``run_docker`` applies)."""
    from adscan_launcher.docker_runtime import docker_needs_sudo

    if docker_needs_sudo() and os.geteuid() != 0:
        return ["sudo", *argv]
    return argv


def _run(argv: list[str], *, capture: bool = False, timeout: int | None = None) -> subprocess.CompletedProcess[str]:
    from adscan_launcher.docker_runtime import run_docker

    return run_docker(argv, check=False, capture_output=capture, timeout=timeout)


def console_installed(directory: Path | None = None) -> bool:
    base = directory or web_dir()
    return (base / "docker-compose.yml").is_file() and (base / "compose.env").is_file()


def ensure_console_images(images: dict[str, str]) -> list[str]:
    """Pull each named console image that is missing locally, and the infrastructure.

    A present image is never pulled again (offline after the first pull, design
    § 6.10). The PRO images come from the licence-authorised registry with this
    installation's key (``pro_registry``); the pinned Postgres, Redis and nginx
    by digest from their public registry. Returns the images still missing.
    """
    return _pull_missing([*images.values(), *infrastructure_images()])


def infrastructure_images(directory: Path | None = None) -> list[str]:
    """The digest-pinned images named in the shipped compose file."""
    text = resources.files("adscan_launcher").joinpath("assets", "web", "docker-compose.yml").read_text(
        encoding="utf-8"
    ) if directory is None else (directory / "docker-compose.yml").read_text(encoding="utf-8")
    images: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("image:") and "@sha256:" in stripped:
            images.append(stripped.split(":", 1)[1].strip())
    return images


def _port_answers(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex(("127.0.0.1", int(port))) == 0


def _project_running() -> bool:
    proc = _run(compose_argv("ps", "--quiet"), capture=True, timeout=60)
    return proc.returncode == 0 and bool((proc.stdout or "").strip())


def wait_until_healthy(port: int, *, timeout: int = HEALTH_TIMEOUT_SECONDS) -> bool:
    import urllib.request

    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/health"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as response:  # noqa: S310 - loopback
                if response.status == 200:
                    return True
        except Exception:  # noqa: BLE001 - not up yet
            pass
        time.sleep(2)
    return False


# ── The session host-helper ───────────────────────────────────────────────────


def _helper_call(name: str) -> Any:
    """Call ``adscan_launcher.host_helper_session.<name>()``.

    One privileged helper per ``adscan web up`` session (one ``sudo`` prompt, in
    this terminal); every run the console launches reuses it. The functions never
    raise; None only if something unexpected escapes, which never fails a
    console command: a run without the helper still completes with the in-memory
    Kerberos offset (PKINIT needs the helper) and says so.
    """
    from adscan_launcher import host_helper_session

    try:
        return getattr(host_helper_session, name)()
    except Exception:  # noqa: BLE001 - the console starts without the helper
        return None


def _helper_state_line(status: Any) -> str:
    state = getattr(getattr(status, "state", None), "value", None)
    if state == "running":
        return "Clock-sync helper: running for this session."
    reason = str(getattr(status, "reason", "") or "").strip()
    suffix = f" ({reason})" if reason else ""
    return (
        "Clock-sync helper: not running" + suffix + ". Assessments still run; PKINIT steps need it, "
        "so run `adscan web up` again from a terminal where you can enter your sudo password."
    )


# ── Licence ───────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ConsoleLicence:
    """What the installed PRO licence allows the console (coordinator rule, 2026-11-20)."""

    #: The console starts: an installed licence verifies, in any state.
    opens: bool
    #: New assessments may start (the licence is active).
    launches: bool
    #: The licence's own words (the message SSOT the CLI prints).
    message: str
    #: The command that fixes it, when something needs fixing.
    next_command: str = ""


def console_licence() -> ConsoleLicence:
    """Never activated: no console. Expired or revoked: the console opens read-only.

    Trial, partner, paid and offline engagement licences all open it (design
    § 6.1). A licence that verifies but no longer allows new assessments
    (expired, revoked, blocked) still opens the console, so the operator reads
    their results and downloads their kits; launching and scheduling are
    refused by the console itself, with the licence banner. A machine that
    never activated (or whose licence does not verify) gets no console.
    """
    try:
        from adscan_core.pro_license.evaluation import check_pro_license
        from adscan_core.pro_license.state import ProLicenseStore

        status = check_pro_license(ProLicenseStore())
    except Exception as exc:  # noqa: BLE001 - an unreadable licence is no licence
        return ConsoleLicence(False, False, f"The PRO licence could not be read ({exc.__class__.__name__}).",
                              "adscan license status")
    if status.licence is None:
        return ConsoleLicence(False, False, status.message or "No PRO licence is installed on this machine.",
                              "adscan license activate")
    if not status.scans_allowed:
        return ConsoleLicence(True, False, status.message, "adscan license renew")
    return ConsoleLicence(True, True, status.message)


# ── Subcommands ───────────────────────────────────────────────────────────────


def _print_telemetry_disclosure_once(directory: Path) -> None:
    marker = directory / TELEMETRY_DISCLOSED_MARKER
    if marker.exists():
        return
    try:
        from rich.console import Group
        from rich.table import Table
        from rich.text import Text

        from adscan_core.rich_output import print_panel
        from adscan_core.telemetry_disclosure import TELEMETRY_CONSOLE_ROWS, TELEMETRY_CONSOLE_TITLE

        grid = Table.grid(padding=(0, 1))
        grid.add_column(justify="right", style="dim", no_wrap=True, min_width=12)
        grid.add_column(justify="left", ratio=1)
        for label, value in TELEMETRY_CONSOLE_ROWS:
            grid.add_row(label, value)
        print_panel(Group(Text(TELEMETRY_CONSOLE_TITLE, style="bold"), grid), title="ADscan PRO console",
                    border_style="cyan")
        marker.write_text(datetime.now(timezone.utc).isoformat() + "\n", encoding="utf-8")
    except Exception:  # noqa: BLE001 - a disclosure never fails the start
        return


def _ensure_host_dirs() -> None:
    """Create every host directory the stack mounts, as the operator.

    Docker would create a missing one as root, and the engine could then no
    longer write there.
    """
    from adscan_core.paths import get_adscan_home

    home = get_adscan_home()
    for rel in ("workspaces", "tools", "logs", "state", "state/license", "state/crack_time",
                "web", "web/console", "web/worker", "run", "run/web-session"):
        (home / rel).mkdir(parents=True, exist_ok=True)
    # Private to the operator: the console's secrets, and the session helper's
    # directory (the helper refuses one open to others).
    os.chmod(home / "web", 0o700)
    os.chmod(home / "run" / "web-session", 0o700)
    # The console announces itself to the CLI: a workspace deleted from the
    # terminal leaves a notice here and the console purges its rows
    # (adscan_core.console_deletion_notice; the backend also creates it).
    from adscan_core.console_deletion_notice import ensure_inbox

    ensure_inbox(home / "workspaces")


def _print_setup_link(port: int, token: str) -> None:
    url = f"http://localhost:{port}/setup#token={token}"
    print_instruction(
        "Set your console password: open this link once, within 24 hours (it works one time):"
    )
    print_info(url)
    print_info("A new link: adscan web reset-admin")


def cmd_up(ns: argparse.Namespace) -> int:
    port = int(getattr(ns, "port", None) or os.getenv(PORT_ENV, "") or DEFAULT_PORT)
    bind = validate_bind(getattr(ns, "bind", None) or "127.0.0.1")
    if bind is None:
        print_error(
            f"The console listens on this machine only (127.0.0.1); {ns.bind!r} is not a loopback address. "
            "Remote access to a console is an ADscan Enterprise capability."
        )
        return 2
    problem = validate_port(port)
    if problem:
        print_error(f"The console cannot use {problem}. Choose another with --port.")
        return 2
    licence = console_licence()
    if not licence.opens:
        print_error(licence.message)
        print_instruction(f"The console needs an activated PRO licence. Next: {licence.next_command}")
        return 2
    if not licence.launches:
        print_warning(licence.message)
        print_instruction(
            "The console opens read-only: your results and kits stay available, new assessments "
            f"need the licence renewed. Next: {licence.next_command}"
        )
    from adscan_launcher.docker_runtime import docker_available

    if not docker_available():
        print_error("Docker is not installed or not on PATH. Install it with: adscan install")
        return 2

    refused = refuse_foreign_project()
    if refused is not None:
        return refused
    directory = web_dir()
    _ensure_host_dirs()
    install_assets(directory)
    record_compose_project(directory)
    _env_path, created = ensure_secrets(directory)
    if created:
        print_success("Console secrets generated (kept in ~/.adscan/web, readable by you only).")

    running = _project_running()
    if not running:
        busy = [p for p in (port, *internal_ports().values()) if _port_answers(p)]
        if busy:
            print_error(
                "Another program already listens on 127.0.0.1 port "
                + ", ".join(str(p) for p in busy)
                + ". Stop it, or choose the console's port with --port."
            )
            return 2

    # Every image of the release set is present before anything is switched: a
    # failed pull leaves compose.env, and a running stack, on the previous set.
    resolved, missing = resolve_console_images(directory)
    if resolved is None:
        print_error("These images could not be pulled: " + ", ".join(missing))
        print_instruction("Check the network and your licence (adscan license status), then run adscan web up again.")
        return 1

    _print_telemetry_disclosure_once(directory)
    helper = _helper_call("start_session_helper")
    print_info(_helper_state_line(helper))
    # Written now, once the set is complete and the session exists: the socket
    # directory the containers mount is the one its marker names
    # (session_socket_mount_dir).
    write_runtime_values(
        runtime_values(port=port, bind=bind, images=resolved.web, engine=resolved.engine), directory
    )

    proc = _run(compose_argv("up", "--detach", "--pull", "never", "--remove-orphans"))
    if proc.returncode != 0:
        print_error("The console did not start. See: adscan web logs")
        return 1
    print_info("Waiting for the console to answer...")
    if not wait_until_healthy(port):
        print_error("The console started but does not answer yet. See: adscan web status")
        return 1
    print_success(f"ADscan console: http://localhost:{port}")
    if not operator_configured():
        _print_setup_link(port, issue_setup_token())
    return 0


def cmd_down(_ns: argparse.Namespace) -> int:
    if not console_installed():
        print_info("No console is installed on this machine.")
        return 0
    refused = refuse_foreign_project()
    if refused is not None:
        return refused
    proc = _run(compose_argv("down"))
    status = _helper_call("stop_session_helper")
    if status is not None:
        print_info("Clock-sync helper stopped.")
    if proc.returncode != 0:
        print_error("The console did not stop cleanly. See: adscan web status")
        return 1
    print_success("Console stopped. Your workspaces and console data are kept.")
    return 0


def cmd_restart(_ns: argparse.Namespace) -> int:
    if not console_installed():
        print_error("No console is installed. Start it with: adscan web up")
        return 2
    refused = refuse_foreign_project()
    if refused is not None:
        return refused
    proc = _run(compose_argv("restart"))
    return 0 if proc.returncode == 0 else 1


def cmd_status(_ns: argparse.Namespace) -> int:
    if not console_installed():
        print_info("No console is installed. Start it with: adscan web up")
        return 0
    refused = refuse_foreign_project()
    if refused is not None:
        return refused
    proc = _run(compose_argv("ps", "--all", "--format", "json"), capture=True, timeout=60)
    rows: list[dict[str, Any]] = []
    for line in (proc.stdout or "").splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        rows.extend(item if isinstance(item, list) else [item])
    if not rows:
        print_info("The console is not running. Start it with: adscan web up")
    for row in rows:
        health = row.get("Health") or ""
        print_info(f"{row.get('Service', '?'):<9} {row.get('State', '?')}{' (' + health + ')' if health else ''}")
    values = read_env_file(web_dir() / "compose.env")
    if values.get("ADSCAN_WEB_PORT"):
        print_info(f"Address: http://localhost:{values['ADSCAN_WEB_PORT']}")
    status = _helper_call("session_helper_status")
    print_info(_helper_state_line(status))
    return 0


def cmd_logs(ns: argparse.Namespace) -> int:
    """Tail the console's logs, secrets masked like every ADscan log file."""
    if not console_installed():
        print_info("No console is installed.")
        return 0
    refused = refuse_foreign_project()
    if refused is not None:
        return refused
    from adscan_core.telemetry import mask_secrets

    argv = compose_argv("logs", "--no-color", "--tail", str(ns.tail))
    if ns.follow:
        argv.append("--follow")
    if ns.service:
        argv.append(ns.service)
    argv = _with_sudo_when_docker_needs_it(argv)
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)  # noqa: S603
    assert proc.stdout is not None
    try:
        for line in proc.stdout:
            print(mask_secrets(line.rstrip("\n")), flush=True)  # noqa: T201 - log passthrough
    except KeyboardInterrupt:
        proc.terminate()
    return proc.wait()


def cmd_open(_ns: argparse.Namespace) -> int:
    values = read_env_file(web_dir() / "compose.env")
    port = values.get("ADSCAN_WEB_PORT") or str(DEFAULT_PORT)
    # localhost, not 127.0.0.1: browsers accept passkeys and security keys for a
    # name, never for an IP address (nginx listens on 127.0.0.1 either way).
    url = f"http://localhost:{port}"
    if not webbrowser.open(url):
        print_info(f"Open {url} in your browser.")
    return 0


def cmd_reset_admin(_ns: argparse.Namespace) -> int:
    if not console_installed():
        print_error("No console is installed. Start it with: adscan web up")
        return 2
    refused = refuse_foreign_project()
    if refused is not None:
        return refused
    values = read_env_file(web_dir() / "compose.env")
    port = int(values.get("ADSCAN_WEB_PORT") or DEFAULT_PORT)
    token = issue_setup_token()
    print_success("A new setup link was issued. Your current password keeps working until you use it.")
    _print_setup_link(port, token)
    return 0


def purge_targets(directory: Path | None = None) -> list[str]:
    """What ``purge`` deletes, in the words the confirmation shows."""
    base = directory or web_dir()
    project = compose_project(base)
    return [
        f"the console containers (compose project {project})",
        "the console database and its queue (Docker volumes "
        f"{project}_postgres_data and {project}_redis_data)",
        f"the console's secrets and settings in {base}",
        "the console's deletion inbox in your workspaces folder (.console-deletions)",
    ]


def cmd_purge(ns: argparse.Namespace) -> int:
    refused = refuse_foreign_project()
    if refused is not None:
        return refused
    targets = purge_targets()
    print_warning("This removes the ADscan console from this machine:")
    for target in targets:
        print_info(f"  - {target}")
    print_info("Your workspaces in ~/.adscan/workspaces, your licence and the scan images are kept.")
    if not ns.yes:
        from adscan_core.interaction import is_non_interactive
        from adscan_core.rich_output import confirm_ask

        if is_non_interactive():
            print_error("Nothing was removed. Run it again with --yes to confirm.")
            return 2
        if not confirm_ask("Remove the console and its data?", default=False):
            print_info("Nothing was removed.")
            return 0
    if console_installed():
        proc = _run(compose_argv("down", "--volumes", "--remove-orphans"))
        if proc.returncode != 0:
            print_error("The containers could not be removed; nothing else was deleted.")
            return 1
    _helper_call("stop_session_helper")
    shutil.rmtree(web_dir(), ignore_errors=True)
    # No console any more: the CLI stops leaving deletion notices.
    from adscan_core.console_deletion_notice import inbox_dir
    from adscan_core.paths import get_adscan_home

    shutil.rmtree(inbox_dir(get_adscan_home() / "workspaces"), ignore_errors=True)
    print_success("The console was removed.")
    return 0


def update_console_images() -> bool | None:
    """``adscan update``: fetch this version's release set when a console is installed.

    None when no console is installed. Resolves and pulls exactly as ``up``
    would (only what is missing, by digest), so the next ``up`` starts the
    matching set; the running stack is not touched.
    """
    if not console_installed():
        return None
    resolved, _missing = resolve_console_images()
    return resolved is not None


# ── Parser ────────────────────────────────────────────────────────────────────


def add_web_subparser(sub: Any) -> None:
    web = sub.add_parser(
        "web",
        help="Run the ADscan PRO web console on this machine.",
        description=(
            "Run the ADscan PRO web console on this machine, for you only: it listens on "
            "127.0.0.1 and works offline once its images are pulled."
        ),
    )
    wsub = web.add_subparsers(dest="web_command", metavar="subcommand", required=True)
    up = wsub.add_parser("up", help="Start the console (pulls its images the first time).")
    up.add_argument("--port", type=int, default=None, help=f"Port on 127.0.0.1 (default {DEFAULT_PORT}).")
    up.add_argument("--bind", default="127.0.0.1", help="Loopback address to listen on (default 127.0.0.1).")
    wsub.add_parser("down", help="Stop the console; keep its data.")
    wsub.add_parser("restart", help="Restart the console.")
    wsub.add_parser("status", help="Show the state of each console service.")
    logs = wsub.add_parser("logs", help="Show the console's logs.")
    logs.add_argument("service", nargs="?", choices=("backend", "frontend", "worker", "nginx", "postgres", "redis"))
    logs.add_argument("--follow", "-f", action="store_true")
    logs.add_argument("--tail", type=int, default=200)
    wsub.add_parser("open", help="Open the console in your browser.")
    wsub.add_parser("reset-admin", help="Issue a new one-time link to set your console password.")
    purge = wsub.add_parser("purge", help="Remove the console, its data and its secrets.")
    purge.add_argument("--yes", action="store_true", help="Do not ask for confirmation.")


_COMMANDS = {
    "up": cmd_up,
    "down": cmd_down,
    "restart": cmd_restart,
    "status": cmd_status,
    "logs": cmd_logs,
    "open": cmd_open,
    "reset-admin": cmd_reset_admin,
    "purge": cmd_purge,
}


def run_web_command(ns: argparse.Namespace) -> int:
    handler = _COMMANDS.get(str(getattr(ns, "web_command", "") or ""))
    if handler is None:
        print_error("Unknown web subcommand.")
        return 2
    try:
        compose_project()
    except ComposeProjectError as exc:
        print_error(str(exc))
        return 2
    return int(handler(ns))


__all__ = [
    "COMPOSE_PROJECT",
    "COMPOSE_PROJECT_ENV",
    "ComposeProjectError",
    "HOME_LABEL",
    "compose_project",
    "default_compose_project",
    "ConsoleImages",
    "RELEASE_SET_FILENAME",
    "RELEASE_VERSION_ENV",
    "DEFAULT_PORT",
    "INTERNAL_PORTS",
    "LAUNCHER_ENV_KEYS",
    "add_web_subparser",
    "compose_argv",
    "ensure_console_images",
    "ensure_secrets",
    "issue_setup_token",
    "read_release_set_label",
    "resolve_console_images",
    "console_licence",
    "run_web_command",
    "update_console_images",
    "validate_bind",
    "validate_port",
    "web_images",
]
