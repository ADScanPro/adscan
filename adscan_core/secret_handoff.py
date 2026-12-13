"""Hand credentials to the scan engine without a command line or a container variable.

SSOT for how a secret travels from whoever starts the engine (the platform's
worker, the host launcher, an operator's shell) into the engine process. A value
on a command line is readable by every local account for as long as the process
runs (``/proc/<pid>/cmdline``), and a ``docker run -e NAME=VALUE`` (or
``-e NAME`` / ``--env-file``) is also copied into the container's configuration
(``docker inspect``, ``config.v2.json``), where a power cut mid-scan leaves it on
disk. So a secret never takes either road:

* **Host launcher.** :func:`split_docker_run_secrets` takes every secret out of
  a finished ``docker run`` command (a secret-named ``-e`` variable, a variable
  whose value is a URL carrying a password, and the value of every
  secret-bearing engine option such as ``--password``). Each is written by a
  :class:`SecretHandoff` as one 0600 file in a private 0700 directory on a
  memory-backed file system, mounted read-only into the container, and the
  command keeps only the directory (``ADSCAN_RUN_ENV_SECRETS_DIR``) and, for an
  option, a reference ``@adscan-secret:<NAME>``.
* **Worker and operator.** A caller that starts the engine passes an option's
  value as that reference and the value in the named environment variable
  (``ADSCAN_SCAN_PASSWORD`` for the scan account), never the value itself.
* **Engine.** :func:`install_secret_handoff`, the first thing ``adscan.py``
  runs, resolves every reference in ``sys.argv`` (from the handed-over file, or
  from the environment when the engine runs in-process, natively on Windows or
  on the worker's development path), removes the variables it consumed from the
  environment so a child process never inherits them, and loads the other
  handed-over ``ADSCAN_*`` files into the environment the engine already reads
  (the cleanup account secret, a licence token).

Crash cleanup: the directory lives under ``$XDG_RUNTIME_DIR`` or ``/dev/shm``
(memory, so a power cut leaves nothing on disk) and is named after the owning
launcher's pid; the launcher removes it when the container ends, and every
launcher start removes the ones whose owner is gone
(:func:`sweep_stale_handoffs`).

Stdlib only: imported by the host launcher, the engine and the appliance's
claim check.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
import tempfile
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from pathlib import Path
from typing import Optional

from adscan_core.secret_argv import flag_carries_secret, split_inline_option

__all__ = [
    "HANDOFF_CONTAINER_DIR",
    "HANDOFF_DIR_ENV",
    "SCAN_PASSWORD_ENV",
    "SECRET_REF_PREFIX",
    "SecretHandoff",
    "SecretReferenceError",
    "SecretHandoffUnsupportedError",
    "SecretHandoffError",
    "SecretHandoffDirError",
    "HANDOFF_BASE_DIR_ENV",
    "handoff_dir_problem",
    "running_in_container",
    "ENGINE_CAPABILITY_LABEL",
    "SECRET_HANDOFF_CAPABILITY",
    "engine_capabilities_support_handoff",
    "env_carries_secret",
    "env_name_carries_secret",
    "extract_secret_arguments",
    "find_secret_values_in_argv",
    "handoff_base_dir",
    "install_secret_handoff",
    "is_unresolved_secret_reference",
    "load_handed_over_secrets",
    "parse_secret_reference",
    "read_stdin_secret_arguments",
    "STDIN_SECRET_PREFIX",
    "STDIN_SECRET_VALUE",
    "resolve_secret_arguments",
    "secret_reference",
    "split_docker_run_secrets",
    "sweep_stale_handoffs",
    "url_carries_password",
]

#: Container variable naming the directory the secrets were handed over in.
#: The name predates this module (the run-plan ``env:`` secrets used it first)
#: and is kept so an engine image and a launcher of the same release agree.
HANDOFF_DIR_ENV = "ADSCAN_RUN_ENV_SECRETS_DIR"
#: Where the launcher mounts that directory, read-only.
HANDOFF_CONTAINER_DIR = "/opt/adscan-io/env-secrets"
#: Environment variable the platform's worker puts the scan account's password in.
SCAN_PASSWORD_ENV = "ADSCAN_SCAN_PASSWORD"
#: An option value of this shape is a reference, resolved by the engine.
SECRET_REF_PREFIX = "@adscan-secret:"
#: Names the launcher gives the option values it hands over (never in the environment).
ARGUMENT_SECRET_PREFIX = "ADSCAN_ARG_SECRET_"

_DIR_PREFIX = "adscan-secrets-"
_DIR_NAME_RE = re.compile(r"^adscan-secrets-(\d+)-[A-Za-z0-9_]+$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

#: A variable whose NAME says it carries a secret (the cleanup account secret,
#: a licence or API token, any future ``*_PASSWORD``). Matched on the name, so a
#: new secret variable is covered without anyone remembering to list it.
_SECRET_ENV_NAME_RE = re.compile(
    r"(?:SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|API_?KEY|PRIVATE_?KEY|LICEN[CS]E_?KEY|CREDENTIAL)",
    re.IGNORECASE,
)
#: ``scheme://user:password@host`` (the web stack's Redis URL carries its password).
_URL_PASSWORD_RE = re.compile(r"[a-z][a-z0-9+.-]*://[^/:@\s]*:[^@/\s]+@", re.IGNORECASE)


#: Image label an engine image carries when its engine resolves the hand-over
#: (baked in ``Dockerfile.runtime``, both final stages). The launcher reads it
#: before handing anything over: an older engine would take the reference text
#: itself as the password and send it, a failed sign-in on a real account.
ENGINE_CAPABILITY_LABEL = "com.adscanpro.engine-capabilities"
SECRET_HANDOFF_CAPABILITY = "secret-handoff"


class SecretReferenceError(RuntimeError):
    """A secret reference on the command line could not be resolved."""


class SecretHandoffError(RuntimeError):
    """No secret can be handed over for this run; the run must not start."""


class SecretHandoffUnsupportedError(SecretHandoffError):
    """The engine image predates the hand-over, so no secret is handed to it."""


class SecretHandoffDirError(SecretHandoffError):
    """The hand-over folder is not one the Docker host sees, or not private memory."""


def engine_capabilities_support_handoff(label_value: object) -> bool:
    """Return True when an image's capability label lists the secret hand-over."""
    items = {part.strip() for part in str(label_value or "").split(",")}
    return SECRET_HANDOFF_CAPABILITY in items


# ── classification ────────────────────────────────────────────────────────────


def env_name_carries_secret(name: str) -> bool:
    """Return True when an environment variable's name marks it as a secret."""
    return bool(_SECRET_ENV_NAME_RE.search(str(name or "")))


def url_carries_password(value: str) -> bool:
    """Return True when ``value`` contains a URL with a password in it."""
    return bool(_URL_PASSWORD_RE.search(str(value or "")))


def env_carries_secret(name: str, value: str) -> bool:
    """Return True when a variable must be handed over rather than passed with ``-e``."""
    if not str(value or "") or name == HANDOFF_DIR_ENV:
        # The handoff directory's own variable names a path, never a secret.
        return False
    return env_name_carries_secret(name) or url_carries_password(value)


def secret_reference(name: str) -> str:
    """Return the command-line reference to the secret held in variable ``name``."""
    if not _ENV_NAME_RE.match(str(name or "")):
        raise ValueError(f"not an environment variable name: {name!r}")
    return f"{SECRET_REF_PREFIX}{name}"


def is_unresolved_secret_reference(secret: object) -> bool:
    """Return True when a value about to be used as a secret is still a reference.

    Any text starting with :data:`SECRET_REF_PREFIX` counts, a malformed name
    included: it was meant to be resolved and was not, so it is never a secret.
    """
    return isinstance(secret, str) and secret.startswith(SECRET_REF_PREFIX)


def parse_secret_reference(token: str) -> Optional[str]:
    """Return the variable name a reference names, or None when ``token`` is not one."""
    text = str(token or "")
    if not text.startswith(SECRET_REF_PREFIX):
        return None
    name = text[len(SECRET_REF_PREFIX) :]
    return name if _ENV_NAME_RE.match(name) else None


# ── command lines ─────────────────────────────────────────────────────────────


def extract_secret_arguments(
    argv: Sequence[str], *, start: int = 1
) -> tuple[list[str], dict[str, str]]:
    """Replace the value of every secret-bearing option with a reference.

    Covers ``-p`` and every ``--`` option whose name marks a secret (the rule of
    :mod:`adscan_core.secret_argv`, so the log masking and the handoff agree),
    in both the ``--flag value`` and ``--flag=value`` spellings. A value that is
    already a reference is left alone.

    Args:
        argv: The engine command line (``["ci", "auth", "--password", "x"]``).
        start: Index of the first value assigned to a handed-over name.

    Returns:
        The command line with references, and ``{name: value}`` to hand over.
    """
    out: list[str] = []
    secrets: dict[str, str] = {}
    counter = start

    def _hand_over(value: str) -> str:
        nonlocal counter
        if parse_secret_reference(value) is not None:
            return value
        name = f"{ARGUMENT_SECRET_PREFIX}{counter}"
        counter += 1
        secrets[name] = value
        return secret_reference(name)

    take_next = False
    for item in argv:
        item = str(item)
        if take_next:
            take_next = False
            out.append(_hand_over(item))
            continue
        inline = split_inline_option(item)
        if inline is not None:
            flag, value = inline
            if value and flag_carries_secret(flag):
                out.append(f"{flag}={_hand_over(value)}")
                continue
        elif flag_carries_secret(item):
            out.append(item)
            take_next = True
            continue
        out.append(item)
    return out, secrets


#: The value of a secret-bearing option that asks for the secret on standard input.
STDIN_SECRET_VALUE = "-"
#: Names the values read from standard input are held under (never in the environment
#: of the launcher; in the engine's only until the reference consumes them).
STDIN_SECRET_PREFIX = "ADSCAN_STDIN_SECRET_"


def _default_secret_reader(flag: str) -> str:
    """Read one secret: a hidden prompt on a terminal, else one line of stdin."""
    stream = sys.stdin
    if stream is not None and stream.isatty():
        import getpass  # noqa: PLC0415 - only when a secret is actually asked for

        return getpass.getpass(f"{flag}: ")
    if stream is None:
        raise SecretReferenceError(f"{flag} - asks for the secret on standard input, but there is none.")
    line = stream.readline()
    if not line:
        raise SecretReferenceError(
            f"{flag} - asks for the secret on standard input, but standard input was empty."
        )
    return line[:-1] if line.endswith("\n") else line


def read_stdin_secret_arguments(
    argv: Sequence[str],
    *,
    reader: Optional[Callable[[str], str]] = None,
) -> tuple[list[str], dict[str, str]]:
    """Replace every ``<secret option> -`` with a reference to a value read from stdin.

    ``-p -`` / ``--password -`` / ``--password=-`` (any option whose name marks a
    secret, the rule of :mod:`adscan_core.secret_argv`) asks for the secret on
    standard input instead of the command line, where every local account could
    read it for as long as the process runs. On a terminal the prompt hides what
    is typed; otherwise each such option takes one line of standard input, in
    command-line order (``printf '%s\\n' "$PW" | adscan ci auth ... -p -``).

    The host launcher calls this before it builds ``docker run`` and hands the
    values over as files; the engine calls it at start for in-process runs (the
    Windows bundle), so the two behave the same.

    Returns:
        The command line with references in place of ``-``, and ``{name: value}``.

    Raises:
        SecretReferenceError: standard input was asked for and gave nothing.
    """
    read = reader or _default_secret_reader
    out: list[str] = []
    secrets: dict[str, str] = {}

    def _take(flag: str) -> str:
        name = f"{STDIN_SECRET_PREFIX}{len(secrets) + 1}"
        value = read(flag)
        if not value:
            raise SecretReferenceError(f"{flag} - asks for the secret on standard input, but it was empty.")
        secrets[name] = value
        return secret_reference(name)

    items = [str(t) for t in argv]
    index = 0
    while index < len(items):
        item = items[index]
        if item == "--":
            out.extend(items[index:])
            break
        inline = split_inline_option(item)
        if inline is not None:
            flag, value = inline
            if value == STDIN_SECRET_VALUE and flag_carries_secret(flag):
                out.append(f"{flag}={_take(flag)}")
                index += 1
                continue
        elif (
            flag_carries_secret(item)
            and index + 1 < len(items)
            and items[index + 1] == STDIN_SECRET_VALUE
        ):
            out.extend([item, _take(item)])
            index += 2
            continue
        out.append(item)
        index += 1
    return out, secrets


def split_docker_run_secrets(
    cmd: Sequence[str], *, image_index: int
) -> tuple[list[str], dict[str, str]]:
    """Take every secret out of a ``docker run`` command.

    Args:
        cmd: The full command, ``docker run <options> <image> <engine args>``.
        image_index: Position of the image in ``cmd``; options come before it,
            the engine's own arguments after it.

    Returns:
        The command without a secret value in it, and ``{name: value}`` to hand
        over. A ``-e`` variable keeps its own name (the engine reads it back from
        the environment); an option value gets an ``ADSCAN_ARG_SECRET_<n>`` name
        and a reference in its place.
    """
    options = [str(t) for t in cmd[:image_index]]
    image = str(cmd[image_index])
    engine_args = [str(t) for t in cmd[image_index + 1 :]]
    kept: list[str] = []
    secrets: dict[str, str] = {}
    index = 0
    while index < len(options):
        token = options[index]
        if token == "-e" and index + 1 < len(options):
            name, sep, value = options[index + 1].partition("=")
            if sep and env_carries_secret(name, value):
                secrets[name] = value
                index += 2
                continue
        kept.append(token)
        index += 1
    engine_args, argument_secrets = extract_secret_arguments(engine_args)
    secrets.update(argument_secrets)
    return [*kept, image, *engine_args], secrets


def find_secret_values_in_argv(argv: Sequence[str]) -> list[str]:
    """Name every secret VALUE a command line carries in clear (never the value).

    Used by the appliance's claim check on live processes and containers: a
    secret-named ``-e`` variable with a value, an ``-e`` or argument that is a
    URL with a password, and a secret-bearing option whose value is not a
    reference.
    """
    found: list[str] = []
    items = [str(t) for t in argv]
    index = 0
    while index < len(items):
        item = items[index]
        nxt = items[index + 1] if index + 1 < len(items) else None
        if item in ("-e", "--env") and nxt is not None:
            name, sep, value = nxt.partition("=")
            if sep and env_carries_secret(name, value):
                found.append(f"env:{name}")
            index += 2
            continue
        inline = split_inline_option(item)
        if inline is not None:
            flag, value = inline
            if value and flag_carries_secret(flag) and parse_secret_reference(value) is None:
                found.append(f"option:{flag}")
                index += 1
                continue
        elif flag_carries_secret(item) and nxt is not None:
            if parse_secret_reference(nxt) is None and not nxt.startswith("-"):
                found.append(f"option:{item}")
            index += 2
            continue
        if url_carries_password(item):
            found.append("url")
        index += 1
    return found


# ── host side: the handed-over directory ──────────────────────────────────────


#: Launcher setting naming the folder handoff directories are created in. Set
#: where the launcher itself runs in a container (the PRO console's worker) or
#: under a service manager (the appliance's worker unit): a memory-backed HOST
#: folder, private to the worker's user, that the worker sees at the same path,
#: so the path the launcher writes is the path the host's Docker mounts. Never
#: forwarded into the engine container (``LAUNCHER_ONLY_ENV_KEYS``).
HANDOFF_BASE_DIR_ENV = "ADSCAN_SECRET_HANDOFF_DIR"
_MEMORY_FILESYSTEMS = frozenset({"tmpfs", "ramfs"})


def running_in_container() -> bool:
    """Return True when this process runs inside a Docker or Podman container."""
    return Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()


def _mount_for(path: Path) -> Optional[tuple[str, str, str]]:
    """``(mount_point, root, fstype)`` of the mount holding ``path`` (Linux), or None."""
    try:
        lines = Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    target = str(path)
    best: Optional[tuple[str, str, str]] = None
    best_len = -1
    for line in lines:
        head, sep, tail = line.partition(" - ")
        fields = head.split()
        if not sep or len(fields) < 5:
            continue
        root = fields[3].replace("\\040", " ")
        mount_point = fields[4].replace("\\040", " ")
        fstype = tail.split()[0] if tail.split() else ""
        inside = target == mount_point or target.startswith(mount_point.rstrip("/") + "/")
        if inside and len(mount_point) >= best_len:
            best, best_len = (mount_point, root, fstype), len(mount_point)
    return best


def handoff_dir_problem(path: Path, *, in_container: bool) -> Optional[str]:
    """Why ``path`` cannot hold this run's secrets, or None when it can.

    It must be a real directory of this user, closed to everyone else, on a
    memory file system. Inside a container it must also be a folder mounted in
    from the host (a mount of its own, of part of a host file system): one the
    container made for itself is invisible to the host's Docker, so the engine
    could not read what was written.
    """
    import stat as stat_module  # noqa: PLC0415

    try:
        st = os.lstat(path)
    except OSError:
        return "it does not exist"
    if not stat_module.S_ISDIR(st.st_mode):
        return "it is not a directory"
    getuid = getattr(os, "getuid", None)
    if getuid is not None and st.st_uid != getuid():
        return "it belongs to another user"
    if st.st_mode & 0o077:
        return "other users can open it"
    if not sys.platform.startswith("linux"):
        return None
    mount = _mount_for(path.resolve())
    if mount is None:
        return None
    mount_point, root, fstype = mount
    if fstype not in _MEMORY_FILESYSTEMS:
        return f"it is on a {fstype or 'disk'} file system, not in memory"
    if in_container and (mount_point != str(path.resolve()) or root == "/"):
        return "it is not a host folder mounted into this container at the same path"
    return None


def handoff_base_dir() -> Path:
    """Where a handoff directory is created: memory first, the temp dir last.

    ``$ADSCAN_SECRET_HANDOFF_DIR`` when set (checked by :func:`handoff_dir_problem`;
    a folder that does not qualify raises :class:`SecretHandoffDirError`).
    Otherwise ``$XDG_RUNTIME_DIR`` (per user, 0700, memory-backed, emptied at
    logout and reboot), then ``/dev/shm`` (memory-backed), then the platform temp
    dir (the only option on macOS, whose Docker Desktop shares it with the VM).
    Inside a container the setting is required: the container's own memory
    folders are not the host's.

    Raises:
        SecretHandoffDirError: the setting names an unusable folder, or the
            launcher runs in a container without it.
    """
    override = str(os.environ.get(HANDOFF_BASE_DIR_ENV) or "").strip()
    in_container = running_in_container()
    if override:
        path = Path(override)
        problem = handoff_dir_problem(path, in_container=in_container)
        if problem:
            raise SecretHandoffDirError(
                f"The secret hand-over folder {override} ({HANDOFF_BASE_DIR_ENV}) cannot be used: "
                f"{problem}. No credential is handed to the engine, so the run does not start."
            )
        return path
    if in_container:
        raise SecretHandoffDirError(
            "This launcher runs inside a container, whose memory folders the Docker host cannot see, "
            f"so the engine could not read its credentials. Set {HANDOFF_BASE_DIR_ENV} to a private "
            "memory folder of the host mounted at the same path (`adscan web up` does it for the console)."
        )
    candidates: list[str] = []
    if sys.platform.startswith("linux"):
        candidates.append(str(os.environ.get("XDG_RUNTIME_DIR") or ""))
        candidates.append("/dev/shm")
    for raw in candidates:
        if not raw:
            continue
        path = Path(raw)
        if path.is_dir() and os.access(path, os.W_OK | os.X_OK):
            return path
    return Path(tempfile.gettempdir())


def _owned_by_us(path: Path) -> bool:
    getuid = getattr(os, "getuid", None)
    if getuid is None:
        return True
    try:
        return path.lstat().st_uid == getuid()
    except OSError:
        return False


def sweep_stale_handoffs(base_dir: Optional[Path] = None) -> int:
    """Remove handoff directories whose launcher is gone. Never raises.

    A launcher killed outright (or a power cut, when the base is not memory
    backed) leaves its directory behind; the next launcher start removes it.
    Only directories with our name pattern, owned by this user, whose pid is no
    longer alive.
    """
    from adscan_core.pal.process import process_is_alive  # noqa: PLC0415

    try:
        base = base_dir or handoff_base_dir()
    except SecretHandoffError:
        return 0
    removed = 0
    try:
        entries = list(base.iterdir())
    except OSError:
        return 0
    for entry in entries:
        match = _DIR_NAME_RE.match(entry.name)
        if not match or entry.is_symlink() or not entry.is_dir() or not _owned_by_us(entry):
            continue
        pid = int(match.group(1))
        if pid == os.getpid() or process_is_alive(pid):
            continue
        shutil.rmtree(entry, ignore_errors=True)
        if not entry.exists():
            removed += 1
    return removed


class SecretHandoff:
    """One run's private directory of secret files, created on the first secret.

    ``put`` writes ``<dir>/<name>`` with mode 0600 inside a 0700 directory named
    ``adscan-secrets-<pid>-<random>``; ``close`` removes the directory. A caller
    that never hands a secret over never touches the file system.
    """

    def __init__(
        self,
        base_dir: Optional[Path] = None,
        *,
        engine_supports: Optional[Callable[[], bool]] = None,
    ) -> None:
        """Create an empty hand-over.

        Args:
            base_dir: Where the directory is created (default
                :func:`handoff_base_dir`).
            engine_supports: Asked once, before the first secret is written:
                does the engine that will read the files understand them? A
                False answer raises :class:`SecretHandoffUnsupportedError`, so
                the run stops before anything is written or started. None means
                the caller already knows it does.
        """
        self._base_dir = base_dir
        self._dir: Optional[Path] = None
        self._names: list[str] = []
        self._engine_supports = engine_supports
        self._engine_checked = engine_supports is None

    @property
    def names(self) -> tuple[str, ...]:
        """Names handed over so far."""
        return tuple(self._names)

    @property
    def host_dir(self) -> Optional[Path]:
        """The directory, or None while nothing was handed over."""
        return self._dir

    def _ensure_dir(self) -> Path:
        if self._dir is None:
            base = self._base_dir or handoff_base_dir()
            directory = Path(tempfile.mkdtemp(prefix=f"{_DIR_PREFIX}{os.getpid()}-", dir=str(base)))
            os.chmod(directory, 0o700)
            self._dir = directory
        return self._dir

    def put(self, name: str, value: str) -> None:
        """Write one secret. ``name`` is the file name the engine reads."""
        if not _ENV_NAME_RE.match(str(name or "")):
            raise ValueError(f"not an environment variable name: {name!r}")
        if not self._engine_checked:
            supported = bool(self._engine_supports())  # type: ignore[misc]
            self._engine_checked = supported
            if not supported:
                raise SecretHandoffUnsupportedError(
                    "This ADscan engine image is older than this launcher and cannot receive "
                    "credentials safely. Run `adscan update` to get the matching image."
                )
        directory = self._ensure_dir()
        target = directory / name
        try:
            target.unlink()
        except FileNotFoundError:
            pass
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(target), flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(str(value))
        if name not in self._names:
            self._names.append(name)

    def close(self) -> None:
        """Remove the directory and every secret in it. Idempotent, never raises."""
        directory, self._dir = self._dir, None
        if directory is not None:
            shutil.rmtree(directory, ignore_errors=True)

    def __enter__(self) -> "SecretHandoff":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


# ── engine side ───────────────────────────────────────────────────────────────


def _read_handed_over(directory: Optional[Path], name: str) -> Optional[str]:
    if directory is None:
        return None
    candidate = directory / name
    try:
        if candidate.is_symlink() or not candidate.is_file():
            return None
        return candidate.read_text(encoding="utf-8")
    except OSError:
        return None


def _handoff_dir(environ: Mapping[str, str]) -> Optional[Path]:
    raw = str(environ.get(HANDOFF_DIR_ENV, "") or "").strip()
    if not raw:
        return None
    path = Path(raw)
    return path if path.is_dir() else None


def resolve_secret_arguments(
    argv: Sequence[str], environ: MutableMapping[str, str]
) -> tuple[list[str], set[str]]:
    """Replace every secret reference in ``argv`` with its value.

    The value comes from the handed-over file when the launcher mounted one,
    else from the environment (in-process runs).

    Returns:
        The resolved command line and the names it consumed.

    Raises:
        SecretReferenceError: a reference whose value is nowhere.
    """
    directory = _handoff_dir(environ)
    out: list[str] = []
    used: set[str] = set()

    def _resolve(token: str) -> str:
        name = parse_secret_reference(token)
        if name is None:
            return token
        value = _read_handed_over(directory, name)
        if value is None:
            value = environ.get(name)
        if value is None:
            raise SecretReferenceError(
                f"The command line refers to a secret in {name}, but it was not provided."
            )
        used.add(name)
        return value

    for item in argv:
        item = str(item)
        inline = split_inline_option(item)
        if inline is not None:
            flag, value = inline
            resolved = _resolve(value)
            out.append(item if resolved is value else f"{flag}={resolved}")
            continue
        out.append(_resolve(item))
    return out, used


#: Handed-over names that are NOT ``ADSCAN_``-prefixed but that the engine reads
#: from its environment: the host-helper / proxy shared tokens the launcher
#: passes with ``-e`` (``split_docker_run_secrets`` writes them under their own
#: name). Deliberately an explicit set, not "any name": the directory also holds
#: run-plan secrets under operator-chosen names (``env:<NAME>`` references) that
#: the plan resolver reads from the file itself and that must never be copied
#: into the engine's environment, where every child process would inherit them.
HANDED_OVER_ENV_NAMES = frozenset({"CONTAINER_SHARED_TOKEN", "CLI_SHARED_TOKEN"})


def load_handed_over_secrets(
    environ: MutableMapping[str, str], *, skip: Sequence[str] = ()
) -> tuple[str, ...]:
    """Load every handed-over ``ADSCAN_*`` file, and the shared tokens, into ``environ``.

    The shared tokens (:data:`HANDED_OVER_ENV_NAMES`) are written under their own
    non-``ADSCAN_`` names and are reloaded under those names.

    Option values (``ADSCAN_ARG_SECRET_<n>``) and the names in ``skip`` (the
    references the command line already consumed) stay out of the environment.

    Returns:
        The names loaded.
    """
    directory = _handoff_dir(environ)
    if directory is None:
        return ()
    loaded: list[str] = []
    skipped = set(skip)
    try:
        entries = sorted(directory.iterdir())
    except OSError:
        return ()
    for entry in entries:
        name = entry.name
        if (
            not (name.startswith("ADSCAN_") or name in HANDED_OVER_ENV_NAMES)
            or name.startswith(ARGUMENT_SECRET_PREFIX)
            or name.startswith(STDIN_SECRET_PREFIX)
            or name in skipped
            or not _ENV_NAME_RE.match(name)
        ):
            continue
        value = _read_handed_over(directory, name)
        if value is None:
            continue
        environ[name] = value
        loaded.append(name)
    return tuple(loaded)


def install_secret_handoff(
    argv: Optional[list[str]] = None, environ: Optional[MutableMapping[str, str]] = None
) -> tuple[str, ...]:
    """Engine start: resolve ``sys.argv`` references and load handed-over secrets.

    Called first by ``adscan.py`` when it runs as the program. A variable whose
    value a reference consumed is removed from the environment, so no tool the
    engine starts inherits it.

    Raises:
        SystemExit: code 2 when a reference cannot be resolved.
    """
    target_argv = sys.argv if argv is None else argv
    env = os.environ if environ is None else environ
    try:
        # ``-p -`` on an in-process run (the launcher already replaced it on a
        # container run): read it now, hold it only until the reference below
        # consumes it, so it never stays in the environment.
        with_refs, read_values = read_stdin_secret_arguments(target_argv)
        env.update(read_values)
        resolved, used = resolve_secret_arguments(with_refs, env)
    except SecretReferenceError as exc:
        from adscan_core.rich_output import print_error  # noqa: PLC0415

        print_error(str(exc))
        raise SystemExit(2) from None
    target_argv[:] = resolved
    for name in used:
        env.pop(name, None)
    return load_handed_over_secrets(env, skip=tuple(used))
