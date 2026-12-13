"""SSOT for the HOST-gated inputs the scan engine's ``docker run`` needs.

The launcher probes the host to build the scan engine's ``docker run``. On the
host CLI that is correct: the launcher's filesystem IS the host. In the PRO
console (``adscan web``) the launcher runs INSIDE the worker container, so a
host probe sees the WORKER's filesystem, not the host's, and every host-gated
engine-run input the launcher decides from a direct ``Path(...).exists()``
silently misfires. Ligolo TUN pivoting was the first symptom of the whole
class: the worker has no ``/dev/net/tun``, so the launcher gave the engine
neither ``--device /dev/net/tun`` nor ``--cap-add NET_ADMIN``, and the
engine's own preflight then aborted the scan. The host resolver files are the
same class (the engine would get the worker's empty view, not the host's DNS).
The GPU was the third: the worker has no ``/dev/nvidia*`` and no
``nvidia-container-cli``, so every console scan and calibration ran on the CPU
of a machine with a GPU. The NVIDIA device nodes, ``/dev/dri`` and the NVIDIA
runtime verdict now travel in this contract too, consumed by
``docker_commands._detect_gpu_docker_run_args``.

This module is the ONE place those host-gated inputs are named. They are PROBED
ONCE where the launcher can actually see the host:

* **host CLI** - the launcher probes directly (``resolve_host_runtime_contract``
  with no contract in the environment); byte-identical to the historical
  behaviour.
* **PRO console** - ``adscan web up`` runs ON THE HOST
  (:mod:`adscan_launcher.web_command`), probes the host, and injects the encoded
  contract into the worker's environment (``ADSCAN_HOST_RUNTIME_CONTRACT``), so
  the worker's launcher consumes host-accurate values instead of probing its own
  filesystem.

The engine's bind-mount SOURCES and ``--device`` paths are resolved by the HOST
Docker daemon (the worker drives it through the mounted ``/var/run/docker.sock``;
see the worker compose "path identity" note), so the launcher only needs to
DECIDE whether to add each flag from the host's view. It does not need the
resource to be present inside the worker. The contract carries exactly those
decisions, nothing more.

Adding a NEW host-gated engine-run input: add a field here, probe it in
``probe_host_runtime_contract``, consume it in ``docker_runtime`` through the
resolved contract (never a fresh ``Path(...).exists()`` in the engine-run
builder), and the structural guard
``tests/unit/launcher/test_host_runtime_contract_is_the_ssot.py`` keeps a new
direct host-probe from silently misfiring inside the worker.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, Mapping

from adscan_launcher.nvidia_runtime_check import NvidiaRuntimeVerdict

#: The environment variable ``adscan web up`` sets on the worker to carry the
#: host's view of the contract into the containerized launcher. Its PRESENCE is
#: the explicit "the launcher is running in the console worker" signal (never a
#: fragile filesystem guess). It is a launcher-only key: it must NOT be
#: forwarded into the scan engine (``LAUNCHER_ONLY_ENV_KEYS`` in
#: ``docker_runtime``).
HOST_RUNTIME_CONTRACT_ENV = "ADSCAN_HOST_RUNTIME_CONTRACT"

#: The TUN device whose presence gates ligolo TUN pivoting (``--device`` +
#: ``--cap-add NET_ADMIN`` on the engine run).
TUN_DEVICE_PATH = "/dev/net/tun"

#: systemd-resolved's resolver files. Whichever EXIST on the host are mounted
#: read-only into the engine so its entrypoint can discover upstream DNS.
SYSTEMD_RESOLVED_FILES: tuple[str, ...] = (
    "/run/systemd/resolve/resolv.conf",
    "/run/systemd/resolve/stub-resolv.conf",
)

#: The NVIDIA device nodes whose presence makes the host a GPU candidate
#: (``--gpus all`` once Docker offers the nvidia runtime and the stack answers).
NVIDIA_DEVICE_PATHS: tuple[str, ...] = ("/dev/nvidiactl", "/dev/nvidia0", "/dev/nvidia-uvm")

#: The Intel/AMD render nodes behind the opt-in ``--device /dev/dri``.
DRI_DEVICE_PATH = "/dev/dri"

#: Where the loaded NVIDIA kernel module describes each card (``Model:`` line).
_NVIDIA_GPU_INFO_GLOB = "/proc/driver/nvidia/gpus/*/information"


@dataclass(frozen=True)
class HostRuntimeContract:
    """The host-gated inputs the engine ``docker run`` is built from.

    Attributes:
        tun_available: The host exposes ``/dev/net/tun`` (ligolo TUN pivoting).
        systemd_resolved_files: The subset of :data:`SYSTEMD_RESOLVED_FILES`
            that exist on the host, in canonical order.
        nvidia_devices_present: The host has NVIDIA device nodes. ``None``
            means this contract did not probe it (one written by an older
            ``adscan web up``); the resolver then probes locally, as before.
        dri_present: The host has ``/dev/dri`` (opt-in passthrough). ``None``
            as above.
        nvidia_runtime: The host's ``nvidia-container-cli info`` verdict,
            probed by ``adscan web up`` when the devices are present. ``None``
            means "not probed here": the launcher probes where it runs (the
            host CLI and the appliance, whose launcher IS on the host).
        gpu_name: The card's name as the host's driver reports it, or "".
    """

    tun_available: bool
    systemd_resolved_files: tuple[str, ...]
    nvidia_devices_present: bool | None = None
    dri_present: bool | None = None
    nvidia_runtime: NvidiaRuntimeVerdict | None = None
    gpu_name: str = ""


def _path_exists(path: str) -> bool:
    try:
        return Path(path).exists()
    except OSError:
        return False


def _is_file(path: str) -> bool:
    try:
        return Path(path).is_file()
    except OSError:
        return False


def probe_nvidia_devices() -> bool:
    """Whether THIS filesystem has NVIDIA device nodes (host-only meaning)."""
    return any(_path_exists(p) for p in NVIDIA_DEVICE_PATHS)


def probe_dri_present() -> bool:
    """Whether THIS filesystem has ``/dev/dri`` (host-only meaning)."""
    return _path_exists(DRI_DEVICE_PATH)


def read_nvidia_gpu_name() -> str:
    """The first card's model from the loaded driver, or "" (best-effort, no subprocess)."""
    import glob  # noqa: PLC0415

    for info in sorted(glob.glob(_NVIDIA_GPU_INFO_GLOB)):
        try:
            text = Path(info).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            key, _, value = line.partition(":")
            if key.strip().lower() == "model" and value.strip():
                return " ".join(value.split())
    return ""


def probe_host_runtime_contract(*, include_gpu_runtime: bool = False) -> HostRuntimeContract:
    """Probe the LOCAL filesystem for the host-gated inputs.

    Correct wherever the caller can actually see the host: the host CLI, and
    ``adscan web up`` (which runs on the host). It must NOT be called to decide
    the engine run from inside the worker - that is what the injected contract
    is for; use :func:`resolve_host_runtime_contract`.

    ``include_gpu_runtime``: also ask the host NVIDIA stack whether a container
    can be given the GPU (``nvidia-container-cli info``, about 15 ms, only when
    the device nodes exist). ``adscan web up`` passes it, because the worker
    cannot run that probe against the host. The host CLI leaves it off: its
    launcher runs the probe itself, lazily, only once Docker has advertised the
    nvidia runtime, exactly as before.
    """
    nvidia = probe_nvidia_devices()
    runtime: NvidiaRuntimeVerdict | None = None
    if include_gpu_runtime and nvidia:
        from adscan_launcher import nvidia_runtime_check  # noqa: PLC0415

        runtime = nvidia_runtime_check.probe_nvidia_runtime()
    return HostRuntimeContract(
        tun_available=_path_exists(TUN_DEVICE_PATH),
        systemd_resolved_files=tuple(p for p in SYSTEMD_RESOLVED_FILES if _is_file(p)),
        nvidia_devices_present=nvidia,
        dri_present=probe_dri_present(),
        nvidia_runtime=runtime,
        gpu_name=read_nvidia_gpu_name() if nvidia else "",
    )


def _encode_verdict(verdict: NvidiaRuntimeVerdict | None) -> dict | None:
    if verdict is None:
        return None
    return {
        "probe_ok": bool(verdict.probe_ok),
        "usable": bool(verdict.usable),
        "code": str(verdict.code or ""),
        "loaded_driver": verdict.loaded_driver,
        "installed_driver": verdict.installed_driver,
        "detail": str(verdict.detail or "")[:200],
    }


def _decode_verdict(data: object) -> NvidiaRuntimeVerdict | None:
    if not isinstance(data, dict):
        return None

    def _opt(key: str) -> str | None:
        value = data.get(key)
        return str(value) if value else None

    return NvidiaRuntimeVerdict(
        probe_ok=bool(data.get("probe_ok")),
        usable=bool(data.get("usable")),
        code=str(data.get("code") or ""),
        loaded_driver=_opt("loaded_driver"),
        installed_driver=_opt("installed_driver"),
        detail=str(data.get("detail") or ""),
    )


def _optional_bool(value: object) -> bool | None:
    return None if value is None else bool(value)


def encode_contract(contract: HostRuntimeContract) -> str:
    """Serialize the contract for the worker's environment.

    base64 of compact JSON, so the value carries no quote, brace, space or ``$``
    and survives the ``compose.env`` env-file and docker compose ``${VAR}``
    interpolation unchanged (a raw JSON value with its double-quotes does not).
    """
    payload = json.dumps(
        {
            "tun_available": bool(contract.tun_available),
            "systemd_resolved_files": list(contract.systemd_resolved_files),
            "nvidia_devices_present": contract.nvidia_devices_present,
            "dri_present": contract.dri_present,
            "nvidia_runtime": _encode_verdict(contract.nvidia_runtime),
            "gpu_name": contract.gpu_name,
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    return base64.b64encode(payload.encode("utf-8")).decode("ascii")


def decode_contract(raw: str | None) -> HostRuntimeContract | None:
    """Parse a contract previously produced by :func:`encode_contract`.

    Returns ``None`` for a missing or unparsable value so the caller can fall
    back to a direct probe rather than silently assuming a capability is absent.
    """
    if not raw or not str(raw).strip():
        return None
    try:
        decoded = base64.b64decode(str(raw).strip(), validate=True)
        data = json.loads(decoded)
    except (TypeError, ValueError, binascii.Error):
        return None
    if not isinstance(data, dict):
        return None
    files = data.get("systemd_resolved_files")
    if not isinstance(files, (list, tuple)):
        files = ()
    # Only accept the canonical, known paths (defence against a crafted value
    # naming an arbitrary host path to mount into the engine).
    allowed = tuple(p for p in SYSTEMD_RESOLVED_FILES if p in set(str(f) for f in files))
    return HostRuntimeContract(
        tun_available=bool(data.get("tun_available")),
        systemd_resolved_files=allowed,
        nvidia_devices_present=_optional_bool(data.get("nvidia_devices_present")),
        dri_present=_optional_bool(data.get("dri_present")),
        nvidia_runtime=_decode_verdict(data.get("nvidia_runtime")),
        gpu_name=" ".join(str(data.get("gpu_name") or "").split())[:120],
    )


def resolve_host_runtime_contract(
    *,
    os_environ: Mapping[str, str] = os.environ,
    probe: Callable[[], HostRuntimeContract] = probe_host_runtime_contract,
) -> HostRuntimeContract:
    """The contract the engine-run builder must consume.

    In the PRO console worker ``adscan web up`` injected the host's contract in
    :data:`HOST_RUNTIME_CONTRACT_ENV`, so its presence is the explicit worker
    signal and it is decoded and used. On the host CLI the variable is absent,
    so the launcher probes directly and the result is byte-identical to the
    historical behaviour.
    """
    decoded = decode_contract(os_environ.get(HOST_RUNTIME_CONTRACT_ENV))
    if decoded is not None:
        # A contract written by an ``adscan web up`` older than the GPU fields
        # carries no GPU decision: keep today's behaviour (a local probe, which
        # in the worker finds nothing) until the next ``adscan web up``.
        if decoded.nvidia_devices_present is None:
            decoded = replace(decoded, nvidia_devices_present=probe_nvidia_devices())
        if decoded.dri_present is None:
            decoded = replace(decoded, dri_present=probe_dri_present())
        return decoded
    return probe()
