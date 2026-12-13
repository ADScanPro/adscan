"""Workspace-secret sealing at rest: the predicate, the key, and the value codec.

On the Enterprise appliance every recovered secret a workspace stores (the
credential store in ``variables.json``, the graph retention sidecar, the harvest
store, the credential ledger, the workspace HMAC keys) is written as an
``enc:v1:`` envelope (:mod:`adscan_core.credential_envelope`) and opened only in
the memory of the engine process that needs it. Everywhere else (the free CLI,
PRO on the operator's machine) workspaces keep today's clear-text files.
Design: ``docs/superpowers/specs/2026-11-23-enterprise-workspace-secret-sealing-design.md``.

Three things live here and nowhere else:

* **The predicate.** :func:`sealing_required` is the deployment decision, the
  Enterprise edition marker (:func:`adscan_core.tier.is_enterprise_edition`). No
  other module decides whether a workspace is sealed.
* **The key.** The appliance's platform keyring (``CREDENTIAL_ENCRYPTION_KEY``,
  outside the workspace tree and the database) is HKDF-derived for the purpose
  ``workspace-sealing`` by the worker (:func:`engine_sealing_secret_from_environment`)
  and handed to the engine in :data:`SEALING_SECRET_ENV`, which the secret
  hand-over (:mod:`adscan_core.secret_handoff`) moves into a memory-backed file,
  never a command line. The engine reads it once
  (:func:`install_workspace_sealing_key`), keeps the ring in this process and
  removes the variable so no child tool inherits it.
* **The value codec.** :func:`seal_value` / :func:`open_value` with a context
  per store family, so a ciphertext moved into another family is refused.

What fails, and how: no ring when sealing is required raises
:class:`SealingKeyUnavailable` (never clear text); an envelope that cannot be
opened raises :class:`WorkspaceSealedError` (never an empty value, which an
autosave would then write over the sealed store).

Stdlib only at import; ``cryptography`` is loaded lazily by the codec.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Mapping, MutableMapping, Optional

from adscan_core import credential_envelope as ce

__all__ = [
    "CTX_CREDENTIAL",
    "CTX_GRAPH_SECRET",
    "CTX_HARVEST",
    "CTX_KEY",
    "CTX_KNOWN_PASSWORD",
    "CTX_TREE",
    "SEALING_PURPOSE",
    "SEALING_SECRET_ENV",
    "SealingKeyUnavailable",
    "WorkspaceSealedError",
    "active_keyring",
    "engine_sealing_secret_from_environment",
    "install_platform_sealing_ring",
    "install_workspace_sealing_key",
    "missing_key_startup_notice",
    "open_bytes",
    "open_value",
    "require_keyring",
    "seal_bytes",
    "seal_value",
    "sealing_active",
    "sealing_required",
    "set_active_keyring",
]

#: The variable the worker puts the derived ring in. Its name carries ``SECRET``,
#: so the hand-over moves it into a 0600 memory-backed file, never ``docker -e``.
SEALING_SECRET_ENV = "ADSCAN_WORKSPACE_SEALING_SECRET"
SEALING_PURPOSE = "workspace-sealing"

CTX_CREDENTIAL = "ws-credential"
CTX_TREE = "ws-tree"
CTX_GRAPH_SECRET = "ws-graph-secret"
CTX_HARVEST = "ws-harvest"
CTX_KNOWN_PASSWORD = "ws-known-password"
CTX_KEY = "ws-key"

_LOCK = threading.Lock()
_ACTIVE: Optional[ce.Keyring] = None
#: One envelope per (key, context, value) for this process. The store is
#: re-sealed on every autosave; reusing the envelope keeps that to one AES
#: operation per distinct secret and leaves an unchanged file unchanged. The
#: values are already in this process's memory (the opened store), and an
#: envelope reused for the same value never shares a nonce with another value.
_SEALED_CACHE: dict[tuple[str, str, str], str] = {}
_SEALED_CACHE_MAX = 200_000


class SealingKeyUnavailable(RuntimeError):
    """Sealing is required here but the engine holds no workspace key.

    Never caught to write clear text instead: the operation that needed the key
    fails, and the previous file stays as it was.
    """


class WorkspaceSealedError(RuntimeError):
    """A sealed value could not be opened.

    ``reason`` is ``no_key`` (this process holds no workspace key),
    ``key_unavailable`` (the key that sealed it is not in the ring) or
    ``integrity`` (modified, or moved from another store).
    """

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


def sealing_required(
    *, env: Optional[Mapping[str, str]] = None, marker: Optional[Path] = None
) -> bool:
    """Whether this deployment stores workspace secrets sealed (the Enterprise appliance)."""
    from adscan_core.tier import is_enterprise_edition

    return is_enterprise_edition(env=dict(env) if env is not None else None, marker=marker)


def set_active_keyring(keyring: Optional[ce.Keyring]) -> None:
    """Install (or clear) the workspace ring of this process. Tests and the install seam."""
    global _ACTIVE
    with _LOCK:
        _ACTIVE = keyring


def active_keyring() -> Optional[ce.Keyring]:
    """The workspace ring this process holds, or ``None``."""
    with _LOCK:
        return _ACTIVE


def require_keyring() -> ce.Keyring:
    """The workspace ring, or :class:`SealingKeyUnavailable`."""
    ring = active_keyring()
    if ring is None:
        raise SealingKeyUnavailable(
            "This appliance stores workspace credentials encrypted, and the workspace "
            "key was not handed to the engine. Nothing was written in clear text. "
            "Start the run from the platform (the worker hands the key over), or check "
            "that the platform's CREDENTIAL_ENCRYPTION_KEY is configured."
        )
    return ring


def missing_key_startup_notice() -> Optional[str]:
    """One line for the operator when this appliance engine holds no workspace key.

    Printed at engine start, before any work, so a run that will be refused at
    its first workspace write says why immediately. ``None`` everywhere else.
    """
    if active_keyring() is not None or not sealing_required():
        return None
    return (
        "ADscan: this Enterprise engine did not receive the workspace key, so it cannot read or "
        "write workspace credentials; start the run from the platform (the worker hands the key over)."
    )


def sealing_active() -> bool:
    """Whether this process must seal what it writes (required here)."""
    return sealing_required()


def engine_sealing_secret_from_environment(environ: Optional[Mapping[str, str]] = None) -> str:
    """The value of :data:`SEALING_SECRET_ENV`, derived from the platform keyring.

    Worker side. ``""`` when the environment holds no usable platform key (a
    development machine without the platform ``.env``): the engine then refuses
    any workspace that needs sealing, never seals with something weaker.
    """
    try:
        platform = ce.keyring_from_environment(environ)
    except ce.CredentialKeyUnavailable:
        return ""
    return ce.serialize_keyring(ce.derive_keyring(platform, purpose=SEALING_PURPOSE))


def install_workspace_sealing_key(environ: Optional[MutableMapping[str, str]] = None) -> bool:
    """Take the handed-over ring out of the environment and hold it in this process.

    Always removes the variable (a malformed value included), so no child
    process inherits it. Returns whether a ring is now installed.
    """
    env = os.environ if environ is None else environ
    raw = env.pop(SEALING_SECRET_ENV, None)
    if not raw:
        return False
    try:
        ring = ce.parse_keyring(raw)
    except ce.CredentialKeyUnavailable:
        return False
    set_active_keyring(ring)
    return True


def install_platform_sealing_ring(
    environ: Optional[Mapping[str, str]] = None, *, platform_ring: Optional[ce.Keyring] = None
) -> bool:
    """Hold the workspace ring derived from the platform keyring (web backend, worker).

    For a process that owns the platform key and must read or rewrite a sealed
    workspace itself (the secret purge, the audited read-out, the migration).
    Returns whether a ring is now installed.
    """
    try:
        platform = platform_ring or ce.keyring_from_environment(environ)
    except ce.CredentialKeyUnavailable:
        return False
    set_active_keyring(ce.derive_keyring(platform, purpose=SEALING_PURPOSE))
    return True


def seal_value(value: str, context: str, *, ring: Optional[ce.Keyring] = None) -> str:
    """Seal one value for ``context``. An envelope is returned unchanged (idempotent)."""
    if ce.is_envelope(value):
        return value
    keyring = ring or require_keyring()
    cache_key = (keyring.primary_kid, context, str(value))
    with _LOCK:
        cached = _SEALED_CACHE.get(cache_key)
    if cached is not None:
        return cached
    sealed = ce.seal(str(value), keyring, context=context)
    with _LOCK:
        if len(_SEALED_CACHE) >= _SEALED_CACHE_MAX:
            _SEALED_CACHE.clear()
        _SEALED_CACHE[cache_key] = sealed
    return sealed


def open_value(value: object, context: str, *, ring: Optional[ce.Keyring] = None) -> str:
    """Open one value. Clear text passes through (a store written before sealing).

    Raises:
        WorkspaceSealedError: an envelope this process cannot open.
    """
    if not ce.is_envelope(value):
        return value  # type: ignore[return-value]
    keyring = ring or active_keyring()
    if keyring is None:
        raise WorkspaceSealedError(
            "This workspace's credentials are encrypted, and this engine holds no key "
            "to open them.",
            reason="no_key",
        )
    try:
        return ce.open_envelope(str(value), keyring, context=context)
    except ce.EnvelopeKeyUnavailable as exc:
        raise WorkspaceSealedError(
            "This workspace's credentials were encrypted with a key this appliance no "
            "longer holds (rotated away, or the workspace comes from another appliance).",
            reason="key_unavailable",
        ) from exc
    except ce.EnvelopeInvalid as exc:
        raise WorkspaceSealedError(
            "A stored credential of this workspace failed its integrity check.",
            reason="integrity",
        ) from exc


def seal_bytes(data: bytes, context: str, *, ring: Optional[ce.Keyring] = None) -> bytes:
    """Seal binary content (a key file) as the ASCII text of one envelope."""
    return seal_value(data.hex(), context, ring=ring).encode("ascii")


def open_bytes(data: bytes, context: str, *, ring: Optional[ce.Keyring] = None) -> bytes:
    """Inverse of :func:`seal_bytes`. Content that is not an envelope is returned as is."""
    try:
        text = data.decode("ascii").strip()
    except UnicodeDecodeError:
        return data
    if not ce.is_envelope(text):
        return data
    return bytes.fromhex(open_value(text, context, ring=ring))
