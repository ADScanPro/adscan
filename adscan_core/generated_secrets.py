"""Secrets and accounts ADscan generated itself (stdlib only).

A password ADscan chooses for an account it creates is not a recovered client
credential. Two consequences follow, and both are decided here so no call site
has to remember them:

* **It is masked from the moment it exists.** :func:`register_generated_secret`
  hands the value to the one secret masker (``telemetry.add_known_password``)
  BEFORE any command that embeds it is built, so no log line, transcript or
  recording written afterwards can carry it in clear. The password generators
  (``adscan_internal.passwords``) and the account-creation command builder
  (``services.windows_account_commands``) both register through here.
* **It has no owner to look for.** The owner-search flow that follows a "user
  not found" answer (``services.credential_recovery_service``) asks
  :func:`is_generated_secret` / :func:`is_generated_account` first and refuses:
  testing a password ADscan invented against the domain's accounts can only
  spend failed sign-ins.

The registry is process-wide and holds digests only, never a value.
"""

from __future__ import annotations

import hashlib
import threading

__all__ = [
    "is_generated_account",
    "is_generated_secret",
    "register_generated_account",
    "register_generated_secret",
    "reset_generated_registry",
]

_LOCK = threading.Lock()
_SECRET_DIGESTS: set[str] = set()
_ACCOUNT_NAMES: set[str] = set()


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _bare_account(name: object) -> str:
    text = str(name or "").strip()
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.strip().lower()


def register_generated_secret(value: object) -> str:
    """Register a secret ADscan generated: mask it everywhere, remember its digest.

    Returns the value unchanged so a generator can ``return
    register_generated_secret(candidate)``. An empty or non-string value is
    returned as is and registers nothing. Never raises: if the masker cannot be
    reached the digest is still recorded, and the caller keeps its secret.
    """
    if not isinstance(value, str) or not value:
        return value  # type: ignore[return-value]
    with _LOCK:
        _SECRET_DIGESTS.add(_digest(value))
    try:
        from adscan_core import telemetry  # noqa: PLC0415

        telemetry.add_known_password(value)
    except Exception:  # noqa: BLE001 - masking registration never costs the secret
        pass
    return value


def is_generated_secret(value: object) -> bool:
    """Whether ``value`` is a secret ADscan generated in this process."""
    if not isinstance(value, str) or not value:
        return False
    with _LOCK:
        return _digest(value) in _SECRET_DIGESTS


def register_generated_account(username: object) -> None:
    """Remember ``username`` as an account ADscan is creating in this process."""
    name = _bare_account(username)
    if not name:
        return
    with _LOCK:
        _ACCOUNT_NAMES.add(name)


def is_generated_account(username: object) -> bool:
    """Whether ``username`` names an account ADscan created in this process."""
    name = _bare_account(username)
    if not name:
        return False
    with _LOCK:
        return name in _ACCOUNT_NAMES


def reset_generated_registry() -> None:
    """Forget every registration (tests only; the masker keeps what it learned)."""
    with _LOCK:
        _SECRET_DIGESTS.clear()
        _ACCOUNT_NAMES.clear()
