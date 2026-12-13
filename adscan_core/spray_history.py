"""Read the passwords a workspace's password-spraying history records (stdlib only).

The history is persisted in ``variables.json`` under :data:`SPRAY_HISTORY_KEY`.
Its current shape (written by ``adscan_internal.cli.spraying``) is::

    {domain: {account: {password: {first_run, last_run, count, modes}}}}

An older shape kept one list per domain::

    {domain: {"password": {"passwords": {password: ...}}}}

Every reader that needs the tried passwords (the telemetry sanitizer that masks
them, the workspace loader, the secret purge and its release-gate check) goes
through :func:`spray_history_passwords`, so a schema change is made once. The
telemetry sanitizer read the older shape alone for a long time, which left every
password sprayed by a current engine unregistered for masking.
"""

from __future__ import annotations

from typing import Any, Mapping

SPRAY_HISTORY_KEY = "password_spraying_history"
#: The blank-password marker (``adscan_internal.cli.spraying.BLANK_PASSWORD_SENTINEL``).
SPRAY_HISTORY_BLANK_KEY = "\x00<blank>"
#: Where the secret purge folds an account's removed passwords.
SPRAY_HISTORY_REMOVED_KEY = "\x00<removed>"
#: History keys that are markers, never a password.
SPRAY_HISTORY_MARKER_KEYS = frozenset({SPRAY_HISTORY_BLANK_KEY, SPRAY_HISTORY_REMOVED_KEY})

_LEGACY_SECTION = "password"
_LEGACY_LIST = "passwords"


def _is_legacy_domain(entry: Mapping[str, Any]) -> bool:
    section = entry.get(_LEGACY_SECTION)
    return isinstance(section, Mapping) and isinstance(section.get(_LEGACY_LIST), Mapping)


def spray_history_passwords(history: Any) -> set[str]:
    """Every password a spray history records, in either shape (markers excluded)."""
    found: set[str] = set()
    if not isinstance(history, Mapping):
        return found
    for domain_entry in history.values():
        if not isinstance(domain_entry, Mapping):
            continue
        if _is_legacy_domain(domain_entry):
            found.update(str(k) for k in domain_entry[_LEGACY_SECTION][_LEGACY_LIST] if k)
            continue
        for per_account in domain_entry.values():
            if isinstance(per_account, Mapping):
                found.update(str(k) for k in per_account if k and k not in SPRAY_HISTORY_MARKER_KEYS)
    return found


__all__ = [
    "SPRAY_HISTORY_BLANK_KEY",
    "SPRAY_HISTORY_KEY",
    "SPRAY_HISTORY_MARKER_KEYS",
    "SPRAY_HISTORY_REMOVED_KEY",
    "spray_history_passwords",
]
