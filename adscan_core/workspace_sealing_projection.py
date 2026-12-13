"""Reading a credential store from OUTSIDE the engine: kind, preview, fingerprint.

In a sealed workspace the values of ``domains_data[<d>]["credentials"]`` are
envelopes. The web backend never opens them: the engine writes beside each
domain's ``credentials`` a value-free map :data:`PROJECTION_KEY`
(``{account: {kind, preview, fingerprint}}``), rebuilt on every save, and this
module is the one place that turns "a stored value, or an envelope plus its
projection" into what such a reader needs. So the workspace listing, the
ingestion and the identity inventory cannot each guess differently, and the
counts, the kinds and reuse ("N accounts share one password") work without a key.

The fingerprint is HMAC-SHA256 under the workspace fingerprint key
(:func:`adscan_core.graph_secret_refs.fingerprint_secret`), prefixed
:data:`FINGERPRINT_SCHEME` so a consumer never compares it with the unkeyed
SHA-256 older ingestion stored. A clear-text workspace (every non-appliance
install) is read exactly as before.

Ported in spirit from the 2026-11-05 vault branch (``adscan_core/vault/projection.py``).
Stdlib only.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Mapping, Optional

from adscan_core.credential_envelope import is_envelope
from adscan_core.graph_secret_refs import fingerprint_secret
from adscan_core.reporting.client_secret_redaction import (
    REDACTED_SECRET_DISPLAY,
    client_secret_display,
)

__all__ = [
    "FINGERPRINT_SCHEME",
    "PROJECTION_KEY",
    "build_projection",
    "credential_dedup_hash",
    "credential_kind",
    "hashes_comparable",
    "is_envelope",
    "projected_credential",
    "projected_kind",
    "projected_preview",
]

PROJECTION_KEY = "credentials_public"
FINGERPRINT_SCHEME = "hmac-sha256:"

_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")


def credential_kind(value: Any) -> str:
    """``hash``, ``ticket`` or ``password``: the web's credential types."""
    text = str(value or "").strip()
    if _HEX32.match(text):
        return "hash"
    if text.endswith(".ccache"):
        return "ticket"
    return "password"


def build_projection(credentials: Mapping[str, Any], fingerprint_key: Optional[bytes]) -> dict[str, dict[str, str]]:
    """The value-free entry of every account in a CLEAR credential map."""
    out: dict[str, dict[str, str]] = {}
    for account, value in credentials.items():
        if not isinstance(value, str) or not value or is_envelope(value):
            continue
        kind = credential_kind(value)
        fingerprint = fingerprint_secret(value, fingerprint_key)
        out[str(account)] = {
            "kind": kind,
            "preview": REDACTED_SECRET_DISPLAY if kind == "ticket" else client_secret_display(value),
            "fingerprint": f"{FINGERPRINT_SCHEME}{fingerprint}" if fingerprint else "",
        }
    return out


def projected_credential(domain_entry: Any, username: Any) -> dict[str, Any]:
    """The projection entry for one account (case-insensitive), ``{}`` when absent."""
    if not isinstance(domain_entry, Mapping):
        return {}
    projection = domain_entry.get(PROJECTION_KEY)
    if not isinstance(projection, Mapping):
        return {}
    entry = projection.get(str(username))
    if entry is None:
        lowered = str(username).lower()
        for key, value in projection.items():
            if str(key).lower() == lowered:
                entry = value
                break
    return dict(entry) if isinstance(entry, Mapping) else {}


def projected_kind(domain_entry: Any, username: Any) -> str:
    """The kind from the projection, ``""`` when unknown."""
    return str(projected_credential(domain_entry, username).get("kind") or "")


def projected_preview(domain_entry: Any, username: Any) -> str:
    """The value-free preview from the projection (``[redacted]`` when unknown)."""
    return str(projected_credential(domain_entry, username).get("preview") or REDACTED_SECRET_DISPLAY)


def credential_dedup_hash(value: Any, domain_entry: Any = None, username: Any = None) -> str:
    """The value-free identity of a stored credential.

    Clear value: the SHA-256 older ingestion stored. Envelope: the projection's
    keyed fingerprint, ``""`` when the workspace carries none for the account.
    """
    if is_envelope(value):
        return str(projected_credential(domain_entry, username).get("fingerprint") or "")
    return hashlib.sha256(str(value).encode()).hexdigest()


def hashes_comparable(stored: Optional[str], new: Optional[str]) -> bool:
    """True when two dedup hashes use the same scheme.

    The first ingestion after a workspace is sealed changes the scheme, not the
    secret: such a pair is "the same credential, re-identified", never a rotation.
    """
    return str(stored or "").startswith(FINGERPRINT_SCHEME) == str(new or "").startswith(FINGERPRINT_SCHEME)
