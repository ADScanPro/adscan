"""Which fields of a workspace document are secrets: the single source of truth.

Applied while walking ``variables.json`` and the per-domain snapshot
``domains/<d>/variables.json`` (which flattens one domain entry to its top level):

1. **Secret leaf keys**, at any depth: a string under one of
   :data:`SECRET_LEAF_KEYS` is a secret. This is what catches a new writer that
   stores a hash under a conventional name without anyone updating this module.
2. **Secret containers**: every string below ``domains_data[<d>]["credentials"]``
   (``{account: secret}``) and ``["local_credentials"]`` (``{host: {service:
   {account: secret}}}``) is a secret whatever its key, because the key is the
   account. In the flattened snapshot the same containers sit at the top level.
3. **Secret trees** (written at the top level, matched at any depth), sealed
   whole as one envelope: the secret is
   in the dict KEYS (``password_spraying_history`` is keyed by the candidate
   password) or the whole record is confidential (``cleanup_credentials``).

Ported from the 2026-11-05 vault branch (``adscan_core/vault/fields.py`` on
``worktree-agent-a8a93ea1dc7d97aa8``), whose inventory was taken from the keys
real workspaces carry. ``secret_fingerprint`` is listed because it is an UNKEYED
SHA-256 prefix of the secret, which a dictionary reverses.

Stdlib only.
"""

from __future__ import annotations

from typing import Any

SECRET_LEAF_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "hash",
        "nt_hash",
        "nthash",
        "ntlm_hash",
        "lm_hash",
        "aes_key",
        "aes128",
        "aes256",
        "aes128_key",
        "aes256_key",
        "secret",
        "plaintext",
        "cleartext",
        "cleartext_password",
        "cpassword",
        "gmsa_password",
        "laps_password",
        "passphrase",
        "pfx_password",
        "private_key",
        "fullhash",
        "secret_fingerprint",
        "unauth_description_creds_preview",
        "neo4j_db_password",
    }
)

DOMAIN_SECRET_CONTAINERS: frozenset[str] = frozenset({"credentials", "local_credentials"})

TOP_LEVEL_SECRET_TREES: frozenset[str] = frozenset(
    {"password_spraying_history", "cleanup_credentials"}
)

LEAF = "leaf"
CONTAINER = "container"
TREE = "tree"


def classify(parent_path: tuple[Any, ...], key: Any, *, reserved: frozenset[str] = frozenset()) -> str | None:
    """How the value at ``parent_path + (key,)`` is treated, or ``None``.

    ``LEAF``: a string here is a secret. ``CONTAINER``: every string below is a
    secret. ``TREE``: the whole value is sealed as one envelope. ``reserved``
    names top-level keys the codec owns (its header), never classified.
    """
    if not parent_path:
        if key in reserved:
            return None
        if key in DOMAIN_SECRET_CONTAINERS:
            return CONTAINER
    if key in TOP_LEVEL_SECRET_TREES:
        # At any depth: a history keyed by candidate passwords is secret wherever
        # a writer puts it.
        return TREE
    if len(parent_path) == 2 and parent_path[0] == "domains_data" and key in DOMAIN_SECRET_CONTAINERS:
        return CONTAINER
    if isinstance(key, str) and key in SECRET_LEAF_KEYS:
        return LEAF
    return None


__all__ = [
    "CONTAINER",
    "DOMAIN_SECRET_CONTAINERS",
    "LEAF",
    "SECRET_LEAF_KEYS",
    "TOP_LEVEL_SECRET_TREES",
    "TREE",
    "classify",
]
