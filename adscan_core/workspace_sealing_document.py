"""Seal and open a workspace document (``variables.json`` and its per-domain snapshot).

Field-level, not whole-file: every secret named by
:mod:`adscan_core.workspace_sealing_fields` becomes an ``enc:v1:`` envelope and
every other key stays exactly as it was, so the many readers that only need a
domain list, a DC address or the workspace type keep reading the file as plain
JSON, and only the readers that need a VALUE go through :func:`open_variables`.

A sealed document carries a non-secret header :data:`HEADER_KEY`
(``{"schema": "adscan.workspace_sealing/1", "kid": <primary key id>}``) and, per
credential map, the value-free projection
(:data:`adscan_core.workspace_sealing_projection.PROJECTION_KEY`). Opening drops
both, so the in-memory document is the same shape the engine always used.

Properties (locked by ``tests/unit/core/test_workspace_sealing_document.py``):
idempotent (an envelope is never re-sealed), input never mutated, a clear value
found in a sealed document (a store written before sealing, a partial migration)
opens as is and is sealed on the next save, and an envelope is not bound to the
file's location (promotion and resume copy it to another workspace).

Stdlib only at import.
"""

from __future__ import annotations

import copy
import json
from typing import Any, Mapping, Optional

from adscan_core import credential_envelope as ce
from adscan_core import workspace_sealing as ws
from adscan_core.workspace_sealing_fields import CONTAINER, LEAF, TREE, classify
from adscan_core.workspace_sealing_projection import PROJECTION_KEY, build_projection

__all__ = [
    "HEADER_KEY",
    "HEADER_SCHEMA",
    "PROJECTION_KEY",
    "is_sealed_document",
    "open_variables",
    "seal_variables",
]

HEADER_KEY = "workspace_sealing"
HEADER_SCHEMA = "adscan.workspace_sealing/1"
_RESERVED = frozenset({HEADER_KEY, PROJECTION_KEY})


def is_sealed_document(document: Any) -> bool:
    """Whether ``document`` (as read from disk) is a sealed workspace document."""
    return isinstance(document, Mapping) and isinstance(document.get(HEADER_KEY), Mapping)


def _seal_strings(value: Any, ring: ce.Keyring) -> Any:
    if isinstance(value, str):
        return ws.seal_value(value, ws.CTX_CREDENTIAL, ring=ring) if value else value
    if isinstance(value, dict):
        return {k: _seal_strings(v, ring) for k, v in value.items()}
    if isinstance(value, list):
        return [_seal_strings(v, ring) for v in value]
    return value


def _open_strings(value: Any, ring: Optional[ce.Keyring]) -> Any:
    if isinstance(value, str):
        return ws.open_value(value, ws.CTX_CREDENTIAL, ring=ring)
    if isinstance(value, dict):
        return {k: _open_strings(v, ring) for k, v in value.items()}
    if isinstance(value, list):
        return [_open_strings(v, ring) for v in value]
    return value


def _walk(node: Any, path: tuple[Any, ...], ring: Optional[ce.Keyring], sealing: bool) -> Any:
    if isinstance(node, dict):
        out: dict[Any, Any] = {}
        for key, value in node.items():
            kind = classify(path, key, reserved=_RESERVED)
            if kind == TREE:
                out[key] = _seal_tree(value, ring) if sealing else _open_tree(value, ring)
            elif kind == CONTAINER:
                out[key] = _seal_strings(value, ring) if sealing else _open_strings(value, ring)  # type: ignore[arg-type]
            elif kind == LEAF and isinstance(value, str):
                out[key] = _seal_strings(value, ring) if sealing else _open_strings(value, ring)  # type: ignore[arg-type]
            else:
                out[key] = _walk(value, (*path, key), ring, sealing)
        return out
    if isinstance(node, list):
        return [_walk(item, (*path, index), ring, sealing) for index, item in enumerate(node)]
    return node


def _seal_tree(value: Any, ring: Optional[ce.Keyring]) -> Any:
    if value is None or ce.is_envelope(value):
        return value
    return ws.seal_value(json.dumps(value), ws.CTX_TREE, ring=ring)


def _open_tree(value: Any, ring: Optional[ce.Keyring]) -> Any:
    if not ce.is_envelope(value):
        return value
    return json.loads(ws.open_value(value, ws.CTX_TREE, ring=ring))


def _with_projection(entry: dict[str, Any], fingerprint_key: Optional[bytes]) -> None:
    credentials = entry.get("credentials")
    if not isinstance(credentials, Mapping):
        entry.pop(PROJECTION_KEY, None)
        return
    previous = entry.get(PROJECTION_KEY)
    previous = previous if isinstance(previous, Mapping) else {}
    fresh = build_projection(credentials, fingerprint_key)
    projection: dict[str, Any] = {}
    for account, value in credentials.items():
        name = str(account)
        if name in fresh:
            projection[name] = fresh[name]
        elif ce.is_envelope(value) and isinstance(previous.get(name), Mapping):
            projection[name] = dict(previous[name])
    entry[PROJECTION_KEY] = projection


def seal_variables(
    document: Mapping[str, Any], ring: ce.Keyring, *, fingerprint_key: Optional[bytes] = None
) -> dict[str, Any]:
    """A sealed copy of ``document`` (root ``variables.json`` or a domain snapshot)."""
    source = copy.deepcopy(dict(document))
    domains_data = source.get("domains_data")
    if isinstance(domains_data, dict):
        for entry in domains_data.values():
            if isinstance(entry, dict):
                _with_projection(entry, fingerprint_key)
    if "credentials" in source:
        _with_projection(source, fingerprint_key)
    sealed = _walk(source, (), ring, True)
    sealed[HEADER_KEY] = {"schema": HEADER_SCHEMA, "kid": ring.primary_kid}
    return sealed


def open_variables(document: Mapping[str, Any], *, ring: Optional[ce.Keyring] = None) -> dict[str, Any]:
    """An opened copy of ``document``, without the header and projections.

    ``ring`` defaults to this process's workspace ring.

    Raises:
        adscan_core.workspace_sealing.WorkspaceSealedError: an envelope this
            process cannot open. Never returned as an empty value.
    """
    source = dict(document)
    source.pop(HEADER_KEY, None)
    source.pop(PROJECTION_KEY, None)
    keyring = ring if ring is not None else ws.active_keyring()
    opened = _walk(source, (), keyring, False)
    domains_data = opened.get("domains_data")
    if isinstance(domains_data, dict):
        for entry in domains_data.values():
            if isinstance(entry, dict):
                entry.pop(PROJECTION_KEY, None)
    return opened
