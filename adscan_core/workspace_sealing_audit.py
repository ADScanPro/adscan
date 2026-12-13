"""Read-only audit of the sealed workspace stores, for the appliance security claim.

``workspace-credentials-sealed-at-rest`` (``appliance/security_claims.py``) is
proven on a booted image by running :func:`audit_workspaces` inside the web
backend (which holds the platform key and mounts the workspace tree). It walks
every workspace and counts, per phase-1 store
(``docs/superpowers/specs/2026-11-23-enterprise-workspace-secret-sealing-design.md``
section 3.4): secrets stored clear, envelopes that authenticate under the
appliance's ring, envelopes a random key or another store's context would open
(both must be zero), nonces reused across ciphertexts, and documents without the
sealing header. It returns counts and key ids, never a value, and writes nothing.

Stdlib at import; ``cryptography`` loaded lazily by the codec.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any, Iterator, Optional

from adscan_core import credential_envelope as ce
from adscan_core import workspace_sealing as ws
from adscan_core.workspace_sealing_document import HEADER_KEY, PROJECTION_KEY, is_sealed_document
from adscan_core.workspace_sealing_fields import CONTAINER, LEAF, TREE, classify

__all__ = ["audit_workspaces", "clear_secret_count"]

_RESERVED = frozenset({HEADER_KEY, PROJECTION_KEY})


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        if value:
            yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _document_secrets(doc: Any) -> Iterator[tuple[str, str]]:
    """Every (value, context) a workspace document stores as a secret."""

    def walk(node: Any, path: tuple[Any, ...]) -> Iterator[tuple[str, str]]:
        if isinstance(node, dict):
            for key, value in node.items():
                kind = classify(path, key, reserved=_RESERVED)
                if kind == TREE:
                    if value is not None:
                        yield (value if isinstance(value, str) else json.dumps(value), ws.CTX_TREE)
                elif kind in (CONTAINER, LEAF):
                    if kind == LEAF and not isinstance(value, str):
                        yield from walk(value, (*path, key))
                        continue
                    for text in _strings(value):
                        yield text, ws.CTX_CREDENTIAL
                else:
                    yield from walk(value, (*path, key))
        elif isinstance(node, list):
            for index, item in enumerate(node):
                yield from walk(item, (*path, index))

    yield from walk(doc, ())


def clear_secret_count(doc: Any) -> int:
    """How many secrets of a workspace document are stored clear (0 when fully sealed)."""
    return sum(1 for value, _ctx in _document_secrets(doc) if not ce.is_envelope(value))


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _store_values(root: Path) -> Iterator[tuple[str, str, str]]:
    """(store, value, context) for every secret of one workspace."""
    for path in [root / "variables.json", *sorted(root.glob("domains/*/variables.json"))]:
        doc = _read_json(path)
        if isinstance(doc, dict):
            for value, ctx in _document_secrets(doc):
                yield "variables", value, ctx
    for path in sorted(root.glob("domains/*/attack_graph_secrets.json")):
        doc = _read_json(path)
        for record in (doc or {}).get("secrets", {}).values() if isinstance(doc, dict) else ():
            if isinstance(record, dict) and isinstance(record.get("value"), str) and record["value"]:
                yield "graph_sidecar", record["value"], ws.CTX_GRAPH_SECRET
    doc = _read_json(root / "credential_harvest.json")
    for entry in (doc or {}).get("principals", []) if isinstance(doc, dict) else ():
        if isinstance(entry, dict) and isinstance(entry.get("secret"), str) and entry["secret"]:
            yield "harvest", entry["secret"], ws.CTX_HARVEST
    doc = _read_json(root / "credential_ledger" / "known_passwords.json")
    for accounts in (doc or {}).get("domains", {}).values() if isinstance(doc, dict) else ():
        for entries in (accounts or {}).values() if isinstance(accounts, dict) else ():
            for item in entries or ():
                if isinstance(item, dict) and isinstance(item.get("password"), str) and item["password"]:
                    yield "known_passwords", item["password"], ws.CTX_KNOWN_PASSWORD
    for rel in (".graph_secret_fingerprint.key", "credential_ledger/ledger.key"):
        try:
            raw = (root / rel).read_bytes()
        except OSError:
            continue
        text = raw.decode("ascii", "ignore").strip()
        yield "key_files", (text if ce.is_envelope(text) else "clear-key-file"), ws.CTX_KEY


def audit_workspaces(workspaces_dir: str | os.PathLike[str], ring: ce.Keyring) -> dict[str, Any]:
    """Counts for the claim check. Never a value; never writes."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    out: dict[str, Any] = {
        "workspaces": 0,
        "documents": 0,
        "documents_without_header": 0,
        "stored": 0,
        "clear": 0,
        "authenticated": 0,
        "failed_authentication": 0,
        "well_formed": 0,
        "wrong_key_refused": 0,
        "wrong_context_refused": 0,
        "reused_nonces": 0,
        "stores": {},
        "kid": ring.primary_kid,
        "keys_in_ring": len(ring.kids),
    }
    nonces: dict[bytes, set[str]] = {}
    base = Path(workspaces_dir)
    roots = sorted(p for p in base.iterdir() if p.is_dir() and (p / "variables.json").is_file()) if base.is_dir() else []
    for root in roots:
        out["workspaces"] += 1
        for path in [root / "variables.json", *root.glob("domains/*/variables.json")]:
            doc = _read_json(path)
            if isinstance(doc, dict):
                out["documents"] += 1
                if not is_sealed_document(doc):
                    out["documents_without_header"] += 1
        for store, value, ctx in _store_values(root):
            out["stored"] += 1
            counts = out["stores"].setdefault(store, {"stored": 0, "clear": 0})
            counts["stored"] += 1
            if not ce.is_envelope(value):
                out["clear"] += 1
                counts["clear"] += 1
                continue
            kid = ce.envelope_kid(value) or ""
            token = value[len(ce.ENVELOPE_PREFIX) + len(kid) + 1:]
            try:
                blob = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
            except (ValueError, TypeError):
                out["failed_authentication"] += 1
                continue
            if len(blob) >= 12 + 1 + 16:
                out["well_formed"] += 1
            nonces.setdefault(blob[:12], set()).add(value)
            try:
                ce.open_envelope(value, ring, context=ctx)
            except ce.EnvelopeError:
                out["failed_authentication"] += 1
                continue
            out["authenticated"] += 1
            try:
                AESGCM(os.urandom(32)).decrypt(blob[:12], blob[12:], f"enc:v1:{kid}:{ctx}".encode())
            except InvalidTag:
                out["wrong_key_refused"] += 1
            other = ws.CTX_HARVEST if ctx != ws.CTX_HARVEST else ws.CTX_CREDENTIAL
            try:
                ce.open_envelope(value, ring, context=other)
            except ce.EnvelopeError:
                out["wrong_context_refused"] += 1
    out["reused_nonces"] = sum(1 for values in nonces.values() if len(values) > 1)
    return out


def platform_audit(workspaces_dir: str | os.PathLike[str], platform_ring: Optional[ce.Keyring] = None) -> dict[str, Any]:
    """:func:`audit_workspaces` under the ring derived from the platform keyring."""
    platform = platform_ring or ce.keyring_from_environment()
    return audit_workspaces(workspaces_dir, ce.derive_keyring(platform, purpose=ws.SEALING_PURPOSE))
