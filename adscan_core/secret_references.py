"""Secret references: what a persisted console transcript holds instead of a secret.

A transcript (``<workspace>/logs/adscan*.log``, the engine's console as the
operator saw it) never holds a captured password, hash or key in clear. Each
secret is written as ``‹secret:<id>›``, where ``<id>`` is a keyed digest of the
value. Nothing maps an id back to a value on disk: a reveal recomputes the ids
of the secrets the workspace still stores (:func:`resolve_references`) and
returns the ones that match. So:

* the reference reads as masked to anyone with the file (``cat``, a support
  bundle, the platform's download);
* a permitted operator reveals it through the one audited path
  (:func:`adscan_core.workspace_sealing_reveal.reveal_secret_references`);
* removing a workspace's secrets (:mod:`adscan_core.workspace_secret_purge`)
  makes every reference unresolvable on its own: the values are gone, and the
  purge also deletes the key, so even a value kept elsewhere no longer matches.

The key is the workspace's secret-fingerprint key
(:data:`adscan_core.graph_secret_refs.GRAPH_SECRET_KEY_FILENAME`): per
workspace, sealed on the Enterprise appliance, carried into each run and kept
across scans. The digest is domain-separated from the graph's fingerprints, so
an id never equals a fingerprint of the same value.

Stdlib only: the engine writes references, the web backend resolves them.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets as _secrets
from pathlib import Path
from typing import Iterable, Mapping, Optional

__all__ = [
    "REFERENCE_RE",
    "format_reference",
    "reference_id",
    "reference_key_for_workspace",
    "references_in",
    "resolve_references",
]

_DOMAIN = b"adscan.transcript-secret-ref/1\x00"
_ID_HEX_LEN = 16
#: ``‹secret:<16 hex>›``. The guillemets never appear in a rendered secret or in
#: Rich's own output, so a reference is unambiguous in a transcript.
REFERENCE_RE = re.compile(r"‹secret:([0-9a-f]{%d})›" % _ID_HEX_LEN)
#: A reference with no id: written when no key is available (no workspace), and
#: by anything that must mask without the means to reveal later.
UNRESOLVABLE_REFERENCE = "‹secret›"

_EPHEMERAL_KEY = _secrets.token_bytes(32)


def reference_id(key: bytes, value: str) -> str:
    """The id of ``value`` under ``key`` (16 hex, domain-separated HMAC-SHA256)."""
    digest = hmac.new(key, _DOMAIN + str(value).encode("utf-8", "replace"), hashlib.sha256)
    return digest.hexdigest()[:_ID_HEX_LEN]


def format_reference(key: Optional[bytes], value: str) -> str:
    """The text written in place of ``value``."""
    if not key:
        return UNRESOLVABLE_REFERENCE
    return f"‹secret:{reference_id(key, value)}›"


def references_in(text: str) -> list[str]:
    """Every distinct reference id in ``text``, in order of first appearance."""
    seen: dict[str, None] = {}
    for match in REFERENCE_RE.finditer(text or ""):
        seen.setdefault(match.group(1), None)
    return list(seen)


def reference_key_for_workspace(workspace_root: Optional[str | os.PathLike[str]]) -> bytes:
    """The key references in this workspace's transcripts are made with.

    The workspace's secret-fingerprint key (created if absent). Outside a
    workspace, or when it is not writable, a per-process key: the reference
    still masks, and nothing can ever resolve it.
    """
    if workspace_root is None:
        return _EPHEMERAL_KEY
    try:
        from adscan_core.graph_secret_refs import ensure_fingerprint_key  # noqa: PLC0415

        key = ensure_fingerprint_key(Path(workspace_root))
    except Exception:  # noqa: BLE001
        key = None
    return key or _EPHEMERAL_KEY


def _candidate_forms(value: str) -> Iterable[str]:
    """The forms a stored secret can take in a transcript (a detector masks one of them)."""
    text = str(value or "")
    if not text:
        return ()
    forms = {text, text.lower(), text.upper()}
    if ":" in text:
        for part in text.split(":"):
            if len(part) >= 16:
                forms.update({part, part.lower(), part.upper()})
    return forms


def resolve_references(
    workspace_root: str | os.PathLike[str],
    ids: Iterable[str],
    *,
    values: Optional[Iterable[str]] = None,
) -> Mapping[str, str]:
    """Map the requested ids to the secrets this workspace still stores.

    Reads the existing key only (never creates one). ``values`` defaults to
    every secret the workspace records
    (:func:`adscan_core.workspace_secret_purge.collect_recorded_secrets`, the
    same collection the purge removes). An id that matches nothing is absent
    from the result: it stays masked.
    """
    wanted = {str(i) for i in ids if str(i)}
    if not wanted:
        return {}
    from adscan_core.graph_secret_refs import read_fingerprint_key  # noqa: PLC0415

    key = read_fingerprint_key(Path(workspace_root))
    if not key:
        return {}
    if values is None:
        from adscan_core.workspace_secret_purge import collect_recorded_secrets  # noqa: PLC0415

        values = collect_recorded_secrets(workspace_root).values
    resolved: dict[str, str] = {}
    for value in values:
        for form in _candidate_forms(value):
            ref = reference_id(key, form)
            if ref in wanted and ref not in resolved:
                resolved[ref] = form
        if len(resolved) == len(wanted):
            break
    return resolved
