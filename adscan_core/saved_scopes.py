"""Saved engagement scopes: named, reusable scope objects a workspace keeps.

The engagement scope (the domains, hosts and accounts an assessment may touch)
used to be a single value mutated in place. Within one engagement it legitimately
changes between scans (a server in maintenance this week, full scope next month),
so it follows the SAME model the scan policy already uses, not a second mechanism:

* A scope is a **saved, named, reusable object** ("Full", "No ADCS", "DMZ subnet
  only"). Several coexist. It is built from the SAME grammar and model the
  ``scope`` command and the web editor already parse
  (:class:`adscan_core.engagement_scope_model.AssetScope`): this module adds a
  save / select / default layer OVER that model, it never re-implements scope
  parsing, the deny-wins rule or the widening rule.
* Saved scopes live in the **workspace** (they name this client's assets), so
  the workspace-delete guarantee is unchanged: everything is inside
  ``<workspace>/scopes/``.
* The workspace keeps a **default** scope; a scan inherits it unless it selects
  or adjusts another. The EFFECTIVE scope a scan runs under is recorded by the
  engine (``scope.json``) and, on the platform, on the scan record; this module
  only holds the reusable templates and the default pointer.

One built-in, ``Full`` (:data:`BUILTIN_FULL_KEY`), restricts nothing: every
in-scope domain and host is eligible. It is listed first, read-only, and is the
fallback default of a workspace that has chosen none. Its name is reserved.

Two stores, one format (the same split as :mod:`saved_scan_policies` and the
scan policy): the CLI / engine persists to ``<workspace>/scopes/<slug>.json``
files (this module's file store); the web platform persists the same documents
in its database. Both consume the pure helpers here — the document shape, the
name rules, the built-in and the selection resolution — so a scope moves between
the two unchanged. This module is stdlib only (no YAML, no web framework), so the
launcher, the engine and the web backend all import it.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Iterable, Mapping

from adscan_core.engagement_scope_model import AssetScope, ScopeSyntaxError

#: Directory, inside the workspace, that holds the saved-scope files.
SCOPE_DIRNAME = "scopes"
SCOPE_SUFFIX = ".json"
#: File (inside :data:`SCOPE_DIRNAME`) that names the workspace's default scope.
DEFAULT_POINTER = ".default"

#: ``format`` marker this module writes on a saved-scope document.
DOCUMENT_FORMAT = "adscan.engagement_scope_profile"
DOCUMENT_FORMAT_VERSION = 1

#: The single built-in scope: it restricts nothing (every in-scope domain and
#: host is eligible). Read-only; its name is reserved.
BUILTIN_FULL_KEY = "full"
BUILTIN_FULL_NAME = "Full"
BUILTIN_FULL_DESCRIPTION = (
    "No restriction: every in-scope domain and host may be assessed. "
    "The engagement's standing scope until a narrower one is saved."
)

SCOPE_BUILTIN = "builtin"
SCOPE_WORKSPACE = "workspace"

#: Same limits as the saved scan policy, so a name valid here is valid there.
NAME_MAX = 255
DESCRIPTION_MAX = 2000

_DOCUMENT_KEYS = frozenset(
    {"format", "format_version", "name", "description", "revision", "scope"}
)
_SLUG_RE = re.compile(r"[^a-z0-9]+")


class SavedScopeError(ValueError):
    """A saved scope cannot be read, written or found."""


# ---------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SavedScope:
    """A built-in or saved engagement scope.

    Attributes:
        name: Display name (the built-in's label for the built-in).
        scope: The :class:`AssetScope` this object holds.
        description: Free text.
        revision: Increases on every overwrite (``0`` for the built-in).
        path: The file on disk, ``None`` for the built-in or a DB-backed record.
        builtin: Whether this is the read-only built-in.
    """

    name: str
    scope: AssetScope
    description: str = ""
    revision: int = 0
    path: Path | None = None
    builtin: bool = False

    @property
    def read_only(self) -> bool:
        return self.builtin

    @property
    def slug(self) -> str:
        return BUILTIN_FULL_KEY if self.builtin else scope_slug(self.name)

    @property
    def reference(self) -> str:
        """``builtin:full`` or ``workspace:<slug>`` (what a scan selects by)."""
        scope = SCOPE_BUILTIN if self.builtin else SCOPE_WORKSPACE
        return f"{scope}:{self.slug}"

    def digest(self) -> str:
        """The content digest of the scope (``AssetScope.digest``)."""
        return self.scope.digest()

    def to_document(self) -> dict[str, Any]:
        """The persisted document (what the file and the DB record carry)."""
        return scope_document(
            self.name, self.scope, description=self.description, revision=self.revision
        )


def builtin_full() -> SavedScope:
    """The one built-in scope (restricts nothing), as a :class:`SavedScope`."""
    return SavedScope(
        name=BUILTIN_FULL_NAME,
        scope=AssetScope(),
        description=BUILTIN_FULL_DESCRIPTION,
        builtin=True,
    )


# ---------------------------------------------------------------------------
# Names and slugs
# ---------------------------------------------------------------------------


def scope_slug(name: str) -> str:
    """File stem / slug for a scope name (``No ADCS`` -> ``no-adcs``)."""
    slug = _SLUG_RE.sub("-", str(name or "").strip().lower()).strip("-")
    return slug[:64].strip("-")


def normalise_name(name: Any) -> str:
    """A validated scope name (trimmed, non-empty, within the limit).

    Raises:
        SavedScopeError: Empty, too long, or with no letter or digit.
    """
    token = " ".join(str(name or "").split())
    if not token:
        raise SavedScopeError("A saved scope needs a name.")
    if len(token) > NAME_MAX:
        raise SavedScopeError(f"A saved scope name has at most {NAME_MAX} characters.")
    if not scope_slug(token):
        raise SavedScopeError(
            f"'{token}' cannot be a scope name: use at least one letter or digit."
        )
    return token


def is_builtin_name(name: Any) -> bool:
    """Whether ``name`` is the reserved built-in name/key/slug (case-insensitive)."""
    token = str(name or "").strip().lower()
    slug = scope_slug(name)
    return token in (BUILTIN_FULL_KEY, BUILTIN_FULL_NAME.lower()) or slug == BUILTIN_FULL_KEY


# ---------------------------------------------------------------------------
# Document <-> SavedScope
# ---------------------------------------------------------------------------


def scope_document(
    name: str, scope: AssetScope, *, description: str = "", revision: int = 0
) -> dict[str, Any]:
    """The document mapping of a scope (what is saved and exchanged)."""
    out: dict[str, Any] = {
        "format": DOCUMENT_FORMAT,
        "format_version": DOCUMENT_FORMAT_VERSION,
        "name": normalise_name(name),
    }
    text = str(description or "").strip()
    if text:
        out["description"] = text
    if revision:
        out["revision"] = int(revision)
    out["scope"] = scope.to_dict()
    return out


def parse_scope_document(data: Any, *, default_name: str = "") -> SavedScope:
    """Validate a saved-scope document into a :class:`SavedScope`.

    The ``scope`` block is re-validated through the model's own
    :meth:`AssetScope.from_dict`, so a document the engine wrote and a document
    the web wrote parse identically.

    Raises:
        SavedScopeError: A malformed document, naming what is wrong.
    """
    if not isinstance(data, Mapping):
        raise SavedScopeError("A saved scope document must be a mapping.")
    unknown = sorted(str(k) for k in data if str(k) not in _DOCUMENT_KEYS)
    if unknown:
        raise SavedScopeError(
            f"Unknown key(s) in the saved scope: {', '.join(unknown)}. "
            f"Valid: {', '.join(sorted(_DOCUMENT_KEYS))}."
        )
    name = data.get("name") or default_name
    description = str(data.get("description") or "").strip()
    if len(description) > DESCRIPTION_MAX:
        raise SavedScopeError(
            f"A saved scope description has at most {DESCRIPTION_MAX} characters."
        )
    raw_scope = data.get("scope")
    if raw_scope is not None and not isinstance(raw_scope, Mapping):
        raise SavedScopeError("The saved scope's 'scope' block must be a mapping.")
    try:
        scope = AssetScope.from_dict(raw_scope if isinstance(raw_scope, Mapping) else {})
    except ScopeSyntaxError as exc:
        raise SavedScopeError(str(exc)) from exc
    try:
        revision = int(data.get("revision") or 0)
    except (TypeError, ValueError) as exc:
        raise SavedScopeError("'revision' must be an integer.") from exc
    return SavedScope(
        name=normalise_name(name),
        scope=scope,
        description=description,
        revision=max(revision, 0),
    )


# ---------------------------------------------------------------------------
# File store (CLI / engine): <workspace>/scopes/<slug>.json
# ---------------------------------------------------------------------------


def scopes_dir(workspace_dir: str | os.PathLike[str]) -> Path:
    """The directory holding a workspace's saved scopes."""
    return Path(workspace_dir) / SCOPE_DIRNAME


def _require_workspace(workspace_dir: str | os.PathLike[str] | None) -> Path:
    if not workspace_dir:
        raise SavedScopeError("Open a workspace first: a saved scope lives in it.")
    return scopes_dir(workspace_dir)


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def read_scope_file(path: str | os.PathLike[str]) -> SavedScope:
    """Parse one saved-scope file (the file stem is the name when it has none).

    Raises:
        SavedScopeError: The file is missing, not JSON, or an invalid document.
    """
    file_path = Path(path).expanduser()
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SavedScopeError(f"Cannot read {file_path}: {exc.strerror or exc}") from exc
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise SavedScopeError(f"{file_path.name} is not valid JSON: {exc}") from exc
    saved = parse_scope_document(data, default_name=file_path.stem)
    return replace(saved, path=file_path)


def list_scopes(workspace_dir: str | os.PathLike[str] | None = None) -> list[SavedScope]:
    """The built-in first, then the workspace's saved scopes, each by name.

    An unreadable file is skipped (``unreadable_scope_files`` names them).
    """
    out = [builtin_full()]
    if workspace_dir:
        directory = scopes_dir(workspace_dir)
        if directory.is_dir():
            saved: list[SavedScope] = []
            for path in sorted(directory.glob(f"*{SCOPE_SUFFIX}")):
                try:
                    saved.append(read_scope_file(path))
                except SavedScopeError:
                    continue
            out.extend(sorted(saved, key=lambda s: s.name.lower()))
    return out


def unreadable_scope_files(
    workspace_dir: str | os.PathLike[str] | None = None,
) -> list[tuple[Path, str]]:
    """Saved-scope files that cannot be read, with the reason (for a listing)."""
    bad: list[tuple[Path, str]] = []
    if not workspace_dir:
        return bad
    directory = scopes_dir(workspace_dir)
    if not directory.is_dir():
        return bad
    for path in sorted(directory.glob(f"*{SCOPE_SUFFIX}")):
        try:
            read_scope_file(path)
        except SavedScopeError as exc:
            bad.append((path, str(exc)))
    return bad


def find_scope(
    name: str, workspace_dir: str | os.PathLike[str] | None = None
) -> SavedScope | None:
    """Find a scope by built-in key, name, slug or ``<scope>:<slug>`` reference.

    Precedence: the built-in, then the workspace's saved scopes.
    """
    token = str(name or "").strip()
    if not token:
        return None
    # A ``<scope>:<slug>`` reference restricts the search to that store.
    want_scope = ""
    if ":" in token and token.split(":", 1)[0].lower() in (SCOPE_BUILTIN, SCOPE_WORKSPACE):
        want_scope, token = token.split(":", 1)
        token = token.strip()
    lowered = token.lower()
    slug = scope_slug(token)
    for saved in list_scopes(workspace_dir):
        if want_scope:
            store = SCOPE_BUILTIN if saved.builtin else SCOPE_WORKSPACE
            if store != want_scope.lower():
                continue
        candidates = {saved.name.lower(), saved.slug}
        if saved.builtin:
            candidates.add(BUILTIN_FULL_KEY)
        if lowered in candidates or slug in candidates:
            return saved
    return None


def save_scope(
    name: str,
    scope: AssetScope,
    *,
    workspace_dir: str | os.PathLike[str] | None = None,
    description: str = "",
    overwrite: bool = False,
) -> SavedScope:
    """Validate and save a named scope to the workspace; returns it.

    The revision increases on every overwrite. The scope is re-validated through
    the model (``AssetScope.from_dict`` of its own ``to_dict``), so a corrupt
    scope is refused before it is written.

    Raises:
        SavedScopeError: Bad name, the built-in's reserved name, or an existing
            scope without ``overwrite``.
    """
    directory = _require_workspace(workspace_dir)
    clean_name = normalise_name(name)
    if is_builtin_name(clean_name):
        raise SavedScopeError(
            f"'{clean_name}' is the name of the built-in scope. Choose another name."
        )
    text = str(description or "").strip()
    if len(text) > DESCRIPTION_MAX:
        raise SavedScopeError(
            f"A saved scope description has at most {DESCRIPTION_MAX} characters."
        )
    # Round-trip validate the scope before writing.
    try:
        scope = AssetScope.from_dict(scope.to_dict())
    except ScopeSyntaxError as exc:
        raise SavedScopeError(str(exc)) from exc
    path = directory / f"{scope_slug(clean_name)}{SCOPE_SUFFIX}"
    revision = 1
    if path.exists():
        if not overwrite:
            raise SavedScopeError(f"A scope named '{clean_name}' is already saved.")
        try:
            revision = read_scope_file(path).revision + 1
        except SavedScopeError:
            revision = 1
    document = scope_document(clean_name, scope, description=text, revision=revision)
    _atomic_write(path, json.dumps(document, indent=2, sort_keys=False) + "\n")
    return SavedScope(
        name=clean_name, scope=scope, description=text, revision=revision, path=path
    )


def delete_scope(
    name: str, *, workspace_dir: str | os.PathLike[str] | None = None
) -> SavedScope:
    """Delete a saved scope; clears the default pointer when it named this one.

    Raises:
        SavedScopeError: Unknown name, or the built-in.
    """
    saved = find_scope(name, workspace_dir)
    if saved is None:
        raise SavedScopeError(f"No saved scope named '{name}'.")
    if saved.read_only or saved.path is None:
        raise SavedScopeError(f"'{saved.name}' is the built-in scope and cannot be deleted.")
    saved.path.unlink()
    if get_default_reference(workspace_dir) == saved.reference:
        _clear_default(workspace_dir)
    return saved


# ---------------------------------------------------------------------------
# The workspace default
# ---------------------------------------------------------------------------


def _default_path(workspace_dir: str | os.PathLike[str]) -> Path:
    return scopes_dir(workspace_dir) / DEFAULT_POINTER


def get_default_reference(workspace_dir: str | os.PathLike[str] | None = None) -> str:
    """The stored default reference (``""`` when none is set)."""
    if not workspace_dir:
        return ""
    path = _default_path(workspace_dir)
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _clear_default(workspace_dir: str | os.PathLike[str] | None) -> None:
    if not workspace_dir:
        return
    try:
        _default_path(workspace_dir).unlink()
    except OSError:
        pass


def set_default_scope(
    name: str, *, workspace_dir: str | os.PathLike[str] | None = None
) -> SavedScope:
    """Set the workspace default to a saved scope (or the built-in); returns it.

    Raises:
        SavedScopeError: No scope of that name.
    """
    directory = _require_workspace(workspace_dir)
    saved = find_scope(name, workspace_dir)
    if saved is None:
        raise SavedScopeError(f"No saved scope named '{name}'.")
    directory.mkdir(parents=True, exist_ok=True)
    _atomic_write(_default_path(workspace_dir), saved.reference + "\n")
    return saved


def default_scope(
    workspace_dir: str | os.PathLike[str] | None = None,
    *,
    scopes: Iterable[SavedScope] | None = None,
) -> SavedScope:
    """The workspace's default scope (the built-in Full when none is set).

    A default pointing at a scope that no longer exists falls back to the
    built-in, so the default is never dangling.
    """
    reference = get_default_reference(workspace_dir)
    pool = list(scopes) if scopes is not None else list_scopes(workspace_dir)
    if reference:
        for saved in pool:
            if saved.reference == reference:
                return saved
    for saved in pool:
        if saved.builtin:
            return saved
    return builtin_full()


# ---------------------------------------------------------------------------
# Selection (pure; environment-agnostic)
# ---------------------------------------------------------------------------


def resolve_selection(
    scopes: Iterable[SavedScope],
    *,
    default_reference: str = "",
    requested: str | None = None,
) -> SavedScope:
    """The scope a scan runs under: the one it SELECTS, or the default it INHERITS.

    Pure, so both the CLI and the web resolve a selection the same way:

    * ``requested`` names a saved scope (name, slug or reference) -> that one;
    * ``requested`` is ``None`` or empty -> the ``default_reference`` scope,
      falling back to the built-in Full when the default is unset or dangling.

    Raises:
        SavedScopeError: ``requested`` names a scope not in ``scopes``.
    """
    pool = list(scopes)

    def _match(token: str) -> SavedScope | None:
        want_scope = ""
        body = token
        if ":" in token and token.split(":", 1)[0].lower() in (SCOPE_BUILTIN, SCOPE_WORKSPACE):
            want_scope, body = token.split(":", 1)
            body = body.strip()
        lowered = body.lower()
        slug = scope_slug(body)
        for saved in pool:
            if want_scope:
                store = SCOPE_BUILTIN if saved.builtin else SCOPE_WORKSPACE
                if store != want_scope.lower():
                    continue
            candidates = {saved.name.lower(), saved.slug}
            if saved.builtin:
                candidates.add(BUILTIN_FULL_KEY)
            if lowered in candidates or slug in candidates:
                return saved
        return None

    token = str(requested or "").strip()
    if token:
        found = _match(token)
        if found is None:
            raise SavedScopeError(f"No saved scope named '{token}'.")
        return found
    if default_reference:
        found = _match(default_reference)
        if found is not None:
            return found
    for saved in pool:
        if saved.builtin:
            return saved
    return builtin_full()


__all__ = [
    "BUILTIN_FULL_DESCRIPTION",
    "BUILTIN_FULL_KEY",
    "BUILTIN_FULL_NAME",
    "DEFAULT_POINTER",
    "DESCRIPTION_MAX",
    "DOCUMENT_FORMAT",
    "DOCUMENT_FORMAT_VERSION",
    "NAME_MAX",
    "SCOPE_BUILTIN",
    "SCOPE_DIRNAME",
    "SCOPE_SUFFIX",
    "SCOPE_WORKSPACE",
    "SavedScope",
    "SavedScopeError",
    "builtin_full",
    "default_scope",
    "delete_scope",
    "find_scope",
    "get_default_reference",
    "is_builtin_name",
    "list_scopes",
    "normalise_name",
    "parse_scope_document",
    "resolve_selection",
    "save_scope",
    "scope_document",
    "scope_slug",
    "scopes_dir",
    "set_default_scope",
    "unreadable_scope_files",
]
