"""Client-logo resolution for every ADscan report deliverable — the SSOT.

The operator can co-brand a deliverable with the ASSESSED CLIENT's own logo,
which is placed ALONGSIDE ADscan's mark on the report cover / masthead. This is
distinct from the PRO white-label slot (``logo_uri`` in the premium template),
which REPLACES the ADscan mark entirely and is a separate paid boundary: the
client logo here never suppresses the ADscan mark, it sits next to it.

The feature spans two process boundaries (see ``CLAUDE.md`` § "Architecture and
Deployment Model"): the operator's logo file lives on the HOST, the report
renders INSIDE the container. The launcher copies the selected file into the
mounted ``~/.adscan`` volume (host path via ``adscan_launcher``), and this
module — running in the container — resolves it back through the ADscan home
and embeds it as a ``data:`` URI so it survives the HTML→PDF Chromium render
with no external URL (CSP- and offline-safe).

Persistence is WORKSPACE-scoped: the logo lives at
``<workspace>/branding/client_logo.<ext>``, so it belongs to one assessed client
and a workspace delete removes it with everything else of that client. It is
NEVER shared between workspaces: an earlier build kept ONE logo for the whole
install in ``config.json`` and reused it on every later report, which put
client A's mark on client B's cover. That legacy ``client_logo`` config value is
only ever OFFERED (interactive runs, :func:`offer_legacy_client_logo`) and
otherwise ignored; it is never applied silently. The launcher still stages a
``--client-logo`` file into the mounted volume (``<home>/branding/<name>``); the
engine moves it into the workspace and removes the staged copy.

LITE-safety: this module imports nothing from ``adscan_internal.pro`` and
nothing beyond the standard library plus ``adscan_core``. Both the LITE
exposure report and the PRO deliverable kit consume it.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

import base64
import json
import os
from pathlib import Path
from typing import Any

from adscan_core.paths import get_adscan_home_dir
from adscan_core.rich_output import print_exception, print_info

#: The LEGACY config.json key (one logo per install). Read only to offer it once.
CLIENT_LOGO_CONFIG_KEY = "client_logo"

#: Sub-directory under the ADscan home where the launcher stages a copied logo
#: (the launcher writes the host side; the container reads the same bytes
#: through the bind mount) AND, inside a workspace, where its own logo lives.
CLIENT_LOGO_DIRNAME = "branding"

#: File stem of a workspace's client logo (``<workspace>/branding/client_logo.png``).
WORKSPACE_CLIENT_LOGO_STEM = "client_logo"

#: Image suffixes we accept for a client logo, mapped to their data-URI MIME
#: type. SVG stays vector (sharp at any print size); the rasters embed as-is.
_LOGO_MIME_BY_SUFFIX: dict[str, str] = {
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
}

#: The suffixes an operator may pass, for validation / picker filters.
SUPPORTED_LOGO_SUFFIXES: tuple[str, ...] = tuple(_LOGO_MIME_BY_SUFFIX.keys())


def _config_path() -> Path:
    """Return the shared operator-preferences file path (container-side)."""
    return get_adscan_home_dir() / "config.json"


def is_supported_logo_suffix(path: str | os.PathLike[str]) -> bool:
    """Return whether ``path`` has a supported image suffix."""
    return Path(path).suffix.lower() in _LOGO_MIME_BY_SUFFIX


def encode_client_logo_data_uri(path: str | os.PathLike[str] | None) -> str:
    """Return the logo file as a ``data:`` URI, or ``""`` when unavailable.

    Reads the file at ``path`` and base64-encodes it with the MIME type derived
    from its suffix, so the logo travels inside the HTML and needs no external
    reference at render time (CSP- and offline-safe). An unsupported suffix,
    missing file, or read error yields ``""`` — the logo is cosmetic and must
    never break a render.

    Args:
        path: Filesystem path to the logo image.

    Returns:
        ``data:<mime>;base64,…`` or ``""``.
    """
    if not path:
        return ""
    file_path = Path(path)
    mime = _LOGO_MIME_BY_SUFFIX.get(file_path.suffix.lower())
    if mime is None:
        return ""
    try:
        if not file_path.is_file():
            return ""
        raw = file_path.read_bytes()
    except OSError:
        return ""
    if not raw:
        return ""
    return f"data:{mime};base64,{base64.b64encode(raw).decode('ascii')}"


def _resolve_existing_path(value: str) -> str:
    """Resolve a stored/flag path value to an existing file, or ``""``.

    A value may be absolute (``/opt/adscan/branding/acme.png``) or relative to
    the ADscan home (``branding/acme.png`` — how the launcher forwards a staged
    logo, which keeps the record valid across the host/container path split).
    Both are tried; a relative path is also tried as-is (relative to the current
    directory) as a last resort for a directly-invoked flag.
    """
    if not value:
        return ""
    candidate = Path(value)
    if candidate.is_absolute():
        return str(candidate) if candidate.is_file() else ""
    home_relative = get_adscan_home_dir() / value
    if home_relative.is_file():
        return str(home_relative)
    if candidate.is_file():
        return str(candidate.resolve())
    return ""


def load_client_logo_setting(*, config_path: Path | None = None) -> str:
    """Return the LEGACY install-wide client-logo value, or ``""``.

    Reads :data:`CLIENT_LOGO_CONFIG_KEY` from ``config.json``. Never raises;
    returns ``""`` when the file is missing, unreadable, or lacks the key.
    """
    path = config_path or _config_path()
    try:
        with open(path, encoding="utf-8") as handle:
            data: dict[str, Any] = json.load(handle)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return ""
    if not isinstance(data, dict):
        return ""
    value = data.get(CLIENT_LOGO_CONFIG_KEY)
    return value.strip() if isinstance(value, str) else ""


def save_client_logo_setting(value: str, *, config_path: Path | None = None) -> None:
    """Persist the client-logo path under :data:`CLIENT_LOGO_CONFIG_KEY`.

    Merges into ``config.json``, preserving every other key. Never raises — a
    preference-save failure must not interrupt a delivery.

    Args:
        value: The path to store. Prefer a home-relative value
            (``branding/acme.png``) so it stays valid across host/container.
    """
    path = config_path or _config_path()
    try:
        try:
            with open(path, encoding="utf-8") as handle:
                data: dict[str, Any] = json.load(handle)
        except (FileNotFoundError, json.JSONDecodeError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        data[CLIENT_LOGO_CONFIG_KEY] = str(value)
        os.makedirs(path.parent, exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False)
    except Exception as exc:  # noqa: BLE001 — cosmetic preference; never break delivery
        print_exception(exception=exc)


def clear_client_logo_setting(*, config_path: Path | None = None) -> None:
    """Remove the persisted client logo, so later runs render only ADscan's mark."""
    path = config_path or _config_path()
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return
    if not isinstance(data, dict) or CLIENT_LOGO_CONFIG_KEY not in data:
        return
    data.pop(CLIENT_LOGO_CONFIG_KEY, None)
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False)
    except OSError as exc:
        print_exception(exception=exc)


def workspace_client_logo_path(workspace_dir: str | os.PathLike[str] | None) -> str:
    """Return the logo stored in ``workspace_dir``, or ``""``.

    Only that workspace's own ``branding/client_logo.<ext>`` is ever read; there
    is no fallback to another workspace or to the install.
    """
    if not workspace_dir:
        return ""
    branding = Path(workspace_dir) / CLIENT_LOGO_DIRNAME
    for suffix in _LOGO_MIME_BY_SUFFIX:
        candidate = branding / f"{WORKSPACE_CLIENT_LOGO_STEM}{suffix}"
        try:
            if candidate.is_file():
                return str(candidate)
        except OSError:
            continue
    return ""


def clear_workspace_client_logo(workspace_dir: str | os.PathLike[str] | None) -> None:
    """Remove the logo stored in ``workspace_dir`` (best-effort)."""
    if not workspace_dir:
        return
    branding = Path(workspace_dir) / CLIENT_LOGO_DIRNAME
    for suffix in _LOGO_MIME_BY_SUFFIX:
        try:
            (branding / f"{WORKSPACE_CLIENT_LOGO_STEM}{suffix}").unlink(missing_ok=True)
        except OSError:
            continue


def store_workspace_client_logo(
    workspace_dir: str | os.PathLike[str], source: str
) -> str:
    """Store ``source`` as ``workspace_dir``'s client logo; return its path or ``""``.

    ``source`` is a flag/picked value (absolute, or relative to the ADscan home
    as the launcher forwards it). It is copied to
    ``<workspace>/branding/client_logo.<ext>``, replacing any earlier logo of
    THIS workspace. A source the launcher staged in the shared
    ``<home>/branding/`` or the picker imported into this workspace's
    ``branding/`` is removed once copied, so no per-client file stays outside
    its workspace. Storing the workspace's own logo again is a no-op. Never
    raises: a cosmetic logo must not break a scan or a delivery.
    """
    value = str(source or "").strip()
    if not value or not workspace_dir or not is_supported_logo_suffix(value):
        return ""
    resolved = _resolve_existing_path(value)
    if not resolved:
        return ""
    src = Path(resolved)
    suffix = src.suffix.lower()
    branding = Path(workspace_dir) / CLIENT_LOGO_DIRNAME
    dest = branding / f"{WORKSPACE_CLIENT_LOGO_STEM}{suffix}"
    try:
        if src.resolve() == dest.resolve():
            return str(dest)
        branding.mkdir(parents=True, exist_ok=True)
        payload = src.read_bytes()
        clear_workspace_client_logo(workspace_dir)
        tmp = dest.with_name(dest.name + ".tmp")
        tmp.write_bytes(payload)
        os.replace(tmp, dest)
        staged_dirs = {
            (get_adscan_home_dir() / CLIENT_LOGO_DIRNAME).resolve(),
            branding.resolve(),
        }
        if src.resolve().parent in staged_dirs:
            src.unlink(missing_ok=True)
    except Exception as exc:  # noqa: BLE001 — cosmetic; never break a scan or delivery
        print_exception(exception=exc)
        return ""
    return str(dest)


def resolve_client_logo_path(
    explicit: str | None = None, *, workspace_dir: str | os.PathLike[str] | None = None
) -> str:
    """Resolve the client-logo file path to use, or ``""``.

    Precedence: an ``explicit`` value (the ``--client-logo`` flag), then the
    logo stored in ``workspace_dir``. The legacy install-wide config value is
    NOT consulted: it is only offered, never applied (see
    :func:`offer_legacy_client_logo`). With neither, ``""``: ADscan's mark only.
    """
    if explicit:
        resolved = _resolve_existing_path(str(explicit).strip())
        if resolved:
            return resolved
    return workspace_client_logo_path(workspace_dir)


def offer_legacy_client_logo(
    workspace_dir: str | os.PathLike[str], *, config_path: Path | None = None
) -> bool:
    """Offer the pre-workspace install-wide logo once; return whether it was adopted.

    Interactive runs only: a non-interactive run ignores the legacy value and
    leaves it untouched. The prompt defaults to No. Whatever the answer, the
    legacy value is cleared afterwards so it is asked about once, never applied
    silently and never offered again for another client.
    """
    from adscan_core.interaction import is_non_interactive
    from adscan_core.rich_output import confirm_ask

    if is_non_interactive():
        return False
    legacy = load_client_logo_setting(config_path=config_path)
    if not legacy:
        return False
    if not _resolve_existing_path(legacy):
        clear_client_logo_setting(config_path=config_path)
        return False
    adopted = False
    try:
        if _prompt_events.ask_as("client_logo.offer_legacy_client_logo", confirm_ask)(
            "Use the client logo from a previous run for this workspace?", default=False
        ):
            adopted = bool(store_workspace_client_logo(workspace_dir, legacy))
            if adopted:
                print_info("Client logo applied to this workspace's report cover.")
    finally:
        clear_client_logo_setting(config_path=config_path)
    return adopted


#: Branding postures under which no assessed-client logo is ever drawn. The
#: ``adscan`` posture is ADscan's own artefact (the published example, a lead
#: magnet); a client's mark next to ours there is a third party's brand on our
#: marketing. Kept as strings so this module stays free of report_branding.
_NO_CLIENT_LOGO_POSTURES: frozenset[str] = frozenset({"adscan"})


def client_logo_permitted(*, is_sample: bool = False, branding: str | None = None) -> bool:
    """Return whether a render may carry the assessed client's logo at all.

    The logo is persisted in the operator's ``config.json`` and every later
    render picks it up, which is right for a run of client deliveries and wrong
    for anything ADscan publishes. The published example kit once shipped with
    the logo of the firm the operator was delivering for at the time, because
    nothing on the sample path told the renderer to ignore the persisted value.

    Args:
        is_sample: The render is a public sample (the watermarked example kit
            ``scripts/regenerate_samples.py`` produces).
        branding: The resolved branding posture, when the caller has one. The
            ``adscan`` posture never carries a client logo. ``None`` means the
            caller expressed no posture (the LITE engagement report), which
            keeps the co-brand.

    Returns:
        ``False`` for a sample or an ADscan-posture render, ``True`` otherwise.
    """
    if is_sample:
        return False
    return str(branding or "").strip().lower() not in _NO_CLIENT_LOGO_POSTURES


def resolve_client_logo_data_uri(
    explicit: str | None = None,
    *,
    workspace_dir: str | os.PathLike[str] | None = None,
    is_sample: bool = False,
    branding: str | None = None,
) -> str:
    """Resolve the client logo and return it as a ``data:`` URI, or ``""``.

    The single call the report builders make: it resolves the path
    (:func:`resolve_client_logo_path`) and encodes it
    (:func:`encode_client_logo_data_uri`). ``""`` means "render only ADscan's
    mark", which every template already handles. A sample or ADscan-posture
    render (:func:`client_logo_permitted`) always gets ``""``, whatever the
    flag or the workspace say. Without a ``workspace_dir`` only an explicit
    flag can supply a logo.
    """
    if not client_logo_permitted(is_sample=is_sample, branding=branding):
        return ""
    return encode_client_logo_data_uri(
        resolve_client_logo_path(explicit, workspace_dir=workspace_dir)
    )


__all__ = (
    "CLIENT_LOGO_CONFIG_KEY",
    "CLIENT_LOGO_DIRNAME",
    "WORKSPACE_CLIENT_LOGO_STEM",
    "SUPPORTED_LOGO_SUFFIXES",
    "clear_client_logo_setting",
    "clear_workspace_client_logo",
    "client_logo_permitted",
    "encode_client_logo_data_uri",
    "is_supported_logo_suffix",
    "load_client_logo_setting",
    "offer_legacy_client_logo",
    "resolve_client_logo_data_uri",
    "resolve_client_logo_path",
    "save_client_logo_setting",
    "store_workspace_client_logo",
    "workspace_client_logo_path",
)
