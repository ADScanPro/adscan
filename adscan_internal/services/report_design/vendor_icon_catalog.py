"""Brand icons for the third-party endpoint-protection products ADscan reports.

ONE catalog, shared by the PDF report (PRO and LITE) and the web console, that
maps each product the engine can name (see
``adscan_internal.services.host_intelligence.product_catalog.PRODUCT_CATALOG``)
to a small brand icon shown next to the product name. The icon only IDENTIFIES
the product; it implies no endorsement.

The source of truth is the sibling ``vendor_icons/manifest.json`` plus the
``vendor_icons/icons/*.svg`` files it names (built by
``scripts/build_vendor_icons.py``). The web console gets the same files through
``scripts/sync_vendor_icons.py`` — never a hand copy.

The icons are drawn in full brand colour. This BASE catalog carries only what is
safe in the public repo: Simple Icons marks (CC0) in their brand hex, and a
coloured shield + initials monogram (our own drawing) for every other vendor.
Registered-trademark logos live in a PRO-only overlay
(``adscan_internal/pro/reporting/vendor_logos``) that the PRO build installs at
import through :func:`set_vendor_logo_overlay`, the same cross-tier injection
shape as ``set_finding_catalog_provider``. An overlay entry replaces the base
entry that has the same ``key``.

Dependency-light (stdlib only), so the LITE runtime and the report design layer
import it freely. The SVGs are single ``currentColor`` paths, so they theme on
any surface.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

_DIR = Path(__file__).resolve().parent / "vendor_icons"
_MANIFEST = _DIR / "manifest.json"
_ICONS = _DIR / "icons"

#: PRO-installed overlay: ``(manifest_entries, directory holding their SVGs)``.
#: ``None`` in LITE and in any process that never imported the PRO overlay.
_OVERLAY: tuple[list[dict[str, Any]], Path] | None = None


def set_vendor_logo_overlay(entries: list[dict[str, Any]], icons_dir: Path) -> None:
    """Install the PRO brand-logo overlay (entries replace base entries by ``key``)."""
    global _OVERLAY  # noqa: PLW0603
    _OVERLAY = (list(entries), Path(icons_dir))
    _by_product.cache_clear()
    _svg_for_file.cache_clear()


def _normalise(name: Any) -> str:
    """Case/space-insensitive key for matching a product name to a manifest entry."""
    return " ".join(str(name or "").split()).strip().lower()


@lru_cache(maxsize=1)
def _manifest() -> dict[str, Any]:
    return json.loads(_MANIFEST.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _by_product() -> dict[str, dict[str, Any]]:
    """Normalised product name -> its manifest entry."""
    index: dict[str, dict[str, Any]] = {}
    for entry in all_entries():
        for product in entry.get("products", []):
            index[_normalise(product)] = entry
    return index


def icon_source() -> dict[str, Any]:
    """The brand-icon provenance block (name, url, licence, version)."""
    return dict(_manifest().get("icon_source", {}))


def base_entries() -> list[dict[str, Any]]:
    """The public base manifest entries only (no PRO overlay)."""
    return list(_manifest().get("entries", []))


def all_entries() -> list[dict[str, Any]]:
    """Every effective entry: base entries with the PRO overlay applied by ``key``."""
    entries = base_entries()
    if _OVERLAY is None:
        return entries
    overlay = {str(e["key"]): {**e, "_dir": str(_OVERLAY[1])} for e in _OVERLAY[0]}
    merged = [overlay.pop(str(e["key"]), e) for e in entries]
    merged.extend(overlay.values())
    return merged


def entry_for_product(name: Any) -> dict[str, Any] | None:
    """The manifest entry whose ``products`` list contains ``name`` (or ``None``)."""
    return _by_product().get(_normalise(name))


@lru_cache(maxsize=64)
def _svg_for_file(file_name: str, directory: str = "") -> str:
    base = Path(directory) if directory else _ICONS
    return (base / file_name).read_text(encoding="utf-8").strip()


def inline_svg_for_product(name: Any) -> str | None:
    """The inline SVG markup for ``name``'s icon, or ``None`` when unknown.

    The engine never fetches anything: the SVG is read from the shipped file and
    returned verbatim for inlining into the report HTML.
    """
    entry = entry_for_product(name)
    if entry is None:
        return None
    try:
        return _svg_for_file(str(entry["file"]), str(entry.get("_dir", "")))
    except (OSError, KeyError):
        return None


def icon_kind_for_product(name: Any) -> str | None:
    """``"simple-icon"``, ``"monogram"`` or ``"brand-logo"`` for ``name`` (``None`` when unknown)."""
    entry = entry_for_product(name)
    return str(entry["kind"]) if entry else None


#: Inline style for every icon: sits with the product name at the surrounding
#: font size. The width follows the artwork's aspect ratio (a square mark is 1em
#: wide, a wordmark is wider, capped) so a logo is never squeezed into a square.
_ICON_STYLE = (
    "display:inline-block;height:1em;"
    "vertical-align:-0.12em;margin-right:0.35em;flex:none"
)
#: Wide enough that the widest official wordmark in the PRO overlay (about 7.7:1)
#: still renders at a legible height; a square mark stays 1em wide.
_MAX_ICON_WIDTH_EM = 6.0
_VIEWBOX_RE = re.compile(r'viewBox="\s*[-\d.]+[ ,]+[-\d.]+[ ,]+([\d.]+)[ ,]+([\d.]+)\s*"')


def sized_icon_svg(svg: str, *, margin: bool = True) -> str:
    """Add the inline sizing attributes to a catalog SVG (one rule for PDF and web)."""
    match = _VIEWBOX_RE.search(svg)
    aspect = 1.0
    if match and float(match.group(2)) > 0:
        aspect = float(match.group(1)) / float(match.group(2))
    width = min(max(aspect, 0.5), _MAX_ICON_WIDTH_EM)
    style = f"{_ICON_STYLE};width:{width:.2f}em"
    if not margin:
        style = style.replace("margin-right:0.35em;", "")
    return svg.replace("<svg ", f'<svg width="{width:.2f}em" height="1em" style="{style}" ', 1)


def _sized_icon_markup(svg: str):
    from markupsafe import Markup  # noqa: PLC0415 (lazy: keep the catalog stdlib-only at import)

    return Markup(sized_icon_svg(svg))


def render_vendor_products(products: Any):
    """Render a product-name list as ``icon name, icon name`` HTML (``Markup``).

    The ONE renderer both the PRO report and the web console build their
    product-name rows from, so the icon beside a product name is identical
    everywhere. A product with no icon entry renders as its name alone.
    """
    from markupsafe import Markup, escape  # noqa: PLC0415

    parts = []
    for name in products or ():
        svg = inline_svg_for_product(name)
        icon = _sized_icon_markup(svg) if svg else Markup("")
        parts.append(icon + escape(str(name)))
    return Markup(", ").join(parts)


def install_vendor_icon(env):
    """Register the ``vendor_products`` global on a report Jinja ``Environment``.

    Mirrors ``report_design.terminal.install_terminal`` — call it once per report
    environment. Returns the env for chaining.
    """
    env.globals["vendor_products"] = render_vendor_products
    return env
