"""Host-side editorial welcome screen.

Mirrors :mod:`adscan_internal.cli.welcome` but lives in ``adscan_core`` so the
PyPI launcher can render the brand without spinning up the Docker container.

Keep this module dependency-light (stdlib + Rich + ``adscan_core``); never
import anything from ``adscan_internal`` here. The container-side
``adscan_internal.cli.welcome`` re-uses the same constants for parity.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Iterable

from rich.columns import Columns
from rich.console import Console, Group
from rich.padding import Padding
from rich.panel import Panel
from rich.rule import Rule
from rich.markup import escape
from rich.text import Text

from adscan_core import telemetry, tier
from adscan_core.branding import (
    ADSCAN_LINKS,
    ADSCAN_TAGLINE,
    build_gradient_ascii,
)
from adscan_core.posture_score import PostureScore
from adscan_core.theme import ADSCAN_PRIMARY, ADSCAN_PRIMARY_DIM
from adscan_core.reporting.workspace_posture import load_workspace_posture
from adscan_core.rich_output import print_exception


WELCOME_HEADLINE = "Find every path to Domain Admin. Close every one before they do."

_VALUE_LINES = (
    "Continuous Active Directory exposure management.",
    "Champion-grade tradecraft. CISO-ready reporting. Auditor-grade evidence.",
    "One toolkit, from assessment to remediation.",
)

_BRAND_CYAN = "bright_cyan"


class _Card:
    __slots__ = ("eyebrow", "title", "command", "outcome")

    def __init__(self, eyebrow: str, title: str, command: str, outcome: str) -> None:
        self.eyebrow = eyebrow
        self.title = title
        self.command = command
        self.outcome = outcome


_PATH_CARDS: tuple[_Card, ...] = (
    _Card("1 · DEMO", "Try the 60-second tour", "$ adscan demo",
          "See what a finished ADscan run looks like."),
    _Card("2 · ASSESS", "Run a real scan", "$ adscan start",
          "Discover paths to Domain Admin in your environment."),
    # Card 3 was previously "WORKBENCH / adscan tui" — the Textual workbench
    # is still under active development and is intentionally hidden from
    # every user-facing surface until it is production-ready. The slot is
    # filled with `adscan ci` (hands-off pipeline) instead, which pairs
    # naturally with the interactive `adscan start` in card 2.
    _Card("3 · AUTOMATE", "Run a hands-off scan", "$ adscan ci",
          "End-to-end pipeline. From CI, cron, or batch."),
    # Card 4 promises ONLY what LITE actually delivers. The four PRO PDFs
    # (Executive · Playbook · Checklist · Coverage Matrix) live behind the
    # `adscan deliver` command and are disclosed in the separate kit strip
    # below the grid — never advertised here as if they were free.
    _Card("4 · CHEAT SHEET", "Pentester operator reference", "$ adscan cheatsheet",
          "Operational AD recipes. Yours to keep, free."),
)


# Names that compose the PRO Client Deliverable Kit, in the order they
# are shown to the operator. Single source of truth so the host and
# container welcome strips stay in lockstep.
_PRO_KIT_ITEMS: tuple[str, ...] = (
    "Security Assessment Report",
    "Hardening Playbook",
    "MITRE Checklist",
    "Coverage Matrix",
)


def print_welcome_host(
    latest_posture: PostureScore | None = None,
    *,
    workspace_name: str | None = None,
    last_scan_age_days: int | None = None,
    version_tag: str | None = None,
    license_mode: str = "LITE",
    console: Console | None = None,
) -> None:
    """Render the welcome screen on the host (no container required).

    Args mirror :func:`adscan_internal.cli.welcome.print_welcome`.
    """
    out = console or Console()

    out.print(build_gradient_ascii(out.width))

    badge_style = (
        f"bold {ADSCAN_PRIMARY}"
        if str(license_mode).upper() == "PRO"
        else "bold #d29922"
    )
    parts: list[str] = [f"  [bold {ADSCAN_PRIMARY}]ADscan[/bold {ADSCAN_PRIMARY}]"]
    if version_tag:
        parts.append(f"[dim]{version_tag}[/dim]")
    parts.append(f"[{badge_style}]{str(license_mode).upper()}[/{badge_style}]")
    out.print("  ".join(parts))
    # PRO: one line on the licence (contract end, or no end date).
    from adscan_core.pro_license.status_view import banner_text

    licence_line = banner_text(license_mode)
    if licence_line is not None:
        out.print(licence_line)

    out.print(
        f"  [bold {ADSCAN_PRIMARY}]{WELCOME_HEADLINE}[/bold {ADSCAN_PRIMARY}]"
    )
    out.print(
        f"  [italic {ADSCAN_PRIMARY_DIM}]{ADSCAN_TAGLINE}[/italic {ADSCAN_PRIMARY_DIM}]"
    )
    for line in _VALUE_LINES:
        out.print(f"  [dim]{line}[/dim]")

    out.print(Rule(style=f"dim {ADSCAN_PRIMARY}"))
    out.print(Padding(_render_grid(), (0, 2)))
    out.print(Padding(_render_pro_kit_strip(license_mode=license_mode), (0, 2)))

    if latest_posture is not None or workspace_name:
        out.print(render_posture_line(
            latest_posture,
            workspace_name=workspace_name,
            last_scan_age_days=last_scan_age_days,
        ))

    out.print(Rule(style=f"dim {ADSCAN_PRIMARY}"))
    out.print(_render_links_strip(version_tag=version_tag))
    out.print()


def load_latest_posture_host() -> tuple[PostureScore | None, str | None, int | None]:
    """Walk ``~/.adscan/workspaces/`` for the most recent ``technical_report.json``.

    Returns ``(posture, workspace_name, age_days)``. Any element may be
    ``None`` if the lookup fails. Never raises.
    """
    try:
        from adscan_core.paths import get_workspaces_dir
        root = get_workspaces_dir()
    except Exception as exc:  # pragma: no cover - defensive
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None, None, None

    if not root.exists():
        return None, None, None

    best: tuple[float, Path] | None = None
    try:
        for entry in root.iterdir():
            if not entry.is_dir() or entry.name.startswith("."):
                continue
            report = entry / "technical_report.json"
            if not report.exists():
                continue
            try:
                mtime = report.stat().st_mtime
            except OSError:
                continue
            if best is None or mtime > best[0]:  # pylint: disable=unsubscriptable-object
                best = (mtime, entry)
    except OSError as exc:  # pragma: no cover - defensive
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None, None, None

    if best is None:
        return None, None, None

    mtime, ws_path = best
    # The SAME derivation the reports use (adscan_core.reporting.workspace_posture).
    # None means the workspace holds no assessment yet: the line then says so,
    # rather than scoring an empty input as a clean 100/100.
    assessed = load_workspace_posture(ws_path)
    posture = assessed.score if assessed is not None else None

    age_days = int(max(0.0, time.time() - mtime) // 86400)
    return posture, ws_path.name, age_days


# ---------------------------------------------------------------------------
# Tier-aware intro renderer
# ---------------------------------------------------------------------------


def _render_intro_lite() -> Group:
    """Render the LITE intro body (without the brand ASCII / logo strip).

    Output is a Rich :class:`Group` so callers can ``console.print`` it
    inside any layout. Copy is locked — do not improvise.
    """
    headline = Text("ADscan LITE — community engine", style=f"bold {_BRAND_CYAN}")
    sub = Text("You have the same scan core the consultancies use. Run it.")

    cmd_demo = Text()
    cmd_demo.append("  adscan demo      ", style=f"{_BRAND_CYAN} on grey11")
    cmd_demo.append("see a 60-second sample run", style="dim")

    cmd_ci = Text()
    cmd_ci.append("  adscan ci        ", style=f"{_BRAND_CYAN} on grey11")
    cmd_ci.append("scan a real domain you control", style="dim")

    footer = Text()
    footer.append("Reports stay technical. PDF client kit lives in PRO. ")
    footer.append("(adscan upgrade)", style=f"bold {_BRAND_CYAN}")

    return Group(
        headline,
        sub,
        Text(""),
        cmd_demo,
        cmd_ci,
        Text(""),
        footer,
    )


def _render_intro_pro(deliverables_dir: str | None = None) -> Group:
    """Render the PRO intro body.

    ``deliverables_dir`` is the deliverables folder of the active workspace when
    the caller knows it. The splash usually runs before a workspace is chosen,
    so the default wording names the folder without a placeholder token.

    It carries no licence line of its own. The licence is stated once, by the
    banner directly above it (``status_view.banner_text``, read from the signed
    licence). A second line here read a retired ``license.json`` that no longer
    exists, fell back to "registered · expires no expiration", and printed that
    under a banner reading "licence until 28 Dec 2026".
    """
    headline = Text(
        "ADscan PRO — your client deliverable kit is ready",
        style=f"bold {_BRAND_CYAN}",
    )

    cmd_demo = Text()
    cmd_demo.append("  adscan demo      ", style=f"{_BRAND_CYAN} on grey11")
    cmd_demo.append("generate a sample client kit (up to 4 PDFs)", style="dim")

    cmd_ci = Text()
    cmd_ci.append("  adscan ci        ", style=f"{_BRAND_CYAN} on grey11")
    cmd_ci.append("run a real assessment", style="dim")

    footer = Text()
    if deliverables_dir:
        footer.append("Outputs land in ")
        footer.append(deliverables_dir, style=f"{_BRAND_CYAN} on grey11")
    else:
        footer.append("Outputs land in the ")
        footer.append("deliverables", style=f"{_BRAND_CYAN} on grey11")
        footer.append(" folder of each run's workspace, under ~/.adscan/workspaces/")

    return Group(
        headline,
        Text(""),
        cmd_demo,
        cmd_ci,
        Text(""),
        footer,
    )


def render_intro(*, force_pro: bool | None = None, deliverables_dir: str | None = None) -> Group:
    """Branched dispatch for the tier-aware intro.

    Args:
        force_pro: Test/override hook. When ``None`` (default), the
            current tier is detected via :func:`adscan_core.tier.is_pro`.

    Returns:
        A Rich :class:`Group` with the LITE or PRO intro body. The caller
        owns the console and can wrap this in any surrounding chrome
        (ASCII art, badges, links strip).
    """
    is_pro = tier.is_pro() if force_pro is None else force_pro
    return _render_intro_pro(deliverables_dir) if is_pro else _render_intro_lite()


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _render_grid() -> Columns:
    panels = [_render_card(c) for c in _PATH_CARDS]
    return Columns(panels, equal=True, expand=True, padding=(0, 1))


# Amber accent used exclusively for the PRO badge — matches the LITE
# edition badge in the header so the operator builds a stable mental
# map ("amber == PRO surface").
_PRO_BADGE = "#d29922"


def _render_pro_kit_strip(*, license_mode: str) -> Group:
    """Render the Client Deliverable Kit disclosure strip.

    Sits directly below the discovery grid. Names the four PDFs that
    ship behind the ``adscan deliver`` (PRO) verb so the LITE operator
    knows what unlocks with the upgrade — and the PRO operator gets a
    one-line reminder that the kit is ready.

    Visually subordinate to the LITE cards above: a labelled rule plus
    a single dim line of items, no panel chrome. The amber ``PRO``
    badge is the only saturated accent so it reads as "different
    surface" even in 16-colour terminals.

    Adapts copy by tier:
      * ``LITE``  — ``Client Deliverable Kit`` (disclosure, no pressure)
      * ``PRO``   — ``Client Deliverable Kit ready`` (operator reminder)
    """
    is_pro = str(license_mode).upper() == "PRO"
    status_phrase = (
        "Client Deliverable Kit ready" if is_pro else "Client Deliverable Kit"
    )

    title = Text()
    title.append(" PRO ", style=f"bold {_PRO_BADGE}")
    title.append(f" · {status_phrase}  ", style="dim")
    title.append(" $ adscan deliver ", style=f"{ADSCAN_PRIMARY} on grey11")
    title.append(" ", style="dim")

    rule = Rule(title=title, style=f"dim {_PRO_BADGE}", align="left")

    items = Text()
    for idx, name in enumerate(_PRO_KIT_ITEMS):
        if idx > 0:
            items.append("  ·  ", style=f"dim {_PRO_BADGE}")
        items.append(name, style="dim")

    return Group(Text(""), rule, items)


def _render_card(card: _Card) -> Panel:
    body = Text()
    body.append(card.eyebrow, style=f"bold {ADSCAN_PRIMARY}")
    body.append("\n")
    body.append(card.title, style="bold white")
    body.append("\n")
    body.append(card.command, style=f"{ADSCAN_PRIMARY} on grey11")
    body.append("\n")
    body.append(card.outcome, style="dim")
    return Panel(body, border_style=f"dim {ADSCAN_PRIMARY}", padding=(0, 1))


def render_posture_line(
    posture: PostureScore | None,
    *,
    workspace_name: str | None,
    last_scan_age_days: int | None,
) -> Text:
    """The welcome screen's "Latest" line, shared by the host and container screens.

    ``posture`` is ``None`` when the latest workspace holds no assessment yet: the
    line says "not assessed", never a score, because an empty input scores
    100/100 and would read as a clean directory.
    """
    pieces: list[str] = []
    if workspace_name:
        pieces.append(f"workspace [bold]{escape(workspace_name)}[/bold]")
    if posture is None:
        pieces.append("posture [bold]not assessed[/bold]")
    else:
        label_upper = str(posture.label or "Unknown").upper()
        pieces.append(f"posture [bold {ADSCAN_PRIMARY}]{posture.score}/100[/]")
        pieces.append(f"[bold]{label_upper}[/bold]")
    if last_scan_age_days is not None:
        if last_scan_age_days <= 0:
            pieces.append("scanned today")
        elif last_scan_age_days == 1:
            pieces.append("scanned 1 day ago")
        else:
            pieces.append(f"scanned {last_scan_age_days} days ago")
    pieces.append(f"refresh with [bold {ADSCAN_PRIMARY}]adscan ci[/]")
    return Text.from_markup("  Latest · " + " · ".join(pieces), style="dim")


def _render_links_strip(*, version_tag: str | None) -> Text:
    parts: list[str] = []
    parts.append(f"[link={ADSCAN_LINKS['docs']}]Docs[/link]")
    parts.append(f"[link={ADSCAN_LINKS['discord']}]Community[/link]")
    parts.append(f"[link={ADSCAN_LINKS['github']}]Source[/link]")
    if version_tag:
        parts.append(version_tag)
    return Text.from_markup("  [dim]" + "  ·  ".join(parts) + "[/dim]")


def discovery_cards() -> Iterable[_Card]:
    return _PATH_CARDS


__all__ = (
    "WELCOME_HEADLINE",
    "discovery_cards",
    "load_latest_posture_host",
    "print_welcome_host",
    "render_posture_line",
    "render_intro",
    "_render_intro_lite",
    "_render_intro_pro",
)
