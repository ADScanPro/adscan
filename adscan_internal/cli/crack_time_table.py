"""Terminal rendering of the crack-time estimates (mode x effort level).

Draws the shared view (``adscan_core.crack_time_estimate.crack_time_view``), so
the table here and the panel in the web platform say the same thing in the same
words. Used by the effort selector (compact, the lane's own mode highlighted)
and by ``benchmark estimates``.
"""

from __future__ import annotations

from typing import Any, Mapping, Optional

from rich.console import Group
from rich.table import Table
from rich.text import Text

from adscan_core import crack_time_estimate as cte
from adscan_internal.rich_output import BRAND_COLORS

_STATE_STYLE: dict[str, str] = {
    cte.STATE_MEASURED: "",
    cte.STATE_STALE: "yellow",
    cte.STATE_NOT_MEASURED: "dim",
}


def build_crack_time_table(
    view: Mapping[str, Any], *, highlight_mode: Optional[str] = None
) -> Table:
    """One row per hash type, one column per effort level, each cell a range."""
    table = Table(
        show_header=True,
        header_style=f"bold {BRAND_COLORS['info']}",
        show_lines=False,
        box=None,
        pad_edge=False,
        padding=(0, 2, 0, 0),
    )
    table.add_column("Hash type", min_width=18)
    for level in view.get("levels") or ():
        table.add_column(str(level.get("label") or ""), no_wrap=True)
    table.add_column("Measured on", no_wrap=True)
    for row in view.get("rows") or ():
        is_lane = highlight_mode is not None and str(row.get("mode")) == str(highlight_mode)
        label = Text(str(row.get("label") or ""), style="bold" if is_lane else "")
        note = str(row.get("scope_note") or "")
        if note:
            label.append(f" · {note}", style="dim")
        cells = [label]
        for cell in row.get("cells") or ():
            style = _STATE_STYLE.get(str(cell.get("state")), "")
            if is_lane and cell.get("state") == cte.STATE_MEASURED:
                style = "bold"
            text = Text(str(cell.get("range_label") or ""), style=style)
            rules = str(cell.get("rules_label") or "")
            if is_lane and rules:
                # The lane's own row says what each level runs; the other rows
                # stay one line so the table remains a glance.
                text.append(f"\n{rules}", style="dim")
            cells.append(text)
        device = Text(str((row.get("device") or {}).get("label") or ""), style="dim")
        if row.get("measured_without_host_gpu"):
            # The flag reads on its own in a terminal without colour.
            device = Text(f"{device.plain} (!)", style="yellow")
        cells.append(device)
        table.add_row(*cells)
    return table


def build_crack_time_renderable(
    view: Mapping[str, Any], *, highlight_mode: Optional[str] = None
) -> Group:
    """The table with its caption lines: device, state, method, GPU warning or advice."""
    lines: list[Any] = []
    device = (view.get("device") or {}).get("label") or "Unknown device"
    state_label = str(view.get("calibration_state_label") or "")
    header = Text("Estimated cracking time on this machine", style=f"bold {BRAND_COLORS['info']}")
    lines.append(header)
    meta = Text(f"{device} · {state_label}", style="dim")
    calibrated = view.get("calibrated_at")
    if calibrated:
        meta.append(f" · measured {str(calibrated)[:10]}", style="dim")
    lines.append(meta)
    lines.append(build_crack_time_table(view, highlight_mode=highlight_mode))
    for key in ("calibration_note", "scaling_note", "method_note"):
        text = str(view.get(key) or "")
        if text:
            lines.append(Text(text, style="dim"))
    warning = view.get("gpu_on_cpu_warning") or {}
    if warning:
        lines.append(Text(f"(!) {warning.get('title', '')}", style="bold yellow"))
        lines.append(Text(f"{warning.get('reason', '')} {warning.get('action', '')}".strip(), style="yellow"))
    advice = view.get("gpu_recommendation")
    if advice:
        lines.append(Text(str(advice), style="yellow"))
    return Group(*lines)


__all__ = ["build_crack_time_renderable", "build_crack_time_table"]
