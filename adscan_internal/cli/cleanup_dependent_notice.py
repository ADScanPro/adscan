"""The pre-launch notice: which steps a missing cleanup account turns off, and the ways out.

Every sentence comes from :mod:`adscan_core.scan_policy.cleanup_dependent`; this
module only arranges them for the terminal:

* ``adscan ci`` prints it right after the policy line (:func:`print_ci_notice`);
* ``adscan start`` shows it inside the cleanup-account question, so the
  operator sees what a "No" costs, and prints it once per session when the
  workspace recorded a "No" earlier or the session cannot ask
  (:func:`print_start_notice_once`).

It never asks anything and never changes which steps run. Every name is listed,
grouped by family; nothing is cut to "and N more".
"""

from __future__ import annotations

from typing import Any

from rich.console import Group
from rich.markup import escape
from rich.text import Text

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info, print_panel
from adscan_core.scan_policy.cleanup_dependent import (
    CAUSE_NOT_YET_CONFIRMED,
    CAUSE_POLICY_VIEW,
    NOTICE_TITLE,
    SURFACE_CI,
    SURFACE_SHELL,
    CleanupDependentView,
    cleanup_dependent_view,
)

#: Shell attribute: the start notice was printed this session.
_START_PRINTED_ATTR = "_cleanup_dependent_notice_printed"


def view_for_shell(shell: Any) -> CleanupDependentView:
    """The view of the policy active on ``shell`` (empty without one). Never raises."""
    try:
        from adscan_core.scan_policy.resolve import ResolvedScanPolicy  # noqa: PLC0415

        policy = getattr(shell, "scan_policy", None)
        if not isinstance(policy, ResolvedScanPolicy):
            return cleanup_dependent_view(None)
        return cleanup_dependent_view(policy, getattr(shell, "scan_policy_registry", None))
    except Exception as exc:  # noqa: BLE001 - a notice never blocks a scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return cleanup_dependent_view(None)


def notice_renderable(view: CleanupDependentView, *, surface: str) -> Group:
    """The panel body: what happens, the steps by family, then the ways out."""
    parts: list[Any] = [Text(view.headline)]
    for label, titles in view.families:
        line = Text()
        line.append(f"{label}: ", style="bold")
        line.append(", ".join(titles))
        parts.append(line)
    for way in view.ways_out:
        parts.append(Text(""))
        head = Text()
        head.append(way.label, style="bold")
        head.append(f". {way.detail}")
        parts.append(head)
        for command in way.commands.get(surface, ()):
            parts.append(Text(f"  {command}", style="cyan"))
    return Group(*parts)


def print_view_notice(view: CleanupDependentView, *, surface: str) -> bool:
    """Print the notice for ``view``. Returns True when something was printed.

    A cause still being established (an account is supplied, its rights are
    checked once the directory is read) is one line, not a warning: nothing is
    missing yet.
    """
    if view.empty or view.cause == CAUSE_POLICY_VIEW:
        return False
    if view.cause == CAUSE_NOT_YET_CONFIRMED:
        print_info(escape(view.headline))
        return True
    print_panel(
        notice_renderable(view, surface=surface),
        title=NOTICE_TITLE,
        border_style="yellow",
    )
    return True


def print_ci_notice(shell: Any) -> bool:
    """``adscan ci``: the notice after the policy line, when the view is not empty.

    Marks the session so the ``start`` flow a run goes through does not print
    it a second time.
    """
    printed = print_view_notice(view_for_shell(shell), surface=SURFACE_CI)
    if printed:
        try:
            setattr(shell, _START_PRINTED_ATTR, True)
        except Exception:  # noqa: BLE001 - a read-only shell prints twice at worst
            pass
    return printed


def print_start_notice_once(shell: Any) -> bool:
    """``adscan start``: the notice once per session. Never raises."""
    try:
        if getattr(shell, _START_PRINTED_ATTR, False):
            return False
        printed = print_view_notice(view_for_shell(shell), surface=SURFACE_SHELL)
        if printed:
            setattr(shell, _START_PRINTED_ATTR, True)
        return printed
    except Exception as exc:  # noqa: BLE001 - a notice never blocks a scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


__all__ = (
    "notice_renderable",
    "print_ci_notice",
    "print_start_notice_once",
    "print_view_notice",
    "view_for_shell",
)
