"""Which language a report renders in, for every entry point that renders one.

One place decides it, so ``deliver``, ``ci --generate-report``, ``adscan report``
and the REPL verbs cannot disagree:

1. the ``--lang`` flag, when given;
2. the workspace's ``report_language`` variable (REPL ``set report_language es``,
   persisted in the workspace's ``variables.json``), so the exposure report
   written at the end of a scan and a later ``deliver`` follow the choice;
3. the default language.

What each document can render completely is the document registry's job
(``adscan_core.reporting.report_documents``): :func:`document_language` asks it
and prints the one notice line when a document falls back to English. The
language is never read from the environment (a setting an operator chooses goes
into the workspace, not into a variable).

LITE-safe: standard library plus ``adscan_core``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from adscan_core.report_options import REPORT_DEFAULT_LANGUAGE, resolve_report_language
from adscan_core.reporting.report_documents import render_language_for, review_notice_for
from adscan_core.rich_output import print_warning

#: The workspace variable (``variables.json`` key and shell attribute).
WORKSPACE_VARIABLE: str = "report_language"

_VARIABLES_FILENAME = "variables.json"
_LANG_FLAG = re.compile(r"(?:^|\s)--(?:lang|language)(?:=|\s+)(\S+)")


def _stored_language(raw: Any) -> str | None:
    """A stored language as its code, or ``None`` when absent or no longer valid."""
    if raw is None or not str(raw).strip():
        return None
    try:
        return resolve_report_language(str(raw))
    except ValueError:
        print_warning(
            f"The workspace report language '{raw}' is not a known language; "
            f"rendering in {REPORT_DEFAULT_LANGUAGE}. Set it again with: "
            f"set {WORKSPACE_VARIABLE} <language>"
        )
        return None


def workspace_report_language(
    shell: Any | None = None, workspace_dir: str | Path | None = None
) -> str | None:
    """The workspace's chosen report language, or ``None`` when it chose none.

    The live shell is the first source (it holds an unsaved ``set``); the
    workspace's ``variables.json`` is the second, which is all a process
    without a shell (``adscan deliver``, a plan run, the web worker) has.
    """
    if shell is not None:
        live = _stored_language(getattr(shell, WORKSPACE_VARIABLE, None))
        if live is not None:
            return live
        mirror = getattr(shell, "variables", None)
        if isinstance(mirror, dict):
            live = _stored_language(mirror.get(WORKSPACE_VARIABLE))
            if live is not None:
                return live
        if workspace_dir is None:
            workspace_dir = getattr(shell, "current_workspace_dir", None)
    if not workspace_dir:
        return None
    path = Path(str(workspace_dir)) / _VARIABLES_FILENAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    return _stored_language(data.get(WORKSPACE_VARIABLE))


def resolve_run_language(
    requested: str | None,
    *,
    shell: Any | None = None,
    workspace_dir: str | Path | None = None,
) -> str:
    """The language a run renders in: flag, then the workspace variable, then the default.

    Args:
        requested: The ``--lang`` value (a code, name or alias), or ``None``.
        shell: The live shell, when the run has one.
        workspace_dir: The workspace being rendered, when known.

    Raises:
        ValueError: ``requested`` names a language that is not registered.
    """
    if requested is not None and str(requested).strip():
        return resolve_report_language(requested)
    return workspace_report_language(shell, workspace_dir) or REPORT_DEFAULT_LANGUAGE


def language_from_repl_args(args: str) -> str | None:
    """The ``--lang`` value in a REPL argument string, as a code, or ``None``.

    For the REPL verbs that do not parse their own arguments (the LITE report
    verbs). An unknown language prints the accepted set and returns ``None``.
    """
    match = _LANG_FLAG.search(args or "")
    if match is None:
        return None
    try:
        return resolve_report_language(match.group(1))
    except ValueError as exc:
        print_warning(str(exc))
        return None


def document_language(slug: str, requested: str | None, *, announce: bool = True) -> str:
    """The language one document renders in, with the fallback notice printed once.

    A document that cannot yet render ``requested`` completely renders whole in
    the source language and the operator is told (never half in each). A
    document claimed in a language still pending native review renders in it,
    and the operator is told that too, so nothing reaches a client unreviewed
    without a warning on the terminal.
    """
    language, notice = render_language_for(slug, requested)
    if notice and announce:
        print_warning(notice)
    pending = review_notice_for(slug, language)
    if pending and announce:
        print_warning(pending)
    return language


__all__ = (
    "WORKSPACE_VARIABLE",
    "document_language",
    "language_from_repl_args",
    "resolve_run_language",
    "workspace_report_language",
)
