"""What a PRO launch tells its operator about the licence: one decision, every surface.

The terminal (``adscan start``, ``ci``, ``execute``, ``recheck``: the PRO gate in
``adscan_internal/cli/pro_license_gate.py``) and the PRO web console (its
header banner and the scan launch form) show the same messages, in the same
words, at the same levels. Before this module the decision of WHICH messages a
launch shows lived inline in the gate, so a second surface would have had to
copy it. Now both ask :func:`launch_messages`; the wording itself stays in its
SSOTs (:func:`adscan_core.pro_license.connection.terminal_lines` for the
licence-server connection, :attr:`ProLicenseStatus.message` for the contract,
the grace period and a refusal).

The messages, in order:

1. **connection** (:func:`connection.licence_notice`): the licence server was
   not reached at the last contact attempt, when it last answered, until when
   new assessments can still start without it and how many days that leaves,
   and the domains waiting to be registered. Shown whenever
   :func:`connection.shows_at_launch` says so. A licence that never contacts
   the server (the offline engagement licence) has none.
2. **blocked**: new assessments cannot start; the licence check's own sentence.
3. **status** (:func:`status_view.launch_notice`): the contract ending, the
   grace period and its end. Not repeated when the connection message already
   covers a document this machine could not refresh.

Levels are :data:`adscan_core.pro_license.evaluation` ``NOTICE_*`` (note,
warning, urgent, critical), derived by the same thresholds as the terminal.
Local only: reads the licence directory, never the network, never the
installation key.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from adscan_core.pro_license import connection
from adscan_core.pro_license import evaluation as ev

KIND_CONNECTION = "connection"
KIND_BLOCKED = "blocked"
KIND_STATUS = "status"

#: Title of the contract / grace / refusal message (the terminal's panel title).
STATUS_TITLE = "PRO licence"

_LEVEL_ORDER = (ev.NOTICE_NONE, ev.NOTICE_NOTE, ev.NOTICE_WARNING, ev.NOTICE_URGENT, ev.NOTICE_CRITICAL)


@dataclass(frozen=True)
class LaunchMessage:
    """One message a launch shows: ``(role, text)`` lines under a title, at a level."""

    kind: str
    level: str
    title: str
    #: Roles as :func:`connection.terminal_lines` names them: lead, body,
    #: domain (``code\\twhen``), action, contact, blank.
    lines: tuple[tuple[str, str], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "level": self.level,
            "title": self.title,
            "lines": [{"role": role, "text": text} for role, text in self.lines],
        }


@dataclass(frozen=True)
class LaunchMessages:
    """Everything a launch shows about the licence, in display order."""

    scans_allowed: bool
    messages: tuple[LaunchMessage, ...] = field(default_factory=tuple)
    #: The connection notice itself, for the terminal's Rich renderer and the
    #: ``licence_notice`` event (None when there is none to show).
    notice: connection.LicenceNotice | None = None

    @property
    def level(self) -> str:
        """The loudest level among the messages (``none`` when there is none)."""
        level = ev.NOTICE_NONE
        for message in self.messages:
            if _LEVEL_ORDER.index(message.level) > _LEVEL_ORDER.index(level):
                level = message.level
        return level

    def message(self, kind: str) -> LaunchMessage | None:
        return next((m for m in self.messages if m.kind == kind), None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scans_allowed": self.scans_allowed,
            "level": self.level,
            "messages": [m.to_dict() for m in self.messages],
        }


def launch_messages(
    store: Any,
    status: ev.ProLicenseStatus,
    *,
    check_in: Any = None,
    use_recorded_check_in: bool = False,
    now: datetime | None = None,
    remember_notes: bool = True,
    state_dir: Path | None = None,
) -> LaunchMessages:
    """The licence messages of a launch (see the module docstring).

    Args:
        store: The :class:`ProLicenseStore`.
        status: The licence status the launch decided on.
        check_in: This launch's check-in result (the terminal runs one).
        use_recorded_check_in: Without ``check_in``, read the latest recorded
            check-in instead of showing no connection message (the console,
            which never contacts the server itself).
        now: The instant to count days from.
        remember_notes: A quiet note is shown at most once a day per grant
            (the terminal); a surface that is always on screen passes False.
        state_dir: Where the once-a-day memory lives (tests).
    """
    from adscan_core.pro_license.status_view import launch_notice

    messages: list[LaunchMessage] = []
    notice: connection.LicenceNotice | None = None
    if check_in is not None or use_recorded_check_in:
        candidate = connection.licence_notice(store, status, check_in=check_in, now=now)
        if connection.shows_at_launch(candidate):
            notice = candidate
            messages.append(
                LaunchMessage(
                    KIND_CONNECTION,
                    candidate.level if candidate.level != ev.NOTICE_NONE else ev.NOTICE_NOTE,
                    connection.terminal_title(candidate),
                    tuple(connection.terminal_lines(candidate)),
                )
            )
    if not status.scans_allowed:
        messages.append(LaunchMessage(KIND_BLOCKED, ev.NOTICE_CRITICAL, STATUS_TITLE, (("lead", status.message),)))
        return LaunchMessages(False, tuple(messages), notice)
    # The connection message already covers a document this machine could not refresh.
    if not (notice is not None and status.refresh_notice):
        shown = launch_notice(status, now=now, state_dir=state_dir, remember=remember_notes)
        if shown is not None:
            level, text = shown
            messages.append(LaunchMessage(KIND_STATUS, level, STATUS_TITLE, (("lead", text),)))
    return LaunchMessages(True, tuple(messages), notice)


__all__ = [
    "KIND_BLOCKED",
    "KIND_CONNECTION",
    "KIND_STATUS",
    "LaunchMessage",
    "LaunchMessages",
    "STATUS_TITLE",
    "launch_messages",
]
