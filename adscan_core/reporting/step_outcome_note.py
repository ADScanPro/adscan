"""The one sentence a client reads about how an executed step ended (SSOT).

An attack step's status chip says THAT it ran; this says what happened, in the
words the engine recorded at the time, for example:

* "ADscan ran a command as <user> on <host> through the logged-on session.
  <user> does not administer the domain, so no account was created." (a
  ScheduledTask identity hand-off);
* "Creating the account <acct> as <user> was refused (System error 5 has
  occurred. Access is denied.)" (a command the host refused);
* "The group memberships of <user> could not be read, so ADscan created no
  account ..." (a step that wrote nothing because its rights were unknown).

Opt-in by construction: only a sentence the executor wrote for the client under
:data:`OUTCOME_NOTE_KEY` is shown. The free-form ``reason`` notes many runners
record are operator diagnostics ("Missing PDC IP in domain data") and must not
reach a deliverable. Import-safe (stdlib only), so the PDF report and the web
backend read the same sentence.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop, pgettext, pgettext_noop
from adscan_core.reporting.i18n.stored import localized_stored_text

#: ``notes`` key of the client-facing outcome sentence an executor recorded.
OUTCOME_NOTE_KEY = "outcome_note"

#: ``notes["outcome"]`` of a ScheduledTask identity hand-off.
SESSION_IDENTITY_OUTCOME = "session_identity"


# The outcome sentences the executors write (``cli/attack_path_execution.py``,
# ``cli/gpo_abuse_handler.py``). The scan stores them in English; the report
# rebuilds them from the step's structured notes in its own language
# (``i18n.stored.localized_stored_text``), so a Spanish kit never prints the
# English (judge finding A3, 2026-12-03). The host's own output quoted in
# parentheses is the target's text and stays as the host wrote it.
_SESSION_RAN_AS = gettext_noop(
    "ADscan ran a command as {user} on {host} through the logged-on session. "
    "{user} does not administer the domain, so no account was created."
)
_SESSION_NOT_AS = gettext_noop("The command run through the session did not run as {user}")
_NO_OUTPUT = gettext_noop("no output was returned")
_MEMBERSHIPS_UNREAD = gettext_noop(
    "The group memberships of {user} could not be read, so ADscan created no account. "
    "Whether that user administers the domain is unknown"
)
#: Wordings earlier engines stored; read back so older runs still translate.
_MEMBERSHIPS_UNREAD_LEGACY = (
    "The group memberships of {user} could not be read, so ADscan created no account: "
    "whether that user can elevate one in the domain is unknown",
    "The group memberships of {user} could not be read, so ADscan created no account: "
    "whether that user administers the domain is unknown",
)
_NOT_IN_GROUP = gettext_noop("{user} did not appear in {group} when the membership was read back")
#: The two groups the elevation read-back names; the second is translated.
_GROUP_NAMES = (
    pgettext_noop("group name", "Domain Admins"),
    pgettext_noop("group name", "local Administrators"),
)
_GPO_WRITE_ONLY = gettext_noop(
    "write access to the GPO proven; execution on the target not observed"
)


def _rebuild(notes: Mapping[str, Any], stored: str) -> Callable[[], str] | None:
    """A builder of ``stored`` from the step's structured notes, or ``None``."""
    user = str(notes.get("session_user") or "").strip()
    host = str(notes.get("target_host") or "").strip()
    if user and host and str(notes.get("outcome") or "") == SESSION_IDENTITY_OUTCOME:
        return lambda: gettext(_SESSION_RAN_AS).format(user=user, host=host)
    if user and stored.startswith(_SESSION_NOT_AS.format(user=user) + " ("):
        detail = stored[len(_SESSION_NOT_AS.format(user=user)) + 2 : -1]

        def _not_as() -> str:
            shown = gettext(_NO_OUTPUT) if detail == _NO_OUTPUT else detail
            return f"{gettext(_SESSION_NOT_AS).format(user=user)} ({shown})"

        return _not_as
    if user and stored in (
        _MEMBERSHIPS_UNREAD.format(user=user),
        *(old.format(user=user) for old in _MEMBERSHIPS_UNREAD_LEGACY),
    ):
        return lambda: gettext(_MEMBERSHIPS_UNREAD).format(user=user)
    target = str(notes.get("target_user") or "").strip()
    for group in _GROUP_NAMES:
        if target and stored == _NOT_IN_GROUP.format(user=target, group=group):
            return lambda group=group: gettext(_NOT_IN_GROUP).format(
                user=target, group=pgettext("group name", group)
            )
    return None


def step_outcome_note(notes: Mapping[str, Any] | None) -> str:
    """The recorded client-facing outcome sentence for a step, or ``""``.

    In the active report language: an ADscan sentence is rebuilt from the
    step's notes, a fixed one is looked up as a message, anything else is kept
    as stored (recorded as a translation gap).
    """
    if not isinstance(notes, Mapping):
        return ""
    stored = str(notes.get(OUTCOME_NOTE_KEY) or "").strip()
    if not stored:
        return ""
    user = str(notes.get("session_user") or "").strip()
    legacy = (lambda: [old.format(user=user) for old in _MEMBERSHIPS_UNREAD_LEGACY]) if user else None
    return localized_stored_text(stored, _rebuild(notes, stored), legacy=legacy)
