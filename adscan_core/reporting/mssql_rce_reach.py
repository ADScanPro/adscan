"""Can a principal reach OS command execution on a SQL Server host? (shared SSOT)

``xp_cmdshell`` is the bridge from an MSSQL login to an operating-system command on
the database server, and from there to SYSTEM and the host's own reach. Whether a
given principal can cross it is a property of THAT principal on THAT instance, so
the verdict lives on the MSSQL arrival edge (``SQLAdmin`` / ``SQLAccess`` /
``MssqlLinkedServerLateral``), never on the host. One answer, three states:

* **reachable** — the step exists. A ``sysadmin`` member always reaches it (the
  fixed role bypasses every permission check, so ``sp_configure`` cannot be
  denied to it: structural, never unknown). A non-sysadmin reaches it only when
  ALL of these were observed: ``EXECUTE`` on ``xp_cmdshell`` in ``master``, the
  ``##xp_cmdshell_proxy_account##`` credential configured, and the option already
  enabled (or the principal holds ``ALTER SETTINGS`` and can enable it).
* **observed_unreachable** — a necessary condition was READ and found false. The
  step does not exist; for the client this is a verified control, not a cut route.
* **unknown** — the collector had no visibility to resolve it. Not a route (the
  unknown population of a SQL instance is everyone who can connect, BUILTIN\\Users
  included, and drawing a domain-compromise route for all of them on a
  low-probability condition would be crying wolf), and not a control either: it is
  a declared coverage gap (:mod:`adscan_core.reporting.mssql_rce_coverage`).

**Who the OS command runs as is decided by the lane, not by the login.** For a
sysadmin, ``xp_cmdshell`` runs as the SQL Server SERVICE account; for a
non-sysadmin it runs as the PROXY account. Two sysadmins on the same instance land
on the same OS identity with the same privileges, so any fact about the SYSTEM
escalation that follows (which technique applied) is keyed by host + OS identity.

Written by the MSSQL collector (``emit_mssql_access_edges`` stamps the arrival
edge notes); read by the attack-path engine (per-arrival admission of the
``XpCmdshell`` self-loop), by the coverage derivation and by the positive-control
evidence. Stdlib only, so the web backend and LITE can import it.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

#: Arrival-edge note keys (written by the collector, read everywhere else).
REACH_NOTE_KEY: Final[str] = "xp_cmdshell_reach"
REACH_REASON_NOTE_KEY: Final[str] = "xp_cmdshell_reach_reason"
OS_IDENTITY_NOTE_KEY: Final[str] = "xp_cmdshell_os_identity"
OS_ACCOUNT_NOTE_KEY: Final[str] = "xp_cmdshell_os_account"
#: The facts the verdict was computed from, each ``true`` / ``false`` /
#: ``null`` (not visible to the collector), so the state is auditable.
FACTS_NOTE_KEY: Final[str] = "xp_cmdshell_facts"
#: Instance-level state of the option, as the collector read it on the instance
#: the arrival lands on. The linked-server collector already writes this key.
ENABLED_NOTE_KEY: Final[str] = "xp_cmdshell_enabled"

REACHABLE: Final[str] = "reachable"
OBSERVED_UNREACHABLE: Final[str] = "observed_unreachable"
UNKNOWN: Final[str] = "unknown"
REACH_STATES: Final[frozenset[str]] = frozenset(
    {REACHABLE, OBSERVED_UNREACHABLE, UNKNOWN}
)

#: OS identity lanes.
OS_IDENTITY_SERVICE_ACCOUNT: Final[str] = "service_account"
OS_IDENTITY_PROXY: Final[str] = "proxy"

#: Reasons (stable tokens; rendered through the coverage / control views).
REASON_SYSADMIN: Final[str] = "sysadmin"
REASON_EXECUTE_AND_PROXY: Final[str] = "execute_proxy_enabled"
REASON_NO_EXECUTE: Final[str] = "no_execute_grant"
REASON_NO_PROXY: Final[str] = "no_proxy_account"
REASON_DISABLED_CANNOT_ENABLE: Final[str] = "disabled_and_cannot_enable"
REASON_NOT_VISIBLE: Final[str] = "not_visible_to_collector"
REASON_NOT_COLLECTED: Final[str] = "not_collected"

_SQLADMIN: Final[str] = "sqladmin"
_SQLACCESS: Final[str] = "sqlaccess"
_LINKED: Final[str] = "mssqllinkedserverlateral"
#: The MSSQL arrival relations this module answers for.
MSSQL_ARRIVAL_RELATIONS: Final[frozenset[str]] = frozenset({_SQLADMIN, _SQLACCESS, _LINKED})


@dataclass(frozen=True)
class MssqlRceReach:
    """The verdict for one MSSQL arrival."""

    state: str
    reason: str
    os_identity: str = ""
    os_account: str = ""
    #: ``True`` already enabled, ``False`` disabled, ``None`` not read.
    enabled: bool | None = None
    #: ``{fact: True | False | None}`` the verdict was computed from.
    facts: Mapping[str, bool | None] | None = None

    @property
    def admits_rce(self) -> bool:
        """Only an observed reachable step is drawn."""
        return self.state == REACHABLE


def classify_non_sysadmin(
    *,
    execute_granted: bool | None,
    proxy_configured: bool | None,
    enabled: bool | None,
    can_enable: bool | None,
) -> tuple[str, str]:
    """``(state, reason)`` for a principal that is NOT a ``sysadmin`` member.

    Every input is tri-state: ``True`` observed present, ``False`` observed absent,
    ``None`` not visible. Evaluated in the order that needs the least visibility,
    so a principal resolves to a verified control without the elevated proxy read
    whenever a cheaper fact already closes the step:

    1. no ``EXECUTE`` on ``xp_cmdshell`` -> observed_unreachable;
    2. the option disabled AND no ``ALTER SETTINGS`` to enable it ->
       observed_unreachable (``serveradmin`` holds ``ALTER SETTINGS``);
    3. only when both say yes is the proxy needed: no
       ``##xp_cmdshell_proxy_account##`` -> observed_unreachable; configured ->
       reachable through the proxy; not visible -> unknown (a declared gap).

    Anything a step depends on that was not visible leaves the verdict unknown.
    """
    if execute_granted is False:
        return OBSERVED_UNREACHABLE, REASON_NO_EXECUTE
    option_ok: bool | None
    if enabled is True or can_enable is True:
        option_ok = True
    elif enabled is False and can_enable is False:
        option_ok = False
    else:
        option_ok = None
    if option_ok is False:
        return OBSERVED_UNREACHABLE, REASON_DISABLED_CANNOT_ENABLE
    if execute_granted is not True or option_ok is not True:
        return UNKNOWN, REASON_NOT_VISIBLE
    if proxy_configured is False:
        return OBSERVED_UNREACHABLE, REASON_NO_PROXY
    if proxy_configured is True:
        return REACHABLE, REASON_EXECUTE_AND_PROXY
    return UNKNOWN, REASON_NOT_VISIBLE


def _tri(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def reach_for_arrival(
    relation: Any, notes: Mapping[str, Any] | None
) -> MssqlRceReach | None:
    """The verdict an MSSQL arrival edge carries, or ``None`` for any other edge.

    * ``SQLAdmin`` reads the stamped verdict when there is one: the edge also
      covers an explicit ``CONTROL SERVER`` holder, which SQL Server runs through
      the PROXY like any non-member of the ``sysadmin`` role, so the collector may
      have classified it. Unstamped (a graph collected before this verdict
      existed), it is the structural sysadmin lane, reachable through the
      service account, exactly as before.
    * ``MssqlLinkedServerLateral`` is reachable through the remote service account
      when the mapped remote login was observed sysadmin
      (``notes.remote_is_sysadmin``), else it reads the stamped verdict, else
      unknown.
    * ``SQLAccess`` reads the stamped verdict; a graph collected before it existed
      reads unknown (``REASON_NOT_COLLECTED``), never reachable.
    """
    rel = str(relation or "").strip().lower()
    if rel not in MSSQL_ARRIVAL_RELATIONS:
        return None
    data = notes if isinstance(notes, Mapping) else {}
    enabled = _tri(data.get(ENABLED_NOTE_KEY))
    account = str(data.get(OS_ACCOUNT_NOTE_KEY) or "").strip()
    stamped = str(data.get(REACH_NOTE_KEY) or "").strip() in REACH_STATES
    if rel == _SQLADMIN and not stamped:
        return MssqlRceReach(
            REACHABLE, REASON_SYSADMIN, OS_IDENTITY_SERVICE_ACCOUNT, account, enabled
        )
    if rel == _LINKED and data.get("remote_is_sysadmin") is True:
        return MssqlRceReach(
            REACHABLE,
            REASON_SYSADMIN,
            OS_IDENTITY_SERVICE_ACCOUNT,
            account,
            enabled,
        )
    state = str(data.get(REACH_NOTE_KEY) or "").strip()
    if state not in REACH_STATES:
        return MssqlRceReach(UNKNOWN, REASON_NOT_COLLECTED, "", "", enabled)
    reason = str(data.get(REACH_REASON_NOTE_KEY) or "").strip() or (
        REASON_EXECUTE_AND_PROXY if state == REACHABLE else REASON_NOT_VISIBLE
    )
    identity = str(data.get(OS_IDENTITY_NOTE_KEY) or "").strip()
    if state == REACHABLE and not identity:
        identity = OS_IDENTITY_PROXY
    facts = data.get(FACTS_NOTE_KEY)
    return MssqlRceReach(
        state,
        reason,
        identity,
        account,
        enabled,
        dict(facts) if isinstance(facts, Mapping) else None,
    )


def reach_notes(reach: MssqlRceReach) -> dict[str, Any]:
    """The arrival-edge notes that express ``reach`` (the collector's writer)."""
    notes: dict[str, Any] = {
        REACH_NOTE_KEY: reach.state,
        REACH_REASON_NOTE_KEY: reach.reason,
    }
    if reach.os_identity:
        notes[OS_IDENTITY_NOTE_KEY] = reach.os_identity
    if reach.os_account:
        notes[OS_ACCOUNT_NOTE_KEY] = reach.os_account
    if reach.enabled is not None:
        notes[ENABLED_NOTE_KEY] = reach.enabled
    if reach.facts is not None:
        notes[FACTS_NOTE_KEY] = dict(reach.facts)
    return notes


__all__ = [
    "ENABLED_NOTE_KEY",
    "FACTS_NOTE_KEY",
    "MSSQL_ARRIVAL_RELATIONS",
    "MssqlRceReach",
    "OBSERVED_UNREACHABLE",
    "OS_ACCOUNT_NOTE_KEY",
    "OS_IDENTITY_NOTE_KEY",
    "OS_IDENTITY_PROXY",
    "OS_IDENTITY_SERVICE_ACCOUNT",
    "REACHABLE",
    "REACH_NOTE_KEY",
    "REACH_REASON_NOTE_KEY",
    "REACH_STATES",
    "REASON_DISABLED_CANNOT_ENABLE",
    "REASON_EXECUTE_AND_PROXY",
    "REASON_NOT_COLLECTED",
    "REASON_NOT_VISIBLE",
    "REASON_NO_EXECUTE",
    "REASON_NO_PROXY",
    "REASON_SYSADMIN",
    "UNKNOWN",
    "classify_non_sysadmin",
    "reach_for_arrival",
    "reach_notes",
]
