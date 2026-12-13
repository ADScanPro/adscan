"""SQL Server OS-command execution: the coverage gap and the verified control, derived once.

Every account that can sign in to a SQL Server instance either can reach
operating-system command execution there (``xp_cmdshell``) or cannot, and the
collector resolves that read-only into three states
(:mod:`adscan_core.reporting.mssql_rce_reach`). This module turns those
per-account verdicts into the two things a client reads:

* the **coverage gap** for the accounts left ``unknown``: the assessment could
  not read their permissions, so no route through them is drawn and none is
  ruled out. It is a declared gap in the family of ``unsupported``, never a clean
  result (:func:`build_mssql_rce_coverage`, persisted under
  ``domains[<domain>]["mssql_rce_coverage"]`` by
  :func:`adscan_core.reporting.technical_report.record_mssql_rce_coverage`);
* the **positive control** ``mssql_os_command_execution_restricted`` for the
  accounts OBSERVED unable to reach it (:func:`build_os_command_control`): only
  an observed closure turns it green, an unknown account never does.

A ``sysadmin`` member reaches it by definition (the role bypasses every
permission check), so sysadmins are the attack route the graph draws and never
count here: the control is about the accounts that do NOT administer the server.

Pure logic: no IO, no console, no network.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from adscan_core.reporting.i18n import gettext_noop
from adscan_core.reporting.i18n.runtime import trn
from adscan_core.reporting.mssql_rce_reach import (
    OBSERVED_UNREACHABLE,
    REACHABLE,
    REASON_SYSADMIN,
    UNKNOWN,
    MssqlRceReach,
)

#: Per-domain key the coverage block lives under in ``technical_report.json``.
MSSQL_RCE_COVERAGE_KEY = "mssql_rce_coverage"

#: The positive-control key (``POSITIVE_CONTROL_KEYS``).
CONTROL_KEY = "mssql_os_command_execution_restricted"
CONTROL_CATEGORY = "SQL Server"
CONTROL_TITLE = gettext_noop("Operating-system command execution restricted on SQL Server")

#: Why the accounts were not checked.
REASON_NOT_VISIBLE = "permissions_not_readable"

#: ``control_evidence`` statuses (mirrored so this module stays dependency-light).
STATUS_OBSERVED = "observed"
STATUS_CONTRADICTED = "contradicted"
STATUS_INCOMPLETE = "incomplete"
STATUS_NOT_ASSESSED = "not_assessed"


@dataclass(frozen=True)
class MssqlRceArrival:
    """One account's verdict on one SQL Server host."""

    host: str
    principal: str
    reach: MssqlRceReach

    @property
    def administers(self) -> bool:
        """A ``sysadmin`` member, or an explicit ``CONTROL SERVER`` holder: both
        administer the server (the latter runs ``xp_cmdshell`` through the proxy,
        but the control is about the accounts that do NOT administer it)."""
        if self.reach.reason == REASON_SYSADMIN:
            return True
        facts = self.reach.facts
        return isinstance(facts, Mapping) and facts.get("control_server") is True


def _non_admin(arrivals: Iterable[MssqlRceArrival]) -> list[MssqlRceArrival]:
    return [a for a in arrivals if not a.administers]


def _coverage_statement(accounts: int) -> str:
    return trn(
        "{n} account that can sign in to a database server was not checked for "
        "operating-system command execution: the assessment could not read its "
        "permissions on that server, so no route through it is shown and none is "
        "ruled out.",
        "{n} accounts that can sign in to a database server were not checked for "
        "operating-system command execution: the assessment could not read their "
        "permissions on those servers, so no route through them is shown and none "
        "is ruled out.",
        accounts,
    )


def build_mssql_rce_coverage(arrivals: Iterable[MssqlRceArrival]) -> dict[str, Any]:
    """The persisted gap for one domain, or ``{}`` when every account was resolved."""
    unknown = [a for a in _non_admin(arrivals) if a.reach.state == UNKNOWN]
    if not unknown:
        return {}
    accounts = len({(a.host, a.principal) for a in unknown})
    hosts = sorted({a.host for a in unknown if a.host})
    return {
        "complete": False,
        "reason": REASON_NOT_VISIBLE,
        "accounts_not_checked": accounts,
        "hosts": hosts,
        "statement": _coverage_statement(accounts),
    }


def merge_mssql_rce_coverage(domain_entries: Iterable[Any]) -> dict[str, Any]:
    """Render shape across domains: ``present``, ``accounts_not_checked``, ``statement``."""
    total = 0
    for entry in domain_entries:
        block = entry.get(MSSQL_RCE_COVERAGE_KEY) if isinstance(entry, Mapping) else None
        if isinstance(block, Mapping) and block.get("complete") is False:
            try:
                total += int(block.get("accounts_not_checked") or 0)
            except (TypeError, ValueError):
                continue
    if total <= 0:
        return {"present": False, "accounts_not_checked": 0, "statement": ""}
    return {
        "present": True,
        "accounts_not_checked": total,
        "statement": _coverage_statement(total),
    }


@dataclass(frozen=True)
class OsCommandControl:
    """The control's reading for one domain."""

    status: str
    restricted: int
    not_checked: int
    reachable: int

    def details(self) -> dict[str, Any]:
        return {
            "accounts_restricted": self.restricted,
            "accounts_not_checked": self.not_checked,
            "accounts_able_to_run_commands": self.reachable,
            "statement": self.statement(),
        }

    def statement(self) -> str:
        if self.status == STATUS_CONTRADICTED:
            return trn(
                "{n} account that does not administer a database server can run "
                "operating-system commands on it.",
                "{n} accounts that do not administer a database server can run "
                "operating-system commands on it.",
                self.reachable,
            )
        if self.status == STATUS_OBSERVED:
            return trn(
                "{n} account can sign in to a database server without administering "
                "it, and it was checked: it cannot run operating-system commands "
                "there.",
                "All {n} accounts that can sign in to a database server without "
                "administering it were checked and none can run operating-system "
                "commands on it.",
                self.restricted,
            )
        if self.status == STATUS_INCOMPLETE:
            return trn(
                "{n} account that can sign in to a database server was checked and "
                "cannot run operating-system commands on it; the others could not "
                "be checked.",
                "{n} accounts that can sign in to a database server were checked and "
                "cannot run operating-system commands on it; the others could not "
                "be checked.",
                self.restricted,
            )
        return _coverage_statement(self.not_checked)


def build_os_command_control(arrivals: Iterable[MssqlRceArrival]) -> OsCommandControl | None:
    """The positive control's reading, or ``None`` when there is nothing to assess.

    * ``contradicted``: an account that does not administer the server can run
      commands on it (that account's route is drawn in the attack graph);
    * ``observed``: every such account was READ and none can;
    * ``incomplete``: some were read and none can, the rest could not be read;
    * ``not_assessed``: none could be read.

    ``None`` when no account other than the server's administrators can sign in:
    an empty population proves nothing, so the control is not turned green on it.
    """
    population = {(a.host, a.principal): a for a in _non_admin(arrivals)}
    if not population:
        return None
    states = [a.reach.state for a in population.values()]
    reachable = states.count(REACHABLE)
    restricted = states.count(OBSERVED_UNREACHABLE)
    not_checked = states.count(UNKNOWN)
    if reachable:
        status = STATUS_CONTRADICTED
    elif restricted and not not_checked:
        status = STATUS_OBSERVED
    elif restricted:
        status = STATUS_INCOMPLETE
    else:
        status = STATUS_NOT_ASSESSED
    return OsCommandControl(status, restricted, not_checked, reachable)


__all__ = [
    "CONTROL_CATEGORY",
    "CONTROL_KEY",
    "CONTROL_TITLE",
    "MSSQL_RCE_COVERAGE_KEY",
    "MssqlRceArrival",
    "OsCommandControl",
    "REASON_NOT_VISIBLE",
    "build_mssql_rce_coverage",
    "build_os_command_control",
    "merge_mssql_rce_coverage",
]
