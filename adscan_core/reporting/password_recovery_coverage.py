"""How far password recovery got, per domain, derived from the workspace's job store.

The report is written at scan end even when password recovery still runs
(spec 2026-12-09 section 16), so its boundary is declared through the
``resource_coverage`` SSOT, the one derivation the PDF, the LITE report and the
web platform render:

* any job still open for a domain: :data:`REASON_CONTINUES_AFTER_SCAN`, counted
  in the accounts still being recovered ("continues after the assessment; a new
  version of this report states what it recovers");
* none open, but some stopped before every wordlist tier ran:
  :data:`REASON_CONTINUATION_STOPPED` when a person stopped one, otherwise
  :data:`REASON_CONTINUATION_ENDED_EARLY`;
* otherwise nothing: every account was recovered or tried with every tier.

Pure over the job records (``adscan_core.password_recovery_store``), so the
scan's end and the recovery service word the same boundary. A superseded job
(a newer password epoch replaced it) is not counted.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core import password_recovery_store as prs
from adscan_core.reporting.resource_coverage import (
    REASON_CONTINUATION_ENDED_EARLY,
    REASON_CONTINUATION_STOPPED,
    REASON_CONTINUES_AFTER_SCAN,
    STAGE_PASSWORD_RECOVERY,
    build_resource_coverage,
)

#: The reasons this derivation owns. A password recovery entry with another
#: reason (the cracking device was busy during the scan) is never replaced by
#: an empty answer from here.
STORE_REASONS: frozenset[str] = frozenset(
    {REASON_CONTINUES_AFTER_SCAN, REASON_CONTINUATION_STOPPED, REASON_CONTINUATION_ENDED_EARLY}
)
#: ``stop_reason`` of a job a person stopped (``password_recovery.service``).
STOP_BY_PERSON = "stopped_by_person"


def coverage_by_domain(jobs: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, Any] | None]:
    """``{domain: coverage block, or None when nothing is left to state}``.

    Every domain that has a job appears, so a caller can clear an entry this
    derivation wrote earlier once the domain's recovery has settled.
    """
    open_accounts: dict[str, set[str]] = {}
    stopped: dict[str, set[str]] = {}
    by_person: dict[str, bool] = {}
    names: dict[str, str] = {}
    for job in jobs:
        domain = str(job.get("domain") or "").strip()
        account = str(job.get("account") or "").strip().casefold()
        if not domain or not account:
            continue
        key = domain.casefold()
        names.setdefault(key, domain)
        open_accounts.setdefault(key, set())
        stopped.setdefault(key, set())
        state = str(job.get("state") or "")
        if state in prs.OPEN_STATES:
            open_accounts[key].add(account)
        elif state == prs.STATE_STOPPED:
            stopped[key].add(account)
            if str(job.get("stop_reason") or "") == STOP_BY_PERSON:
                by_person[key] = True
    out: dict[str, dict[str, Any] | None] = {}
    for key, domain in names.items():
        still_open = open_accounts[key]
        left = stopped[key] - still_open
        if still_open:
            out[domain] = build_resource_coverage(
                stage=STAGE_PASSWORD_RECOVERY,
                unit="accounts",
                examined=0,
                total=len(still_open),
                reason=REASON_CONTINUES_AFTER_SCAN,
            )
        elif left:
            out[domain] = build_resource_coverage(
                stage=STAGE_PASSWORD_RECOVERY,
                unit="accounts",
                examined=0,
                total=len(left),
                reason=(
                    REASON_CONTINUATION_STOPPED if by_person.get(key) else REASON_CONTINUATION_ENDED_EARLY
                ),
            )
        else:
            out[domain] = None
    return out


def entry_reason(block: Any) -> str:
    """The password recovery stage's reason in a domain's coverage block (``""`` when none)."""
    stages = block.get("stages") if isinstance(block, Mapping) else None
    for item in stages or ():
        if isinstance(item, Mapping) and str(item.get("stage") or "").lower() == STAGE_PASSWORD_RECOVERY:
            return str(item.get("reason") or "").lower()
    return ""


__all__ = ("STORE_REASONS", "coverage_by_domain", "entry_reason")
