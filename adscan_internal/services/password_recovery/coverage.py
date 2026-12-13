"""Declare how far the workspace's password recovery got, in the report (spec 2026-12-09 section 16).

The report is never held for password recovery. A scan whose long cracks went
to the recovery service declares, at its end, that recovery continues for the
accounts still open; the service declares the new boundary each time it holds
the workspace's history after a pass, so the next report version (issued when
every job settled) states what was recovered and what was not tried. Both go
through :func:`declare_store_coverage`, which derives the block from the job
store (``adscan_core.reporting.password_recovery_coverage``) and writes it
through the one ``resource_coverage`` writer.
"""

from __future__ import annotations

from typing import Any

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug


def declare_store_coverage(shell: Any) -> int:
    """Write the password recovery boundary of every domain the job store holds.

    A domain whose recovery settled has its entry cleared, but only an entry
    this derivation owns (a scan's "the cracking device was busy" entry is
    left as it is). Returns how many domains were written. Never raises.
    """
    try:
        from adscan_core.reporting.password_recovery_coverage import (  # noqa: PLC0415
            STORE_REASONS,
            coverage_by_domain,
            entry_reason,
        )
        from adscan_core.reporting.resource_coverage import (  # noqa: PLC0415
            STAGE_PASSWORD_RECOVERY,
        )
        from adscan_core.reporting.technical_report import (  # noqa: PLC0415
            read_resource_coverage,
        )
        from adscan_internal.services.password_recovery.routing import store_for  # noqa: PLC0415
        from adscan_internal.services.resource_coverage_recorder import (  # noqa: PLC0415
            record_stage_coverage,
        )

        store = store_for(shell)
        if store is None:
            return 0
        written = 0
        for domain, block in coverage_by_domain(store.iter_jobs()).items():
            if block is None:
                if entry_reason(read_resource_coverage(shell, domain)) not in STORE_REASONS:
                    continue
                block = {}
            record_stage_coverage(shell, domain, block, replace_stage=STAGE_PASSWORD_RECOVERY)
            written += 1
        print_info_debug(f"password-recovery: coverage declared for {written} domain(s)")
        return written
    except Exception as exc:  # noqa: BLE001 - declaring a boundary never fails the caller
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


__all__ = ("declare_store_coverage",)
