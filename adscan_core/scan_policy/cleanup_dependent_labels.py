"""The step chips of a step left out for want of a cleanup account, marked for translation.

Part of the :mod:`adscan_core.scan_policy.cleanup_dependent` SSOT. These are
the only sentences of that cause a client document prints (beside a not-run
step of a route, and as the route-gap reason), so they live in a module the
report-language guards scan and carry a translation in every report language.
Fixed per cause on purpose: the per-check detail (which right, where) is
operator and web copy, worded in :mod:`adscan_core.scan_policy.cleanup_dependent`.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import gettext_noop

#: No cleanup account was supplied for the run.
NO_ACCOUNT_STEP_LABEL = gettext_noop(
    "Not executed: undoing its change needs a cleanup account, and none was supplied "
    "for this scan."
)
#: A cleanup account was supplied and checked, and it was not confirmed to hold the right.
RIGHT_NOT_CONFIRMED_STEP_LABEL = gettext_noop(
    "Not executed: the cleanup account supplied was not confirmed to hold the right "
    "that undoes its change."
)
#: A cleanup account was supplied; whether it holds the right was not established yet.
NOT_YET_CONFIRMED_STEP_LABEL = gettext_noop(
    "Not executed: the cleanup account supplied was not yet confirmed to hold the "
    "right that undoes its change."
)
#: A policy read without a run: the condition, not a fact about a scan.
POLICY_VIEW_STEP_LABEL = gettext_noop(
    "Runs only when the scan has a cleanup account confirmed to undo its change."
)

__all__ = (
    "NOT_YET_CONFIRMED_STEP_LABEL",
    "NO_ACCOUNT_STEP_LABEL",
    "POLICY_VIEW_STEP_LABEL",
    "RIGHT_NOT_CONFIRMED_STEP_LABEL",
)
