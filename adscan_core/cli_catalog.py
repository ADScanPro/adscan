"""Single source of truth for CLI subcommand tier classification.

Used by both the host-side launcher (``adscan_launcher/cli.py``) and the
container-side dispatcher (``adscan.py``) to:

- Render the ``adscan --help`` listing with ``[PRO]`` / ``[LITE]`` badges
  grouped under a "Client Deliverables" category.
- Gate PRO-only commands with the exit-42 protocol (LITE container exits
  42 + JSON; launcher renders the canonical PRO upsell panel).

Keep this module dependency-light — it is imported by both the launcher
(host) and the runtime (container). No heavy imports.
"""

from __future__ import annotations

from typing import Literal

Tier = Literal["LITE", "PRO"]

# Commands that require PRO. Matches the dispatch gate in ``adscan.py``
# and the post-exit-42 upsell in ``adscan_launcher/cli.py``.
#
# PRO-gated commands: ``deliver`` (the full Client Deliverable Kit), and every
# NON-INTERACTIVE entry point: ``ci`` (a whole assessment unattended) and
# ``execute`` (one REPL action from a shell or a script). LITE is
# interactive-only: the LITE user drives ``adscan start``, where every
# ``execute`` verb exists as a REPL command. Gated by module absence like every
# PRO surface: LITE lacks ``adscan_internal.pro`` so ``is_pro()`` is False and
# the dispatch gate returns exit-42.
PRO_ONLY_COMMANDS: frozenset[str] = frozenset({
    "ci",
    "deliver",
    "execute",
    # The engagement ledger (history across runs) is PRO and Enterprise only
    # (engagement-state spec, decision D12a).
    "engagement",
    # Re-verification of findings, attack steps and paths from the ledger is
    # PRO (on demand) and Enterprise (on demand and scheduled), decision D12b.
    "recheck",
    # Resuming the password recovery a scan left (spec 2026-12-09 section 9):
    # the unattended continuation of `ci`. The REPL verb `recover` is Community.
    "recover",
    # The remediation planner's simulation of a set of fixes (spec 2026-11-28
    # remediation planning, decision Q5): an unattended entry point.
    "remediation",
    # The PRO web console on this machine (`adscan web`, design § 6.1).
    "web",
    # The client's Privilege-Tier corrections (REPL `tier`, `adscan execute
    # tier`): PRO and Enterprise, founder decision 2026-12-08.
    "tier",
})

# Commands the container dispatcher runs NON-INTERACTIVELY (it sets
# ``ADSCAN_NONINTERACTIVE`` for them). Every one of them is PRO-only unless it
# is listed in ``NON_INTERACTIVE_EXEMPT`` with the reason; a structural test
# (``tests/unit/launcher/test_non_interactive_commands_are_pro.py``) fails CI
# otherwise, so a new unattended entry point cannot ship in LITE by accident.
NON_INTERACTIVE_COMMANDS: tuple[str, ...] = ("ci", "run", "execute", "doctor", "remediation")
NON_INTERACTIVE_EXEMPT: dict[str, str] = {
    "doctor": "a read-only health check of the install and the lab connection",
    "run": "a plan wrapper whose planned command (ci, deliver, doctor) is gated on its own",
}

# Commands that only READ a workspace, so the launcher runs them without the
# exclusive per-workspace lock (which exists so two WRITERS never share a
# workspace). A command listed here must freeze the workspace it reads ALONGSIDE
# WRITERS (``adscan_core.workspace_freeze.freeze_workspace(root,
# alongside_writers=True)``) before it loads anything: the freeze makes every
# scan-artifact writer decline, the store is read through WAL snapshots, and the
# sealed secret directories stay the writer's. It writes only its own outputs
# (``deliverables/``, ``logs/``) and stamps them with the scan basis it read, so
# a result taken while the scan record changed is never served for the new one.
# ``remediation`` (plan and simulate) is the case that needed it: the platform's
# "Generate plan" failed for the 25-30 minutes a password-recovery continuation
# and its report regeneration held the lock after a scan. Locked by
# ``tests/unit/launcher/test_workspace_reader_commands.py``.
WORKSPACE_READER_COMMANDS: frozenset[str] = frozenset({"remediation"})

# Commands that ship in LITE (operator-facing desk references and the
# free entry points). Used purely for help-listing classification.
LITE_DELIVERABLE_COMMANDS: frozenset[str] = frozenset({
    "cheatsheet",
    "mitre-navigator",
})

# All commands that belong to the "Client Deliverables" help category, in
# the order they should be displayed. This tuple's only job is a stable
# display order; the LITE-vs-PRO grouping in the launcher help is derived
# from ``tier_for_command`` at render time, not from this ordering.
DELIVERABLE_COMMAND_ORDER: tuple[str, ...] = (
    "deliver",
    "cheatsheet",
    "mitre-navigator",
)


def tier_for_command(command: str) -> Tier:
    """Return the tier badge for ``command``.

    Defaults to ``"LITE"`` for any command not explicitly listed as PRO.
    """
    return "PRO" if command in PRO_ONLY_COMMANDS else "LITE"


def is_pro_only(command: str) -> bool:
    """Return ``True`` when ``command`` is gated to the PRO tier."""
    return command in PRO_ONLY_COMMANDS


__all__ = (
    "Tier",
    "PRO_ONLY_COMMANDS",
    "NON_INTERACTIVE_COMMANDS",
    "NON_INTERACTIVE_EXEMPT",
    "WORKSPACE_READER_COMMANDS",
    "LITE_DELIVERABLE_COMMANDS",
    "DELIVERABLE_COMMAND_ORDER",
    "tier_for_command",
    "is_pro_only",
)
