"""The scan-policy comparison: one cell per (policy, row), worded once.

The New scan page of the web console compares the built-in policies side by side
in six rows (changes in your directory, steps that need a cleanup account,
password attempts, makes other systems authenticate to the scanner, pace, who
decides each attack step). The same table is printed by the public site (through
``scripts/export_policy_matrix.py``) and the README (through
``scripts/sync_technique_count.py``), so its cells are derived HERE, from the
resolved policy and its safety summary, and nowhere else.

The console still derives them in TypeScript
(``adscan_web/frontend/lib/scan-policy-matrix.ts``) from the same served
figures. Until it renders these cells instead, the two derivations are held
together by a shared fixture: ``scripts/export_policy_summary_fixture.py``
writes this module's cells next to the inputs the console receives,
``adscan_web/frontend/__tests__/scan-policy-matrix.test.ts`` asserts its own
cells equal them, and ``tests/unit/scan_policy/test_summary_units.py`` fails
when the fixture is stale. Nothing here states a guarantee of its own: a cell reads "None" only when
the figure behind it is zero.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from adscan_core.scan_policy.cleanup_dependent import CELL_LISTED, CELL_NONE, policy_cleanup_cell
from adscan_core.scan_policy.model import GROUP_ATTACK_STEPS, GROUP_VULNERABILITIES
from adscan_core.scan_policy.policy import (
    BASE_AUDIT,
    BASE_LAB_CTF,
    BASE_PRODUCTION_SENSITIVE,
    BUILTIN_LABELS,
    EXECUTION_ATTENDED,
    ScanPolicyDefinition,
    builtin_definition,
    effective_execution_mode,
    effective_pacing,
)
from adscan_core.scan_policy.registry import CheckRegistry, load_registry
from adscan_core.scan_policy.resolve import (
    ResolvedScanPolicy,
    RevertPermissionContext,
    resolve_policy,
)
from adscan_core.scan_policy.execution import INTERACTIVE_STEPS_CONFIRMED
from adscan_core.scan_policy.model import (
    ENV_MANUAL_CLEANUP,
    ENV_NOT_REVERSIBLE,
    ENV_REVERTED_AT_EXIT,
    ENV_REVERTED_AUTO,
    ENV_REVERTED_WHEN_PERMITTED,
)
from adscan_core.scan_policy.summary import (
    attack_steps_and_checks,
    build_policy_safety_summary,
    environment_change_note,
)

#: The ways a writing check's change is undone, as ``by_group`` counts them.
WRITE_OUTCOME_KINDS: tuple[str, ...] = (
    ENV_REVERTED_AUTO,
    ENV_REVERTED_AT_EXIT,
    ENV_REVERTED_WHEN_PERMITTED,
    ENV_MANUAL_CLEANUP,
    ENV_NOT_REVERSIBLE,
)

#: Cell tones, from reassuring to alarming. ``neutral`` states a fact.
TONE_GOOD = "good"
TONE_CAUTION = "caution"
TONE_DANGER = "danger"
TONE_NEUTRAL = "neutral"
TONES: tuple[str, ...] = (TONE_GOOD, TONE_CAUTION, TONE_DANGER, TONE_NEUTRAL)

ROW_DIRECTORY = "directory"
ROW_CLEANUP = "cleanup"
ROW_PASSWORDS = "passwords"
ROW_AUTHENTICATE = "authenticate"
ROW_PACE = "pace"
ROW_DECIDES = "decides"

#: The rows, in the order the console prints them, with their labels.
COMPARISON_ROWS: tuple[tuple[str, str], ...] = (
    (ROW_DIRECTORY, "Changes in your directory"),
    (ROW_CLEANUP, "Steps that need a cleanup account"),
    # Every password attempt the scan sends passes the lockout guard; the cell
    # says whether any can still count toward lockout (the engine's two cases).
    (ROW_PASSWORDS, "Password attempts"),
    (ROW_AUTHENTICATE, "Makes other systems authenticate to the scanner"),
    (ROW_PACE, "Pace"),
    (ROW_DECIDES, "Who decides each attack step"),
)
ROW_KEYS: tuple[str, ...] = tuple(key for key, _ in COMPARISON_ROWS)

#: The built-ins, narrowest first, so the table reads from least to most the
#: scanner does (the console's column order).
BUILTIN_COMPARISON_ORDER: tuple[str, ...] = (
    BASE_PRODUCTION_SENSITIVE,
    BASE_AUDIT,
    BASE_LAB_CTF,
)


@dataclass(frozen=True)
class ComparisonCell:
    """One cell: a short value, an optional quieter note, and a tone."""

    value: str
    tone: str
    note: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"value": self.value, "note": self.note, "tone": self.tone}


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _group_figures(summary: Mapping[str, Any]) -> tuple[dict[str, int], dict[str, int]]:
    """Attack steps' and vulnerability checks' figures, from ``by_group`` or the flat fields.

    Mirrors ``policyGroupFigures`` in ``adscan_web/frontend/lib/scan-policy.ts``.
    """
    by_group = summary.get("by_group")
    if isinstance(by_group, Mapping) and by_group:
        steps = by_group.get(GROUP_ATTACK_STEPS) or {}
        vulns = by_group.get(GROUP_VULNERABILITIES) or {}
        keys = ("writes", "not_reversible", "password_attempts", "lockout_possible", "interference")
        return (
            {k: _int(steps.get(k)) for k in keys},
            {k: _int(vulns.get(k)) for k in keys},
        )
    writes = summary.get("writes") or {}
    auth = summary.get("authentication_attempts") or {}
    interference = summary.get("service_interference") or {}
    steps = {
        "writes": _int(writes.get("total")),
        "not_reversible": _int(writes.get("not_reversible")),
        "password_attempts": _int(auth.get("bounded")) + _int(auth.get("possible")),
        "lockout_possible": _int(auth.get("possible")),
        "interference": _int(interference.get("transient")),
    }
    return steps, dict.fromkeys(steps, 0)


def _cleanup_cell(cell: Mapping[str, Any] | None) -> ComparisonCell | None:
    if not cell:
        return None
    state = cell.get("state")
    tone = TONE_GOOD if state == CELL_NONE else TONE_CAUTION if state == CELL_LISTED else TONE_NEUTRAL
    return ComparisonCell(value=str(cell.get("value") or ""), note=str(cell.get("note") or ""), tone=tone)


def _write_outcomes(summary: Mapping[str, Any]) -> dict[str, int]:
    """How many writing attack steps and vulnerability checks undo their change each way.

    In the unit of the cell's value (the two groups of ``by_group``). A summary
    whose groups predate the per-outcome figures falls back to its flat
    ``writes`` counts.
    """
    by_group = summary.get("by_group")
    groups = (
        [by_group.get(GROUP_ATTACK_STEPS) or {}, by_group.get(GROUP_VULNERABILITIES) or {}]
        if isinstance(by_group, Mapping) and by_group
        else []
    )
    counts: dict[str, int] = {}
    for kind in WRITE_OUTCOME_KINDS:
        if groups and all(kind in group for group in groups):
            counts[kind] = sum(_int(group.get(kind)) for group in groups)
        else:
            counts[kind] = _int((summary.get("writes") or {}).get(kind))
    return counts


def _directory_cell(summary: Mapping[str, Any]) -> ComparisonCell:
    steps, vulns = _group_figures(summary)
    if steps["writes"] + vulns["writes"] == 0:
        return ComparisonCell(value="None", tone=TONE_GOOD)
    value = attack_steps_and_checks(steps["writes"], vulns["writes"])
    # Every way the changes are undone, in the summary statement's own words.
    note = environment_change_note(_write_outcomes(summary))
    lost = steps["not_reversible"] + vulns["not_reversible"] > 0
    return ComparisonCell(value=value, note=note, tone=TONE_DANGER if lost else TONE_CAUTION)


def _passwords_cell(summary: Mapping[str, Any]) -> ComparisonCell:
    steps, vulns = _group_figures(summary)
    if steps["password_attempts"] + vulns["password_attempts"] == 0:
        return ComparisonCell(value="None", tone=TONE_GOOD)
    if steps["lockout_possible"] + vulns["lockout_possible"] > 0:
        possible = attack_steps_and_checks(steps["lockout_possible"], vulns["lockout_possible"])
        note = f"{possible} can count toward account lockout"
    else:
        note = "Limited by a lockout guard"
    return ComparisonCell(
        value=attack_steps_and_checks(steps["password_attempts"], vulns["password_attempts"]),
        note=note,
        tone=TONE_CAUTION,
    )


def _authenticate_cell(summary: Mapping[str, Any]) -> ComparisonCell:
    steps, vulns = _group_figures(summary)
    if steps["interference"] + vulns["interference"] == 0:
        return ComparisonCell(value="No", tone=TONE_GOOD)
    return ComparisonCell(
        value=attack_steps_and_checks(steps["interference"], vulns["interference"]),
        tone=TONE_CAUTION,
    )


def comparison_cells(
    *,
    safety_summary: Mapping[str, Any] | None,
    cleanup_cell: Mapping[str, Any] | None,
    pacing_level: str | None,
    execution_mode: str | None,
) -> dict[str, ComparisonCell | None]:
    """Every row's cell from the figures the console is served for one policy.

    Args:
        safety_summary: :func:`build_policy_safety_summary` of the policy.
        cleanup_cell: :func:`policy_cleanup_cell` of the policy, resolved in the
            run context the table describes.
        pacing_level: The resolved pace level (``polite``), or ``None``.
        execution_mode: ``attended`` or ``unattended``, or ``None``.

    Returns:
        ``{row: cell}`` for every key of :data:`ROW_KEYS`; a cell is ``None``
        where the input it needs is absent (the console prints "Not reported").
    """
    cells: dict[str, ComparisonCell | None] = dict.fromkeys(ROW_KEYS)
    cells[ROW_CLEANUP] = _cleanup_cell(cleanup_cell)
    if pacing_level:
        level = str(pacing_level)
        cells[ROW_PACE] = ComparisonCell(value=level[:1].upper() + level[1:], tone=TONE_NEUTRAL)
    if execution_mode:
        attended = execution_mode == EXECUTION_ATTENDED
        cells[ROW_DECIDES] = ComparisonCell(
            value="An operator approves each step" if attended else "Automatic",
            # Automatic is the policy's mode for an unattended run; an
            # interactive scan still confirms each step (``execution``).
            note="" if attended else INTERACTIVE_STEPS_CONFIRMED,
            tone=TONE_NEUTRAL,
        )
    if safety_summary:
        cells[ROW_DIRECTORY] = _directory_cell(safety_summary)
        cells[ROW_PASSWORDS] = _passwords_cell(safety_summary)
        cells[ROW_AUTHENTICATE] = _authenticate_cell(safety_summary)
    return cells


def resolved_pacing_level(definition: ScanPolicyDefinition) -> str | None:
    """The pace level a policy runs at (the console's ``pacing_view.level``), or ``None``."""
    pace = effective_pacing(definition)
    if not pace:
        return None
    from adscan_core.scan_pacing import parse_pacing_request, resolve_pacing  # noqa: PLC0415

    return resolve_pacing(parse_pacing_request(pace, source="policy"), env={}).level.value


def policy_comparison_cells(
    resolved: ResolvedScanPolicy,
    registry: CheckRegistry | None = None,
    *,
    cleanup_resolved: ResolvedScanPolicy | None = None,
) -> dict[str, ComparisonCell | None]:
    """The cells of one resolved policy.

    ``cleanup_resolved`` is the same policy resolved in the run context of the
    form (a cleanup account supplied, or validated with the rights it holds).
    Every figure row reads it when given, not only the cleanup row: the steps
    a cleanup account unlocks run in that scan and change the directory, so
    Audit's "Changes in your directory" read 21 attack steps beside a validated
    cleanup account under which the scan ran 74 of 82 (release gate
    2026-11-30). Without a run context the cells describe the policy on its own
    (``resolved``), and the cleanup row states what waits for an account.
    """
    reg = registry or load_registry()
    definition = resolved.definition
    context = cleanup_resolved or resolved
    return comparison_cells(
        safety_summary=build_policy_safety_summary(context, reg),
        cleanup_cell=policy_cleanup_cell(context, reg),
        pacing_level=resolved_pacing_level(definition),
        execution_mode=effective_execution_mode(definition),
    )


#: The comparison's column for Audit when the scan supplies a cleanup account.
AUDIT_WITH_CLEANUP_ACCOUNT = "audit_cleanup_account"


def builtin_comparison(
    registry: CheckRegistry | None = None, *, with_audit_cleanup_account: bool = False
) -> dict[str, Any]:
    """The comparison of the built-in policies, JSON-ready.

    Args:
        registry: The check registry (default: the shipped one).
        with_audit_cleanup_account: Also give Audit's column as the console
            shows it when the scan supplies a cleanup account (key
            :data:`AUDIT_WITH_CLEANUP_ACCOUNT`), after Audit's own.

    Returns:
        ``{"rows": [{key, label}], "columns": [...], "labels": {column: name},
        "cells": {column: {row: {value, note, tone} | None}}}``.
    """
    reg = registry or load_registry()
    columns: list[str] = []
    labels: dict[str, str] = {}
    cells: dict[str, dict[str, Any]] = {}
    for base in BUILTIN_COMPARISON_ORDER:
        resolved = resolve_policy(builtin_definition(base), reg)
        variants: list[tuple[str, ResolvedScanPolicy | None]] = [(base, None)]
        if with_audit_cleanup_account and base == BASE_AUDIT:
            variants.append(
                (
                    AUDIT_WITH_CLEANUP_ACCOUNT,
                    resolve_policy(
                        builtin_definition(base),
                        reg,
                        revert_permission=RevertPermissionContext(cleanup_account_supplied=True),
                    ),
                )
            )
        for column, context in variants:
            columns.append(column)
            labels[column] = BUILTIN_LABELS[base]
            row_cells = policy_comparison_cells(resolved, reg, cleanup_resolved=context)
            cells[column] = {
                key: (cell.to_dict() if cell is not None else None) for key, cell in row_cells.items()
            }
    return {
        "rows": [{"key": key, "label": label} for key, label in COMPARISON_ROWS],
        "columns": columns,
        "labels": labels,
        "cells": cells,
    }


def render_comparison_markdown(comparison: Mapping[str, Any]) -> str:
    """The comparison as a Markdown table: a column per policy, a row per row.

    A cell is its value, then its note when it has one; "Not reported" when the
    cell is absent, as the console prints it.
    """
    columns = list(comparison["columns"])
    labels = comparison["labels"]

    def _escape(text: str) -> str:
        return text.replace("|", "\\|")

    lines = [
        "| | " + " | ".join(_escape(labels[c]) for c in columns) + " |",
        "|---|" + "---|" * len(columns),
    ]
    for row in comparison["rows"]:
        rendered = []
        for column in columns:
            cell = comparison["cells"][column].get(row["key"])
            if not cell:
                rendered.append("Not reported")
                continue
            text = cell["value"]
            if cell.get("note"):
                text = f"{text}<br>{cell['note']}"
            rendered.append(_escape(text))
        lines.append(f"| {_escape(row['label'])} | " + " | ".join(rendered) + " |")
    return "\n".join(lines)


__all__ = (
    "AUDIT_WITH_CLEANUP_ACCOUNT",
    "BUILTIN_COMPARISON_ORDER",
    "COMPARISON_ROWS",
    "ComparisonCell",
    "ROW_KEYS",
    "TONES",
    "builtin_comparison",
    "comparison_cells",
    "policy_comparison_cells",
    "render_comparison_markdown",
    "resolved_pacing_level",
)
