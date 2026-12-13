"""The client's tier corrections as the report states them.

Reads the per-domain ``tier_overrides`` block of ``technical_report.json``
(written from the attack graph by the findings sync, see
``technical_report.record_tier_overrides``) and returns the rows the PDF shows
in its tiering methodology: which tier the client assigned to which object,
what ADscan had assessed, who set it, when and why; and which corrections the
build did not apply, with the reason. Dependency-light: the tier wording comes
from an injected label function (the engine's ``privilege_tier_label``), so
this module never imports the engine.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop

_REFUSED_REASON: dict[str, str] = {
    "locked_tier0": gettext_noop(
        "Tier 0 read directly from your directory; a correction cannot move it."
    ),
    "broad_identity": gettext_noop(
        "Every account or computer of the domain belongs to it, so its tier cannot be re-assigned."
    ),
    "builtin_locked": gettext_noop(
        "A built-in Tier 0 object of Active Directory; its tier cannot be lowered."
    ),
    "group_floor": gettext_noop(
        "It holds this tier through a group it belongs to; remove it from that group to change its tier."
    ),
    "control_locked": gettext_noop(
        "It administers or controls a Tier 0 asset; remove that access to change its tier."
    ),
}
_UNMATCHED_REASON = gettext_noop("No object of this name was found in the directory read by this scan.")


def _object_label(entry: Mapping[str, Any]) -> str:
    name = str(entry.get("name") or "").strip()
    domain = str(entry.get("domain") or "").strip().lower()
    if name and domain and "@" not in name:
        return f"{name}@{domain}"
    return name or str(entry.get("label") or "")


def _date(value: Any) -> str:
    text = str(value or "").strip()
    return text[:10] if len(text) >= 10 else text


def tier_override_rows(
    domain_entries: Iterable[Any], *, tier_label: Callable[[str], str]
) -> dict[str, list[dict[str, str]]]:
    """``{"applied": [...], "not_applied": [...]}`` across every domain.

    Each applied row: ``object``, ``tier`` (label), ``assessed`` (label of the
    engine's own verdict, empty when it had none), ``set_by``, ``set_at``
    (date), ``reason``. Each not-applied row: ``object``, ``tier`` and
    ``why``. Both empty when no domain recorded a correction.
    """
    applied: list[dict[str, str]] = []
    not_applied: list[dict[str, str]] = []
    for entry in domain_entries or ():
        if not isinstance(entry, Mapping):
            continue
        block = entry.get("tier_overrides")
        if not isinstance(block, Mapping):
            continue
        for row in block.get("applied") or ():
            if not isinstance(row, Mapping):
                continue
            engine_tier = str(row.get("engine_tier") or "")
            applied.append(
                {
                    "object": _object_label(row),
                    "tier": tier_label(str(row.get("tier") or "")),
                    "assessed": tier_label(engine_tier) if engine_tier else "",
                    "set_by": str(row.get("set_by") or ""),
                    "set_at": _date(row.get("set_at")),
                    "reason": str(row.get("reason") or ""),
                }
            )
        for key, rows in (("refused", block.get("refused")), ("unmatched", block.get("unmatched"))):
            for row in rows or ():
                if not isinstance(row, Mapping):
                    continue
                why = (
                    _REFUSED_REASON.get(str(row.get("refused_reason") or ""), "")
                    if key == "refused"
                    else _UNMATCHED_REASON
                )
                not_applied.append(
                    {
                        "object": _object_label(row),
                        "tier": tier_label(str(row.get("tier") or "")),
                        "why": gettext(why) if why else "",
                    }
                )
    applied.sort(key=lambda r: r["object"].lower())
    not_applied.sort(key=lambda r: r["object"].lower())
    return {"applied": applied, "not_applied": not_applied}


__all__ = ("tier_override_rows",)
