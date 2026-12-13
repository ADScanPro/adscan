"""Engine side of the "Accounts and privileges" switches (account effects).

The policy decision is made before the attack phase
(:mod:`adscan_core.scan_policy.account_effects`, read through the resolved
policy). This module is what an executor calls at the moment a step would
produce one of the effects:

* :func:`effect_for_new_admin_account` tells which effect a NEW administrator
  account on ``host`` is, from the domain-controller set (directory data, the
  DC-set SSOT ``resolve_domain_controllers``): on a domain controller it is a
  temporary Tier 0 account, elsewhere a local administrator.
* :func:`group_is_tier0` tells whether a group is Tier 0 from the stamped
  privilege tier or ``adminCount`` (directory data, never a name).
* :func:`account_effect_permitted` answers the policy, prints one line the first
  time a switch keeps a step from running, records the refusal for the
  disclosure and, when asked, marks the current attack step not executed with
  the switch's own reason.
* :func:`record_protected_group_residue` lists, for manual cleanup, what SDProp
  leaves on an existing account added to a protected group.

Nothing here re-checks reversibility: the switch already carries that answer.
"""

from __future__ import annotations

from typing import Any, Mapping

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info, print_info_debug
from adscan_core.scan_policy.account_effects import (
    ACCOUNT_EFFECTS_BY_KEY,
    EFFECT_CREATE_LOCAL_ADMIN,
    EFFECT_CREATE_TIER0_ACCOUNT,
)
from adscan_internal.rich_output import mark_sensitive

#: Shell attribute: refusals recorded this session, for the disclosure.
_SHELL_REFUSALS_ATTR = "_account_effect_refusals"
#: Shell attribute: effects already announced as run without a revert path.
_SHELL_ANNOUNCED_ATTR = "_account_effect_announced"


def host_is_domain_controller(shell: Any, domain: str, host: str) -> bool | None:
    """Whether ``host`` aliases a domain controller of ``domain``; ``None`` when unknown."""
    try:
        from adscan_internal.models.domain import resolve_domain_controllers  # noqa: PLC0415

        domains_data = getattr(shell, "domains_data", None)
        data = domains_data.get(domain) if isinstance(domains_data, Mapping) else None
        if not isinstance(data, Mapping) or not str(host or "").strip():
            return None
        controllers = resolve_domain_controllers(dict(data))
        return controllers._record_for_host(host) is not None  # noqa: SLF001
    except Exception as exc:  # noqa: BLE001 - unknown, the caller decides
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def effect_for_new_admin_account(*, is_domain_controller: bool) -> str:
    """The effect a NEW administrator account produces on a DC or on a member.

    A local account cannot exist on a domain controller: an account created
    there is a domain account, and as an administrator of a domain controller
    it holds Tier 0 control. So a domain controller target (or a domain-wide
    elevation) is a temporary Tier 0 account; anything else is a local
    administrator of a member.
    """
    return EFFECT_CREATE_TIER0_ACCOUNT if is_domain_controller else EFFECT_CREATE_LOCAL_ADMIN


def node_is_tier0(node: Mapping[str, Any] | None) -> bool:
    """Tier 0 from a graph node's stamped privilege tier, else its ``adminCount``."""
    if not isinstance(node, Mapping):
        return False
    try:
        from adscan_internal.services.compromise_class import (  # noqa: PLC0415
            node_is_tier0_by_stamped_label,
        )

        if node_is_tier0_by_stamped_label(node):
            return True
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    return bool(props.get("admincount") or props.get("adminCount"))


def group_is_tier0(shell: Any, domain: str, group: str) -> bool:
    """Whether the group labelled ``group`` in ``domain`` is Tier 0 (directory data)."""
    try:
        from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
            get_node_by_label,
        )

        return node_is_tier0(get_node_by_label(shell, domain, label=group))
    except Exception as exc:  # noqa: BLE001 - an unreadable graph: not known Tier 0
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _record(shell: Any, attr: str, entry: Any) -> bool:
    """Append ``entry`` to a shell list; True when it is the first of its effect."""
    items = getattr(shell, attr, None)
    if not isinstance(items, list):
        items = []
        try:
            setattr(shell, attr, items)
        except Exception:  # noqa: BLE001
            pass
    effect = entry.get("effect") if isinstance(entry, dict) else entry
    first = not any(
        (i.get("effect") if isinstance(i, dict) else i) == effect for i in items
    )
    items.append(entry)
    return first


def account_effect_permitted(
    shell: Any,
    effect: str,
    *,
    domain: str = "",
    target: str = "",
    surface: str = "attack_path",
    check_id: str = "",
    mark_step: bool = True,
) -> bool:
    """Whether a step that would produce ``effect`` runs under the active policy.

    Without a policy it runs, as before. When the switch is off the step must
    perform nothing: one line names the switch, the refusal is
    recorded for the disclosure, and with ``mark_step`` the current attack step
    is marked not executed with the switch's reason. When the user turned the
    switch on although no known account can undo the change, it runs and says
    once that the change will be listed for manual cleanup if it is not undone.
    Never raises: an unreadable policy runs the step as before.
    """
    definition = ACCOUNT_EFFECTS_BY_KEY.get(str(effect or ""))
    if definition is None:
        return True
    try:
        from adscan_core.scan_policy import gate  # noqa: PLC0415

        policy = gate.active_policy(shell)
        reader = getattr(policy, "account_effect", None)
        decision = reader(definition.key) if callable(reader) else None
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return True
    if decision is None:
        return True
    if decision.enabled:
        if decision.enabled_without_revert_path and _record(
            shell, _SHELL_ANNOUNCED_ATTR, definition.key
        ):
            print_info(
                f"{definition.label}: turned on in the scan policy. A change no account "
                "can undo is listed in the report with the steps to remove it."
            )
        return True
    _record(
        shell,
        _SHELL_REFUSALS_ATTR,
        {"effect": definition.key, "domain": str(domain or ""), "target": str(target or ""),
         "surface": surface, "basis": decision.basis},
    )
    print_info(f"Not executed, the scan policy setting is off: {definition.label}.")
    print_info_debug(
        f"account-effect refused effect={definition.key} basis={decision.basis} "
        f"domain={mark_sensitive(domain, 'domain')} target={mark_sensitive(target, 'user')}"
    )
    if mark_step:
        from adscan_internal.services.scan_policy_enforcement import (  # noqa: PLC0415
            mark_step_not_executed,
        )

        mark_step_not_executed(
            shell,
            check_id=str(check_id or definition.key),
            reason=definition.reason,
        )
    return False


def note_step_not_executed(
    shell: Any,
    domain: str,
    *,
    from_label: str,
    relation: str,
    to_label: str,
    effect: str,
) -> None:
    """Record on a step's edge that a switch kept it from running (left not run).

    For a branch that returns before the step starts, where the executor's
    not-executed marker is not consumed. The reason is the switch's own, worded
    in ``DECLINED_REASONS``. Never raises.
    """
    definition = ACCOUNT_EFFECTS_BY_KEY.get(str(effect or ""))
    if definition is None or not from_label or not to_label:
        return
    try:
        from adscan_core.reporting.attack_path_execution_events import (  # noqa: PLC0415
            NOT_EXECUTED_REASON_KEY,
        )
        from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
            update_edge_status_by_labels,
        )

        update_edge_status_by_labels(
            shell,
            domain,
            from_label=from_label,
            relation=relation,
            to_label=to_label,
            status="theoretical",
            notes={NOT_EXECUTED_REASON_KEY: definition.reason, "account_effect": definition.key},
        )
    except Exception as exc:  # noqa: BLE001 - the refusal itself already happened
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def account_effect_refusals(shell: Any) -> list[dict[str, Any]]:
    """Steps a switch kept from running this session (for the disclosure)."""
    items = getattr(shell, _SHELL_REFUSALS_ATTR, None)
    return [dict(i) for i in items if isinstance(i, dict)] if isinstance(items, list) else []


def record_protected_group_residue(
    shell: Any,
    *,
    domain: str,
    member: str,
    group: str,
    member_dn: str = "",
) -> str | None:
    """List SDProp's residue on ``member`` for manual cleanup; the ledger id or ``None``.

    Adding an existing account to a group protected by AdminSDHolder makes SDProp
    (every 60 minutes on the PDC emulator) set ``adminCount=1`` on the account,
    replace its access list with the AdminSDHolder template and turn inheritance
    off. Removing the membership later leaves both in place: nothing in Windows
    restores them. ADscan cannot tell, from the client's side, whether SDProp ran
    while the account was a member, so the entry is always listed, worded as a
    check, with the exact commands to clear it. Never raises.
    """
    from adscan_internal.services import cleanup_taxonomy as _tax  # noqa: PLC0415
    from adscan_internal.services.ledger_guard import ledger_or_warn  # noqa: PLC0415

    ledger = ledger_or_warn(shell)
    if ledger is None:
        return None
    target = str(member or "").strip()
    try:
        change_id = ledger.register_change(
            kind=_tax.KIND_PROTECTED_GROUP_RESIDUE,
            domain=domain,
            target=target,
            detail={
                "target_domain": domain,
                "target_object": target,
                "member": target,
                "group": str(group or ""),
                "target_dn": str(member_dn or ""),
            },
            method="Existing account added to a protected (Tier 0) group",
        )
        ledger.mark_manual_required(
            change_id,
            reason=_tax.MANUAL_REASON_NOT_ATTEMPTED,
            remediation_command=_tax.protected_group_residue_remediation(target, group),
            remediation_object_dn=str(member_dn or target),
        )
        return change_id
    except Exception as exc:  # noqa: BLE001 - the membership itself stays ledgered
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


__all__ = (
    "account_effect_permitted",
    "account_effect_refusals",
    "effect_for_new_admin_account",
    "group_is_tier0",
    "host_is_domain_controller",
    "node_is_tier0",
    "note_step_not_executed",
    "record_protected_group_residue",
)
