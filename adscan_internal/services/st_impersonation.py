"""The ONE selector of the principal a service-ticket step impersonates.

Every step that requests a service ticket on behalf of someone else goes through
:func:`select_st_impersonation_principal`: constrained delegation with and
without protocol transition (``AllowedToDelegate``), resource-based constrained
delegation (``AllowedToAct``), ``SPNJack`` and the NTLMv1 relay that ends in
RBCD (``Ntlmv1RelayRBCD``). Founder decision, 2026-11-24.

What the ticket is worth depends on the target:

* a **writable domain controller**: the route owns the DC's machine account, so
  the default impersonated principal is the DC's OWN machine account (it always
  network-logs-on to itself and holds replication rights). When that account is
  not eligible, an eligible Domain Admin is used instead.
* a **member computer**: local admin through a Domain Admin's ticket, so the
  default is an eligible Domain Admin (the host's own machine account gives no
  session on itself worth the route).

Eligibility is the same for every candidate, the DC machine account included:
not marked "sensitive and cannot be delegated" (``NOT_DELEGATED``), not a member
of Protected Users, not already denied a network logon on this host (the cached
logon-denied set the caller passes as ``excluded``), and never the client's
cleanup account.

A run with no operator takes the first eligible principal. An operator keeps the
choice, and the selection records both the drawn default and what was chosen so
the route can say who acted. When nothing is eligible the selection carries no
principal and a precise reason: a step never guesses a name.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

from dataclasses import dataclass
from typing import Any

from adscan_internal import telemetry
from adscan_internal.rich_output import mark_sensitive, print_exception, print_info_debug

#: The impersonated principal is the target domain controller's own machine account.
KIND_DC_MACHINE_ACCOUNT = "dc_machine_account"
#: The impersonated principal is a Domain Admin.
KIND_DOMAIN_ADMIN = "domain_admin"
#: The operator typed a principal that is in neither list.
KIND_OPERATOR_SPECIFIED = "operator_specified"

#: Attribute the last selection is left under on the shell, for the step that
#: records who acted.
LAST_SELECTION_ATTR = "_last_st_impersonation"

_LOGON_DENIED_REASON = "target denied this principal a network logon (cached)"
_SENSITIVE_REASON = "account is sensitive and cannot be delegated"
_PROTECTED_USERS_REASON = "member of Protected Users"
_CLEANUP_REASON = "cleanup account, reserved for undoing ADscan's changes"


@dataclass(frozen=True)
class ImpersonationSelection:
    """Who a service-ticket step impersonates, and how that was decided."""

    #: The principal to impersonate, or ``None`` when nothing is eligible or the
    #: operator cancelled.
    principal: str | None
    #: The principal the route draws by default for this target (the first
    #: eligible one), or ``None`` when nothing is eligible.
    default_principal: str | None = None
    #: One of the ``KIND_*`` values, or "" without a principal.
    kind: str = ""
    #: True when an operator picked a principal other than the default.
    operator_choice: bool = False
    #: Why there is no principal (an operator-facing sentence), else "".
    reason: str = ""
    #: The target's machine account, when it was ineligible: why.
    dc_account_excluded: tuple[str, ...] = ()

    def as_notes(self) -> dict[str, Any]:
        """The selection as step notes (who acted, and whether it was the default)."""
        if not self.principal:
            return {}
        return {
            "impersonated": self.principal,
            "impersonated_kind": self.kind,
            "impersonated_default": self.default_principal or "",
            "impersonated_by_operator_choice": bool(self.operator_choice),
        }


def _bare(value: str) -> str:
    v = str(value or "").strip().lower()
    if "\\" in v:
        v = v.rsplit("\\", 1)[-1]
    if "@" in v:
        v = v.split("@", 1)[0]
    return v.strip()


def dc_machine_account_exclusions(
    shell: Any, *, domain: str, samname: str, excluded: set[str] | None
) -> list[str]:
    """Why the target's machine account may not be impersonated ([] when it may).

    The same four filters a Domain Admin candidate passes. Each lookup is
    best-effort: a filter whose data cannot be read excludes nothing (the
    logon-denied retry loop is the ground truth that follows).
    """
    reasons: list[str] = []
    key = _bare(samname)
    if not key:
        return ["no machine account name"]
    if key in {_bare(p) for p in (excluded or set())}:
        reasons.append(_LOGON_DENIED_REASON)
    get_not_delegated = getattr(shell, "get_not_delegated_users", None)
    if callable(get_not_delegated):
        try:
            if key in {_bare(str(u)) for u in (get_not_delegated(domain) or [])}:
                reasons.append(_SENSITIVE_REASON)
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    try:
        from adscan_internal.cli.privileged_target_selection import (  # noqa: PLC0415
            _resolve_protected_users,
        )

        if key in {_bare(u) for u in _resolve_protected_users(shell, domain)}:
            reasons.append(_PROTECTED_USERS_REASON)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    try:
        from adscan_internal.services.reserved_principals import (  # noqa: PLC0415
            is_reserved_cleanup_principal,
        )

        if is_reserved_cleanup_principal(shell, domain, samname):
            reasons.append(_CLEANUP_REASON)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return reasons


def no_principal_reason(*, target_is_dc: bool, dc_account_considered: bool) -> str:
    """The precise reason a step stops when nothing can be impersonated."""
    if target_is_dc and dc_account_considered:
        return (
            "no principal can be impersonated: the domain controller's own account "
            "and every Domain Admin are protected, marked as sensitive, or were "
            "denied a network logon on this host"
        )
    return (
        "no principal can be impersonated: every Domain Admin is protected, "
        "marked as sensitive, or was denied a network logon on this host"
    )


def _eligible_domain_admins(
    shell: Any, *, domain: str, purpose: str, excluded: set[str] | None
) -> list[str]:
    from adscan_internal.cli.privileged_target_selection import (  # noqa: PLC0415
        resolve_privileged_target_candidates,
    )

    return list(
        resolve_privileged_target_candidates(
            shell,
            domain=domain,
            purpose=purpose,
            require_domain_admin=True,
            exclude_not_delegated=True,
            exclude_protected_users=True,
            exclude_principals=excluded or None,
            exclude_principals_reason=_LOGON_DENIED_REASON,
        )
    )


def select_st_impersonation_principal(
    shell: Any,
    *,
    domain: str,
    target_samname: str,
    target_is_dc: bool,
    purpose: str,
    prompt_title: str,
    excluded: set[str] | None = None,
) -> ImpersonationSelection:
    """Pick the principal a service-ticket step impersonates on one target.

    ``excluded`` holds the principals this host already denied a network logon
    (the caller's retry loop recomputes it each iteration). The result is also
    left on ``shell`` under :data:`LAST_SELECTION_ATTR`.
    """
    from adscan_core.output import questionary_select_index  # noqa: PLC0415
    from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415

    dc_exclusions: list[str] = []
    dc_account_considered = bool(target_is_dc and target_samname)
    options: list[tuple[str, str, str]] = []  # (principal, kind, label)
    if dc_account_considered:
        dc_exclusions = dc_machine_account_exclusions(
            shell, domain=domain, samname=target_samname, excluded=excluded
        )
        if dc_exclusions:
            print_info_debug(
                "[st-impersonation] DC machine account not eligible: "
                f"{mark_sensitive(target_samname, 'hostname')} ({'; '.join(dc_exclusions)})"
            )
        else:
            options.append(
                (
                    target_samname,
                    KIND_DC_MACHINE_ACCOUNT,
                    f"{target_samname}  (domain controller machine account, "
                    "recommended: it always logs on to itself and can replicate)",
                )
            )
    admin_suffix = (
        "(Domain Admin, may be denied a network logon on the domain controller)"
        if target_is_dc
        else "(Domain Admin)"
    )
    for admin in _eligible_domain_admins(
        shell, domain=domain, purpose=purpose, excluded=excluded
    ):
        options.append((admin, KIND_DOMAIN_ADMIN, f"{admin}  {admin_suffix}"))

    interactive = not is_non_interactive(shell)
    if not options:
        manual = _ask_manual_principal(shell, domain) if interactive else None
        selection = ImpersonationSelection(
            principal=manual,
            kind=KIND_OPERATOR_SPECIFIED if manual else "",
            operator_choice=bool(manual),
            reason=""
            if manual
            else no_principal_reason(
                target_is_dc=target_is_dc, dc_account_considered=dc_account_considered
            ),
            dc_account_excluded=tuple(dc_exclusions),
        )
        _remember(shell, selection)
        return selection

    default_principal, default_kind, _label = options[0]
    if not interactive:
        selection = ImpersonationSelection(
            principal=default_principal,
            default_principal=default_principal,
            kind=default_kind,
            dc_account_excluded=tuple(dc_exclusions),
        )
        _remember(shell, selection)
        return selection

    labels = [label for _p, _k, label in options] + ["Enter manually", "Cancel"]
    choice = _prompt_events.ask_as("st_impersonation.select_st_impersonation_principal", questionary_select_index)(
        title=prompt_title, options=labels, default_idx=0, shell=shell
    )
    pick = 0 if choice is None else int(choice)
    if pick == len(options):
        manual = _ask_manual_principal(shell, domain)
        selection = ImpersonationSelection(
            principal=manual,
            default_principal=default_principal,
            kind=KIND_OPERATOR_SPECIFIED if manual else "",
            operator_choice=bool(manual),
            reason=""
            if manual
            else "the operator cancelled the choice of the account to impersonate",
            dc_account_excluded=tuple(dc_exclusions),
        )
        _remember(shell, selection)
        return selection
    if pick > len(options):
        selection = ImpersonationSelection(
            principal=None,
            default_principal=default_principal,
            reason="the operator cancelled the choice of the account to impersonate",
            dc_account_excluded=tuple(dc_exclusions),
        )
        _remember(shell, selection)
        return selection
    principal, kind, _label = options[pick]
    selection = ImpersonationSelection(
        principal=principal,
        default_principal=default_principal,
        kind=kind,
        operator_choice=_bare(principal) != _bare(default_principal),
        dc_account_excluded=tuple(dc_exclusions),
    )
    _remember(shell, selection)
    return selection


def _ask_manual_principal(shell: Any, domain: str) -> str | None:
    """An operator-typed principal, refused when it is the cleanup account."""
    from adscan_core.output import prompt_ask  # noqa: PLC0415
    from adscan_internal.cli.privileged_target_selection import (  # noqa: PLC0415
        _operator_manual_target,
    )

    manual = str(
        _prompt_events.ask_as("st_impersonation.ask_manual_principal", prompt_ask)(
            f"Specify the account to impersonate in {mark_sensitive(domain, 'domain')} "
            "(leave blank to cancel)",
            default="",
        )
        or ""
    ).strip()
    if not manual:
        return None
    return _operator_manual_target(shell, domain, manual)


def _remember(shell: Any, selection: ImpersonationSelection) -> None:
    try:
        setattr(shell, LAST_SELECTION_ATTR, selection)
    except Exception:  # noqa: BLE001 - a shell that refuses attributes loses nothing
        pass


def last_selection(shell: Any) -> ImpersonationSelection | None:
    """The selection the last service-ticket step made on this shell, if any."""
    value = getattr(shell, LAST_SELECTION_ATTR, None)
    return value if isinstance(value, ImpersonationSelection) else None


__all__ = [
    "ImpersonationSelection",
    "KIND_DC_MACHINE_ACCOUNT",
    "KIND_DOMAIN_ADMIN",
    "KIND_OPERATOR_SPECIFIED",
    "LAST_SELECTION_ATTR",
    "dc_machine_account_exclusions",
    "last_selection",
    "no_principal_reason",
    "select_st_impersonation_principal",
]
