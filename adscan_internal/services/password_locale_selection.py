"""Which password locale packs a domain's candidates include: an adapter over the language profile.

The decision is the environment language profile's
(:func:`adscan_internal.services.environment_language_profile.resolve_language_profile`):
the scan policy's ``environment_languages`` choice, combined with what the
directory shows. This module turns that profile into the pack codes the
targeted crack list and the spray shortlist read, in the profile's order
(largest share first). A language that has no password pack yet (Japanese
today) runs English candidates only and is still reported.

A pack never raises how many sign-in attempts a spray makes: it adds offline
cracking candidates and reorders the operator's spray shortlist. The attempt
budget stays with the lockout guard and the policy margin.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from typing import Any, Sequence

from adscan_core.directory_locale import get_directory_locale
from adscan_core.directory_locale.profile import (
    MODE_AUTOMATIC,
    EnvironmentLanguageProfile,
)
from adscan_core.rich_output import print_exception, print_info_debug
from adscan_core.scan_policy import settings as policy_settings

from adscan_internal import telemetry


@dataclass(frozen=True)
class PasswordLocaleSelection:
    """The packs a domain's candidates include, and the profile that chose them.

    Attributes:
        packs: Pack codes, in the profile's order (largest share first).
        mode: The profile's mode (``automatic``, ``add`` or ``only``).
        profile: The environment language profile.
    """

    packs: tuple[str, ...] = ()
    mode: str = MODE_AUTOMATIC
    profile: EnvironmentLanguageProfile = field(default_factory=EnvironmentLanguageProfile)

    def operator_line(self) -> str:
        """One plain sentence for the operator: which languages run and why."""
        from adscan_internal.services.environment_language_profile import (  # noqa: PLC0415
            operator_line,
        )

        return operator_line(self.profile)


def packs_for_profile(profile: EnvironmentLanguageProfile) -> tuple[str, ...]:
    """The password packs of the languages a profile runs, in its order."""
    out: list[str] = []
    for code in profile.additional_languages:
        locale = get_directory_locale(code)
        pack = locale.password_pack if locale is not None else None
        if pack is not None and pack.code not in out:
            out.append(pack.code)
    return tuple(out)


def selection_for_profile(profile: EnvironmentLanguageProfile) -> PasswordLocaleSelection:
    """Pure: the selection a profile implies."""
    return PasswordLocaleSelection(packs=packs_for_profile(profile), mode=profile.mode, profile=profile)


def _workspace_dir(shell: Any) -> str:
    getter = getattr(shell, "_get_workspace_cwd", None)
    if callable(getter):
        try:
            value = getter()
            if value:
                return str(value)
        except Exception:  # noqa: BLE001 - fall back to the attribute
            pass
    return str(getattr(shell, "current_workspace_dir", "") or os.getcwd())


def resolve_password_locale_packs(
    shell: Any,
    domain: str,
    *,
    objects: Sequence[Any] | None = None,
) -> PasswordLocaleSelection:
    """The packs ``domain``'s candidates include, from the environment language profile.

    Args:
        shell: The active shell (policy, workspace, ``domains_data``).
        domain: Target domain FQDN.
        objects: Inventory records already loaded by the caller (read only when
            the workspace has no users inventory).

    Returns:
        The selection. Never raises: a failure reads as English only.
    """
    try:
        from adscan_internal.services.environment_language_profile import (  # noqa: PLC0415
            resolve_language_profile,
        )

        selection = selection_for_profile(resolve_language_profile(shell, domain, objects=objects))
        print_info_debug(f"[password-language] packs {list(selection.packs)}")
        return selection
    except Exception as exc:  # noqa: BLE001 - selection is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return PasswordLocaleSelection()


def record_language_coverage(shell: Any, domain: str, selection: PasswordLocaleSelection, packs: Sequence[str]) -> None:
    """Stamp which languages the candidates covered, and why, into the report block."""
    from adscan_internal.services.wordlist_service import (  # noqa: PLC0415
        record_cracking_coverage_for_domain,
    )

    record_cracking_coverage_for_domain(
        shell,
        domain,
        locale_packs=list(packs),
        language_profile=selection.profile.to_dict(),
    )


def ensure_targeted_crack_wordlist(shell: Any, domain: str) -> PasswordLocaleSelection | None:
    """Build the domain's targeted crack list when it is missing or stale.

    The crack tiers run ``custom_targeted.txt`` first when it exists, but only
    an interactive pick used to build it, so an unattended crack never had the
    environment's own words nor a locale pack. This is the unattended seam:
    it rebuilds the list when it is missing, was built for other packs, or is
    older than the inventory, and records the packs in the cracking coverage
    the report states. Writes files only; never prints to the console, so a
    background job may call it.

    Returns:
        The selection used, or ``None`` when nothing was (re)built.
    """
    resolved = str(domain or "").strip()
    if not resolved:
        return None
    try:
        if (
            policy_settings.policy_setting(shell, policy_settings.CRACKING_WORDLIST)
            != policy_settings.CRACKING_WORDLIST_REAL_WORLD
        ):
            return None
        from adscan_internal.services import custom_wordlist_service as cwl  # noqa: PLC0415

        workspace_dir = _workspace_dir(shell)
        objects = cwl.inventory_records(
            workspace_dir, resolved, max_bytes=cwl.UNATTENDED_INVENTORY_MAX_BYTES
        )
        selection = resolve_password_locale_packs(shell, resolved, objects=objects)
        if cwl.targeted_wordlist_is_current(
            workspace_dir=workspace_dir, domain=resolved, language_packs=selection.packs
        ):
            # The list is current, but the profile's reasons may have moved
            # (a choice for this run, newly recovered passwords): state them.
            record_language_coverage(shell, resolved, selection, selection.packs)
            return None
        domain_data = (getattr(shell, "domains_data", {}) or {}).get(resolved, {}) or {}
        result = cwl.build_targeted_crack_wordlist(
            workspace_dir=workspace_dir,
            domain=resolved,
            domain_data=dict(domain_data),
            language_packs=selection.packs,
            objects=objects,
        )
        if result is None:
            return None
        record_language_coverage(shell, resolved, selection, result.language_packs)
        print_info_debug(
            f"[password-language] targeted crack list rebuilt: {result.combined_count} "
            f"line(s); {selection.operator_line()}"
        )
        return selection
    except Exception as exc:  # noqa: BLE001 - the crack runs without it
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


__all__ = [
    "PasswordLocaleSelection",
    "ensure_targeted_crack_wordlist",
    "packs_for_profile",
    "record_language_coverage",
    "resolve_password_locale_packs",
    "selection_for_profile",
]
