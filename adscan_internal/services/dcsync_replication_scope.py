"""SSOT: which accounts a DCSync replicates for a domain, and why.

A DCSync can replicate the whole directory (the full NTDS walk) or a targeted
set of accounts (per-object DRSUAPI replication, already supported by the native
DCSync path). This module is the ONE place that decides, per domain, which set a
given DCSync replicates, from the scan policy's DCSync scope
(:data:`adscan_core.scan_policy.settings.DCSYNC_SCOPE`) and what the assessment
already holds.

The rules, applied in order, in EVERY policy:

1. The identical edge already succeeded (same source node, relation and target)
   is skipped upstream, exactly as before this module existed — it never reaches
   here. This module does not re-implement that skip.
2. The domain already has a successful DCSync in this run, and this is a
   different route edge: replicate ONLY ``krbtgt``. A second full dump proves
   nothing the first did not, and re-cracking every hash is pure noise. This
   holds in every policy, Production-sensitive included (never
   krbtgt + Domain Admin + sysadmin here).
3. The first DCSync of the domain:
   * ``full`` scope: replicate every account (the full NTDS walk).
   * ``targeted`` scope: replicate only what the post-compromise collector needs
     that is not already held — ``krbtgt`` always (the proof), one usable Domain
     Admin for the directory (only when a durable credential for one is not
     already held), and one MSSQL sysadmin (only when a durable credential for
     one is not held AND the domain has MSSQL sysadmin sources; a Domain Admin is
     not a SQL sysadmin by default).

"Already held" means a DURABLE credential — a password, NT hash or AES key — of
an ENABLED account that is not the reserved cleanup account; a TGT ccache, a
scoped service ticket and a capability-bearing ccache do not count. Every
privilege / sysadmin / reserved judgement reuses the existing SSOTs
(:func:`~adscan_internal.services.credentials.privilege_role.pick_credential_for_local_admin`,
:mod:`adscan_internal.services.mssql_sysadmin`,
:func:`~adscan_internal.services.reserved_principals.is_reserved_cleanup_principal`),
never a re-implementation.

The plan carries the REASON for what it replicates, so the operator line, the
step note, the report and the telemetry all explain why not everything was
replicated. Best-effort: any read problem falls back to the full walk, so a
DCSync is never weakened by a failure to decide.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from adscan_core import telemetry
from adscan_core.rich_output import print_exception
from adscan_core.scan_policy.settings import (
    DCSYNC_SCOPE_TARGETED,
    dcsync_scope,
)

#: The account name that is always replicated (the proof of the replication right).
KRBTGT = "krbtgt"


@dataclass(frozen=True)
class DcsyncReplicationPlan:
    """What a DCSync replicates for a domain, and the reason.

    Attributes:
        target_users: The accounts to replicate, or ``None`` for the full NTDS
            walk (every account). A list is a targeted per-object replication.
        reason: One operator- and client-safe sentence explaining the set.
        scope: The policy's DCSync scope in force (``full`` / ``targeted``).
        already_compromised: Whether an earlier DCSync already succeeded for the
            domain in this run (rule 2, krbtgt only).
        skipped: What a targeted plan left out and why (for the step note /
            telemetry), one short phrase each.
    """

    target_users: list[str] | None
    reason: str
    scope: str
    already_compromised: bool = False
    skipped: tuple[str, ...] = field(default_factory=tuple)


def _domains_data(shell: Any) -> dict[str, Any]:
    data = getattr(shell, "domains_data", None)
    return data if isinstance(data, dict) else {}


def domain_already_dcsynced(shell: Any, domain: str) -> bool:
    """Whether a DCSync already succeeded for ``domain`` in this run.

    True once the full NTDS walk ran (``dcsync_all_done``) or krbtgt's durable
    secret is held — the only way to hold it is a DRSUAPI replication, so holding
    it proves an earlier successful DCSync. Never raises.
    """
    try:
        from adscan_internal.services.domain_compromise_promotion import (  # noqa: PLC0415
            is_full_ntds_replicated,
        )

        if is_full_ntds_replicated(shell, domain):
            return True
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    record = _domains_data(shell).get(domain)
    if not isinstance(record, dict):
        return False
    creds = record.get("credentials")
    if not isinstance(creds, dict):
        return False
    for user, secret in creds.items():
        if str(user or "").strip().lower() == KRBTGT and str(secret or "").strip():
            return True
    return False


def _holds_usable_domain_admin(shell: Any, domain: str) -> bool:
    """Whether a DURABLE credential of an enabled, non-reserved Domain Admin is held.

    Reuses the local-admin picker (DA / EA / RID-500 tiers only, enabled-filtered,
    reserved-cleanup excluded). A ccache-only secret is a TGT that expires and does
    not count. Never raises.
    """
    try:
        from adscan_internal.services.credentials.privilege_role import (  # noqa: PLC0415
            CredentialKind,
            pick_credential_for_local_admin,
        )

        picked = pick_credential_for_local_admin(shell, domain=domain)
        if picked is None:
            return False
        _user, _secret, kind = picked
        return kind != CredentialKind.CCACHE_PATH
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _pick_targeted_domain_admin(shell: Any, domain: str) -> str | None:
    """One enabled, non-reserved Domain Admin to replicate, graded from the directory.

    Reuses the Domain Admins membership SSOT (``get_domain_admins`` — RID-512 /
    built-in Administrator, enabled only) and excludes the reserved cleanup
    account. Returns its name, or ``None`` when none is resolvable. Never raises.
    """
    try:
        from adscan_internal.services.reserved_principals import (  # noqa: PLC0415
            is_reserved_cleanup_principal,
        )

        get_admins = getattr(shell, "get_domain_admins", None)
        admins = get_admins(domain) if callable(get_admins) else []
        for admin in admins or ():
            name = str(admin or "").strip()
            if not name:
                continue
            try:
                if is_reserved_cleanup_principal(shell, domain, name):
                    continue
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
            return name
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return None


def _holds_usable_mssql_sysadmin(shell: Any, domain: str) -> bool:
    """Whether a credential of an enabled, non-reserved MSSQL sysadmin is held."""
    try:
        from adscan_internal.services.mssql_sysadmin import (  # noqa: PLC0415
            select_owned_mssql_sysadmin,
        )

        return select_owned_mssql_sysadmin(shell, domain) is not None
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _domain_has_mssql_sysadmin_sources(shell: Any, domain: str) -> bool:
    """Whether the domain has any MSSQL sysadmin source (so there is one to target)."""
    try:
        from adscan_internal.services.mssql_sysadmin import (  # noqa: PLC0415
            mssql_sysadmin_source_labels,
        )

        return bool(mssql_sysadmin_source_labels(shell, domain))
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _pick_targeted_mssql_sysadmin(shell: Any, domain: str) -> str | None:
    try:
        from adscan_internal.services.mssql_sysadmin import (  # noqa: PLC0415
            select_target_mssql_sysadmin,
        )

        return select_target_mssql_sysadmin(shell, domain)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def decide_dcsync_replication(shell: Any, *, domain: str) -> DcsyncReplicationPlan:
    """The set a DCSync replicates for ``domain`` in this run, and why.

    See the module docstring for the ordered rules. Best-effort: on any failure
    it returns the full walk, so a DCSync is never silently weakened.
    """
    try:
        scope = dcsync_scope(shell)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return DcsyncReplicationPlan(None, "Full scope: every account replicated.", "full")

    # Rule 2: a second DCSync edge on an already-compromised domain proves the
    # right with krbtgt alone, in every policy.
    if domain_already_dcsynced(shell, domain):
        return DcsyncReplicationPlan(
            [KRBTGT],
            "krbtgt only: the domain was already compromised by an earlier DCSync.",
            scope,
            already_compromised=True,
        )

    # Rule 3a: full scope replicates the whole directory.
    if scope != DCSYNC_SCOPE_TARGETED:
        return DcsyncReplicationPlan(None, "Full scope: every account replicated.", "full")

    # Rule 3b: targeted scope replicates only what is not already held.
    targets: list[str] = [KRBTGT]
    parts: list[str] = ["krbtgt"]
    skipped: list[str] = []

    if _holds_usable_domain_admin(shell, domain):
        skipped.append("Domain Admin skipped: a usable one is already held")
    else:
        admin = _pick_targeted_domain_admin(shell, domain)
        if admin and admin.strip().lower() not in {t.lower() for t in targets}:
            targets.append(admin)
            parts.append(f"one Domain Admin ({admin})")
        else:
            skipped.append("no replicable Domain Admin found")

    if not _domain_has_mssql_sysadmin_sources(shell, domain):
        # No MSSQL sysadmin sources in the domain: nothing to replicate as one.
        pass
    elif _holds_usable_mssql_sysadmin(shell, domain):
        skipped.append("MSSQL sysadmin skipped: a usable one is already held")
    else:
        sysadmin = _pick_targeted_mssql_sysadmin(shell, domain)
        if sysadmin and sysadmin.strip().lower() not in {t.lower() for t in targets}:
            targets.append(sysadmin)
            parts.append(f"one MSSQL sysadmin ({sysadmin})")
        else:
            skipped.append("no replicable MSSQL sysadmin found")

    reason = "Targeted scope: replicating " + ", ".join(parts) + "."
    if skipped:
        reason += " " + "; ".join(skipped) + "."
    return DcsyncReplicationPlan(targets, reason, scope, skipped=tuple(skipped))


__all__ = (
    "DcsyncReplicationPlan",
    "decide_dcsync_replication",
    "domain_already_dcsynced",
)
