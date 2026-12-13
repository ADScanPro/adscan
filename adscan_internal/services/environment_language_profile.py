"""Resolve a domain's environment language profile: the ONE place a password language is decided.

Every consumer reads :func:`resolve_language_profile`: the targeted crack list
(``password_locale_selection``), the spray shortlist and the month/season spray
(``cli/spraying.py``), the operator line and the report (``cracking_coverage``).
No other module detects a language or picks one (locked by
``tests/unit/core/test_language_profile_is_the_only_selector.py``).

What it does:

1. Reads the operator's choice: the scan policy's ``environment_languages`` and
   ``environment_languages_mode``, overridden for one run by
   ``adscan ci --environment-languages`` or ``set environment_languages`` in the
   REPL.
2. **Always detects**, because it is cheap: a deterministic sample of at most
   :data:`~adscan_core.directory_locale.profile.SAMPLE_CAP` enabled users
   (reservoir sampling seeded by the domain, so reruns agree), the OU and group
   names, the language of the built-in names, the domain suffix and the
   passwords already recovered. The inventory is streamed, never loaded whole.
3. Computes the profile (``adscan_core.directory_locale.profile``) and caches it
   in ``domains_data[domain]["language_profile"]`` under a fingerprint of its
   inputs, so a later call reuses it until the inventory, the choice or the
   recovered passwords change.

It never raises: a failure reads as English only, with the traceback in the
debug log. It never prints to the console either, so a background job may call
it; the foreground seams print :func:`operator_line`.

A language changes WHICH candidate an account gets and adds offline cracking
candidates; it never changes how many sign-in attempts a spray makes (the
lockout guard and the spray eligibility SSOT are untouched).
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

import hashlib
import os
import random
import re
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from adscan_core.graph_file_reader import inventory_dir_in
from adscan_core.directory_locale.profile import (
    MODE_ADD,
    MODE_AUTOMATIC,
    MODE_ONLY,
    SAMPLE_CAP,
    STATUS_NOT_USED,
    TEXT_CAP,
    AccountSignals,
    EnvironmentLanguageProfile,
    LanguageOption,
    ProfileInputs,
    account_country,
    compute_profile,
    english_only,
)
from adscan_core.inventory_stream import iter_inventory_records
from adscan_core.rich_output import print_exception, print_info_debug
from adscan_core.scan_policy import settings as policy_settings

from adscan_internal import telemetry
from adscan_internal.services.graph_queries.filters import is_active

#: Key under ``domains_data[domain]`` holding ``{"fingerprint", "profile"}``.
DOMAINS_DATA_KEY = "language_profile"
#: Shell attributes a per-run choice sets (``adscan ci --environment-languages``,
#: ``set environment_languages``); ``None`` means the policy decides.
SHELL_LANGUAGES_ATTR = "_environment_languages_override"
SHELL_MODE_ATTR = "_environment_languages_mode_override"
#: Shell attribute holding the languages the operator added for this run after
#: being told they were detected (``{domain: (codes,)}``).
SHELL_RUN_ADDITIONS_ATTR = "_environment_languages_added_this_run"
#: At most this many recovered passwords are read for their language.
MAX_CRACKED_PASSWORDS = 2000

_HASH_RE = re.compile(
    r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{32}:[0-9a-fA-F]{32}|[0-9a-fA-F]{40,128})$"
)
_RDN_RE = re.compile(r"(?:^|,)\s*OU=([^,]+)", re.IGNORECASE)
_BUILTIN_RID_LIMIT = 1000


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


def language_option(shell: Any) -> LanguageOption:
    """The operator's choice for this run: a per-run override, else the scan policy."""
    languages_setting = policy_settings.SETTINGS_BY_KEY[
        policy_settings.ENVIRONMENT_LANGUAGES
    ]
    run_languages = getattr(shell, SHELL_LANGUAGES_ATTR, None)
    run_mode = getattr(shell, SHELL_MODE_ATTR, None)
    source = "policy"
    if run_languages is not None or run_mode is not None:
        source = "run"
    if run_languages is not None:
        chosen = languages_setting.selected(run_languages)
    else:
        chosen = languages_setting.selected(
            policy_settings.policy_setting(shell, policy_settings.ENVIRONMENT_LANGUAGES)
        )
    mode_value = (
        str(run_mode).strip().lower()
        if run_mode is not None
        else policy_settings.policy_setting(
            shell, policy_settings.ENVIRONMENT_LANGUAGES_MODE
        )
    )
    if mode_value == policy_settings.ENVIRONMENT_LANGUAGES_ONLY:
        mode = MODE_ONLY
    elif chosen:
        mode = MODE_ADD
    else:
        mode = MODE_AUTOMATIC
    return LanguageOption(mode=mode, chosen=tuple(chosen), source=source)


def _inventory_paths(workspace_dir: str, domain: str) -> dict[str, Path]:
    domain_dir = Path(workspace_dir) / "domains" / domain
    inventory = inventory_dir_in(domain_dir)
    out: dict[str, Path] = {}
    users = inventory / "users.json"
    if users.is_file():
        out["users"] = users
    elif (domain_dir / "users.json").is_file():
        out["users"] = domain_dir / "users.json"
    for family in ("groups", "ous"):
        path = inventory / f"{family}.json"
        if path.is_file():
            out[family] = path
    return out


def _rid(record: Mapping[str, Any]) -> int | None:
    sid = str(record.get("object_id") or record.get("objectid") or "")
    tail = sid.rsplit("-", 1)[-1] if sid.startswith("S-1-5-21-") else ""
    return int(tail) if tail.isdigit() else None


def _is_builtin(record: Mapping[str, Any]) -> bool:
    """Objects Windows creates in its install language (they say nothing about the users)."""
    rid = _rid(record)
    if rid is not None and rid < _BUILTIN_RID_LIMIT:
        return True
    dn = str(record.get("distinguished_name") or "").upper()
    return ",CN=BUILTIN," in dn or str(record.get("object_id") or "").startswith(
        "S-1-5-32-"
    )


def _properties(record: Mapping[str, Any]) -> Mapping[str, Any]:
    props = record.get("properties")
    return props if isinstance(props, Mapping) else {}


def account_signals(record: Mapping[str, Any]) -> AccountSignals:
    """What one inventory user record says, for the profile."""
    props = _properties(record)
    found, source = account_country(props)
    culture = str(
        props.get("preferredlanguage") or props.get("msexchuserculture") or ""
    ).strip()
    texts = tuple(
        str(props.get(key) or "").strip()
        for key in ("description", "title", "department")
        if str(props.get(key) or "").strip()
    )
    return AccountSignals(
        culture=culture,
        country=found.code if found else "",
        country_source=source,
        given_name=str(props.get("givenname") or ""),
        surname=str(props.get("sn") or ""),
        display_name=str(props.get("displayname") or record.get("full_name") or ""),
        texts=texts,
    )


def _sample_accounts(
    path: Path | None, objects: Sequence[Any] | None, seed: str
) -> list[AccountSignals]:
    """A deterministic reservoir sample of enabled, non-built-in users."""
    rng = random.Random(seed)
    sample: list[AccountSignals] = []
    seen = 0
    if path is not None:
        source: Iterable[Any] = iter_inventory_records(path)
    else:
        source = objects or ()
    for record in source:
        if not isinstance(record, Mapping):
            continue
        kind = str(record.get("kind") or "User")
        # The live AND enabled population, through its one predicate: a
        # tombstone keeps its userAccountControl, so the raw flag would sample it.
        if kind != "User" or not is_active(record):
            continue
        if _is_builtin(record) or str(record.get("samaccountname") or "").endswith("$"):
            continue
        seen += 1
        if len(sample) < SAMPLE_CAP:
            sample.append(account_signals(record))
        else:
            slot = rng.randrange(seen)
            if slot < SAMPLE_CAP:
                sample[slot] = account_signals(record)
    return sample


def _admin_texts(paths: Mapping[str, Path]) -> tuple[list[str], list[str]]:
    texts: list[str] = []
    ou_names: list[str] = []
    for family in ("ous", "groups"):
        path = paths.get(family)
        if path is None:
            continue
        for record in iter_inventory_records(path):
            if len(texts) >= TEXT_CAP:
                break
            if _is_builtin(record):
                continue
            props = _properties(record)
            dn = str(record.get("distinguished_name") or "")
            leaf = _RDN_RE.search(dn)
            name = (
                leaf.group(1)
                if (family == "ous" and leaf)
                else str(record.get("name") or "").split("@", 1)[0]
            )
            if name:
                texts.append(name)
                if family == "ous":
                    ou_names.append(name)
            description = str(props.get("description") or "").strip()
            if description:
                texts.append(description)
    return texts, ou_names


def _cracked_passwords(domain_data: Mapping[str, Any]) -> list[str]:
    credentials = domain_data.get("credentials")
    if not isinstance(credentials, Mapping):
        return []
    out: list[str] = []
    for secret in credentials.values():
        value = str(secret or "")
        if not value or _HASH_RE.match(value):
            continue
        out.append(value)
        if len(out) >= MAX_CRACKED_PASSWORDS:
            break
    return out


def _install_language(shell: Any, domain: str) -> tuple[str, str, str]:
    """``(install language, confidence, operator's earlier choice)`` from the RID inference.

    Before this profile existed, the month/season spray asked the operator
    for the environment's language and stored it as an override of the
    install-language inference. That answer was about the users, not the
    install, so it is returned as the third value and read as a choice.
    """
    try:
        from adscan_internal.services.environment_language_inference_service import (  # noqa: PLC0415
            get_environment_language,
        )

        resolved = get_environment_language(shell, domain)
        if getattr(resolved, "source", "") == "operator_override":
            language = str(resolved.language or "")
            return "", "", language if language not in ("", "unknown", "en") else ""
        return str(resolved.language), str(resolved.confidence), ""
    except Exception as exc:  # noqa: BLE001 - a missing signal never blocks the profile
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return "", "", ""


def _fingerprint(
    paths: Mapping[str, Path],
    option: LanguageOption,
    install: tuple[str, str],
    cracked: Sequence[str],
    domain: str,
    object_count: int,
) -> str:
    parts = [
        domain.lower(),
        option.mode,
        ",".join(option.chosen),
        *install,
        str(len(cracked)),
        str(object_count),
    ]
    for family in sorted(paths):
        try:
            stat = paths[family].stat()
            parts.append(f"{family}:{stat.st_size}:{stat.st_mtime_ns}")
        except OSError:
            parts.append(f"{family}:missing")
    digest = hashlib.sha256()
    digest.update("|".join(parts).encode("utf-8"))
    # The recovered passwords change the profile, but their text never enters
    # the stored fingerprint: a hash of each, folded, says "the set changed".
    for secret in sorted(cracked):
        digest.update(hashlib.sha256(secret.encode("utf-8", "replace")).digest())
    return digest.hexdigest()


def _option_with_run_additions(
    shell: Any, domain: str, option: LanguageOption
) -> LanguageOption:
    added = (getattr(shell, SHELL_RUN_ADDITIONS_ATTR, None) or {}).get(
        domain.lower()
    ) or ()
    if not added:
        return option
    chosen = tuple(dict.fromkeys((*option.chosen, *added)))
    return LanguageOption(
        mode=option.mode if option.mode != MODE_AUTOMATIC else MODE_ADD,
        chosen=chosen,
        source=option.source,
    )


def resolve_language_profile(
    shell: Any,
    domain: str,
    *,
    objects: Sequence[Any] | None = None,
    force: bool = False,
) -> EnvironmentLanguageProfile:
    """The environment language profile of ``domain``. Never raises.

    Args:
        shell: The active shell (policy, workspace, ``domains_data``).
        domain: Target domain FQDN.
        objects: Inventory records a caller already loaded; read only when the
            workspace has no users inventory (the unauthenticated user list).
        force: Recompute even when the cached profile is current.
    """
    resolved = str(domain or "").strip()
    try:
        option = _option_with_run_additions(shell, resolved, language_option(shell))
        domains_data = getattr(shell, "domains_data", None)
        domain_data = (
            domains_data.get(resolved, {}) if isinstance(domains_data, dict) else {}
        )
        domain_data = domain_data if isinstance(domain_data, dict) else {}
        paths = _inventory_paths(_workspace_dir(shell), resolved) if resolved else {}
        install_language, install_confidence, earlier_choice = (
            _install_language(shell, resolved) if resolved else ("", "", "")
        )
        install = (install_language, install_confidence)
        if (
            earlier_choice
            and option.mode != MODE_ONLY
            and earlier_choice not in option.chosen
        ):
            option = LanguageOption(
                mode=MODE_ADD,
                chosen=(*option.chosen, earlier_choice),
                source=option.source if option.chosen else "operator",
            )
        cracked = _cracked_passwords(domain_data)
        fingerprint = _fingerprint(
            paths,
            option,
            install,
            cracked,
            resolved,
            0 if paths.get("users") else len(objects or ()),
        )
        cached = domain_data.get(DOMAINS_DATA_KEY)
        if (
            not force
            and isinstance(cached, Mapping)
            and cached.get("fingerprint") == fingerprint
        ):
            profile_data = cached.get("profile")
            if isinstance(profile_data, Mapping):
                return EnvironmentLanguageProfile.from_dict(profile_data)
        seed = str(
            domain_data.get("domain_sid") or domain_data.get("sid") or resolved.lower()
        )
        accounts = _sample_accounts(paths.get("users"), objects, seed)
        admin_texts, ou_names = _admin_texts(paths)
        profile = compute_profile(
            ProfileInputs(
                domain=resolved,
                accounts=accounts,
                admin_texts=admin_texts,
                ou_names=ou_names,
                install_language=install_language,
                install_confidence=install_confidence,
                cracked_passwords=cracked,
            ),
            option,
        )
        if resolved and isinstance(domains_data, dict):
            record = domains_data.setdefault(resolved, {})
            if isinstance(record, dict):
                record[DOMAINS_DATA_KEY] = {
                    "fingerprint": fingerprint,
                    "profile": profile.to_dict(),
                }
        print_info_debug(f"[environment-language] {operator_line(profile)}")
        return profile
    except Exception as exc:  # noqa: BLE001 - the profile is best-effort; English always runs
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return english_only(
            note="The environment language profile could not be computed; English only."
        )


def operator_line(profile: EnvironmentLanguageProfile) -> str:
    """One plain English sentence for the operator: which languages run, and what was left out, and why."""
    from adscan_core.reporting.environment_language import (  # noqa: PLC0415
        not_used_entries,
        not_used_phrase,
        ran_entries,
        run_language_phrase,
    )

    data = profile.to_dict()
    ran = ran_entries(data) or [{"code": "en", "origin": "always"}]
    line = (
        "Environment languages: "
        + ", ".join(run_language_phrase(e, data) for e in ran)
        + "."
    )
    left = not_used_entries(data)
    if left:
        line += (
            " Detected but not used: "
            + "; ".join(not_used_phrase(e, data) for e in left)
            + "."
        )
    if profile.notes and len(ran) == 1:
        line += " " + " ".join(profile.notes)
    return line


def add_languages_for_run(shell: Any, domain: str, codes: Iterable[str]) -> None:
    """Record languages the operator added for this run after being told they were detected."""
    current = dict(getattr(shell, SHELL_RUN_ADDITIONS_ATTR, None) or {})
    key = str(domain or "").strip().lower()
    current[key] = tuple(
        dict.fromkeys((*current.get(key, ()), *(c.strip().lower() for c in codes)))
    )
    setattr(shell, SHELL_RUN_ADDITIONS_ATTR, current)


def offer_detected_languages(
    shell: Any, domain: str, profile: EnvironmentLanguageProfile
) -> EnvironmentLanguageProfile:
    """Interactive only: offer each detected-but-not-used language for this run, once.

    The scan policy's choice is never changed silently: an unattended run (and
    the web) keeps it and states what it left out; an interactive operator is
    asked once per language and domain, default No. Returns the profile this
    run uses.
    """
    try:
        from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415

        if is_non_interactive(shell):
            return profile
        candidates = [
            entry for entry in profile.not_used if entry.status == STATUS_NOT_USED
        ]
        if not candidates:
            return profile
        from adscan_core.reporting.environment_language import (  # noqa: PLC0415
            language_reason,
        )
        from adscan_internal.rich_output import confirm_ask  # noqa: PLC0415

        asked: set[tuple[str, str]] = set(
            getattr(shell, "_environment_languages_asked", set()) or set()
        )
        added: list[str] = []
        for entry in candidates:
            key = (str(domain).lower(), entry.code)
            if key in asked:
                continue
            asked.add(key)
            reason = language_reason(entry.to_dict())
            question = f"Detected {entry.label} ({round(entry.share * 100)}%: {reason}). Add it for this run?"
            if _prompt_events.ask_as("environment_language_profile.offer_detected_languages", confirm_ask)(question, default=False):
                added.append(entry.code)
        setattr(shell, "_environment_languages_asked", asked)
        if not added:
            return profile
        add_languages_for_run(shell, domain, added)
        return resolve_language_profile(shell, domain)
    except Exception as exc:  # noqa: BLE001 - the offer is optional
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return profile


__all__ = [
    "DOMAINS_DATA_KEY",
    "SHELL_LANGUAGES_ATTR",
    "SHELL_MODE_ATTR",
    "account_signals",
    "add_languages_for_run",
    "language_option",
    "offer_detected_languages",
    "operator_line",
    "resolve_language_profile",
]
