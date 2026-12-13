"""CredSweeper service for credential discovery in textual files and logs.

This module centralizes:

- Resolution of CredSweeper rules files (``config.yaml`` and ``custom_config.yaml``)
- Execution of the installed CredSweeper Python library
- Normalization of CredSweeper candidates into a Python-friendly structure

The goal is to decouple CredSweeper-specific logic from the monolithic
``adscan.py`` file and make it easier to test and reuse from different
workflows (manspider spidering logs, PowerShell history, transcripts, etc.).
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from importlib import metadata as importlib_metadata
from importlib import resources as importlib_resources
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from contextlib import nullcontext
import inspect
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import yaml

from rich.markup import escape as rich_escape

from adscan_internal.services.base_service import BaseService
from adscan_internal.path_utils import get_adscan_home
from adscan_internal.services.smb_sensitive_file_policy import (
    DOCUMENT_LIKE_CREDENTIAL_EXTENSIONS,
    resolve_effective_sensitive_extension,
)
from adscan_internal.services.xml_sanitization_service import (
    build_sanitized_xml_analysis_copy,
    build_sanitized_xml_overlay,
    contains_unescaped_xml_ampersand,
    create_analysis_temp_root,
    discover_malformed_xml_candidates,
)
from adscan_internal import (
    print_info_verbose,
    print_info_debug,
    print_instruction,
    print_warning,
    print_warning_debug,
)
from adscan_internal import telemetry
from adscan_internal.services.numpy_baseline_diagnostic import (
    is_numpy_baseline_failure,
    numpy_baseline_instructions,
    numpy_baseline_warning,
)
from adscan_core.rich_output import mark_sensitive, print_exception


logger = logging.getLogger(__name__)


CommandExecutor = Callable[..., subprocess.CompletedProcess[str] | None]


CREDSWEEPER_RULES_PROFILE_DEFAULT = "default"
CREDSWEEPER_RULES_PROFILE_FILESYSTEM = "filesystem"
CREDSWEEPER_RULES_PROFILE_FILESYSTEM_TEXT = "filesystem_text"
CREDSWEEPER_RULES_PROFILE_FILESYSTEM_DOC = "filesystem_doc"
CREDSWEEPER_RULES_PROFILE_LDAP_DESCRIPTION = "ldap_description"


# ---------------------------------------------------------------------------
# CredSweeper analyzer driving — SSOT, version-tolerant
# ---------------------------------------------------------------------------
# credsweeper 1.18 made ``progress_callback`` a REQUIRED positional argument on
# ``CredSweeper.scan`` and ``CredSweeper.post_processing`` (``run`` carries it
# with a default). A call built for the pre-1.18 signature raises
# ``TypeError: ... missing 1 required positional argument: 'progress_callback'``,
# which the caller swallows -> the whole in-memory ruleset returns ZERO
# candidates. That silently broke LDAP-description credential extraction (and any
# other in-memory scan) on the 1.18.3 bump. To make this impossible to
# reintroduce on a future credsweeper bump (in EITHER direction), every place
# that drives a CredSweeper analyzer routes through the two SSOT helpers below,
# which inspect the installed method's signature and pass ``progress_callback``
# only when it is accepted.


def _credsweeper_method_takes_progress_callback(method: Callable[..., Any]) -> bool:
    """Return True when a bound CredSweeper analyzer method accepts the
    ``progress_callback`` parameter (credsweeper >= 1.18)."""
    try:
        return "progress_callback" in inspect.signature(method).parameters
    except (TypeError, ValueError):
        return False


def _call_credsweeper_method(method: Callable[..., Any], *args: Any) -> Any:
    """Invoke a CredSweeper analyzer method, supplying ``progress_callback=None``
    only when the installed credsweeper's signature accepts/requires it."""
    if _credsweeper_method_takes_progress_callback(method):
        return method(*args, None)
    return method(*args)


def drive_credsweeper_scan(analyzer: Any, content_providers: Any) -> None:
    """SSOT for the in-memory two-phase CredSweeper API: ``scan`` then
    ``post_processing``. The ONLY place allowed to call those two methods, so a
    credsweeper signature change is absorbed here once rather than breaking every
    in-memory scan silently (see the module note above)."""
    drive_credsweeper_scan_batch(analyzer, content_providers)
    drive_credsweeper_post_processing(analyzer)


def drive_credsweeper_scan_batch(analyzer: Any, content_providers: Any) -> None:
    """The ``scan`` half alone, for a scan fed in several batches.

    ``scan`` accumulates candidates on the analyzer, so it may be called once
    per batch; :func:`drive_credsweeper_post_processing` then runs once.
    """
    _call_credsweeper_method(analyzer.scan, content_providers)


def drive_credsweeper_post_processing(analyzer: Any) -> None:
    """The ``post_processing`` half (machine-learning validation), run once."""
    _call_credsweeper_method(analyzer.post_processing)


def drive_credsweeper_run(analyzer: Any, content_provider: Any) -> Any:
    """SSOT for the single-shot CredSweeper ``run`` API (filesystem-path scan),
    version-tolerant for the same reason as :func:`drive_credsweeper_scan`."""
    return _call_credsweeper_method(analyzer.run, content_provider)


# Generic keyword-only rules are useful for targeted code/config analysis, but
# they create disproportionate noise in large Windows filesystem crawls.
FILESYSTEM_RULESET_EXCLUDED_RULE_NAMES = {
    "API",
    "Auth",
    "Credential",
    "Key",
    "Nonce",
    "Password",
    "Salt",
    "Secret",
    "Token",
}

# Upstream rules that only declare ``target: ['code']`` (or ``['doc','code']``)
# but whose keyword vocabulary is the ONLY one that covers a MISSPELLED or
# abbreviated password label: the ``Password`` keyword regex matches the whole
# ``pass``/``passwd``/``pswd``/``psswd``/``pw`` family, where every rule in the
# document-oriented set below understands only the correctly-spelled stems.
#
# A measured false negative on a real engagement: a service account whose
# ``description`` read "<prose> Psswd: <12-char secret>" was not reported,
# because the double-s misspelling is absent from every allowed document rule.
# Two conditions had to hold for the miss, and BOTH are addressed here: the
# rule was filtered out of this profile, AND the LDAP-field scan runs in
# CredSweeper's ``doc`` mode, where a ``target: ['code']`` rule never executes
# even when it IS allowed. So the rule is admitted (via the allowed set) and
# widened to ``['code', 'doc']`` by ``_transform_profiled_rule`` — the same
# mechanism ``filesystem_text`` already uses for its narrative subset.
#
# Scope is deliberately narrow: only the password-bearing generic rules. The
# wider generic family (Credential/Secret/Token/Key/Auth/API/Nonce/Salt) was
# measured on a real 41-description corpus plus 46 hand-built negatives drawn
# from the same field's real shapes, and it added NO recall over this set while
# adding a false positive on narrative prose ("Credential owner: <team>").
LDAP_DESCRIPTION_WIDENED_CODE_RULE_NAMES = {
    "Password",
    "CMD Password",
    "SQL Password",
}

LDAP_DESCRIPTION_RULESET_ALLOWED_RULE_NAMES = {
    "DOC_GET",
    "DOC_CREDENTIALS",
    "SECRET_PAIR",
    "PASSWD_PAIR",
    "IP_ID_PASSWORD_TRIPLE",
    "ID_PAIR_PASSWD_PAIR",
    "ID_PASSWD_PAIR",
} | LDAP_DESCRIPTION_WIDENED_CODE_RULE_NAMES

# Broad filesystem text scans run CredSweeper in ``doc=False`` mode because the
# inputs are still plain-text files. However, a small subset of upstream
# document-oriented rules is still valuable for narrative text such as:
#   "Your default password is: ..."
# CredSweeper only evaluates ``target=doc`` rules when ``--doc`` is enabled, so
# for this explicit allowlist we widen the generated profile target to
# ``['code', 'doc']``. We keep this list intentionally small to avoid
# reintroducing the noisy keyword-style document rules into large filesystem
# crawls.
FILESYSTEM_TEXT_NARRATIVE_RULE_NAMES = {
    "DOC_GET",
    "DOC_CREDENTIALS",
    "SECRET_PAIR",
    "PASSWD_PAIR",
    "IP_ID_PASSWORD_TRIPLE",
    "ID_PAIR_PASSWD_PAIR",
    "ID_PASSWD_PAIR",
}

CREDSWEEPER_TIMEOUT_TEXT_SECONDS = 300
CREDSWEEPER_TIMEOUT_DOC_SECONDS = 900
CREDSWEEPER_TIMEOUT_DOC_DEPTH_SECONDS = 1200
CREDSWEEPER_TIMEOUT_TEXT_MAX_SECONDS = 900
CREDSWEEPER_TIMEOUT_DOC_MAX_SECONDS = 3600
CREDSWEEPER_TIMEOUT_DOC_DEPTH_MAX_SECONDS = 5400


def _apply_credsweeper_timeout_growth(
    *,
    base_timeout: int,
    max_timeout: int,
    candidate_files: int | None,
    files_per_step: int,
    seconds_per_step: int,
) -> int:
    """Grow one timeout budget progressively as file volume increases."""
    try:
        normalized_count = max(0, int(candidate_files or 0))
    except (TypeError, ValueError):
        normalized_count = 0
    if normalized_count <= 0:
        return base_timeout
    step_size = max(1, int(files_per_step))
    step_seconds = max(1, int(seconds_per_step))
    extra_steps = (normalized_count - 1) // step_size
    grown_timeout = base_timeout + (extra_steps * step_seconds)
    return min(max_timeout, grown_timeout)


def get_default_credsweeper_timeout(
    *,
    doc: bool = False,
    depth: bool = False,
    candidate_files: int | None = None,
) -> int:
    """Return the default CredSweeper command timeout for one scan mode.

    Broad document scans are materially slower than plain-text scans because
    CredSweeper has to parse container/document formats before evaluating rules.
    Keep the default text timeout strict, but give ``--doc`` and ``--depth``
    workflows a larger execution budget. In large loot sets, grow the timeout
    progressively instead of relying on one fixed global ceiling.
    """
    if depth:
        return _apply_credsweeper_timeout_growth(
            base_timeout=CREDSWEEPER_TIMEOUT_DOC_DEPTH_SECONDS,
            max_timeout=CREDSWEEPER_TIMEOUT_DOC_DEPTH_MAX_SECONDS,
            candidate_files=candidate_files,
            files_per_step=1500,
            seconds_per_step=60,
        )
    if doc:
        return _apply_credsweeper_timeout_growth(
            base_timeout=CREDSWEEPER_TIMEOUT_DOC_SECONDS,
            max_timeout=CREDSWEEPER_TIMEOUT_DOC_MAX_SECONDS,
            candidate_files=candidate_files,
            files_per_step=2000,
            seconds_per_step=60,
        )
    return _apply_credsweeper_timeout_growth(
        base_timeout=CREDSWEEPER_TIMEOUT_TEXT_SECONDS,
        max_timeout=CREDSWEEPER_TIMEOUT_TEXT_MAX_SECONDS,
        candidate_files=candidate_files,
        files_per_step=10000,
        seconds_per_step=60,
    )


def resolve_credsweeper_drop_ml_none_for_ruleset(
    *,
    ruleset_label: str,
    drop_ml_none: bool | None,
) -> bool:
    """Resolve whether one ruleset should discard findings without ML confidence.

    Default service policy is intentionally asymmetric:
    - primary rules: drop ``ml_probability=None``
    - custom rules: keep ``ml_probability=None``

    This matches the legacy ``analyze_file()`` behavior that filtered noisy
    primary-rule findings such as ``UUID`` while preserving custom-rule output.

    Args:
        ruleset_label: Logical ruleset name, typically ``primary`` or ``custom``.
        drop_ml_none: Optional caller override. ``True`` drops all ``None``
            findings, ``False`` preserves all of them, and ``None`` applies the
            default policy above.

    Returns:
        Boolean decision for whether findings with ``ml_probability=None`` should
        be discarded for this ruleset.
    """
    if drop_ml_none is True:
        return True
    if drop_ml_none is False:
        return False
    return str(ruleset_label).strip().lower() == "primary"


def _get_installed_credsweeper_config_path() -> Optional[str]:
    """Return the primary rules file shipped by the installed CredSweeper package."""

    try:
        package_root = importlib_resources.files("credsweeper")
        config_resource = package_root / "rules" / "config.yaml"
        if config_resource.is_file():
            return str(config_resource)
    except Exception:  # noqa: BLE001
        return None
    return None


def _get_credsweeper_config_path() -> Optional[str]:
    """Return path to the primary CredSweeper rules file (``config.yaml``), if any.

    Priority:
    1. User override in ``$ADSCAN_HOME/credsweeper_config.yaml``
    2. Installed CredSweeper package rules
    3. Bundled config inside PyInstaller (legacy compatibility)
    4. Vendored upstream snapshot under ``external_tools``
    """

    # 1) User override in ADscan base directory
    override_path = get_adscan_home() / "credsweeper_config.yaml"
    if override_path.is_file():
        return str(override_path)

    installed_config = _get_installed_credsweeper_config_path()
    if installed_config:
        return installed_config

    # 3) PyInstaller bundle: config.yaml is bundled via --add-data
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        meipass = getattr(sys, "_MEIPASS", None)  # type: ignore[attr-defined]
        if meipass:
            bundled_path = Path(meipass) / "config.yaml"
            # Depending on how --add-data is interpreted, config.yaml may be:
            # - A direct file: <_MEIPASS>/config.yaml
            # - A directory:  <_MEIPASS>/config.yaml/config.yaml
            if bundled_path.is_file():
                return str(bundled_path)
            if bundled_path.is_dir():
                nested_path = bundled_path / "config.yaml"
                if nested_path.exists():
                    return str(nested_path)

    return _get_upstream_credsweeper_config_path()


def _get_upstream_credsweeper_config_path() -> Optional[str]:
    """Return the vendored upstream CredSweeper primary rules file when present."""

    installed_config = _get_installed_credsweeper_config_path()
    if installed_config:
        return installed_config
    project_root = Path(__file__).resolve().parents[2]
    upstream_config = (
        project_root / "external_tools" / "CredSweeper" / "credsweeper" / "rules" / "config.yaml"
    )
    if upstream_config.is_file():
        return str(upstream_config)
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        meipass = getattr(sys, "_MEIPASS", None)  # type: ignore[attr-defined]
        if meipass:
            bundled_path = Path(meipass) / "config.yaml"
            if bundled_path.is_file():
                return str(bundled_path)
            if bundled_path.is_dir():
                nested_path = bundled_path / "config.yaml"
                if nested_path.exists():
                    return str(nested_path)
    return None


def _get_vendored_credsweeper_version() -> Optional[str]:
    """Return the vendored CredSweeper source version when available."""

    project_root = Path(__file__).resolve().parents[2]
    init_path = project_root / "external_tools" / "CredSweeper" / "credsweeper" / "__init__.py"
    if not init_path.is_file():
        return None
    try:
        init_text = init_path.read_text(encoding="utf-8")
    except OSError:
        return None
    match = re.search(r'__version__\s*=\s*"([^"]+)"', init_text)
    if match:
        return match.group(1).strip()
    return None


def _get_installed_credsweeper_version() -> Optional[str]:
    """Return the installed CredSweeper package version when available."""

    try:
        return importlib_metadata.version("credsweeper")
    except importlib_metadata.PackageNotFoundError:
        return None


def _get_credsweeper_custom_rules_path() -> Optional[str]:
    """Return path to the secondary/custom CredSweeper rules file (``custom_config.yaml``)."""

    # 1) User override in ADscan base directory
    override_path = get_adscan_home() / "custom_config.yaml"
    if override_path.is_file():
        return str(override_path)

    # 2) PyInstaller bundle: custom_config.yaml is bundled via --add-data
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        meipass = getattr(sys, "_MEIPASS", None)  # type: ignore[attr-defined]
        if meipass:
            bundled_path = Path(meipass) / "custom_config.yaml"
            # Depending on how --add-data is interpreted, custom_config.yaml may be:
            # - A direct file: <_MEIPASS>/custom_config.yaml
            # - A directory:  <_MEIPASS>/custom_config.yaml/custom_config.yaml
            if bundled_path.is_file():
                return str(bundled_path)
            if bundled_path.is_dir():
                nested_path = bundled_path / "custom_config.yaml"
                if nested_path.exists():
                    return str(nested_path)

    # 3) Development mode: custom_config.yaml in project root
    project_root = Path(__file__).resolve().parents[2]
    root_config = project_root / "custom_config.yaml"
    if root_config.is_file():
        return str(root_config)

    return None


def _normalize_credsweeper_targets(target_value: Any) -> set[str]:
    """Return normalized CredSweeper target names from YAML rule payload."""

    if isinstance(target_value, str):
        return {target_value.strip().lower()} if target_value.strip() else set()
    if isinstance(target_value, list):
        return {
            str(item).strip().lower()
            for item in target_value
            if str(item).strip()
        }
    return set()


def _rule_targets_profile(rule: dict[str, Any], profile: str) -> bool:
    """Return whether one upstream rule should stay in the requested profile."""

    targets = _normalize_credsweeper_targets(rule.get("target"))
    if profile in {
        CREDSWEEPER_RULES_PROFILE_FILESYSTEM,
    }:
        return "code" in targets
    if profile == CREDSWEEPER_RULES_PROFILE_FILESYSTEM_TEXT:
        if "code" in targets:
            return True
        rule_name = str(rule.get("name", "")).strip()
        return (
            "doc" in targets
            and rule_name in FILESYSTEM_TEXT_NARRATIVE_RULE_NAMES
        )
    if profile == CREDSWEEPER_RULES_PROFILE_FILESYSTEM_DOC:
        return "doc" in targets
    if profile == CREDSWEEPER_RULES_PROFILE_LDAP_DESCRIPTION:
        if "doc" in targets:
            return True
        rule_name = str(rule.get("name", "")).strip()
        return rule_name in LDAP_DESCRIPTION_WIDENED_CODE_RULE_NAMES
    return True


def _transform_profiled_rule(rule: dict[str, Any], profile: str) -> dict[str, Any]:
    """Return one profile-adjusted CredSweeper rule payload.

    For broad filesystem text scans we keep a small subset of document-oriented
    rules, but CredSweeper only executes them when their target includes
    ``code`` in non-``--doc`` mode. We therefore widen those specific rules to
    ``['code', 'doc']`` in the generated profile.
    """

    rule_name = str(rule.get("name", "")).strip()
    targets = _normalize_credsweeper_targets(rule.get("target"))

    if profile == CREDSWEEPER_RULES_PROFILE_LDAP_DESCRIPTION:
        # LDAP-field scans run in ``doc`` mode, so a ``target: ['code']`` rule
        # would be inert. Widen the password-bearing generic rules so their
        # misspelling-tolerant vocabulary actually executes.
        if rule_name not in LDAP_DESCRIPTION_WIDENED_CODE_RULE_NAMES:
            return dict(rule)
        if "doc" in targets and "code" in targets:
            return dict(rule)
        transformed_rule = dict(rule)
        transformed_rule["target"] = ["code", "doc"]
        return transformed_rule

    if profile != CREDSWEEPER_RULES_PROFILE_FILESYSTEM_TEXT:
        return dict(rule)

    if rule_name not in FILESYSTEM_TEXT_NARRATIVE_RULE_NAMES:
        return dict(rule)

    if "doc" not in targets:
        return dict(rule)

    transformed_rule = dict(rule)
    transformed_rule["target"] = ["code", "doc"]
    return transformed_rule


def _profile_selection_signature(profile: str) -> str:
    """Return a stable fingerprint of the rule-selection inputs for one profile.

    Feeds the generated-profile cache key so that changing an allow/exclude set
    in this module invalidates the on-disk generated YAML instead of silently
    serving the previous selection.

    Args:
        profile: Profile name the variant is being generated for.

    Returns:
        Short hex fingerprint of every rule-name set that profile consults.
    """

    parts = [
        ",".join(sorted(FILESYSTEM_RULESET_EXCLUDED_RULE_NAMES)),
        ",".join(sorted(FILESYSTEM_TEXT_NARRATIVE_RULE_NAMES)),
        ",".join(sorted(LDAP_DESCRIPTION_RULESET_ALLOWED_RULE_NAMES)),
        ",".join(sorted(LDAP_DESCRIPTION_WIDENED_CODE_RULE_NAMES)),
    ]
    return sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]


def _build_profiled_rules_variant(
    source_rules_path: str,
    *,
    profile: str,
) -> Optional[str]:
    """Return a generated CredSweeper rules profile derived from one source YAML."""

    try:
        source_path = Path(source_rules_path).resolve()
        source_text = source_path.read_text(encoding="utf-8")
        # The digest MUST cover every input that decides which rules survive,
        # not just the upstream YAML: a generated profile is cached on disk
        # under ``$ADSCAN_HOME/generated/credsweeper`` and reused forever when
        # the name matches. Keying on the source text alone meant that editing
        # the allow/exclude sets below changed nothing on an existing install —
        # the stale file kept being served, so a rule-selection fix silently
        # never shipped to anyone who had already run a scan.
        selection_signature = _profile_selection_signature(profile)
        digest = sha256(
            f"{profile}:{selection_signature}:{source_text}".encode("utf-8")
        ).hexdigest()[:12]
        output_dir = get_adscan_home() / "generated" / "credsweeper"
        output_dir.mkdir(parents=True, exist_ok=True)
        output_path = output_dir / f"{source_path.stem}_{profile}_{digest}.yaml"
        if output_path.is_file():
            return str(output_path)

        parsed_rules = yaml.safe_load(source_text)
        if not isinstance(parsed_rules, list):
            logger.warning(
                "CredSweeper rules file %s is not a YAML list; using original rules.",
                source_rules_path,
            )
            return source_rules_path

        filtered_rules: list[dict[str, Any]] = []
        excluded_rule_names: set[str] = set()
        for rule in parsed_rules:
            if not isinstance(rule, dict):
                continue
            rule_name = str(rule.get("name", "")).strip()
            if not _rule_targets_profile(rule, profile):
                excluded_rule_names.add(rule_name)
                continue
            if profile in {
                CREDSWEEPER_RULES_PROFILE_FILESYSTEM,
                CREDSWEEPER_RULES_PROFILE_FILESYSTEM_TEXT,
                CREDSWEEPER_RULES_PROFILE_FILESYSTEM_DOC,
            } and rule_name in FILESYSTEM_RULESET_EXCLUDED_RULE_NAMES:
                excluded_rule_names.add(rule_name)
                continue
            if (
                profile == CREDSWEEPER_RULES_PROFILE_LDAP_DESCRIPTION
                and rule_name not in LDAP_DESCRIPTION_RULESET_ALLOWED_RULE_NAMES
            ):
                excluded_rule_names.add(rule_name)
                continue
            filtered_rules.append(_transform_profiled_rule(rule, profile))
        output_path.write_text(
            yaml.safe_dump(
                filtered_rules,
                sort_keys=False,
                allow_unicode=True,
                width=120,
            ),
            encoding="utf-8",
        )
        print_info_debug(
            "[credsweeper] Generated rules profile: "
            f"source={source_rules_path} output={output_path} "
            f"profile={profile} excluded_rules={sorted(rule for rule in excluded_rule_names if rule)}"
        )
        return str(output_path)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        logger.exception(
            "Failed to build CredSweeper rules variant for profile %s from %s",
            profile,
            source_rules_path,
        )
        print_warning_debug(
            f"[credsweeper] Failed to build rules profile {profile} from {source_rules_path}: "
            f"{type(exc).__name__}"
        )
        return source_rules_path


def get_credsweeper_rules_paths(
    *,
    profile: str = CREDSWEEPER_RULES_PROFILE_DEFAULT,
) -> Tuple[Optional[str], Optional[str]]:
    """Return both primary and custom CredSweeper rules file paths.

    Returns:
        Tuple of ``(primary_rules_path, custom_rules_path)``. Paths may be ``None``
        when the corresponding rules file is not available.
    """

    primary_rules = _get_credsweeper_config_path()
    custom_rules = _get_credsweeper_custom_rules_path()
    installed_version = _get_installed_credsweeper_version()
    vendored_version = _get_vendored_credsweeper_version()
    if profile in {
        CREDSWEEPER_RULES_PROFILE_FILESYSTEM,
        CREDSWEEPER_RULES_PROFILE_FILESYSTEM_TEXT,
        CREDSWEEPER_RULES_PROFILE_FILESYSTEM_DOC,
        CREDSWEEPER_RULES_PROFILE_LDAP_DESCRIPTION,
    }:
        base_rules = _get_upstream_credsweeper_config_path() or primary_rules
        if base_rules:
            primary_rules = _build_profiled_rules_variant(base_rules, profile=profile)
            print_info_debug(
                "[credsweeper] Rules profile source selected: "
                f"profile={profile} source=vendored_upstream "
                f"base_rules={base_rules} generated_rules={primary_rules} "
                f"installed_version={installed_version or 'unknown'} "
                f"vendored_version={vendored_version or 'unknown'}"
            )
    else:
        print_info_debug(
            "[credsweeper] Rules profile source selected: "
            f"profile={profile} source=runtime_default "
            f"primary_rules={primary_rules or 'missing'} "
            f"custom_rules={custom_rules or 'missing'} "
            f"installed_version={installed_version or 'unknown'} "
            f"vendored_version={vendored_version or 'unknown'}"
        )
    return primary_rules, custom_rules


#: Memory one scanner process needs before it reads a file (the interpreter,
#: the rules and the model), measured at about 195 MB.
CREDSWEEPER_WORKER_BASE_BYTES = 192 * 1024 * 1024

#: Memory per byte of the file a scanner process holds (bytes, decoded text and
#: lines together), measured at about 3.2.
CREDSWEEPER_BYTES_PER_FILE_BYTE = 4


def credsweeper_worker_bytes() -> int:
    """Memory one scanner process needs at most: its base plus one piece."""
    from adscan_internal.services.credsweeper_text_pieces import (  # noqa: PLC0415
        PIECE_BYTES,
    )

    return CREDSWEEPER_WORKER_BASE_BYTES + CREDSWEEPER_BYTES_PER_FILE_BYTE * PIECE_BYTES


def get_default_credsweeper_jobs(max_jobs: int = 8) -> int:
    """How many scanner processes to start: the CPUs, bounded by memory.

    Each process costs :func:`credsweeper_worker_bytes`. The memory left before
    the stop line is read through the memory guard (the cgroup limit when there
    is one, never host RAM alone), so a constrained machine runs fewer
    processes instead of running out of memory. A blind read keeps the CPU
    count.
    """
    cpu_count = os.cpu_count() or 1
    jobs = max(1, min(int(max_jobs), int(cpu_count)))
    try:
        from adscan_core.memory_guard import MemoryGuard  # noqa: PLC0415

        headroom = MemoryGuard("credsweeper_jobs").headroom_bytes()
    except Exception as exc:  # noqa: BLE001 - a memory read never blocks a scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        headroom = None
    if headroom is None:
        return jobs
    return max(1, min(jobs, int(headroom) // credsweeper_worker_bytes()))


#: Files of normal size scanned per batch; the memory line is asked between two.
SMALL_FILE_BATCH_COUNT = 1024
SMALL_FILE_BATCH_BYTES = 256 * 1024 * 1024


def _credsweeper_unsplittable(config: Any) -> Callable[[str], bool]:
    """Formats the scanner opens whole: never cut into line pieces."""
    whole = {
        str(ext).casefold()
        for ext in (
            list(getattr(config, "exclude_containers", []) or [])
            + list(getattr(config, "exclude_documents", []) or [])
            + list(DOCUMENT_LIKE_CREDENTIAL_EXTENSIONS)
        )
    }

    def _unsplittable(path: str) -> bool:
        return Path(str(path)).suffix.casefold() in whole

    return _unsplittable


class _CredSweeperWorkers:
    """One pool of scanner processes for a whole scan fed in batches.

    CredSweeper's own ``scan`` starts a new pool of processes on every call, and a
    process takes seconds to start (it imports the scanner and its rules), so a
    scan fed in many batches would spend most of its time starting processes.
    This keeps one pool for the whole scan and hands each batch to it with the
    same per-process method CredSweeper's pool uses (``files_scan``), collecting
    the candidates the same way. One process, or a one-file batch, scans in this
    process through the SSOT driver.
    """

    def __init__(self, analyzer: Any) -> None:
        self._analyzer = analyzer
        self._jobs = max(1, int(getattr(analyzer, "pool_count", 1) or 1))
        self._pool: Any = None

    def __enter__(self) -> "_CredSweeperWorkers":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        pool, self._pool = self._pool, None
        if pool is None:
            return
        if exc_type is None:
            pool.close()
        else:
            pool.terminate()
        pool.join()

    def _ensure_pool(self) -> Any:
        if self._pool is None:
            import multiprocessing  # noqa: PLC0415

            initializer = getattr(type(self._analyzer), "pool_initializer", None)
            self._pool = multiprocessing.get_context("spawn").Pool(
                processes=self._jobs,
                initializer=initializer,
                initargs=({"format": "%(message)s", "level": "CRITICAL"},) if initializer else (),
            )
        return self._pool

    def scan(self, providers: list[Any]) -> None:
        """Scan one batch; its candidates join the analyzer's."""
        if self._jobs <= 1 or len(providers) <= 1:
            drive_credsweeper_scan_batch(self._analyzer, providers)
            return
        jobs = min(self._jobs, len(providers))
        chunks = [providers[index::jobs] for index in range(jobs)]
        manager = self._analyzer.credential_manager
        for candidates in self._ensure_pool().imap_unordered(self._analyzer.files_scan, chunks):
            for candidate in candidates:
                manager.append_credential(candidate)


def scan_credsweeper_providers_bounded(
    analyzer: Any,
    providers: list[Any],
    *,
    scratch_parent: Path | None,
) -> dict[str, Any]:
    """Scan ``providers`` in batches, a large text file in bounded pieces.

    Memory per scanner process is one file at a time (``thrifty``) and, for a
    text file above the piece threshold, one piece instead of the whole file.
    Between two batches the share content analysis stage is asked whether to go
    on; once it says stop, the files not reached are counted as unread and the
    candidates found so far are kept.

    Returns:
        The pieces scanned, keyed by piece path, for
        :func:`credsweeper_text_pieces.remap_piece_findings`.
    """
    from adscan_internal.services.credsweeper_text_pieces import (  # noqa: PLC0415
        should_scan_in_pieces,
    )
    from adscan_internal.services.share_content_analysis_bounds import (  # noqa: PLC0415
        register_analysis_files,
    )

    unsplittable = _credsweeper_unsplittable(getattr(analyzer, "config", None))
    small: list[tuple[Any, int]] = []
    large: list[str] = []
    for provider in providers:
        file_path = str(getattr(provider, "file_path", "") or "")
        try:
            size = os.path.getsize(file_path) if file_path else 0
        except OSError:
            size = 0
        if file_path and should_scan_in_pieces(
            file_path, size_bytes=size, unsplittable=unsplittable
        ):
            large.append(file_path)
        else:
            small.append((provider, size))
    register_analysis_files(
        [str(getattr(provider, "file_path", "") or "") for provider, _ in small] + large
    )
    jobs = max(1, int(getattr(analyzer, "pool_count", 1) or 1))
    pieces: dict[str, Any] = {}
    with _CredSweeperWorkers(analyzer) as workers:
        _scan_small_then_large(
            workers,
            small=small,
            large=large,
            jobs=jobs,
            pieces=pieces,
            scratch_parent=scratch_parent,
        )
    return pieces


def _scan_small_then_large(
    workers: "_CredSweeperWorkers",
    *,
    small: list[tuple[Any, int]],
    large: list[str],
    jobs: int,
    pieces: dict[str, Any],
    scratch_parent: Path | None,
) -> None:
    """The batches of :func:`scan_credsweeper_providers_bounded`."""
    from credsweeper.file_handler.text_content_provider import (  # type: ignore  # pylint: disable=import-error
        TextContentProvider,
    )

    from adscan_internal.services.credsweeper_text_pieces import (  # noqa: PLC0415
        iter_text_pieces,
    )
    from adscan_internal.services.share_content_analysis_bounds import (  # noqa: PLC0415
        analysis_should_stop,
        mark_analysis_skipped,
    )

    batch: list[Any] = []
    batch_bytes = 0
    pending = [provider for provider, _ in small]
    for index, (provider, size) in enumerate(small):
        batch.append(provider)
        batch_bytes += size
        last = index == len(small) - 1
        if not last and len(batch) < SMALL_FILE_BATCH_COUNT and batch_bytes < SMALL_FILE_BATCH_BYTES:
            continue
        if analysis_should_stop():
            mark_analysis_skipped(
                str(getattr(item, "file_path", "") or "") for item in pending[index + 1 - len(batch) :]
            )
            mark_analysis_skipped(large)
            return
        workers.scan(batch)
        batch = []
        batch_bytes = 0

    if not large:
        return
    scratch = create_analysis_temp_root(prefix=".adscan_pieces_", preferred_parent=scratch_parent)
    try:
        for file_number, source in enumerate(large):
            print_info_debug(
                "[credsweeper] Scanning a large text file in pieces: "
                f"{mark_sensitive(source, 'path')}"
            )
            piece_batch: list[Any] = []
            stopped = False
            for piece in iter_text_pieces(source, scratch, name_prefix=f"{file_number:04d}_"):
                pieces[piece.path] = piece
                piece_batch.append(piece)
                if len(piece_batch) < jobs and not piece.last_of_source:
                    continue
                if analysis_should_stop():
                    stopped = True
                    break
                workers.scan([TextContentProvider(item.path) for item in piece_batch])
                for item in piece_batch:
                    shutil.rmtree(Path(item.path).parent, ignore_errors=True)
                piece_batch = []
            if stopped:
                mark_analysis_skipped(large[file_number:])
                break
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


@dataclass
class CredSweeperFinding:
    """Single credential-like finding reported by CredSweeper.

    Attributes:
        rule_name: CredSweeper rule name (e.g. ``Password``, ``DOC_CREDENTIALS``)
        value: Extracted credential value
        ml_probability: Optional ML confidence score
        context_line: Source line where the value was found
        line_num: 1-based line number in the source file
        file_path: Path to the file where the value was found
    """

    rule_name: str
    value: str
    ml_probability: Optional[float]
    context_line: str
    line_num: int
    file_path: str


class CredSweeperService(BaseService):
    """Service wrapper around the installed CredSweeper Python library.

    ``credsweeper_path`` parameters remain on public methods for backward
    compatibility with older callers. They are no longer used for execution;
    availability is determined by importing the ``credsweeper`` package.
    """

    def __init__(
        self,
        command_executor: CommandExecutor,
    ) -> None:
        """Initialize service.

        Args:
            command_executor: Callable used to execute shell commands. In the
                CLI this should typically be ``PentestShell.run_command``.
        """
        super().__init__()
        self._command_executor = command_executor

    @staticmethod
    def is_library_available() -> bool:
        """Return whether CredSweeper can be imported in the active interpreter."""
        try:
            CredSweeperService._load_credsweeper_library()
        except Exception:  # noqa: BLE001
            return False
        return True

    @staticmethod
    def _get_vendored_credsweeper_root() -> Path:
        """Return the local CredSweeper reference tree used only as dev fallback."""
        project_root = Path(__file__).resolve().parents[2]
        return project_root / "external_tools" / "CredSweeper"

    @staticmethod
    def _load_credsweeper_library() -> tuple[Any, Any]:
        """Load CredSweeper classes from the package installed from PyPI."""
        from credsweeper import CredSweeper  # type: ignore  # pylint: disable=import-error
        from credsweeper.file_handler.files_provider import FilesProvider  # type: ignore  # pylint: disable=import-error

        return CredSweeper, FilesProvider

    # Public API ---------------------------------------------------------------

    @staticmethod
    def _count_total_grouped_findings(
        findings: Dict[str, List[Tuple[str, Optional[float], str, int, str]]]
    ) -> int:
        """Count total grouped findings across all CredSweeper rule buckets."""
        return sum(len(items) for items in findings.values())

    @staticmethod
    def _resolve_json_output_path(
        *,
        file_path: str,
        output_basename: str,
        json_output_dir: Optional[str],
    ) -> str:
        """Resolve CredSweeper JSON output path.

        By default the JSON is written next to the analyzed file to preserve the
        legacy manspider workflow. When ``json_output_dir`` is provided, the JSON
        is instead written under that directory, which is required for read-only
        mounts such as CIFS.
        """
        if not json_output_dir:
            base_path, _ = os.path.splitext(file_path)
            return f"{base_path}{output_basename}.json"

        output_dir = os.path.abspath(str(json_output_dir))
        os.makedirs(output_dir, exist_ok=True)
        file_name = Path(file_path).name or "credsweeper_input"
        stem = Path(file_name).stem or "credsweeper_input"
        safe_stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", stem).strip("._") or "input"
        normalized_basename = output_basename.strip("_") or "result"
        return os.path.join(output_dir, f"{safe_stem}_{normalized_basename}.json")

    @staticmethod
    def _merge_grouped_findings(
        left: Dict[str, List[Tuple[str, Optional[float], str, int, str]]],
        right: Dict[str, List[Tuple[str, Optional[float], str, int, str]]],
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Merge grouped findings while deduplicating exact tuples."""
        merged: Dict[str, List[Tuple[str, Optional[float], str, int, str]]] = {
            key: list(values) for key, values in left.items()
        }
        for rule_name, entries in right.items():
            existing = set(merged.get(rule_name, []))
            for entry in entries:
                if entry in existing:
                    continue
                merged.setdefault(rule_name, []).append(entry)
                existing.add(entry)
        return merged

    @staticmethod
    def _remap_grouped_finding_paths(
        findings: Dict[str, List[Tuple[str, Optional[float], str, int, str]]],
        path_aliases: dict[str, str],
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Replace temporary analysis paths with original evidence paths."""
        if not path_aliases:
            return findings

        remapped: Dict[str, List[Tuple[str, Optional[float], str, int, str]]] = {}
        for rule_name, entries in findings.items():
            remapped_entries: List[Tuple[str, Optional[float], str, int, str]] = []
            for value, ml_probability, context_line, line_num, file_path in entries:
                remapped_entries.append(
                    (
                        value,
                        ml_probability,
                        context_line,
                        line_num,
                        path_aliases.get(str(file_path), str(file_path)),
                    )
                )
            remapped[rule_name] = remapped_entries
        return remapped

    @staticmethod
    def _normalize_candidates(
        candidates: list[Any],
        *,
        drop_ml_none: bool,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Normalize CredSweeper Candidate objects into grouped ADscan findings.

        Delegates to the one normalization SSOT, which keeps only the secret of
        a paired finding (never the account name it is paired with).
        """
        from adscan_internal.services.credsweeper_candidates import (  # noqa: PLC0415
            normalize_credsweeper_candidates,
        )

        return normalize_credsweeper_candidates(candidates, drop_ml_none=drop_ml_none)

    def _run_library_ruleset(
        self,
        *,
        path_to_scan: str,
        rules_path: str,
        drop_ml_none: bool,
        ml_threshold: str,
        doc: bool,
        depth: bool,
        no_filters: bool,
        find_by_ext: bool,
        jobs: int | None,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Run one CredSweeper ruleset against a filesystem path via library API."""
        from adscan_internal.services.credsweeper_text_pieces import (  # noqa: PLC0415
            remap_piece_findings,
        )

        CredSweeper, FilesProvider = self._load_credsweeper_library()
        analyzer = CredSweeper(
            rule_path=rules_path,
            stdout=False,
            use_filters=not no_filters,
            pool_count=max(1, int(jobs or 1)),
            ml_threshold=float(ml_threshold),
            find_by_ext=find_by_ext,
            depth=1 if depth else 0,
            doc=doc,
            # Each process releases a file once it is scanned, so it holds one
            # file at a time instead of every file of its share of the work.
            thrifty=True,
        )
        providers = list(FilesProvider([path_to_scan]).get_scannable_files(analyzer.config))
        if not providers:
            return {}
        target = Path(path_to_scan).resolve()
        pieces = scan_credsweeper_providers_bounded(
            analyzer,
            providers,
            scratch_parent=target.parent,
        )
        drive_credsweeper_post_processing(analyzer)
        return remap_piece_findings(
            self._normalize_candidates(
                list(analyzer.credential_manager.get_credentials()),
                drop_ml_none=drop_ml_none,
            ),
            pieces,
        )

    def _run_library_path_scan(
        self,
        *,
        path_to_scan: str,
        rules_path: Optional[str],
        include_custom_rules: bool,
        rules_profile: str,
        drop_ml_none: bool | None,
        ml_threshold: str,
        custom_ml_threshold: str | None = None,
        doc: bool = False,
        depth: bool = False,
        no_filters: bool = False,
        find_by_ext: bool = False,
        jobs: int | None = None,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Run all selected CredSweeper rulesets against a filesystem path."""
        primary_rules, custom_rules = get_credsweeper_rules_paths(profile=rules_profile)
        selected_primary = rules_path or primary_rules
        rulesets: list[tuple[str, str, str]] = []
        if selected_primary:
            rulesets.append(("primary", selected_primary, str(ml_threshold)))
        if include_custom_rules and custom_rules:
            rulesets.append(("custom", custom_rules, str(custom_ml_threshold or "0.0")))

        if not rulesets:
            print_info_verbose("No CredSweeper rules available. Skipping CredSweeper analysis.")
            return {}

        findings: Dict[str, List[Tuple[str, Optional[float], str, int, str]]] = {}
        for label, selected_rules, effective_ml_threshold in rulesets:
            started_at = time.perf_counter()
            try:
                ruleset_findings = self._run_library_ruleset(
                    path_to_scan=path_to_scan,
                    rules_path=selected_rules,
                    drop_ml_none=resolve_credsweeper_drop_ml_none_for_ruleset(
                        ruleset_label=label,
                        drop_ml_none=drop_ml_none,
                    ),
                    ml_threshold=effective_ml_threshold,
                    doc=doc,
                    depth=depth,
                    no_filters=no_filters,
                    find_by_ext=find_by_ext,
                    jobs=jobs,
                )
            except Exception as exc:  # noqa: BLE001
                if is_numpy_baseline_failure(str(exc)):
                    # The CPU lacks the x86-64-v2 baseline NumPy 2.x needs (common in
                    # a VM whose hypervisor exposes a generic virtual CPU). Name the
                    # real cause + the fix ONCE (via the shared SSOT) instead of a
                    # per-ruleset traceback that reads like a broken install, and skip
                    # credential scanning cleanly: the scan continues, this tool is an
                    # honest coverage gap, not a crash.
                    telemetry.capture(
                        "credsweeper_numpy_baseline_unsupported",
                        properties={"ruleset": label},
                    )
                    if not getattr(self, "_numpy_baseline_warned", False):
                        print_warning(numpy_baseline_warning("Credential scanning"))
                        for line in numpy_baseline_instructions():
                            print_instruction(line)
                        self._numpy_baseline_warned = True
                    continue
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_warning(f"Credential analysis failed for path ({label} rules).")
                print_warning_debug(
                    f"[credsweeper] Library analysis failed ({label}): {type(exc).__name__}: {exc}"
                )
                logger.exception("CredSweeper library analysis failed")
                continue
            findings = self._merge_grouped_findings(findings, ruleset_findings)
            print_info_debug(
                "[credsweeper] Ruleset completed: "
                f"label={label} path={path_to_scan} duration_seconds={time.perf_counter() - started_at:.2f} "
                f"accumulated_results={self._count_total_grouped_findings(findings)}"
            )

        # Local-language label pre-pass. CredSweeper's rules and ML know English
        # labels and decode only UTF-8/Latin-1/BOM UTF-16, so ``密碼 = X`` or
        # ``пароль: X`` is missed in UTF-8 and again in Big5 or CP1251. Text
        # files carrying a label of a registered language the scanner has no
        # rule for (adscan_core.directory_locale) are decoded with their real
        # encoding, their labels normalized to English in an analysis copy,
        # scanned with the SAME rulesets, and every finding is mapped back to
        # the original file, line and value. Every entry point converges here,
        # so all origins inherit it.
        cjk_findings = self._analyze_cjk_label_overlay(
            path_to_scan=path_to_scan,
            rulesets=rulesets,
            drop_ml_none=drop_ml_none,
            doc=doc,
            no_filters=no_filters,
            find_by_ext=find_by_ext,
            jobs=jobs,
        )
        if cjk_findings:
            findings = self._merge_grouped_findings(findings, cjk_findings)

        # Global table-aware augmentation. CredSweeper flattens document tables
        # so a secret cell is scanned in isolation from its label cell and its
        # line-based rules never fire. For every PDF/XLSX/DOCX reached here we
        # ALSO reconstruct each table row as "key: value" text and scan that,
        # merging the extra findings. Because every ADscan CredSweeper entry
        # point (analyze_file, analyze_path, analyze_*_with_options) converges on
        # this method, all origins (shares/CIFS, WinRM loot, MSSQL loot,
        # spidering) inherit table-aware extraction here.
        table_findings = self._augment_with_table_extraction(
            path_to_scan=path_to_scan,
            drop_ml_none=drop_ml_none,
            no_filters=no_filters,
            find_by_ext=find_by_ext,
            jobs=jobs,
        )
        if table_findings:
            findings = self._merge_grouped_findings(findings, table_findings)
        return findings

    @staticmethod
    def _iter_cjk_overlay_candidates(path_to_scan: str):
        """Yield text files under ``path_to_scan`` worth the local-language label pre-pass.

        Binary document formats are skipped by extension (CredSweeper's own
        document providers and the table layer handle them); everything else is
        judged by its bytes inside :func:`stream_normalize_file`.
        """
        skip_suffixes = set(DOCUMENT_LIKE_CREDENTIAL_EXTENSIONS)
        if os.path.isdir(path_to_scan):
            for dirpath, dirnames, filenames in os.walk(path_to_scan):
                dirnames[:] = [
                    name for name in dirnames if not name.startswith(".adscan_")
                ]
                for filename in filenames:
                    if Path(filename).suffix.lower() in skip_suffixes:
                        continue
                    yield os.path.join(dirpath, filename)
        elif os.path.isfile(path_to_scan):
            if Path(path_to_scan).suffix.lower() not in skip_suffixes:
                yield path_to_scan

    def _analyze_cjk_label_overlay(
        self,
        *,
        path_to_scan: str,
        rulesets: list[tuple[str, str, str]],
        drop_ml_none: bool | None,
        doc: bool,
        no_filters: bool,
        find_by_ext: bool,
        jobs: int | None,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Scan label-normalized copies of text files labelled in another language.

        Each file is streamed (never held whole): a raw-byte prefilter skips any
        file without a registered label in a supported encoding, and only files
        with a label get an analysis copy. Copies keep their file name so
        extension-driven rule selection is unchanged. Findings are mapped back
        to the original file, line and value; one the normalization produced is
        dropped. Best-effort: a failure never degrades the base scan.
        """
        from adscan_core.memory_guard import check_enclosing_stage  # noqa: PLC0415
        from adscan_internal.services.credential_label_engine import (  # noqa: PLC0415
            read_original_lines,
            remap_normalized_findings,
            stream_normalize_file,
        )

        if not rulesets:
            return {}
        overlay_root: Path | None = None
        findings: Dict[str, List[Tuple[str, Optional[float], str, int, str]]] = {}
        try:
            path_aliases: dict[str, str] = {}
            source_encodings: dict[str, str] = {}
            for index, source_path in enumerate(
                self._iter_cjk_overlay_candidates(path_to_scan)
            ):
                check_enclosing_stage()
                if overlay_root is None:
                    # Beside the scanned path, never inside it, so the walk
                    # cannot descend into its own copies.
                    overlay_root = create_analysis_temp_root(
                        prefix=".adscan_cjk_labels_",
                        preferred_parent=Path(path_to_scan).resolve().parent,
                    )
                copy_dir = overlay_root / f"{index:06d}"
                copy_dir.mkdir(parents=True, exist_ok=True)
                copy_path = copy_dir / Path(source_path).name
                normalized = stream_normalize_file(source_path, str(copy_path))
                if normalized is None:
                    shutil.rmtree(copy_dir, ignore_errors=True)
                    continue
                path_aliases[str(copy_path)] = str(source_path)
                source_encodings[str(source_path)] = normalized.encoding
            if overlay_root is None or not path_aliases:
                return {}

            print_info_debug(
                "[credsweeper] Local-language label pre-pass selected: "
                f"path={path_to_scan} files={len(path_aliases)}"
            )
            raw_findings: Dict[str, List[Tuple[str, Optional[float], str, int, str]]] = {}
            for label, selected_rules, _effective_ml_threshold in rulesets:
                try:
                    ruleset_findings = self._run_library_ruleset(
                        path_to_scan=str(overlay_root),
                        rules_path=selected_rules,
                        drop_ml_none=resolve_credsweeper_drop_ml_none_for_ruleset(
                            ruleset_label=label,
                            drop_ml_none=drop_ml_none,
                        ),
                        # The normalized copy IS the anchor: a label the scanner
                        # could not read was rewritten to English (``密碼：X`` ->
                        # ``password: X``), so a hit is structurally certain. The
                        # FP control is the remap guard (the value must appear
                        # verbatim in the original line and not be native-script
                        # prose), NOT CredSweeper's English ML, which scores a
                        # normalized non-English finding near zero and would gate
                        # it out at the caller's threshold. Run every ruleset at
                        # 0.0, exactly as the custom ruleset already does.
                        ml_threshold="0.0",
                        doc=doc,
                        depth=False,
                        no_filters=no_filters,
                        find_by_ext=find_by_ext,
                        jobs=jobs,
                    )
                except Exception as exc:  # noqa: BLE001
                    telemetry.capture_exception(exc)
                    print_exception(exception=exc)
                    print_warning_debug(
                        f"[credsweeper] Local-language label pre-pass failed ({label}): "
                        f"{type(exc).__name__}"
                    )
                    continue
                raw_findings = self._merge_grouped_findings(raw_findings, ruleset_findings)
            if not raw_findings:
                return {}

            wanted: dict[str, set[int]] = {}
            for entries in raw_findings.values():
                for entry in entries:
                    original = path_aliases.get(str(entry[4]), str(entry[4]))
                    wanted.setdefault(original, set()).add(int(entry[3] or 0))
            original_lines: dict[str, dict[int, str]] = {
                original: read_original_lines(
                    original, source_encodings.get(original, "utf-8"), line_numbers
                )
                for original, line_numbers in wanted.items()
            }
            findings = remap_normalized_findings(
                raw_findings,
                original_line=lambda path, line: original_lines.get(path, {}).get(line),
                path_aliases=path_aliases,
            )
            print_info_debug(
                "[credsweeper] Local-language label pre-pass completed: "
                f"files={len(path_aliases)} grouped_rules={len(findings)} "
                f"total_findings={self._count_total_grouped_findings(findings)}"
            )
            return findings
        except OSError as exc:
            print_warning_debug(
                f"[credsweeper] Local-language label pre-pass skipped for {path_to_scan}: "
                f"{type(exc).__name__}"
            )
            return findings
        finally:
            if overlay_root is not None:
                shutil.rmtree(overlay_root, ignore_errors=True)
                # Leave no empty scratch directory beside the client's files.
                try:
                    overlay_root.parent.rmdir()
                except OSError:
                    pass

    def _augment_with_table_extraction(
        self,
        *,
        path_to_scan: str,
        drop_ml_none: bool | None,
        no_filters: bool,
        find_by_ext: bool,
        jobs: int | None,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Reconstruct document tables under a path and scan them for credentials.

        Walks ``path_to_scan`` for PDF/XLSX/DOCX files (or handles it directly
        when it is a single document), reconstructs each table into ``key: value``
        text, and scans that text through the ``filesystem_text`` rulesets. The
        reconstructed lines are plain text, so they need the TEXT ruleset (code +
        narrative-doc rules) rather than whatever profile the caller used for the
        original document (a document-only profile evaluates none of its rules
        against plain text). The custom ruleset runs at ``0.0`` so weak-but-real
        secrets are not ML-gated out. Findings are remapped to the original
        document path. Best-effort: any failure is swallowed so the base scan
        result is never degraded.
        """
        from adscan_internal.services.document_table_credentials import (
            is_table_reconstruction_candidate,
            reconstruct_document_table_text,
        )

        # The reconstructed text is plain text: always scan it with the text
        # rulesets, independent of the caller's document-mode profile.
        primary_rules, custom_rules = get_credsweeper_rules_paths(
            profile=CREDSWEEPER_RULES_PROFILE_FILESYSTEM_TEXT
        )
        rulesets: list[tuple[str, str, str]] = []
        if primary_rules:
            rulesets.append(("primary", primary_rules, "0.1"))
        if custom_rules:
            rulesets.append(("custom", custom_rules, "0.0"))
        if not rulesets:
            return {}

        candidate_files: list[str] = []
        try:
            if os.path.isdir(path_to_scan):
                for dirpath, _dirnames, filenames in os.walk(path_to_scan):
                    for filename in filenames:
                        candidate = os.path.join(dirpath, filename)
                        if is_table_reconstruction_candidate(candidate):
                            candidate_files.append(candidate)
            elif is_table_reconstruction_candidate(path_to_scan):
                candidate_files.append(path_to_scan)
        except OSError:
            return {}

        if not candidate_files:
            return {}

        aggregate: Dict[str, List[Tuple[str, Optional[float], str, int, str]]] = {}
        for document_path in candidate_files:
            try:
                reconstructed_text = reconstruct_document_table_text(document_path)
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_warning_debug(
                    f"[credsweeper] Table reconstruction failed for {document_path}: {type(exc).__name__}"
                )
                continue
            if not reconstructed_text:
                continue
            document_findings = self._scan_reconstructed_table_text(
                reconstructed_text=reconstructed_text,
                original_path=document_path,
                rulesets=rulesets,
                drop_ml_none=drop_ml_none,
                no_filters=no_filters,
                find_by_ext=find_by_ext,
                jobs=jobs,
            )
            if document_findings:
                aggregate = self._merge_grouped_findings(aggregate, document_findings)
        if aggregate:
            print_info_debug(
                "[credsweeper] Document table augmentation summary: "
                f"path={path_to_scan} table_documents={len(candidate_files)} "
                f"grouped_rules={len(aggregate)} total_findings={self._count_total_grouped_findings(aggregate)}"
            )
        return aggregate

    def _scan_reconstructed_table_text(
        self,
        *,
        reconstructed_text: str,
        original_path: str,
        rulesets: list[tuple[str, str, str]],
        drop_ml_none: bool | None,
        no_filters: bool,
        find_by_ext: bool,
        jobs: int | None,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Scan reconstructed ``key: value`` text through the given rulesets.

        The reconstructed lines are written to a temporary ``.txt`` sidecar and
        scanned as plain text (``doc=False``), so both the primary ruleset (at
        its threshold) and the custom ruleset (at ``0.0``) fire on them. A ``.txt``
        is not a table candidate, so this cannot recurse into augmentation.
        """
        temp_root: str | None = None
        findings: Dict[str, List[Tuple[str, Optional[float], str, int, str]]] = {}
        try:
            temp_root = tempfile.mkdtemp(prefix=".adscan_doc_tables_")
            sidecar_name = f"{Path(original_path).stem or 'document'}.tables.txt"
            sidecar_path = os.path.join(temp_root, sidecar_name)
            from adscan_internal.services.credential_label_engine import (  # noqa: PLC0415
                normalized_scan_text,
                remap_normalized_findings,
            )

            # A header in another language (密碼 | 帳號) is normalized to the English label
            # CredSweeper reads; findings are mapped back to the original row.
            prepared = normalized_scan_text(reconstructed_text)
            with open(sidecar_path, "w", encoding="utf-8") as handle:
                handle.write(prepared[0] if prepared else reconstructed_text)

            for label, selected_rules, effective_ml_threshold in rulesets:
                # When the reconstructed table was normalized from a non-English
                # header (帳號 | 密碼 -> username | password), the normalization is
                # the anchor and the remap guard is the FP control, exactly as in
                # the local-language overlay: CredSweeper's English ML scores the
                # normalized pair near zero, so run every ruleset at 0.0 or the
                # row is gated out of a Chinese/Japanese spreadsheet. An English
                # table keeps the caller's threshold.
                row_ml_threshold = "0.0" if prepared is not None else effective_ml_threshold
                try:
                    ruleset_findings = self._run_library_ruleset(
                        path_to_scan=sidecar_path,
                        rules_path=selected_rules,
                        drop_ml_none=resolve_credsweeper_drop_ml_none_for_ruleset(
                            ruleset_label=label,
                            drop_ml_none=drop_ml_none,
                        ),
                        ml_threshold=row_ml_threshold,
                        doc=False,
                        depth=False,
                        no_filters=no_filters,
                        find_by_ext=find_by_ext,
                        jobs=jobs,
                    )
                except Exception as exc:  # noqa: BLE001
                    telemetry.capture_exception(exc)
                    print_exception(exception=exc)
                    print_warning_debug(
                        f"[credsweeper] Table text scan failed ({label}) for {original_path}: "
                        f"{type(exc).__name__}"
                    )
                    continue
                findings = self._merge_grouped_findings(findings, ruleset_findings)
            if prepared is not None:
                row_lines = prepared[1]
                findings = remap_normalized_findings(
                    findings,
                    original_line=lambda _path, line: (
                        row_lines[line - 1] if 0 < line <= len(row_lines) else None
                    ),
                )
            return self._remap_grouped_finding_paths(
                findings,
                {str(sidecar_path): str(original_path)},
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_warning_debug(
                f"[credsweeper] Table text scan setup failed for {original_path}: {type(exc).__name__}"
            )
            return findings
        finally:
            if temp_root:
                shutil.rmtree(temp_root, ignore_errors=True)

    @staticmethod
    def _needs_xml_sanitized_analysis(file_path: str) -> bool:
        """Return whether one file path should be sanitized before analysis."""
        effective_extension = resolve_effective_sensitive_extension(
            Path(file_path).name,
            allowed_extensions={".xml"},
        )
        if effective_extension != ".xml":
            return False
        try:
            text = Path(file_path).read_text(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            return False
        return contains_unescaped_xml_ampersand(text)

    def _analyze_sanitized_xml_overlay(
        self,
        *,
        root_path: str,
        credsweeper_path: str,
        json_output_dir: Optional[str],
        rules_path: Optional[str],
        include_custom_rules: bool,
        rules_profile: str,
        drop_ml_none: bool | None,
        ml_threshold: str,
        no_filters: bool,
        jobs: int | None,
        custom_ml_threshold: str | None,
        timeout: int,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Run a supplementary pass on malformed XML files using sanitized copies."""
        root = Path(root_path)
        if not root.is_dir():
            return {}

        candidate_paths = discover_malformed_xml_candidates(root)
        if not candidate_paths:
            return {}

        preview = ", ".join(str(path) for path in candidate_paths[:3])
        remaining = len(candidate_paths) - min(len(candidate_paths), 3)
        if remaining > 0:
            preview = f"{preview}, +{remaining} more"
        print_info_debug(
            "[credsweeper] XML sanitization supplementary pass selected: "
            f"root={root_path} candidate_files={len(candidate_paths)} "
            f"preview=\\[{rich_escape(preview)}]"
        )
        overlay = build_sanitized_xml_overlay(
            candidate_paths=candidate_paths,
            temp_parent=root,
        )
        if overlay is None:
            return {}

        overlay_root, path_aliases = overlay
        try:
            supplemental_findings = self.analyze_path_with_options(
                str(overlay_root),
                credsweeper_path=credsweeper_path,
                json_output_dir=json_output_dir,
                rules_path=rules_path,
                include_custom_rules=include_custom_rules,
                rules_profile=rules_profile,
                drop_ml_none=drop_ml_none,
                ml_threshold=ml_threshold,
                doc=False,
                no_filters=no_filters,
                find_by_ext=False,
                jobs=jobs,
                custom_ml_threshold=custom_ml_threshold,
                depth=False,
                timeout=timeout,
                _enable_xml_sanitization_pass=False,
            )
            remapped_findings = self._remap_grouped_finding_paths(
                supplemental_findings,
                path_aliases,
            )
            print_info_debug(
                "[credsweeper] XML sanitization supplementary pass completed: "
                f"root={root_path} candidate_files={len(candidate_paths)} "
                f"grouped_rules={len(remapped_findings)} "
                f"total_findings={self._count_total_grouped_findings(remapped_findings)}"
            )
            return remapped_findings
        finally:
            shutil.rmtree(overlay_root, ignore_errors=True)

    def analyze_file(
        self,
        file_path: str,
        *,
        credsweeper_path: Optional[str],
        json_output_dir: Optional[str] = None,
        timeout: int = 300,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Analyze a text file with CredSweeper and return structured findings.

        The return format matches the historical contract used by ``adscan.py``:

        .. code-block:: python

            {
                "Password": [
                    (value, ml_probability, context_line, line_num, file_path),
                    ...
                ],
                "API Key": [...],
                ...
            }

        Args:
            file_path: Path to the file to analyze.
            credsweeper_path: Path to the ``credsweeper`` executable. If ``None``,
                the analysis is skipped and an empty dict is returned.
            json_output_dir: Optional writable directory where CredSweeper should
                store temporary JSON output. When omitted, defaults to the source
                file directory for legacy compatibility.
            timeout: Optional timeout in seconds for each CredSweeper invocation.

        Returns:
            Dictionary of findings grouped by rule name.
        """

        _ = credsweeper_path
        return self.analyze_file_with_options(
            file_path,
            credsweeper_path=None,
            json_output_dir=json_output_dir,
            include_custom_rules=True,
            timeout=timeout,
        )

    def analyze_file_with_options(
        self,
        file_path: str,
        *,
        credsweeper_path: Optional[str],
        json_output_dir: Optional[str] = None,
        rules_path: Optional[str] = None,
        include_custom_rules: bool = False,
        rules_profile: str = CREDSWEEPER_RULES_PROFILE_DEFAULT,
        drop_ml_none: bool | None = None,
        ml_threshold: str = "0.1",
        doc: bool = False,
        depth: bool = False,
        no_filters: bool = False,
        timeout: int = 300,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Analyze a file with CredSweeper using explicit options.

        This is the recommended API when a caller needs full control over:
        - Which rules file is used (e.g. primary only)
        - Whether to run in document mode (``--doc``)
        - ML threshold behaviour (including ``0.0`` to avoid filtering)
        - Filter toggling (``--no-filters``)

        Args:
            file_path: Path to the file to analyze.
            credsweeper_path: Path to the CredSweeper executable.
            json_output_dir: Optional writable directory where CredSweeper should
                store temporary JSON output. When omitted, defaults to the source
                file directory for legacy compatibility.
            rules_path: Optional explicit rules file. When omitted, uses the
                primary rules from :func:`get_credsweeper_rules_paths`.
            include_custom_rules: When True, runs the custom ruleset in addition
                to the primary rules and merges results.
            rules_profile: Optional primary rules profile. Broad filesystem
                contexts should use ``filesystem_text`` or ``filesystem_doc``;
                targeted scans should keep the default profile.
            drop_ml_none: Optional override for findings where ``ml_probability``
                is missing. ``None`` applies the default service policy: drop
                them for primary rules and keep them for custom rules.
            ml_threshold: CredSweeper ML threshold value (string or float-like).
            doc: When True, run CredSweeper in document mode (``--doc``).
            depth: When True, enable CredSweeper's experimental recursive
                deep parsing mode (``--depth``).
            no_filters: When True, disable CredSweeper filters (``--no-filters``).
            timeout: Timeout in seconds for the command execution.

        Returns:
            Findings grouped by rule name.
        """
        findings: Dict[str, List[Tuple[str, Optional[float], str, int, str]]] = {}
        _ = (credsweeper_path, json_output_dir, timeout)
        if not os.path.exists(file_path):
            print_warning(f"File not found for CredSweeper analysis: {file_path}")
            return findings

        analysis_target = str(file_path)
        path_aliases: dict[str, str] = {}
        cleanup_dir: str | None = None
        if self._needs_xml_sanitized_analysis(str(file_path)):
            try:
                temp_root = create_analysis_temp_root(
                    prefix=".adscan_xml_file_",
                    preferred_parent=Path(file_path).resolve().parent,
                )
                cleanup_dir = str(temp_root)
                text = Path(file_path).read_text(encoding="utf-8", errors="replace")
                sanitized_path = build_sanitized_xml_analysis_copy(
                    source_path=str(file_path),
                    text=text,
                    temp_root=temp_root,
                )
                analysis_target = str(sanitized_path)
                path_aliases[str(sanitized_path)] = str(file_path)
                print_info_debug(
                    "[credsweeper] Using sanitized XML analysis copy: "
                    f"source={file_path} analysis_target={analysis_target}"
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_warning_debug(
                    f"[credsweeper] Failed to prepare sanitized XML copy for {file_path}: {type(exc).__name__}"
                )

        analysis_started_at = time.perf_counter()
        findings = self._run_library_path_scan(
            path_to_scan=analysis_target,
            rules_path=rules_path,
            include_custom_rules=include_custom_rules,
            rules_profile=rules_profile,
            drop_ml_none=drop_ml_none,
            ml_threshold=str(ml_threshold),
            doc=doc,
            depth=depth,
            no_filters=no_filters,
        )
        findings = self._remap_grouped_finding_paths(findings, path_aliases)

        try:
            print_info_debug(
                "[credsweeper] Analysis summary: "
                f"target={file_path} duration_seconds={time.perf_counter() - analysis_started_at:.2f} "
                f"grouped_rules={len(findings)} total_findings={self._count_total_grouped_findings(findings)}"
            )
            return findings
        finally:
            if cleanup_dir:
                shutil.rmtree(cleanup_dir, ignore_errors=True)

    def analyze_path_with_options(
        self,
        path_to_scan: str,
        *,
        credsweeper_path: Optional[str],
        json_output_dir: Optional[str] = None,
        rules_path: Optional[str] = None,
        include_custom_rules: bool = False,
        rules_profile: str = CREDSWEEPER_RULES_PROFILE_DEFAULT,
        drop_ml_none: bool | None = None,
        ml_threshold: str = "0.1",
        doc: bool = False,
        no_filters: bool = False,
        find_by_ext: bool = False,
        jobs: int | None = None,
        custom_ml_threshold: str | None = None,
        depth: bool = False,
        timeout: int = 300,
        _enable_xml_sanitization_pass: bool = True,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Analyze a file or directory path with CredSweeper using explicit options.

        Args:
            path_to_scan: File or directory path to analyze.
            credsweeper_path: Path to the CredSweeper executable.
            json_output_dir: Optional writable directory where CredSweeper should
                store temporary JSON output. When omitted, defaults to the source
                path directory for legacy compatibility.
            rules_path: Optional explicit rules file. When omitted, uses the
                primary rules from :func:`get_credsweeper_rules_paths`.
            include_custom_rules: When True, runs the custom ruleset in addition
                to the primary rules and merges results.
            rules_profile: Optional primary rules profile. Broad filesystem
                contexts should use ``filesystem_text`` or ``filesystem_doc``;
                targeted scans should keep the default profile.
            drop_ml_none: Optional override for findings where ``ml_probability``
                is missing. ``None`` applies the default service policy: drop
                them for primary rules and keep them for custom rules.
            ml_threshold: CredSweeper ML threshold value (string or float-like).
            doc: When True, run CredSweeper in document mode (``--doc``).
            no_filters: When True, disable CredSweeper filters (``--no-filters``).
            find_by_ext: When True, enable CredSweeper's native extension-based
                candidate discovery (``--find-by-ext``).
            jobs: Optional number of worker processes for CredSweeper ``--jobs``.
            depth: When True, enable CredSweeper's experimental recursive
                deep parsing mode (``--depth``) for documents/containers.
            timeout: Timeout in seconds for the command execution.

        Returns:
            Findings grouped by rule name.
        """
        findings: Dict[str, List[Tuple[str, Optional[float], str, int, str]]] = {}
        _ = (credsweeper_path, json_output_dir, timeout)
        if not os.path.exists(path_to_scan):
            print_warning(
                f"File or directory not found for CredSweeper analysis: {path_to_scan}"
            )
            return findings
        analysis_started_at = time.perf_counter()
        target_is_directory = os.path.isdir(path_to_scan)
        if target_is_directory:
            print_info_verbose(f"Analyzing path for credentials with CredSweeper: {path_to_scan}")
            print_info_debug(
                "[credsweeper] Library execution budget: "
                f"doc={doc} depth={depth} timeout_seconds={int(timeout)}"
            )
        # The library scan is a single OPAQUE call — no per-file signal — so a
        # directory scan shows an honest indeterminate spinner (spinner +
        # "Scanning N files for secrets…" + elapsed, no fabricated ETA) while it
        # runs. DISPLAY-ONLY and fail-open: on any dashboard failure the scan
        # runs plainly and returns identical findings.
        from adscan_internal.services.loot_progress import (
            count_files_under,
            indeterminate_scan_spinner,
        )

        spinner_ctx = (
            indeterminate_scan_spinner(
                "SMB Share Exposure · Secret Scan",
                label=f"Scanning {count_files_under(path_to_scan)} files for secrets…",
            )
            if target_is_directory
            else nullcontext()
        )
        with spinner_ctx:
            findings = self._run_library_path_scan(
                path_to_scan=path_to_scan,
                rules_path=rules_path,
                include_custom_rules=include_custom_rules,
                rules_profile=rules_profile,
                drop_ml_none=drop_ml_none,
                ml_threshold=str(ml_threshold),
                custom_ml_threshold=custom_ml_threshold,
                doc=doc,
                depth=depth,
                no_filters=no_filters,
                find_by_ext=find_by_ext,
                jobs=jobs,
            )

        if _enable_xml_sanitization_pass and os.path.isdir(path_to_scan) and not doc:
            supplemental_findings = self._analyze_sanitized_xml_overlay(
                root_path=path_to_scan,
                credsweeper_path=credsweeper_path,
                json_output_dir=json_output_dir,
                rules_path=rules_path,
                include_custom_rules=include_custom_rules,
                rules_profile=rules_profile,
                drop_ml_none=drop_ml_none,
                ml_threshold=ml_threshold,
                no_filters=no_filters,
                jobs=jobs,
                custom_ml_threshold=custom_ml_threshold,
                timeout=timeout,
            )
            findings = self._merge_grouped_findings(findings, supplemental_findings)

        if not findings:
            if target_is_directory:
                print_info_verbose("No credentials detected by CredSweeper.")
            return findings

        if target_is_directory:
            print_info_debug(
                "[credsweeper] Analysis summary: "
                f"target={path_to_scan} duration_seconds={time.perf_counter() - analysis_started_at:.2f} "
                f"grouped_rules={len(findings)} total_findings={self._count_total_grouped_findings(findings)}"
            )
        return findings


__all__ = [
    "CREDSWEEPER_RULES_PROFILE_DEFAULT",
    "CREDSWEEPER_RULES_PROFILE_FILESYSTEM",
    "CREDSWEEPER_RULES_PROFILE_FILESYSTEM_TEXT",
    "CREDSWEEPER_RULES_PROFILE_FILESYSTEM_DOC",
    "CREDSWEEPER_RULES_PROFILE_LDAP_DESCRIPTION",
    "CredSweeperService",
    "CredSweeperFinding",
    "get_default_credsweeper_jobs",
    "get_default_credsweeper_timeout",
    "get_credsweeper_rules_paths",
]
