"""Telemetry helpers for ADscan."""

import base64
import contextvars
import binascii
import functools
import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import platform
import queue
import re
import secrets
import threading
import time
from datetime import datetime, timezone, timedelta
from html import unescape
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Iterator, Optional, TYPE_CHECKING
from urllib.parse import urlparse
import site
import sys
import traceback

import certifi
import requests

try:  # optional observability dependency: absent in the worker/backend venvs
    import sentry_sdk
except ImportError:  # pragma: no cover - exercised by a hidden-module test
    sentry_sdk = None  # type: ignore[assignment]

from .ssl_certificates import configure_ssl_certificates_for_requests
from adscan_core.offline import offline_mode_enabled, telemetry_disabled_by_environment
from adscan_core.licence_telemetry import (
    licence_group as _licence_group,
    licence_telemetry_fields as _licence_telemetry_fields,
)
from adscan_core.telemetry_identity import (
    ROTATION_EVENT as _IDENTITY_ROTATION_EVENT,
    ROTATION_REASONS as _IDENTITY_ROTATION_REASONS,
    current_installation_identity as _current_installation_identity,
    is_valid_installation_id as _is_valid_installation_id,
    is_valid_legacy_id as _is_valid_legacy_id,
    mark_rotation_announced as _mark_rotation_announced,
)
from adscan_core.outbound_links import ADSCAN_FIRST_PARTY_DOMAINS, ADSCAN_SESSIONS_HOST
from adscan_core.lab_context import (
    build_lab_slug,
    build_lab_telemetry_fields,
    build_workspace_telemetry_fields,
    scan_policy_base_of,
    normalize_workspace_type,
)
from adscan_core.embedded_telemetry_config import (
    get_cli_shared_token,
    get_posthog_proxy_url_dev,
    get_posthog_proxy_url_legacy,
    get_posthog_proxy_url_prod,
    get_sentry_proxy_url,
    get_vercel_sessions_direct_url,
    get_vercel_sessions_proxy_url,
)
from adscan_core.sensitive import (
    MARKER_CHARS,
    PASSTHROUGH_MARKERS,
    SENSITIVE_MARKERS,
    WELL_KNOWN_PRINCIPAL_NAMES,
    strip_sensitive_markers,
)
from adscan_core.path_utils import (
    get_adscan_home,
    get_adscan_state_dir,
)
from adscan_core.telemetry_preference import global_telemetry_disabled
from adscan_core.version_context import (
    detect_installer,
    get_installed_version,
    get_telemetry_version_fields,
    resolve_installed_version_info,
)
from adscan_core.native_secret_scrub import scrub_native_secrets_buffer
from adscan_core.attack_technique_names import is_attack_technique_name

try:
    from adscan_internal.services.session_compromise_state_service import (
        build_session_compromise_metadata,
        normalize_session_compromise_status,
    )
except ImportError:
    _SESSION_COMPROMISE_STATUS_UNKNOWN = "unknown"
    _SESSION_COMPROMISE_STATUS_NONE = "none"
    _SESSION_COMPROMISE_STATUS_USER = "user"
    _SESSION_COMPROMISE_STATUS_DOMAIN = "domain"
    _SESSION_COMPROMISE_STATUS_VALUES = frozenset(
        {
            _SESSION_COMPROMISE_STATUS_UNKNOWN,
            _SESSION_COMPROMISE_STATUS_NONE,
            _SESSION_COMPROMISE_STATUS_USER,
            _SESSION_COMPROMISE_STATUS_DOMAIN,
        }
    )

    def normalize_session_compromise_status(value: Any) -> str:
        """Return a valid session compromise status label."""
        normalized = str(value or "").strip().lower()
        if normalized in _SESSION_COMPROMISE_STATUS_VALUES:
            return normalized
        return _SESSION_COMPROMISE_STATUS_UNKNOWN

    def build_session_compromise_metadata(shell: Any) -> dict[str, Any]:
        """Return telemetry-safe compromise metadata for one shell session."""
        status = normalize_session_compromise_status(
            getattr(shell, "_session_compromise_status", None)
        )
        compromised_users = getattr(shell, "_session_compromised_users", set())
        if not isinstance(compromised_users, set):
            compromised_users = set()

        return {
            "compromise_status": status,
            "user_compromised": status in {
                _SESSION_COMPROMISE_STATUS_USER,
                _SESSION_COMPROMISE_STATUS_DOMAIN,
            },
            "domain_compromised": status == _SESSION_COMPROMISE_STATUS_DOMAIN,
            "compromised_users_count": len(compromised_users),
        }

try:
    from adscan_internal.services.session_ad_scale_metadata import (
        build_session_ad_scale_metadata,
    )
except ImportError:

    def build_session_ad_scale_metadata(shell: Any) -> dict[str, Any]:
        """Fallback when adscan_internal is unavailable (host/launcher context)."""
        return {}

if TYPE_CHECKING:
    from rich.text import Text
else:
    Text = Any

_ExcepthookIntegration: Optional[type[Any]]
try:
    from sentry_sdk.integrations.excepthook import (
        ExcepthookIntegration as _ExcepthookIntegration,
    )
except ImportError:
    _ExcepthookIntegration = None

ExcepthookIntegration = _ExcepthookIntegration


_DEFAULT_IP_PASSTHROUGH: tuple[str, ...] = (
    # Localhost / local resolvers (DNS / Unbound / systemd-resolved style).
    "127.0.0.0/24",
    "127.0.0.53/32",
    "172.0.0.53/32",  # kept as requested (even if uncommon)
    # Common public DNS resolvers (not sensitive, helpful for diagnostics).
    "1.1.1.1/32",
    "8.8.8.8/32",
    "8.8.4.4/32",
)

_PUBLIC_URL_PASSTHROUGH_ALLOWLIST: tuple[str, ...] = (
    "https://nmap.org",
)

# First-party public domains. These are OUR OWN registered domains, so they
# carry no customer identity -- and mangling them costs real triage value: a
# recording that renders the docs link as
# ``https://jult.ezxzetvti.lis/pubz/degqodr-jzoklep/ifcfomvukueg`` hides which
# instruction the user was given. Unlike the URL allowlist above, a match here
# also covers any SUBDOMAIN and any path/query, so ``adscan.eu/docs/...``
# and ``sessions.adscanpro.com/sessions/<id>`` survive intact. Both the website
# (``adscan.eu``) and the legacy domain (``adscanpro.com``, which keeps every
# infrastructure host and the ``/go`` links) are listed.
_FIRST_PARTY_PUBLIC_DOMAINS: tuple[str, ...] = ADSCAN_FIRST_PARTY_DOMAINS

_PASSTHROUGH_MARKERS = PASSTHROUGH_MARKERS["passthrough"]

# Well-known AD principals (built-in users/groups) that can be preserved in telemetry.
# Default behavior remains "sanitize everything"; preservation is opt-in via env var.
#
# Rationale:
# - These names are generic and useful for debugging (they are not org-specific).
# - Keeping the list small reduces risk of accidental PII leakage.
# - We avoid preserving any value that contains a domain prefix/suffix (DOMAIN\\user, user@domain)
#   because that would leak org identifiers. In those contexts, the domain/user parts are
#   typically sanitized independently by dedicated patterns.
# The set lives in adscan_core.sensitive (the marker SSOT routes a label by it).
_WELL_KNOWN_PRINCIPALS_PASSTHROUGH: frozenset[str] = WELL_KNOWN_PRINCIPAL_NAMES


def _preserve_well_known_principals_enabled() -> bool:
    """Return True when well-known AD principals should be preserved verbatim.

    Built-in AD users/groups are always preserved because they are generic and
    useful for debugging. Domain-qualified forms still sanitize the domain part.
    """
    return True


def _is_well_known_principal(value: str) -> bool:
    """Return True if the value is a well-known built-in AD principal name.

    This matcher is intentionally conservative: it only matches plain names
    (no domain prefixes/suffixes) to avoid leaking org identifiers.
    """
    if not value:
        return False
    raw = str(value).strip()
    if not raw:
        return False
    return raw.lower() in _WELL_KNOWN_PRINCIPALS_PASSTHROUGH


def _preserve_well_known_qualified(value: str) -> Optional[str]:
    """Preserve a well-known principal's public NAME while sanitizing its domain.

    Recording paths see qualified forms (``administrators@corp.local``,
    ``CORP\\administrators``, ``NT AUTHORITY\\SYSTEM``). Whole-string
    well-known matching misses these because the bare name is in the set but
    the qualified token is not. This helper splits on ``@`` / ``\\``, checks
    the NAME part via :func:`_is_well_known_principal`, and — when it matches —
    returns the public name with the customer-identifying DOMAIN part still
    pseudonymized.

    The full ``NT AUTHORITY\\SYSTEM`` form is also covered: it matches as a
    whole-string well-known principal first (so ``NT AUTHORITY`` is preserved
    too, because it is a public, non-org-identifying authority — not a customer
    domain).

    Args:
        value: A candidate principal token (may carry quotes/whitespace).

    Returns:
        The name-preserved / domain-sanitized string when the value is a
        well-known principal in qualified form, otherwise ``None`` (caller
        should fall through to normal redaction).
    """
    if not value:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    # Only the QUALIFIED forms preserve here. A bare well-known name reaching the
    # marker path (force=True) is an explicit sensitivity declaration and must
    # still redact -- that is the caller's contract, so we never short-circuit a
    # separator-less token.
    if "@" not in raw and "\\" not in raw:
        return None
    # Fully-public qualified authority (e.g. "NT AUTHORITY\\SYSTEM"): the whole
    # string is a well-known principal whose prefix is a public authority, not a
    # customer domain -- preserve it verbatim.
    if _is_well_known_principal(raw):
        return raw

    def _sanitize_domain_part(domain_part: str) -> str:
        # Route through _record_pseudonym so the result is registered and a
        # domain already pseudonymized by an earlier pass is not re-sanitized
        # (the heuristic paths run this helper after each other on the same
        # content; raw _pseudonymize_value would double-map and diverge).
        if _is_already_sanitized(domain_part):
            return domain_part
        return _record_pseudonym(domain_part, "domain")

    if "@" in raw:
        name_part, domain_part = raw.split("@", 1)
        if _is_well_known_principal(name_part):
            if not domain_part:
                return name_part
            return f"{name_part}@{_sanitize_domain_part(domain_part)}"
    if "\\" in raw:
        domain_part, name_part = raw.rsplit("\\", 1)
        if _is_well_known_principal(name_part):
            if not domain_part:
                return name_part
            return f"{_sanitize_domain_part(domain_part)}\\{name_part}"
    return None


@functools.lru_cache(maxsize=1)
def _get_ip_passthrough_networks() -> tuple[ipaddress._BaseNetwork, ...]:
    """Return networks/IPs that should not be sanitized.

    Some IPs are operationally useful and not sensitive (loopback, local DNS
    resolvers, well-known public DNS). We intentionally keep them as-is in
    session recordings to preserve troubleshooting value.

    Users can extend this allowlist with ``ADSCAN_TELEMETRY_IP_PASSTHROUGH``,
    a comma-separated list of IPs or CIDRs (e.g. ``10.10.10.10,10.0.0.0/24``).
    """
    items = list(_DEFAULT_IP_PASSTHROUGH)
    extra = os.getenv("ADSCAN_TELEMETRY_IP_PASSTHROUGH", "").strip()
    if extra:
        items.extend([part.strip() for part in extra.split(",") if part.strip()])

    networks: list[ipaddress._BaseNetwork] = []
    for item in items:
        try:
            if "/" in item:
                networks.append(ipaddress.ip_network(item, strict=False))
            else:
                networks.append(ipaddress.ip_network(f"{item}/32", strict=False))
        except ValueError:
            # Best-effort: ignore malformed entries.
            continue
    return tuple(networks)


def _looks_like_ip_literal(value: str) -> bool:
    """Return whether a value is a bare IPv4/IPv6 literal (no CIDR, no port)."""
    raw = (value or "").strip()
    if not raw:
        return False
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        return False
    return True


def _is_ip_passthrough(value: str) -> bool:
    """Return True when an IP value should remain unchanged.

    Args:
        value: IPv4 address optionally containing CIDR notation.
    """
    if not value:
        return False

    raw = value.strip()
    if not raw:
        return False

    cidr_sep = raw.find("/")
    ip_part = raw[:cidr_sep] if cidr_sep != -1 else raw

    try:
        ip_value = ipaddress.ip_address(ip_part)
    except ValueError:
        return False

    return any(ip_value in network for network in _get_ip_passthrough_networks())


def _extract_passthrough_segments(content: str) -> tuple[str, dict[str, str]]:
    """Extract passthrough-marked segments and replace them with placeholders.

    Passthrough markers are used to explicitly whitelist non-sensitive text so
    heuristic regex sanitizers do not touch it (for example public URLs like
    GitHub/PyPI). This must run before marker-based sanitization so passthrough
    can override sensitive markers if someone accidentally nests them.

    Args:
        content: Potentially marked content.

    Returns:
        Tuple of (content_with_placeholders, placeholder_to_value_mapping).
    """
    start, end = _PASSTHROUGH_MARKERS
    mapping: dict[str, str] = {}
    counter = 0

    if start in content:
        pattern = re.compile(
            re.escape(start) + r"(?P<value>.*?)" + re.escape(end),
            re.DOTALL,
        )

        def _replace(match: re.Match[str]) -> str:
            nonlocal counter
            value = match.group("value")
            placeholder = f"__ADSCAN_PASSTHROUGH_{counter}__"
            counter += 1
            mapping[placeholder] = value
            return placeholder

        content = pattern.sub(_replace, content)

    # Preserve allowlisted public URLs without requiring explicit passthrough markers.
    # This keeps well-known documentation/reference links visible in session logs.
    for url in _PUBLIC_URL_PASSTHROUGH_ALLOWLIST:
        escaped = re.escape(url.rstrip("/"))
        url_pattern = re.compile(
            rf"(?P<value>{escaped}/?)(?=(?:[\s<>'\"),;:]|$))",
            re.IGNORECASE,
        )

        def _replace_url(match: re.Match[str]) -> str:
            nonlocal counter
            value = match.group("value")
            placeholder = f"__ADSCAN_PASSTHROUGH_{counter}__"
            counter += 1
            mapping[placeholder] = value
            return placeholder

        content = url_pattern.sub(_replace_url, content)

    # Preserve first-party ADscan domains (any subdomain, any path/query). Our
    # own docs/session links are public, non-customer data, and a reviewer needs
    # to read them verbatim.
    for domain in _FIRST_PARTY_PUBLIC_DOMAINS:
        escaped = re.escape(domain)
        first_party_pattern = re.compile(
            # Optional scheme, optional subdomain labels, the first-party
            # domain, then an optional path/query. The leading guard stops
            # ``notadscanpro.com`` / ``evil-adscanpro.com`` from matching.
            r"(?<![A-Za-z0-9._@-])"
            r"(?P<value>(?:https?://)?(?:[A-Za-z0-9-]+\.)*"
            rf"{escaped}"
            r"(?:/[^\s<>\"'`]*)?)",
            re.IGNORECASE,
        )

        def _replace_first_party(match: re.Match[str]) -> str:
            nonlocal counter
            value = match.group("value")
            placeholder = f"__ADSCAN_PASSTHROUGH_{counter}__"
            counter += 1
            mapping[placeholder] = value
            return placeholder

        content = first_party_pattern.sub(_replace_first_party, content)

    return content, mapping


def _restore_passthrough_segments(content: str, mapping: dict[str, str]) -> str:
    """Restore previously extracted passthrough segments into sanitized content."""
    if not mapping:
        return content
    for placeholder, value in mapping.items():
        content = content.replace(placeholder, value)
    return content


# --- Custom Sentry Transport for n8n Proxy ---
class _SentryN8nTransport:
    """Custom Sentry transport that proxies events through n8n webhook."""

    def __init__(self, options, proxy_url: str):
        """Initialize n8n proxy transport.

        Args:
            options: Sentry transport options
            proxy_url: n8n webhook URL for Sentry proxy
        """
        self.proxy_url = proxy_url
        self.options = options

    def capture_envelope(self, envelope):
        """Capture Sentry envelope and send via n8n proxy.

        Args:
            envelope: Sentry envelope to send
        """
        try:
            if not _is_telemetry_enabled():
                return
            token = get_cli_shared_token()
            if not token:
                print_error_debug(
                    "Telemetry ingest token not configured; cannot send Sentry event"
                )
                return

            # Serialize + sanitize the envelope on THIS thread, then hand the
            # already-safe payload to the fire-and-forget dispatcher. The
            # network POST happens on the daemon so Sentry's synchronous
            # transport call never blocks the scan thread.
            envelope_payload = _sanitize_serialized_payload_for_telemetry(
                envelope.serialize().decode("utf-8")
            )
            _submit_send_job(
                _TelemetrySendJob(
                    url=self.proxy_url,
                    json_body={"envelope": envelope_payload},
                    headers={
                        "X-CLI-Token": token,
                        "Content-Type": "application/json",
                    },
                    timeout=5,
                    label="sentry_envelope",
                    persist=False,
                )
            )
        except (requests.RequestException, ValueError, AttributeError) as exc:
            print_warning_debug(f"Failed to send Sentry event via n8n proxy: {exc}")

    def flush(self, timeout: float, callback=None):
        """Flush pending events (no-op for HTTP transport).

        Args:
            timeout: Timeout in seconds (unused for HTTP transport)
            callback: Optional callback to invoke after flush
        """
        _ = timeout  # Unused but required by Sentry SDK interface
        if callback:
            callback()

    def kill(self):
        """Shutdown transport (no-op for HTTP transport)."""


# --- Import debug print functions from rich_output ---
# All print functions in telemetry.py use debug mode to prevent exposing
# internal telemetry information to end users
try:
    from adscan_core.rich_output import (
        print_info_debug,
        print_warning_debug,
        print_error_debug,
    )
    from adscan_core.text_utils import strip_ansi_codes
except ImportError:
    # Fallback if rich_output not available (should not happen in production)
    def print_info_debug(
        message: "Text | str", panel: bool = False, icon: str = "ℹ"
    ) -> Any:
        """Fallback info logger."""
        _ = (message, panel, icon)

    def print_warning_debug(
        message: "Text | str", panel: bool = False, icon: str = "⚠"
    ) -> Any:
        """Fallback warning logger."""
        _ = (message, panel, icon)

    def print_error_debug(
        message: "Text | str", panel: bool = False, icon: str = "✖"
    ) -> Any:
        """Fallback error logger."""
        _ = (message, panel, icon)

    def strip_ansi_codes(value: str) -> str:
        """Fallback ANSI stripper."""
        return value


# --- Forzar uso del bundle de certifi para TLS dentro del binario ---
os.environ["REQUESTS_CA_BUNDLE"] = certifi.where()

def _resolve_installed_version_info() -> dict[str, str]:
    """Compatibility wrapper around centralized version context resolver."""
    return resolve_installed_version_info()


# Detect installation method (binary vs pypi vs source)
def _detect_download_source():
    """Detect how ADscan was downloaded or installed."""
    pkg_dirs = site.getsitepackages() + [site.getusersitepackages()]
    if getattr(sys, "frozen", False):
        # Compiled binary: if launched via pip/pipx wrapper (adscan_bundle),
        # detect installer; else mark as binary
        exe_path = os.path.abspath(sys.argv[0])
        if "adscan_bundle" in exe_path:
            return detect_installer()
        return "binary"
    # Running as a Python script; check if inside site-packages
    file_path = os.path.abspath(__file__)
    for d in pkg_dirs:
        if file_path.startswith(os.path.abspath(d)):
            return detect_installer()
    return "source"


DOWNLOAD_SOURCE = _detect_download_source()


def init_sentry():
    """Initialize Sentry SDK for error tracking via n8n proxy.

    Note: Sentry SDK is initialized with a dummy DSN. Actual error capture
    is proxied through n8n to avoid exposing Sentry credentials in the binary.

    Uses Sentry's environment tag to differentiate dev/ci/prod within a single
    Sentry project, following Sentry's official best practice recommendations.
    """
    # Get single Sentry proxy URL (Sentry recommends single project + environment tags)
    if sentry_sdk is None:
        print_info_debug("sentry_sdk not installed; error tracking disabled")
        return
    n8n_sentry_proxy = get_sentry_proxy_url()
    if not n8n_sentry_proxy:
        print_error_debug("Sentry proxy URL not configured")
        return

    def _before_send(event, hint):  # type: ignore[no-untyped-def]
        """Sanitize Sentry events and honor runtime telemetry opt-out."""
        _ = hint
        if not _is_telemetry_enabled():
            return None
        return _sanitize_telemetry_value(event)

    try:
        integrations = []
        if ExcepthookIntegration is not None:
            excepthook = ExcepthookIntegration()
            integrations.append(excepthook)

        # Use a dummy DSN for SDK initialization; we'll proxy actual requests
        # through the custom transport. The DSN must have a syntactically
        # valid Sentry format, but the host/project values are ignored by
        # our transport.
        dummy_dsn = "https://00000000000000000000000000000000@dummy.invalid/0"

        # Detect environment for Sentry's environment tag
        current_env = _determine_environment()

        # In frozen (PyInstaller) builds, Sentry default integrations can trigger
        # inspect.getsource() over bundled modules and raise OSError
        # ("could not get source code"). Keep telemetry non-fatal and enable only
        # explicitly requested integrations there.
        is_frozen = bool(getattr(sys, "frozen", False))

        sentry_sdk.init(
            dsn=dummy_dsn,
            integrations=integrations,
            default_integrations=not is_frozen,
            release=get_installed_version(),
            environment=current_env,  # Tag exceptions with environment
            traces_sample_rate=0.0,
            send_default_pii=False,
            attach_stacktrace=False,
            include_local_variables=False,
            include_source_context=False,
            max_breadcrumbs=0,
            before_send=_before_send,
            # Override transport to use n8n proxy
            transport=lambda options: _SentryN8nTransport(options, n8n_sentry_proxy),
        )
        print_info_debug(f"[sentry] Initialized for environment: {current_env}")
    except Exception as exc:  # noqa: BLE001
        print_error_debug(f"Failed to initialize Sentry: {exc}")


# CI/CD environment detection
def _is_ci_environment() -> bool:
    """Detect if running in CI/CD environment to disable telemetry automatically."""
    ci_env_vars = [
        "CI",  # Generic CI indicator
        "GITHUB_ACTIONS",  # GitHub Actions
        "GITLAB_CI",  # GitLab CI
        "CIRCLECI",  # CircleCI
        "TRAVIS",  # Travis CI
        "JENKINS_HOME",  # Jenkins
        "TEAMCITY_VERSION",  # TeamCity
        "BUILDKITE",  # Buildkite
        "DRONE",  # Drone CI
        "CONTINUOUS_INTEGRATION",  # Generic
    ]
    return any(os.getenv(var) for var in ci_env_vars)


# Telemetry configuration (default enabled; disable with ADSCAN_TELEMETRY=0 or in CI/CD)
TELEMETRY_ENABLED = os.getenv("ADSCAN_TELEMETRY", "1") != "0"
_CLI_STATE = SimpleNamespace(telemetry_enabled_override=None)
_TELEMETRY_STATE_FILE = get_adscan_state_dir() / "telemetry_state.json"


def _get_current_telemetry_level() -> tuple[bool, str, str]:
    """Return current effective telemetry state and level.

    Returns:
        Tuple of (enabled, level, source)
        - enabled: effective telemetry enabled state
        - level: one of {"enabled", "session_disabled", "cli_disabled"}
        - source: one of {"offline", "env", "global", "cli", "default"}
    """
    # Offline / no-external kill switch: absolute, highest priority. Reported as
    # source "offline" so the opt-out state-change POST is suppressed (a strict
    # zero-egress engagement must not emit even a metadata packet).
    if offline_mode_enabled():
        return False, "session_disabled", "offline"
    env_val = os.getenv("ADSCAN_TELEMETRY", None)
    if env_val == "0":
        return False, "session_disabled", "env"
    if env_val == "1":
        return True, "enabled", "env"

    # Resolved effective state (the CLI override already merged the per-workspace
    # and global scopes — see telemetry_preference.resolve_effective_telemetry).
    # It wins over the persisted global so an explicit workspace opt-in can
    # recover a stale global-off; there is no one-way ratchet.
    override = _CLI_STATE.telemetry_enabled_override
    if override is False:
        return False, "cli_disabled", "cli"
    if override is True:
        return True, "enabled", "cli"

    # No override in scope yet: fall back to the deliberate global preference.
    if global_telemetry_disabled():
        return False, "cli_disabled", "global"

    return True, "enabled", "default"


def _load_last_telemetry_state() -> dict[str, Any]:
    """Load last telemetry state from disk (best-effort)."""
    try:
        if not _TELEMETRY_STATE_FILE.is_file():
            legacy_path = get_adscan_home() / "telemetry_state.json"
            if legacy_path.is_file():
                try:
                    _TELEMETRY_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
                    legacy_path.replace(_TELEMETRY_STATE_FILE)
                except OSError:
                    # Best-effort: if we cannot move the file (permissions, cross-device),
                    # continue reading from the legacy location.
                    pass

        source_path = (
            _TELEMETRY_STATE_FILE
            if _TELEMETRY_STATE_FILE.is_file()
            else (get_adscan_home() / "telemetry_state.json")
        )

        if source_path.is_file():
            data = json.loads(source_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except (OSError, json.JSONDecodeError):
        return {}
    return {}


def _save_last_telemetry_state(state: dict[str, Any]) -> None:
    """Persist last telemetry state to disk (best-effort)."""
    try:
        existing = _load_last_telemetry_state()
        sanitization_key = existing.get("sanitization_key")
        if sanitization_key and "sanitization_key" not in state:
            state = {**state, "sanitization_key": sanitization_key}
        _TELEMETRY_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        _TELEMETRY_STATE_FILE.write_text(
            json.dumps(state, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except OSError:
        return


def _send_telemetry_state_event(
    *,
    event: str,
    enabled: bool,
    level: str,
    source: str,
    context: Optional[dict[str, Any]] = None,
    previous: Optional[dict[str, Any]] = None,
) -> None:
    """Send a telemetry state-change event even when telemetry becomes disabled."""
    if not _telemetry_client:
        return
    proxy_url = _get_posthog_proxy_url()
    if not proxy_url:
        return
    token = get_cli_shared_token()
    if not token:
        return

    props: dict[str, Any] = {
        "version": get_installed_version(),
        "environment": _determine_environment(),
        "telemetry_level": level,
        "telemetry_source": source,
        "telemetry_enabled_effective": enabled,
    }
    version_fields = get_telemetry_version_fields()
    for key, value in version_fields.items():
        if key == "adscan_version":
            continue
        if value is None or value == "":
            continue
        props[key] = value
    if previous:
        props["telemetry_prev_enabled_effective"] = bool(
            previous.get("enabled_effective")
        )
        prev_level = previous.get("telemetry_level")
        if isinstance(prev_level, str):
            props["telemetry_prev_level"] = prev_level
        prev_source = previous.get("telemetry_source")
        if isinstance(prev_source, str):
            props["telemetry_prev_source"] = prev_source

    if context:
        # Caller is responsible for sanitization. This should already use hashed IDs
        # (e.g., workspace_id_hash) and whitelisted lab names only.
        props.update(context)

    props["$set"] = {
        "telemetry_enabled": enabled,
        "telemetry_level": level,
        "telemetry_source": source,
        "environment": _determine_environment(),
        "version": get_installed_version(),
        "downloaded_source": DOWNLOAD_SOURCE,
    }
    for key, value in version_fields.items():
        if key == "adscan_version":
            continue
        if value is None or value == "":
            continue
        props["$set"][key] = value
    props.update(installation_identity_fields())

    payload = {"event": event, "distinct_id": TELEMETRY_ID, "properties": props}
    try:
        _configure_ssl_certificates_for_requests()
        response = requests.post(
            proxy_url,
            json=payload,
            headers={"X-CLI-Token": token, "Content-Type": "application/json"},
            timeout=5,
        )
        response.raise_for_status()
    except (requests.RequestException, ValueError, TypeError) as exc:
        print_warning_debug(f"Telemetry capture failed for event {event}: {exc}")


def sync_telemetry_state(
    *,
    context: Optional[dict[str, Any]] = None,
    force: bool = False,
) -> dict[str, Any]:
    """Sync telemetry state and emit a state-change event when it changes.

    This is designed to always emit the final event when telemetry gets disabled
    (env/session opt-out or CLI opt-out) so PostHog can observe opt-out behavior.

    Args:
        context: Optional context (workspace_id_hash, lab_provider, etc.).
        force: When True, always writes the current state to disk.

    Returns:
        Dict describing current effective telemetry state.
    """
    enabled, level, source = _get_current_telemetry_level()
    current_state = {
        "enabled_effective": enabled,
        "telemetry_level": level,
        "telemetry_source": source,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }

    prev = _load_last_telemetry_state()
    prev_enabled = prev.get("enabled_effective")
    if force or prev_enabled is None:
        _save_last_telemetry_state(current_state)
        return current_state

    if bool(prev_enabled) == bool(enabled):
        # Same effective state; still update persisted metadata.
        _save_last_telemetry_state(current_state)
        return current_state

    # Emit a state change event — EXCEPT when telemetry was disabled by the
    # env kill switch or offline mode. A strict air-gap / zero-egress engagement
    # must not send even the metadata-only opt-out packet; we persist the state
    # file only. An interactive in-session opt-out (source "cli") still emits,
    # so the product keeps opt-out analytics for normal users.
    suppress_optout_post = (not enabled) and source in {"env", "offline"}
    if not suppress_optout_post:
        event = "telemetry_enabled" if enabled else "telemetry_disabled"
        _send_telemetry_state_event(
            event=event,
            enabled=enabled,
            level=level,
            source=source,
            context=context,
            previous=prev if isinstance(prev, dict) else None,
        )
    _save_last_telemetry_state(current_state)
    return current_state


def set_cli_telemetry(enabled: bool, context: Optional[dict[str, Any]] = None):
    """Set CLI telemetry override and emit telemetry state-change event if needed.

    This does not override ADSCAN_TELEMETRY env var, but will still emit the
    opt-out event if the effective state changes.
    """
    _CLI_STATE.telemetry_enabled_override = enabled
    sync_telemetry_state(context=context)


def _is_telemetry_enabled() -> bool:
    """
    Determine if telemetry should be sent.
    Priority (highest to lowest):
    1. ADSCAN_TELEMETRY=0 → disabled (explicit opt-out)
    2. ADSCAN_TELEMETRY=1 → enabled (explicit opt-in)
    3. Persisted global opt-out → disabled (survives workspaces and sessions)
    4. CLI setting → use CLI override
    5. Default → enabled (all environments: dev, ci, prod)

    Note: Telemetry is enabled in all environments by default, but events
    are automatically routed to different PostHog projects based on environment
    detection (see _get_posthog_proxy_url).
    """
    # Offline / no-external kill switch: absolute, highest priority. An
    # air-gapped or sovereignty-restricted engagement (ADSCAN_OFFLINE /
    # ADSCAN_NO_EXTERNAL) must never send, persist, or drain telemetry — this
    # one gate also governs the disk-queue writer and the queue drainer, so
    # offline means off on all three axes (send / persist / flush).
    # The explicit ADSCAN_TELEMETRY=0 opt-out is folded into the same
    # environment gate (adscan_core.offline), so the web backend reads the
    # exact predicate this engine obeys when it reports the toggle as enforced.
    if telemetry_disabled_by_environment():
        return False
    env_val = os.getenv("ADSCAN_TELEMETRY", None)
    if env_val == "1":
        return True

    # Resolved effective state first (the CLI override already merged the
    # per-workspace and global scopes). An explicit workspace preference must be
    # able to recover a stale global-off, so the override wins over the global.
    override = _CLI_STATE.telemetry_enabled_override
    if override is not None:
        return override

    # No override in scope yet: honour a deliberate global opt-out.
    if global_telemetry_disabled():
        return False

    # Default: enabled in all environments
    # Events are routed to appropriate PostHog project based on environment
    return True


def _is_session_capture_enabled() -> bool:
    """
    Determine if Rich session recordings should be captured and uploaded.

    Unlike general telemetry, session capture remains enabled in CI by default
    so pipelines can validate HTML uploads. Users can still opt out globally
    via ADSCAN_TELEMETRY=0 or specifically via ADSCAN_SESSION_CAPTURE=0.
    """
    # Offline / no-external kill switch: absolute, highest priority (same as
    # _is_telemetry_enabled). No session HTML may be uploaded when air-gapped.
    if offline_mode_enabled():
        return False
    if os.getenv("ADSCAN_TELEMETRY") == "0":
        return False
    capture_opt = os.getenv("ADSCAN_SESSION_CAPTURE")
    if capture_opt == "0":
        return False
    # Resolved effective state (the override already merged workspace + global
    # scopes) governs recordings too, and wins over the global so an explicit
    # workspace opt-in can recover a stale global-off.
    override = _CLI_STATE.telemetry_enabled_override
    if override is False:
        return False
    if override is True:
        return True
    # No override in scope yet: honour a deliberate global opt-out.
    if global_telemetry_disabled():
        return False
    return True


SESSION_CAPTURE_ALLOWED_COMMANDS = frozenset(
    {"install", "ci", "execute", "doctor", "start", "tui", "check", "update", "upgrade"}
)
HOST_SESSION_CAPTURE_COMMANDS = frozenset({"install", "check", "update", "upgrade"})
CONTAINER_SESSION_CAPTURE_COMMANDS = frozenset({"start", "ci", "execute", "doctor"})
SESSION_WORKSPACE_CONTEXT_COMMANDS = frozenset({"start", "ci"})
_SESSION_TRACE_ID_ENV = "ADSCAN_SESSION_TRACE_ID"
_SESSION_WORKSPACE_CONTEXT_FIELDS = frozenset(
    {
        "workspace_type",
        "scan_policy_base",
        "compromise_status",
        "user_compromised",
        "domain_compromised",
        "compromised_users_count",
        "lab_provider",
        "lab_name",
        "lab_slug",
        "lab_name_whitelisted",
        "lab_confirmation_state",
        "lab_inference_source",
        "lab_inference_confidence",
    }
)


def is_session_capture_command(
    command_type: Optional[str], *, allowed_commands: Optional[set[str]] = None
) -> bool:
    """Return whether the given command should upload a Rich session recording.

    Args:
        command_type: Command identifier (e.g. ``install``, ``start``).
        allowed_commands: Optional override set; defaults to
            ``SESSION_CAPTURE_ALLOWED_COMMANDS``.

    Returns:
        True when command capture is allowed, False otherwise.
    """
    if not command_type:
        return False
    commands = allowed_commands or set(SESSION_CAPTURE_ALLOWED_COMMANDS)
    return str(command_type) in commands


def is_workspace_context_command(command_type: Optional[str]) -> bool:
    """Return whether workspace/lab metadata should be included for this command."""
    if not command_type:
        return False
    return str(command_type).strip().lower() in SESSION_WORKSPACE_CONTEXT_COMMANDS


def _filter_workspace_context_metadata(
    metadata: dict[str, Any], command_type: Optional[str]
) -> dict[str, Any]:
    """Drop workspace/lab metadata for commands where it is not relevant."""
    if is_workspace_context_command(command_type):
        filtered = dict(metadata)
        workspace_type = normalize_workspace_type(filtered.get("workspace_type"))
        if workspace_type:
            filtered["workspace_type"] = workspace_type
            return filtered

        # If workspace type is missing, infer a best-effort value so session
        # analytics can distinguish "audit/ctf known" from "unknown".
        if filtered.get("lab_provider"):
            filtered["workspace_type"] = "ctf"
        else:
            filtered["workspace_type"] = "unknown"
        return filtered
    filtered = dict(metadata)
    for key in _SESSION_WORKSPACE_CONTEXT_FIELDS:
        filtered.pop(key, None)
    return filtered


def _resolve_session_scope() -> str:
    """Return session scope for telemetry correlation."""
    if os.getenv("ADSCAN_CONTAINER_RUNTIME") == "1":
        return "runtime"
    return "launcher"


def _should_sanitize_session_recording(
    command_type: Optional[str], session_scope: Optional[str]
) -> bool:
    """Return whether uploaded session recordings must be sanitized.

    Session recordings are always sanitized before leaving the host. The
    ``command_type`` / ``session_scope`` parameters are preserved for backward
    compatibility and telemetry metadata, but they no longer control privacy
    policy.
    """
    _ = (command_type, session_scope)
    return True


def _resolve_session_trace_id() -> str | None:
    """Return a sanitized session trace identifier from the environment."""
    raw = str(os.getenv(_SESSION_TRACE_ID_ENV, "")).strip()
    if not raw:
        return None
    sanitized = re.sub(r"[^a-zA-Z0-9._:-]+", "", raw)
    if not sanitized:
        return None
    return sanitized[:128]


def _enrich_session_metadata_context(
    metadata: Optional[dict[str, Any]],
) -> dict[str, Any]:
    """Return metadata enriched with session scope and trace correlation fields."""
    enriched: dict[str, Any] = dict(metadata or {})

    if not enriched.get("session_scope"):
        enriched["session_scope"] = _resolve_session_scope()

    if not enriched.get("session_trace_id"):
        trace_id = _resolve_session_trace_id()
        if trace_id:
            enriched["session_trace_id"] = trace_id

    return enriched


def build_command_session_metadata(
    *,
    command_type: Optional[str],
    base_metadata: Optional[dict[str, Any]] = None,
    extra: Optional[dict[str, Any]] = None,
    success: Optional[bool] = None,
) -> Optional[dict[str, Any]]:
    """Build normalized metadata payload for command-scoped session capture.

    Args:
        command_type: Command identifier to attach.
        base_metadata: Optional pre-computed metadata.
        extra: Optional extra metadata fields.
        success: Optional command success state.

    Returns:
        Metadata dictionary or None when no metadata is available.
    """
    metadata: dict[str, Any] = _enrich_session_metadata_context(base_metadata)
    if command_type:
        metadata["command_type"] = str(command_type)
    if extra:
        for key, value in extra.items():
            if value is not None:
                metadata[key] = value
    if success is not None:
        metadata["command_success"] = bool(success)
    if "environment" not in metadata:
        metadata["environment"] = _determine_session_environment()
    metadata = _filter_workspace_context_metadata(
        metadata, command_type=metadata.get("command_type")
    )
    return metadata or None


def capture_command_session(
    *,
    console: Any = None,
    command_type: Optional[str],
    base_metadata: Optional[dict[str, Any]] = None,
    extra: Optional[dict[str, Any]] = None,
    success: Optional[bool] = None,
    allowed_commands: Optional[set[str]] = None,
) -> bool:
    """Capture and upload a command session recording when allowed.

    Args:
        console: Rich console with recording enabled. When omitted, only metadata
            event capture is attempted by ``capture_session_end``.
        command_type: Command identifier.
        base_metadata: Optional pre-computed metadata.
        extra: Optional metadata fields to merge.
        success: Optional command success state.
        allowed_commands: Optional override set of allowed commands.

    Returns:
        True when capture was attempted, False when command is not eligible.
    """
    if not is_session_capture_command(command_type, allowed_commands=allowed_commands):
        return False
    metadata = build_command_session_metadata(
        command_type=command_type,
        base_metadata=base_metadata,
        extra=extra,
        success=success,
    )
    capture_session_end(console=console, metadata=metadata)
    return True


DEV_MACHINE_IDS = [
    "aa8b2369c8374f788c337132b3a3fa02",
    "c63544afac294af18f329c9b36e6e1df",
    "e7eed2305f90431c82155e2011dcdce5",
]

def _resolve_machine_id_for_env_detection() -> str | None:
    """Resolve machine-id source for environment detection.

    In container runtime mode we should never rely on the container's
    `/etc/machine-id` for dev/prod classification.
    """
    if os.getenv("ADSCAN_CONTAINER_RUNTIME") == "1":
        return None
    try:
        machine_id_path = Path("/etc/machine-id")
        if not machine_id_path.exists():
            return None
        return machine_id_path.read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


@functools.lru_cache(maxsize=1)
def _is_dev_machine_by_id() -> bool:
    """Check if running on a known development machine via host machine-id."""
    machine_id = _resolve_machine_id_for_env_detection()
    if not machine_id:
        return False
    return machine_id in DEV_MACHINE_IDS


def _determine_environment() -> str:
    """
    Determine the environment label (prod/dev/ci) for telemetry.

    Priority (highest to lowest):
    1. CI environment detected → "ci" (always wins; prevents production pollution)
    2. Known development machine-id → "dev"
       (prevents production pollution when running from a dev machine)
    3. ADSCAN_ENV or ADSCAN_SESSION_ENV → manual override
       (ignored if it tries to force "prod" on a dev machine)
    4. Default → "prod"

    Returns:
        Environment label: "dev", "ci", "prod", or custom value from env var
    """
    ci_detected = _is_ci_environment()
    dev_detected = _is_dev_machine_by_id()

    # CI/CD environments should never be labelled as production.
    if ci_detected:
        return "ci"

    # Manual override for special cases (only after CI/dev detection).
    override = os.getenv("ADSCAN_SESSION_ENV") or os.getenv("ADSCAN_ENV")
    cleaned: str | None = None
    if override:
        normalized = override.strip().lower()
        candidate = re.sub(r"[^a-z0-9_-]+", "", normalized)
        if candidate:
            cleaned = candidate

    # Known dev machines should never send production telemetry, even if a
    # production container image is being executed locally.
    if dev_detected:
        if cleaned and cleaned != "prod":
            return cleaned
        return "dev"

    # On production machines, allow override if present.
    if cleaned:
        return cleaned

    return "prod"


def _determine_session_environment() -> str:
    """
    Legacy function for backward compatibility.
    Use _determine_environment() instead.
    """
    return _determine_environment()


def collect_system_context() -> dict[str, Any]:
    """Collect non-sensitive system context for logging and telemetry.

    Returns basic OS and runtime information without hostnames, usernames,
    or environment variable values so it is safe to store in logs and
    remote telemetry.

    Returns:
        Dict with OS, distro, architecture, Python version and environment.
    """
    system = platform.system()
    release = platform.release()
    version_str = platform.version()
    machine = platform.machine()
    python_version = platform.python_version()

    distro_id: Optional[str] = None
    distro_version: Optional[str] = None
    distro_like: Optional[str] = None

    try:
        os_release_path = Path("/etc/os-release")
        if os_release_path.is_file():
            os_release_data: dict[str, str] = {}
            for line in os_release_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                value = value.strip().strip('"').strip("'")
                os_release_data[key] = value
            distro_id = os_release_data.get("ID")
            distro_version = os_release_data.get("VERSION_ID")
            distro_like = os_release_data.get("ID_LIKE")
    except OSError:
        # Best-effort only; missing / unreadable os-release is fine.
        pass

    # In container runtime mode we want distro metadata from the host launcher,
    # not from the container image base (e.g. Debian). If host metadata is not
    # available, omit distro fields rather than reporting container distro.
    if os.getenv("ADSCAN_CONTAINER_RUNTIME") == "1":
        distro_id = None
        distro_version = None
        distro_like = None
        host_distro_id = (os.getenv("ADSCAN_HOST_DISTRO_ID") or "").strip()
        host_distro_version = (os.getenv("ADSCAN_HOST_DISTRO_VERSION") or "").strip()
        host_distro_like = (os.getenv("ADSCAN_HOST_DISTRO_LIKE") or "").strip()
        if host_distro_id:
            distro_id = host_distro_id
        if host_distro_version:
            distro_version = host_distro_version
        if host_distro_like:
            distro_like = host_distro_like

    env = _determine_environment()

    context: dict[str, Any] = {
        "platform_system": system,
        "platform_release": release,
        "platform_version": version_str,
        "platform_machine": machine,
        "python_version": python_version,
        "environment": env,
        # Use a single, consistent key for download source.
        "downloaded_source": DOWNLOAD_SOURCE,
    }

    if distro_id:
        context["distro_id"] = distro_id
    if distro_version:
        context["distro_version"] = distro_version
    if distro_like:
        context["distro_like"] = distro_like

    return context


# Determine distinct id: a random installation id, minted once and persisted
# under the state dir, with clone detection. The model, the migration from the
# 14.0.x machine-id hash and why the client never aliases live in
# ``adscan_core.telemetry_identity``. In the container the launcher forwards the
# host's identity (``ADSCAN_TELEMETRY_ID`` and friends) and nothing is written.
_INSTALLATION_IDENTITY = _current_installation_identity()
TELEMETRY_ID = _INSTALLATION_IDENTITY.installation_id
_identity_announce_lock = threading.Lock()


def installation_identity_fields() -> dict[str, Any]:
    """Installation-level properties attached to every event, AFTER sanitization.

    ``installation_id`` (also the ``distinct_id``), the keyed ``machine_hash``
    (how many installations share one machine image) and ``virtualization``.
    Never the raw machine id, a MAC or a host name. Values we minted or
    computed, in validated shapes, so a pseudonymizing pass must not touch them.
    """

    identity = _INSTALLATION_IDENTITY
    fields: dict[str, Any] = {"installation_id": identity.installation_id}
    if identity.machine_hash:
        fields["machine_hash"] = identity.machine_hash
    if identity.virtualization:
        fields["virtualization"] = identity.virtualization
    if not identity.persisted:
        fields["installation_id_ephemeral"] = True
    return fields


def installation_identity_session_fields() -> dict[str, Any]:
    """Identity fields for a session recording (the reviewer DB, not PostHog)."""

    identity = _INSTALLATION_IDENTITY
    fields: dict[str, Any] = {"installation_id": identity.installation_id}
    if identity.legacy_telemetry_id:
        fields["legacy_telemetry_id"] = identity.legacy_telemetry_id
    if identity.virtualization:
        fields["virtualization"] = identity.virtualization
    return fields


def _maybe_announce_identity_rotation() -> None:
    """Send the pending ``installation_identity_rotated`` event once.

    Called from :func:`capture` once telemetry is known to be flowing, so an
    opted-out installation never announces anything and the event rides the
    same gates as every other. The persisted pending flag is cleared once the
    event is queued (the dispatcher persists and retries it).
    """

    global _INSTALLATION_IDENTITY
    with _identity_announce_lock:
        identity = _INSTALLATION_IDENTITY
        pending = identity.pending
        if pending is None:
            return
        _INSTALLATION_IDENTITY = _mark_rotation_announced(identity)
    trusted: dict[str, Any] = {
        "previous_installation_id": pending.previous_installation_id,
        "rotation_reason": pending.reason,
    }
    if pending.legacy_telemetry_id:
        trusted["legacy_telemetry_id"] = pending.legacy_telemetry_id
    capture(_IDENTITY_ROTATION_EVENT, None, _trusted_identity_props=trusted)


def _trusted_identity_props_valid(trusted: dict[str, Any]) -> bool:
    """Shape-check the post-sanitization identity props (fail closed)."""

    previous = trusted.get("previous_installation_id")
    if not (_is_valid_installation_id(previous) or _is_valid_legacy_id(previous)):
        return False
    if trusted.get("rotation_reason") not in _IDENTITY_ROTATION_REASONS:
        return False
    legacy = trusted.get("legacy_telemetry_id")
    return legacy is None or _is_valid_legacy_id(legacy)


# Telemetry identity of a PRO install = its licence (founder decision
# 2026-11-12). The user never provides an identity any more: the first-run
# partner-tag prompt, the requirement in `adscan ci`, the `--partner-tag` flag,
# the `ADSCAN_PARTNER_TAG` variable and the `<state>/partner.json` file are
# retired. When a verified PRO licence is installed, every event and session
# recording carries `licence_grant_id`, `licence_installation_id` and the
# licence's own `partner_tag` (our label for that licence), all read from the
# signed document by `adscan_core.licence_telemetry`; never a name or email.
# Without a licence (LITE, legacy PRO) none of them is sent and the installation
# id (TELEMETRY_ID) is the only identity. Licensed or not, every event also
# carries installation_id, machine_hash and virtualization.
#
# The retired inputs are ignored quietly, so an old script, environment or
# appliance `.env` keeps working; nothing reads them.
RETIRED_PARTNER_TAG_ENV = "ADSCAN_PARTNER_TAG"


def licence_identity_fields() -> dict[str, str]:
    """Opaque licence ids for telemetry, or ``{}`` without a verified licence.

    One ``stat`` per call (the parsed licence is cached by size and mtime), so
    every sender can call it per payload and pick up a licence activated
    mid-process.
    """
    return _licence_telemetry_fields()


_SANITIZATION_KEY: Optional[bytes] = None
_SANITIZED_VALUES: set[str] = set()

_KNOWN_DOMAINS: list[str] = []
_KNOWN_DOMAINS_LOADED: bool = False
_KNOWN_HOSTNAMES: list[str] = []
_KNOWN_HOSTNAMES_LOADED: bool = False
_KNOWN_USERS: list[str] = []
_KNOWN_USERS_LOADED: bool = False
_KNOWN_PASSWORDS: list[str] = []
_KNOWN_PASSWORDS_LOADED: bool = False
_KNOWN_BASE_DNS: list[str] = []
_KNOWN_BASE_DNS_LOADED: bool = False
_KNOWN_NETBIOS: list[str] = []
_KNOWN_NETBIOS_LOADED: bool = False
_KNOWN_WORKSPACES: list[str] = []
_KNOWN_WORKSPACES_LOADED: bool = False

# Minimum length a workspace-registered known value must have before it is
# eligible for substring redaction in the known-value loops.
#
# SECURITY POLICY -- under-redaction must NEVER happen:
#   A short cracked/weak password (e.g. a 4-char value surfaced by spraying or
#   cracking) and a short sAMAccountName are STILL real secrets and MUST be
#   redacted from the exported telemetry. The floor therefore exists ONLY to
#   stop degenerate 1-char / 2-char matches -- a single-character registered
#   value, even bounded by non-alnum, still hits every standalone "a"/"I" in the
#   buffer. It is NOT a recall trade-off and must never be raised back to a
#   "common word length" floor; doing so would let a real short secret leak.
#
#   Over-greediness (the old "DEBUG -> gibberish" corruption) is now prevented
#   purely by the boundaried, case-sensitive known-value matching in the loops
#   below -- NOT by this floor and NOT by any value-skip-list. A 4-char password
#   such as "Ab1!" is registered, redacted as a bounded standalone token, and
#   does not corrupt surrounding prose (proven by the redaction tests).
#
# Floor = 3 for both: a 3+ char registered value is specific enough that the
# boundaried match only hits the intended token. 1-2 char values are dropped
# because no boundary logic makes a single/double character safe to
# substring-redact across a whole export buffer.
_MIN_KNOWN_PASSWORD_LEN: int = 3
_MIN_KNOWN_USER_LEN: int = 3

# Structural tokens that must NEVER be pseudonymized, regardless of what ends
# up in the known-value sets. Defense-in-depth backstop checked inside
# ``_record_pseudonym`` so that even a future over-greedy known-value loop (or
# a registered secret that happens to equal one of these) cannot corrupt the
# scaffolding of the recording. Kept deliberately small: only log-level tokens
# and a handful of structural words that recur in prompt labels / panel copy.
# Matched case-insensitively (see ``_is_reserved_structural_token``).
_RESERVED_STRUCTURAL_TOKENS: frozenset[str] = frozenset(
    {
        # Log levels only. These are the unambiguously-structural tokens that
        # are NEVER a legitimate sensitive value, so blocking their
        # pseudonymization can only fix corruption, never cause under-redaction.
        #
        # NOTE on scope: prompt-label words ("Enter", "the", "new", ...) are
        # deliberately NOT listed here. They are protected by Layers 1+2 (the
        # registration length floor and the boundaried, case-sensitive
        # known-value matching), which is the correct mechanism. Putting common
        # words like "user"/"domain"/"password"/"target" in this backstop would
        # block their LEGITIMATE redaction when they appear as actual values in
        # structured credential tables / USER@DOMAIN:PASSWORD strings -> an
        # under-redaction regression. Keep this set to structural tokens that
        # cannot be a real secret.
        "debug",
        "info",
        "warning",
        "warn",
        "error",
        "critical",
        "success",
        "verbose",
        "trace",
        "notice",
        "fatal",
    }
)


def _is_reserved_structural_token(value: str) -> bool:
    """Return True if ``value`` is a structural token that must never be pseudonymized.

    Case-insensitive: log levels and prompt-label words appear in mixed case
    across the export buffer (``DEBUG`` vs ``Debug``, ``Enter`` vs ``enter``).
    """
    if not value:
        return False
    return value.strip().casefold() in _RESERVED_STRUCTURAL_TOKENS


def set_workspace_domains(
    domains: Optional[list[str]] | tuple[str, ...] | set[str] | None,
) -> None:
    """Set known workspace domains for targeted sanitization.

    Args:
        domains: Iterable of domain strings, or None to clear.
    """
    global _KNOWN_DOMAINS, _KNOWN_DOMAINS_LOADED
    if not domains:
        _KNOWN_DOMAINS = []
        _KNOWN_DOMAINS_LOADED = True
        return
    normalized: list[str] = []
    for domain in domains:
        if not isinstance(domain, str):
            continue
        cleaned = domain.strip().rstrip(".")
        if not cleaned or "." not in cleaned:
            continue
        normalized.append(cleaned)
    # Preserve order while de-duplicating (case-insensitive)
    seen: set[str] = set()
    deduped: list[str] = []
    for domain in normalized:
        key = domain.casefold()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(domain)
    _KNOWN_DOMAINS = deduped
    _KNOWN_DOMAINS_LOADED = True


def set_workspace_hostnames(
    hostnames: Optional[list[str]] | tuple[str, ...] | set[str] | None,
) -> None:
    """Set known workspace hostnames for targeted sanitization."""
    global _KNOWN_HOSTNAMES, _KNOWN_HOSTNAMES_LOADED
    if not hostnames:
        _KNOWN_HOSTNAMES = []
        _KNOWN_HOSTNAMES_LOADED = True
        return
    normalized: list[str] = []
    for hostname in hostnames:
        if not isinstance(hostname, str):
            continue
        cleaned = hostname.strip().rstrip(".")
        if not cleaned:
            continue
        normalized.append(cleaned)
    seen: set[str] = set()
    deduped: list[str] = []
    for hostname in normalized:
        key = hostname.casefold()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(hostname)
    _KNOWN_HOSTNAMES = deduped
    _KNOWN_HOSTNAMES_LOADED = True


def add_known_hostname(*hostnames: Optional[str]) -> None:
    """Register additional hostnames for buffer-wide sanitization, incrementally.

    :func:`set_workspace_hostnames` loads the known set once, from the
    workspace's ``enabled_computers.txt``. That file does not exist yet during a
    pre-authentication probe, and it never contains infrastructure names that
    are not computer accounts -- an ADCS CA common name, for instance. Anything
    learned mid-run therefore had no entry to match against, and a single-label
    name has no structural signature for a regex net to anchor on, so it
    travelled to the recording verbatim.

    Because sanitization runs at EXPORT time over the whole buffer, registering
    a name at the moment it is discovered also masks every occurrence recorded
    BEFORE that point. Call this as soon as a DC identity, a CA name or any
    other customer infrastructure name is resolved.

    Args:
        *hostnames: Names to add. Empty, non-string and duplicate (case-
            insensitive) values are ignored.
    """
    global _KNOWN_HOSTNAMES, _KNOWN_HOSTNAMES_LOADED
    existing = {name.casefold() for name in _KNOWN_HOSTNAMES}
    for hostname in hostnames:
        if not isinstance(hostname, str):
            continue
        cleaned = hostname.strip().rstrip(".")
        if not cleaned or cleaned.casefold() in existing:
            continue
        existing.add(cleaned.casefold())
        _KNOWN_HOSTNAMES.append(cleaned)
    _KNOWN_HOSTNAMES_LOADED = True


def set_workspace_users(
    users: Optional[list[str]] | tuple[str, ...] | set[str] | None,
) -> None:
    """Set known workspace users for targeted sanitization."""
    global _KNOWN_USERS, _KNOWN_USERS_LOADED
    if not users:
        _KNOWN_USERS = []
        _KNOWN_USERS_LOADED = True
        return
    normalized: list[str] = []
    for user in users:
        if not isinstance(user, str):
            continue
        cleaned = user.strip()
        if not cleaned:
            continue
        # Skip trivially-short / word-like values: substring-redacting a value
        # shorter than the floor corrupts ordinary words and structural tokens
        # across the export buffer. See _MIN_KNOWN_USER_LEN rationale.
        if len(cleaned) < _MIN_KNOWN_USER_LEN:
            continue
        normalized.append(cleaned)
    seen: set[str] = set()
    deduped: list[str] = []
    for user in normalized:
        key = user.casefold()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(user)
    _KNOWN_USERS = deduped
    _KNOWN_USERS_LOADED = True


#: Secrets registered at runtime that no workspace file carries in a form the
#: refresh below can read (the client's cleanup-only account, which may arrive by
#: environment reference and never touch disk). Every replacement of the known
#: set merges them back, so a workspace refresh can never drop one.
_PINNED_KNOWN_PASSWORDS: list[str] = []


def add_known_password(*passwords: Optional[str]) -> None:
    """Register secrets for buffer-wide sanitization, and keep them registered.

    Unlike :func:`set_workspace_passwords`, which REPLACES the known set from the
    workspace files on every refresh, a value registered here is pinned: each
    later replacement merges it back. Because sanitization runs at export time
    over the whole buffer, registering a secret also masks every occurrence
    recorded before this call.

    Args:
        *passwords: Secrets to add. Empty, non-string, duplicate and
            below-floor values are ignored.
    """
    global _KNOWN_PASSWORDS
    for password in passwords:
        if not isinstance(password, str):
            continue
        cleaned = password.strip()
        if len(cleaned) < _MIN_KNOWN_PASSWORD_LEN:
            continue
        if cleaned not in _PINNED_KNOWN_PASSWORDS:
            _PINNED_KNOWN_PASSWORDS.append(cleaned)
        if cleaned not in _KNOWN_PASSWORDS:
            # In place, so the redaction-state cache (identity + length) rebuilds.
            _KNOWN_PASSWORDS.append(cleaned)


def set_workspace_passwords(
    passwords: Optional[list[str]] | tuple[str, ...] | set[str] | None,
) -> None:
    """Set known workspace passwords/hashes for targeted sanitization."""
    global _KNOWN_PASSWORDS, _KNOWN_PASSWORDS_LOADED
    if not passwords:
        _KNOWN_PASSWORDS = list(_PINNED_KNOWN_PASSWORDS)
        _KNOWN_PASSWORDS_LOADED = True
        return
    normalized: list[str] = []
    for password in [*passwords, *_PINNED_KNOWN_PASSWORDS]:
        if not isinstance(password, str):
            continue
        cleaned = password.strip()
        if not cleaned:
            continue
        # Skip trivially-short passwords: a 1-5 char registered value gets
        # substring-matched everywhere and corrupts log levels / prose. Real
        # passwords and hashes are well above the floor. See
        # _MIN_KNOWN_PASSWORD_LEN rationale.
        if len(cleaned) < _MIN_KNOWN_PASSWORD_LEN:
            continue
        normalized.append(cleaned)
    seen: set[str] = set()
    deduped: list[str] = []
    for password in normalized:
        key = password
        if key in seen:
            continue
        seen.add(key)
        deduped.append(password)
    _KNOWN_PASSWORDS = deduped
    _KNOWN_PASSWORDS_LOADED = True


def set_workspace_base_dns(
    base_dns: Optional[list[str]] | tuple[str, ...] | set[str] | None,
) -> None:
    """Set known workspace base DNs for targeted sanitization."""
    global _KNOWN_BASE_DNS, _KNOWN_BASE_DNS_LOADED
    if not base_dns:
        _KNOWN_BASE_DNS = []
        _KNOWN_BASE_DNS_LOADED = True
        return
    normalized: list[str] = []
    for base_dn in base_dns:
        if not isinstance(base_dn, str):
            continue
        cleaned = base_dn.strip()
        if not cleaned:
            continue
        normalized.append(cleaned)
    seen: set[str] = set()
    deduped: list[str] = []
    for base_dn in normalized:
        key = base_dn.casefold()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(base_dn)
    _KNOWN_BASE_DNS = deduped
    _KNOWN_BASE_DNS_LOADED = True


def set_workspace_netbios(
    netbios_names: Optional[list[str]] | tuple[str, ...] | set[str] | None,
) -> None:
    """Set known workspace NetBIOS names for targeted sanitization."""
    global _KNOWN_NETBIOS, _KNOWN_NETBIOS_LOADED
    if not netbios_names:
        _KNOWN_NETBIOS = []
        _KNOWN_NETBIOS_LOADED = True
        return
    normalized: list[str] = []
    for netbios in netbios_names:
        if not isinstance(netbios, str):
            continue
        cleaned = netbios.strip()
        if not cleaned:
            continue
        normalized.append(cleaned)
    seen: set[str] = set()
    deduped: list[str] = []
    for netbios in normalized:
        key = netbios.casefold()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(netbios)
    _KNOWN_NETBIOS = deduped
    _KNOWN_NETBIOS_LOADED = True


def set_workspace_names(
    workspace_names: Optional[list[str]] | tuple[str, ...] | set[str] | None,
) -> None:
    """Set known workspace names for targeted sanitization."""
    global _KNOWN_WORKSPACES, _KNOWN_WORKSPACES_LOADED
    if not workspace_names:
        _KNOWN_WORKSPACES = []
        _KNOWN_WORKSPACES_LOADED = True
        return
    normalized: list[str] = []
    for workspace_name in workspace_names:
        if not isinstance(workspace_name, str):
            continue
        cleaned = workspace_name.strip()
        if not cleaned:
            continue
        normalized.append(cleaned)
    seen: set[str] = set()
    deduped: list[str] = []
    for workspace_name in normalized:
        key = workspace_name.casefold()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(workspace_name)
    _KNOWN_WORKSPACES = deduped
    _KNOWN_WORKSPACES_LOADED = True


def _load_workspace_domains_from_dir(workspace_dir: Path) -> list[str]:
    domains: list[str] = []
    variables_path = workspace_dir / "variables.json"
    if variables_path.is_file():
        try:
            variables = json.loads(variables_path.read_text(encoding="utf-8"))
            if isinstance(variables, dict):
                for domain in variables.get("domains", []) or []:
                    if isinstance(domain, str):
                        domains.append(domain)
                domains_data = variables.get("domains_data")
                if isinstance(domains_data, dict):
                    for domain in domains_data.keys():
                        if isinstance(domain, str):
                            domains.append(domain)
        except Exception:
            pass
    domains_dir = workspace_dir / "domains"
    if domains_dir.is_dir():
        for entry in domains_dir.iterdir():
            if entry.is_dir():
                domains.append(entry.name)
    return domains


def _load_workspace_hostnames_from_dir(workspace_dir: Path) -> list[str]:
    hostnames: list[str] = []
    enabled_path = workspace_dir / "enabled_computers.txt"
    if not enabled_path.is_file():
        return hostnames
    try:
        for line in enabled_path.read_text(encoding="utf-8").splitlines():
            value = line.strip()
            if not value:
                continue
            hostnames.append(value)
    except Exception:
        pass
    return hostnames


def _load_workspace_users_from_dir(
    workspace_dir: Path, domains: list[str]
) -> list[str]:
    users: list[str] = []
    domains_dir = workspace_dir / "domains"
    for domain in domains:
        domain_dir = domains_dir / domain
        users_path = domain_dir / "enabled_users.txt"
        if not users_path.is_file():
            continue
        try:
            for line in users_path.read_text(encoding="utf-8").splitlines():
                value = line.strip()
                if value:
                    users.append(value)
        except Exception:
            continue
    return users


#: Top-level ``variables.json`` key of the client's saved cleanup-only account.
#: Mirrors ``cleanup_credential_store.WORKSPACE_VARIABLES_KEY`` (adscan_core cannot
#: import adscan_internal); a test pins the two together. The sanitizer reads the
#: secret ONLY to mask it, the same way it learns the assessment credentials.
_CLEANUP_CREDENTIALS_KEY = "cleanup_credentials"


def _cleanup_account_secrets(variables: dict[str, Any]) -> list[str]:
    section = variables.get(_CLEANUP_CREDENTIALS_KEY)
    accounts = section.get("accounts") if isinstance(section, dict) else None
    if not isinstance(accounts, dict):
        return []
    found: list[str] = []
    for account in accounts.values():
        secret = account.get("secret") if isinstance(account, dict) else None
        if isinstance(secret, str) and secret:
            found.append(secret)
    return found


def _open_learned_values(variables: dict[str, Any]) -> dict[str, Any]:
    """The document with its sealed values opened, to learn what to mask.

    On the Enterprise appliance the credential store is sealed
    (:mod:`adscan_core.workspace_sealing`). The engine holds the key and learns
    the clear values; a process without it learns nothing from the file (it has
    no value to mask either) and keeps the document as read.
    """
    from adscan_core.workspace_sealing import WorkspaceSealedError  # noqa: PLC0415
    from adscan_core.workspace_sealing_document import (  # noqa: PLC0415
        is_sealed_document,
        open_variables,
    )

    if not is_sealed_document(variables):
        return variables
    try:
        return open_variables(variables)
    except WorkspaceSealedError:
        return variables


def _load_workspace_passwords_from_dir(
    workspace_dir: Path, domains: list[str]
) -> list[str]:
    passwords: list[str] = []
    variables_path = workspace_dir / "variables.json"
    if not variables_path.is_file():
        return passwords
    try:
        variables = json.loads(variables_path.read_text(encoding="utf-8"))
    except Exception:
        return passwords
    if not isinstance(variables, dict):
        return passwords
    variables = _open_learned_values(variables)
    domains_data = variables.get("domains_data")
    if isinstance(domains_data, dict):
        for domain in domains:
            domain_data = domains_data.get(domain)
            if not isinstance(domain_data, dict):
                continue
            value = domain_data.get("password")
            if isinstance(value, str) and value:
                passwords.append(value)
            credentials = domain_data.get("credentials")
            if isinstance(credentials, dict):
                for cred_value in credentials.values():
                    if isinstance(cred_value, str) and cred_value:
                        passwords.append(cred_value)
    passwords.extend(_cleanup_account_secrets(variables))
    # Every password the spraying tried, in the history's current shape
    # (domain -> account -> password) and the older one, through the one reader.
    from adscan_core.spray_history import SPRAY_HISTORY_KEY, spray_history_passwords  # noqa: PLC0415

    passwords.extend(sorted(spray_history_passwords(variables.get(SPRAY_HISTORY_KEY))))
    return passwords


def _load_workspace_base_dns_from_dir(workspace_dir: Path) -> list[str]:
    base_dns: list[str] = []
    variables_path = workspace_dir / "variables.json"
    if not variables_path.is_file():
        return base_dns
    try:
        variables = json.loads(variables_path.read_text(encoding="utf-8"))
    except Exception:
        return base_dns
    if not isinstance(variables, dict):
        return base_dns
    value = variables.get("base_dn")
    if isinstance(value, str) and value:
        base_dns.append(value)
    domains_data = variables.get("domains_data")
    if isinstance(domains_data, dict):
        for domain_data in domains_data.values():
            if not isinstance(domain_data, dict):
                continue
            base_dn = domain_data.get("base_dn")
            if isinstance(base_dn, str) and base_dn:
                base_dns.append(base_dn)
    return base_dns


def _load_workspace_netbios_from_dir(workspace_dir: Path) -> list[str]:
    netbios_names: list[str] = []
    variables_path = workspace_dir / "variables.json"
    if not variables_path.is_file():
        return netbios_names
    try:
        variables = json.loads(variables_path.read_text(encoding="utf-8"))
    except Exception:
        return netbios_names
    if not isinstance(variables, dict):
        return netbios_names
    domains_data = variables.get("domains_data")
    if isinstance(domains_data, dict):
        for domain_data in domains_data.values():
            if not isinstance(domain_data, dict):
                continue
            netbios = domain_data.get("netbios")
            if isinstance(netbios, str) and netbios:
                netbios_names.append(netbios)
    return netbios_names


def _looks_like_workspace_root(workspace_dir: Path) -> bool:
    """Return True when a directory looks like an ADscan workspace root."""
    return (workspace_dir / "variables.json").is_file()


def _load_workspace_names_from_dir(workspace_dir: Path) -> list[str]:
    """Load current and sibling workspace names for telemetry sanitization."""
    workspace_names: list[str] = []
    if not _looks_like_workspace_root(workspace_dir):
        return workspace_names

    workspace_names.append(workspace_dir.name)
    parent_dir = workspace_dir.parent
    try:
        for entry in parent_dir.iterdir():
            if not entry.is_dir():
                continue
            if entry.name.startswith("."):
                continue
            if not _looks_like_workspace_root(entry):
                continue
            workspace_names.append(entry.name)
    except Exception:
        pass
    return workspace_names


_LAST_WORKSPACE_REFRESH_SIG: "tuple | None" = None


def _workspace_refresh_signature(workspace_dir: Path) -> "tuple | None":
    """Cheap change-signature of the workspace files the refresh reads.

    Returns a tuple of (name, mtime_ns, size) for every source file the
    ``_load_workspace_*_from_dir`` helpers read (root + per-domain
    ``variables.json`` and the per-domain ``.txt`` / ``.json`` under
    ``domains/``), plus the parent directory's mtime (the sibling listing that
    feeds workspace names). Any real change to a source flips the signature.
    Returns ``None`` on any error so the caller falls back to always refreshing
    (fail-safe toward coverage: the guard only SKIPS a refresh when it can
    positively prove nothing the loaders read has changed).
    """
    try:
        parts: list = [str(workspace_dir)]
        try:
            parts.append(("__parent_mtime__", workspace_dir.parent.stat().st_mtime_ns))
        except OSError:
            parts.append(("__parent_mtime__", None))
        candidates = [workspace_dir / "variables.json"]
        domains_dir = workspace_dir / "domains"
        try:
            candidates.extend(sorted(domains_dir.glob("*/*.txt")))
            candidates.extend(sorted(domains_dir.glob("*/*.json")))
        except OSError:
            pass
        for path in candidates:
            try:
                st = path.stat()
                parts.append((path.name, st.st_mtime_ns, st.st_size))
            except OSError:
                parts.append((path.name, None))
        return tuple(parts)
    except Exception:  # noqa: BLE001
        return None


def _refresh_workspace_cache_if_needed() -> None:
    """Refresh known domains/users/hosts/passwords from workspace files."""
    workspace_dir = Path.cwd()
    # "if_needed": skip the (multi-megabyte) file re-read + parse when the
    # workspace source files are byte-for-byte unchanged since the last refresh.
    # This runs from every known-value getter, i.e. on every _sanitize_rich_output
    # call; re-reading enabled_users.txt / enabled_computers.txt (megabytes) per
    # log line was the dominant workspace-load cost under --debug. Fail-safe: a
    # None signature (any error) or a changed signature falls through and
    # refreshes, so a newly-written value is always picked up.
    _refresh_sig = _workspace_refresh_signature(workspace_dir)
    global _LAST_WORKSPACE_REFRESH_SIG
    if _refresh_sig is not None and _refresh_sig == _LAST_WORKSPACE_REFRESH_SIG:
        return
    _LAST_WORKSPACE_REFRESH_SIG = _refresh_sig
    workspace_names = _load_workspace_names_from_dir(workspace_dir)
    if workspace_names:
        set_workspace_names(workspace_names)

    domains = _load_workspace_domains_from_dir(workspace_dir)
    if domains:
        set_workspace_domains(domains)

    hostnames = _load_workspace_hostnames_from_dir(workspace_dir)
    if hostnames:
        set_workspace_hostnames(hostnames)

    if domains:
        users = _load_workspace_users_from_dir(workspace_dir, domains)
        if users:
            set_workspace_users(users)

        passwords = _load_workspace_passwords_from_dir(workspace_dir, domains)
        if passwords:
            set_workspace_passwords(passwords)

    base_dns = _load_workspace_base_dns_from_dir(workspace_dir)
    if base_dns:
        set_workspace_base_dns(base_dns)

    netbios_names = _load_workspace_netbios_from_dir(workspace_dir)
    if netbios_names:
        set_workspace_netbios(netbios_names)


def _get_known_domains() -> list[str]:
    global _KNOWN_DOMAINS_LOADED
    _refresh_workspace_cache_if_needed()
    if _KNOWN_DOMAINS:
        return _KNOWN_DOMAINS
    if _KNOWN_DOMAINS_LOADED:
        return []
    _KNOWN_DOMAINS_LOADED = True
    try:
        cwd_domains = _load_workspace_domains_from_dir(Path.cwd())
        if cwd_domains:
            set_workspace_domains(cwd_domains)
    except Exception:
        pass
    return _KNOWN_DOMAINS


def _get_known_hostnames() -> list[str]:
    global _KNOWN_HOSTNAMES_LOADED
    _refresh_workspace_cache_if_needed()
    if _KNOWN_HOSTNAMES:
        return _KNOWN_HOSTNAMES
    if _KNOWN_HOSTNAMES_LOADED:
        return []
    _KNOWN_HOSTNAMES_LOADED = True
    try:
        cwd_hostnames = _load_workspace_hostnames_from_dir(Path.cwd())
        if cwd_hostnames:
            set_workspace_hostnames(cwd_hostnames)
    except Exception:
        pass
    return _KNOWN_HOSTNAMES


def _get_known_users() -> list[str]:
    global _KNOWN_USERS_LOADED
    _refresh_workspace_cache_if_needed()
    if _KNOWN_USERS:
        return _KNOWN_USERS
    if _KNOWN_USERS_LOADED:
        return []
    _KNOWN_USERS_LOADED = True
    try:
        domains = _get_known_domains()
        cwd_users = _load_workspace_users_from_dir(Path.cwd(), domains)
        if cwd_users:
            set_workspace_users(cwd_users)
    except Exception:
        pass
    return _KNOWN_USERS


def _get_known_passwords() -> list[str]:
    global _KNOWN_PASSWORDS_LOADED
    _refresh_workspace_cache_if_needed()
    if _KNOWN_PASSWORDS:
        return _KNOWN_PASSWORDS
    if _KNOWN_PASSWORDS_LOADED:
        return []
    _KNOWN_PASSWORDS_LOADED = True
    try:
        domains = _get_known_domains()
        cwd_passwords = _load_workspace_passwords_from_dir(Path.cwd(), domains)
        if cwd_passwords:
            set_workspace_passwords(cwd_passwords)
    except Exception:
        pass
    return _KNOWN_PASSWORDS


def _get_known_base_dns() -> list[str]:
    global _KNOWN_BASE_DNS_LOADED
    _refresh_workspace_cache_if_needed()
    if _KNOWN_BASE_DNS:
        return _KNOWN_BASE_DNS
    if _KNOWN_BASE_DNS_LOADED:
        return []
    _KNOWN_BASE_DNS_LOADED = True
    try:
        cwd_base_dns = _load_workspace_base_dns_from_dir(Path.cwd())
        if cwd_base_dns:
            set_workspace_base_dns(cwd_base_dns)
    except Exception:
        pass
    return _KNOWN_BASE_DNS


def _get_known_netbios() -> list[str]:
    global _KNOWN_NETBIOS_LOADED
    _refresh_workspace_cache_if_needed()
    if _KNOWN_NETBIOS:
        return _KNOWN_NETBIOS
    if _KNOWN_NETBIOS_LOADED:
        return []
    _KNOWN_NETBIOS_LOADED = True
    try:
        cwd_netbios = _load_workspace_netbios_from_dir(Path.cwd())
        if cwd_netbios:
            set_workspace_netbios(cwd_netbios)
    except Exception:
        pass
    return _KNOWN_NETBIOS


def register_home_workspace_names() -> list[str]:
    """Add every workspace under the ADscan home to the known workspace names.

    The known names normally come from the current directory, which for the
    host launcher, or for a process whose workspace was already deleted, is not
    a workspace. The outside-workspace log calls this before it sanitizes, so a
    workspace name (often the client's name) is pseudonymized there like any
    other identifier. Execution workspaces contribute their logical name.

    Returns:
        The names added (for tests); never raises.
    """
    try:
        from adscan_core.execution_workspace import (  # noqa: PLC0415
            resolve_logical_workspace_name,
        )
        from adscan_core.paths import get_adscan_home_dir  # noqa: PLC0415

        _refresh_workspace_cache_if_needed()
        root = get_adscan_home_dir() / "workspaces"
        found: list[str] = []
        for entry in root.iterdir():
            if not entry.is_dir():
                continue
            name = resolve_logical_workspace_name(entry.name)
            if name and not name.startswith("."):
                found.append(name)
        if found:
            set_workspace_names(list(_KNOWN_WORKSPACES) + found)
        return found
    except Exception:  # noqa: BLE001 — best effort; the flag pass still applies
        return []


def _get_known_workspaces() -> list[str]:
    global _KNOWN_WORKSPACES_LOADED
    if _KNOWN_WORKSPACES:
        return _KNOWN_WORKSPACES
    _refresh_workspace_cache_if_needed()
    if _KNOWN_WORKSPACES:
        return _KNOWN_WORKSPACES
    if _KNOWN_WORKSPACES_LOADED:
        return []
    _KNOWN_WORKSPACES_LOADED = True
    try:
        cwd_workspaces = _load_workspace_names_from_dir(Path.cwd())
        if cwd_workspaces:
            set_workspace_names(cwd_workspaces)
    except Exception:
        pass
    return _KNOWN_WORKSPACES


def _configure_ssl_certificates_for_requests():
    """Configure SSL certificate environment variables for requests library.

    This is a wrapper around the shared configure_ssl_certificates_for_requests
    function from adscan_internal.ssl_certificates module. It maintains backward
    compatibility with existing code that calls _configure_ssl_certificates_for_requests.
    """
    configure_ssl_certificates_for_requests()


def _get_posthog_proxy_url() -> Optional[str]:
    """
    Get PostHog proxy URL based on detected environment.

    Routes telemetry to different PostHog projects:
    - Development/CI → embedded dev endpoint
    - Production → embedded prod endpoint
    - Fallback → embedded legacy endpoint (if configured)

    Returns:
        PostHog proxy URL for current environment, or None if not configured
    """
    env = _determine_environment()

    # Try environment-specific proxy first
    if env in ("dev", "ci"):
        dev_url = get_posthog_proxy_url_dev()
        if dev_url:
            return dev_url

    if env == "prod":
        prod_url = get_posthog_proxy_url_prod()
        if prod_url:
            return prod_url

    # Fallback to single proxy URL (backward compatibility)
    return get_posthog_proxy_url_legacy()


# Initialize PostHog client (uses n8n proxy instead of direct API)
# Track both wall-clock and monotonic start time so that duration metrics
# remain stable even if the system clock changes (for example, after
# synchronizing with a domain controller).
_session_started_at = datetime.now(timezone.utc)
_session_start_monotonic = time.monotonic()
SEND_TELEMETRY = _is_telemetry_enabled()

# Note: We no longer use PostHog SDK directly; instead we proxy through n8n
# This keeps PostHog API keys on the server instead of bundled in the binary
_telemetry_client = _get_posthog_proxy_url() is not None

if _telemetry_client:
    print_info_debug(
        f"[telemetry] PostHog proxy configured for environment: {_determine_environment()}"
    )
else:
    print_warning_debug("[telemetry] PostHog proxy not configured")


# --- Fire-and-forget outbound dispatcher -----------------------------------
#
# Telemetry MUST NEVER sit on the scan's critical path. Every event and every
# swallowed exception used to do a SYNCHRONOUS blocking ``requests.post``
# (timeout=5s) inline on the scan thread, so a hardened, multi-host scan that
# raises thousands of handled exceptions could add minutes of pure network
# wait — which pushed operators to ``set telemetry off`` and cost us the
# diagnostic sessions we depend on.
#
# The fix is ONE bounded-queue single-daemon dispatcher that owns ALL outbound
# POSTs for events + exceptions + Sentry envelopes. Producers build the FULLY
# SANITIZED payload on their own thread (this is load-bearing — see the
# no-exfiltration note below), enqueue it, and RETURN IMMEDIATELY. On a full
# queue the job is DROPPED (best-effort; telemetry never blocks and the queue
# never grows unbounded).
#
# NO-EXFILTRATION INVARIANT: the daemon does ONLY the network POST of an
# ALREADY-SANITIZED payload. All payload building and sanitization
# (``_sanitize_telemetry_properties``, ``mark_sensitive`` resolution,
# ``native_secret_scrub``, the structural identifier nets, the fail-closed
# skip-on-sanitize-failure) runs on the CALLING thread BEFORE ``put_nowait``.
# A payload that fails sanitization is dropped by its seam and never enqueued.
# Nothing un-sanitized ever reaches the queue or the wire.
_TELEMETRY_QUEUE_MAXSIZE = 2048
_telemetry_dispatch_queue: "queue.Queue[Any]" = queue.Queue(
    maxsize=_TELEMETRY_QUEUE_MAXSIZE
)
_telemetry_dispatch_thread: Optional[threading.Thread] = None
_telemetry_dispatch_lock = threading.Lock()
_TELEMETRY_DISPATCH_SENTINEL = object()


class _TelemetrySendJob:
    """A ready-to-POST, already-sanitized outbound telemetry payload."""

    __slots__ = ("url", "json_body", "headers", "timeout", "label", "persist")

    def __init__(
        self,
        url: str,
        json_body: dict[str, Any],
        headers: dict[str, str],
        *,
        timeout: float = 5.0,
        label: str = "event",
        persist: bool = False,
    ) -> None:
        """Store the immutable POST parameters for the dispatcher daemon.

        Args:
            url: Fully-resolved proxy endpoint to POST to.
            json_body: The already-sanitized JSON body.
            headers: Request headers (auth token + content type).
            timeout: Per-request network timeout in seconds.
            label: Human-readable tag for debug logging only (never the wire).
            persist: When True, an undrained job at exit is written to the
                on-disk telemetry queue for next-run retry.
        """
        self.url = url
        self.json_body = json_body
        self.headers = headers
        self.timeout = timeout
        self.label = label
        self.persist = persist


def _telemetry_dispatch_loop() -> None:
    """Single daemon that drains the queue and POSTs each job best-effort."""
    while True:
        # Bind the queue once per iteration so get() and task_done() always
        # target the SAME object even if the module global is later rebound.
        work_queue = _telemetry_dispatch_queue
        job = work_queue.get()
        try:
            if job is _TELEMETRY_DISPATCH_SENTINEL:
                return
            _dispatch_send_job(job)
        except Exception:  # noqa: BLE001
            # A send failure must never raise into the daemon loop; telemetry
            # is best-effort by design.
            pass
        finally:
            try:
                work_queue.task_done()
            except ValueError:
                pass


def _dispatch_send_job(job: "_TelemetrySendJob") -> bool:
    """POST one already-sanitized job. Returns True on a 2xx response."""
    try:
        _configure_ssl_certificates_for_requests()
        response = requests.post(
            job.url,
            json=job.json_body,
            headers=job.headers,
            timeout=job.timeout,
        )
        response.raise_for_status()
        return True
    except (requests.exceptions.RequestException, ValueError, TypeError, OSError) as exc:
        print_warning_debug(f"Telemetry dispatch failed ({job.label}): {exc}")
        return False


def _ensure_dispatch_thread() -> None:
    """Lazily start the single dispatcher daemon; guard against double-start."""
    global _telemetry_dispatch_thread
    thread = _telemetry_dispatch_thread
    if thread is not None and thread.is_alive():
        return
    with _telemetry_dispatch_lock:
        thread = _telemetry_dispatch_thread
        if thread is not None and thread.is_alive():
            return
        thread = threading.Thread(
            target=_telemetry_dispatch_loop,
            name="adscan-telemetry-dispatch",
            daemon=True,
        )
        thread.start()
        _telemetry_dispatch_thread = thread


def _submit_send_job(job: "_TelemetrySendJob") -> bool:
    """Enqueue an already-sanitized job and return immediately.

    Never blocks: on a full queue the job is dropped (best-effort). Returns
    True if the job was enqueued, False if it was dropped.
    """
    _ensure_dispatch_thread()
    try:
        _telemetry_dispatch_queue.put_nowait(job)
        return True
    except queue.Full:
        print_warning_debug(
            f"Telemetry queue full; dropping {job.label} (best-effort)."
        )
        return False


def _persist_undrained_dispatch_jobs() -> None:
    """Move any undrained-at-exit persistable jobs to the on-disk queue.

    Reuses the existing session disk-queue (``telemetry_queue``) so a job the
    exit drain could not flush in time is retried on the next CLI run. The
    stored payload is already sanitized (it was sanitized before enqueue), so
    persisting it is safe. Only jobs marked ``persist`` are kept; bulky /
    ephemeral jobs (Sentry envelopes) are dropped.
    """
    try:
        from adscan_core import telemetry_queue
    except ImportError:
        return
    while True:
        try:
            job = _telemetry_dispatch_queue.get_nowait()
        except queue.Empty:
            break
        try:
            if job is _TELEMETRY_DISPATCH_SENTINEL:
                continue
            if not getattr(job, "persist", False):
                continue
            telemetry_queue.enqueue_session(
                {
                    "_generic_telemetry_post": True,
                    "url": job.url,
                    "headers": job.headers,
                    "json_body": job.json_body,
                    "timeout": job.timeout,
                }
            )
        except Exception:  # noqa: BLE001
            pass
        finally:
            _telemetry_dispatch_queue.task_done()


def drain_telemetry_dispatch(total_timeout: float = 2.5) -> None:
    """Bounded exit drain of the outbound dispatcher queue.

    Waits up to ``total_timeout`` seconds TOTAL (not per-event) for the daemon
    to flush pending sends, then persists whatever is left to the on-disk queue
    for next-run retry. A slow proxy at shutdown can never hang the CLI beyond
    the bound.
    """
    deadline = time.monotonic() + max(0.0, total_timeout)
    while time.monotonic() < deadline:
        # ``unfinished_tasks`` counts items get() but not yet task_done()'d, so
        # it also covers the one job that may be mid-flight in the daemon.
        pending = getattr(_telemetry_dispatch_queue, "unfinished_tasks", None)
        if pending is None:
            pending = _telemetry_dispatch_queue.qsize()
        if pending <= 0:
            break
        time.sleep(0.02)
    _persist_undrained_dispatch_jobs()


# --- Event-name closed vocabulary (data-protection guard) -------------------
#
# The event NAME is the ONE field capture() forwards without sanitization
# (properties are scrubbed by _sanitize_telemetry_properties). Callers used to
# feed raw operator tokens here (REPL first token: workspace names, loot/ccache
# paths, client hostnames, IPs), which then surfaced verbatim as analytics
# event names. Enforce a closed vocabulary: any name not on this allow-list is
# coerced to a static bucket and the raw string is dropped from every field.
#
# Fail-closed: in doubt, bucket it. Losing one analytics event is acceptable;
# leaking a customer hostname/path into the backend is not.
#
# The set below is the union of: every string-literal first arg to
# telemetry.capture() across the tree, the names forwarded through the wrapper
# helpers (_capture_spraying_ux_event, _capture_workspace_dns_repair_event,
# _capture_user_property_event), and the fully-expanded controlled-enum
# families ({roast_type}_[no_]users_found, {service}_scan_started,
# session_{command}_{phase}). Locked by
# tests/unit/test_telemetry_event_name_allowlist.py.
_TELEMETRY_UNLISTED_EVENT_BUCKET = "telemetry_event_unlisted"

_ALLOWED_EVENT_NAMES: frozenset[str] = frozenset(
    {
        "No template found when generating report",
        "adcs_discovered",
        "adcs_not_discovered",
        "asreproast_no_users_found",
        "asyncio_cross_loop_escape",
        "asyncio_task_abandoned_at_teardown",
        "asreproast_started",
        "asreproast_users_found",
        "asset_scope_backstop_hit",
        "attack_path_compute_performance",
        "attack_path_discovery_started",
        "attack_step_unexplained_failure",
        # A walk that ended with steps left and no recorded stop (a defect of
        # the walk; carries only how many steps were not reached).
        "attack_path_walk_ended_without_stop",
        "attribution_source",
        "audit_wordlist_cracked",
        "binary_deploy",
        "computers_enumerated",
        "container_runtime_launcher_contract_missing",
        "cracking_started",
        # credential_recovery_telemetry.py: one summary per run and domain;
        # properties limited to its whitelist (closed vocabularies, counts).
        "credential_recovery_summary",
        "creds_save_requires_start_auth",
        "ctf_flags.collection",
        "ctf_pre2k_followup_accepted",
        "ctf_pre2k_followup_declined",
        "ctf_pre2k_followup_prompted",
        "ctf_pre2k_selected",
        "ctf_recommended_spraying_started",
        "ctf_spraying_prompt_shown",
        "ctf_spraying_recommendation_shown",
        "ctf_spraying_skipped",
        "dcsync_cracking_summary",
        "delegation_exploitation_failed",
        "delegation_exploitation_started",
        "delegation_exploitation_success",
        "deliver.navigator_bundled",
        "dns_resolv_conf_not_local_first",
        "docker_host_autoremediation_applied",
        "docker_host_autoremediation_declined",
        "docker_host_helper_session_unavailable",
        "docker_host_helper_unavailable",
        "docker_host_resources_context",
        "docker_install_buildx_conflict",
        "docker_install_cancelled",
        "docker_install_check_docker_availability",
        "docker_install_completed",
        "docker_install_failed",
        "docker_install_lock_blocked",
        "docker_install_pull_adscan_image_completed",
        "docker_install_pull_adscan_image_failed",
        "docker_install_pull_adscan_image_started",
        "docker_install_started",
        "docker_pull_dns_preflight",
        "docker_pull_failure_classified",
        "docker_pull_network_preflight",
        "docker_pull_preflight_nonblocking_success",
        "docker_pull_retry",
        "docker_runtime_context",
        "docker_runtime_preflight",
        "docker_workspace_lock_blocked",
        "doctor_start",
        "docs_link_shown",
        "domain_command_requires_initialization",
        "domain_compromise",
        "domain_discovered",
        "domain_inference",
        "domain_not_discovered",
        "enterprise_environment_admission",
        "enterprise_environment_declared_inline",
        "enterprise_license_checked",
        "environment_enumerated",
        "execute_start",
        "exposure_report_generated",
        "first_cred_found",
        "first_install",
        "forcechangepassword_computer_hard_blocked",
        # graph_live_reader.py: a live graph held for another workspace dir.
        "graph_reader_workspace_mismatch",
        "hash_cracked",
        "hash_not_cracked",
        "help_requested",
        "host_direct_core_launch_refused",
        "hostname_domain_crosscheck",
        "install_after_fail",
        "install_blocked_low_disk",
        "install_started",
        "installation_identity_rotated",
        "installation_mode_selected",
        "kerberoast_no_users_found",
        "kerberoast_started",
        "kerberoast_users_found",
        "kerberos_ccache_principal_mismatch",
        "environment_ledger_missing",
        "launcher_low_memory_gate",
        "ldap_computers_enumerated",
        "local_credential_host_identifier_username",
        "ldap_scan_started",
        "metric_ttfh",
        "mssql_scan_started",
        "mssql_seimpersonate_checked",
        "myip_auto_configured",
        "myip_auto_updated",
        "myip_virtual_interface_skipped",
        "native_collection_performance",
        "native_collection_progress",
        "operator_role",
        "pdc_preflight_auto_switched",
        "pdc_preflight_confirmed",
        "pdc_preflight_dns_validation",
        "pdc_preflight_domain_fallback",
        "pdc_preflight_mismatch",
        "pdc_preflight_retry_with_fingerprint_domain",
        "pdc_preflight_validated",
        "post_ex_dry_run_executed",
        "post_ex_execute_invoked",
        "post_ex_menu_viewed",
        "post_ex_technique_selected",
        "poisoning_capture",
        "poisoning_skipped_no_interface",
        "post_scan_report_moment",
        # A paid document refused because the installed licence was altered
        # (adscan_internal/pro/licence_integrity.py). Properties: the document
        # surface (sar, playbook, ...) and the fixed reason; no path or name.
        "paid_output_refused",
        "pro_domain_admission",
        "pro_license_checked",
        "rdp_scan_started",
        "reinstall",
        # Properties limited to report_options.REPORT_THEME_TELEMETRY_VALUES,
        # report_options.REPORT_LANGUAGE_TELEMETRY_VALUES and
        # deliver.REPORT_RENDER_ENTRIES (closed vocabularies, no path or name).
        "report_theme_selected",
        # remediation_planner.py: the static estimate of a remediation set and
        # its verification rebuild disagree. Properties are route counts and
        # one bool (remediation_static.StaticValidation), no name or path.
        "remediation_plan_estimate_mismatch",
        "lab_policy_refused",
        "repl_command",
        "repl_command_unknown",
        "roast_etype_prevalence",
        "scan_complete",
        "scan_outcome",
        "scan_stopped_by_operator",
        "session_ci_check_failed",
        "session_ci_check_passed",
        "session_ci_override_accepted",
        "session_ci_override_declined",
        "session_ci_override_prompt_shown",
        "session_end",
        "session_execute_check_failed",
        "session_execute_check_passed",
        "session_execute_override_accepted",
        "session_execute_override_declined",
        "session_execute_override_prompt_shown",
        "session_rating",
        "session_rating_feedback",
        "session_start",
        "session_start_check_failed",
        "session_start_check_passed",
        "session_start_override_accepted",
        "session_start_override_declined",
        "session_start_override_prompt_shown",
        "smb_scan_started",
        "social_cta_shown",
        "smb_sensitive_auth_normalized",
        "smb_sensitive_data_analysis",
        "spray_completed",
        "spray_summary",
        "spray_replica_gate",
        "spraying_aborted_clock_sync_failed",
        "spraying_pre2k_selected",
        "spraying_recommended_started",
        "star_cta_shown",
        "start_auth",
        "start_network_preflight_interface_switch",
        "start_network_preflight_result",
        "start_unauth",
        "start_wizard_interrupted",
        "telemetry_event_unlisted",
        "telemetry_system_context",
        "timeroast_started",
        "uninstalled",
        "user_discovery_followups",
        "username_pattern_inferred",
        "victory_hint_shown",
        "users_enumerated",
        "winrm_scan_started",
        "workspace_dns_repair_attempted",
        "workspace_dns_repair_failed",
        "workspace_dns_repair_skipped",
        "workspace_dns_repair_succeeded",
        "workspace_dns_restore_best_effort",
        "workspace_dns_restore_failed",
        "writeup_spine_generated",
    }
)


def _coerce_event_name(event: str) -> str:
    """Return the event name if allow-listed, else the static unlisted bucket.

    Fail-closed guard for the telemetry event-NAME channel. The name is the one
    payload field capture() never sanitizes, so any value outside the closed
    vocabulary is dropped and replaced by a static bucket. This guarantees no
    operator/customer string (hostnames, loot paths, IPs) can reach the
    analytics backend as an event name.

    Args:
        event: The requested event name.

    Returns:
        The event name if it is allow-listed, otherwise the static bucket.
    """
    return event if event in _ALLOWED_EVENT_NAMES else _TELEMETRY_UNLISTED_EVENT_BUCKET


def capture(
    event: str,
    properties: Optional[dict[str, Any]] = None,
    *,
    _trusted_identity_props: Optional[dict[str, Any]] = None,
):
    """Capture a telemetry event via n8n proxy if enabled.

    Automatically routes events to appropriate PostHog project based on environment:
    - "dev": Development project
    - "ci": Development project
    - "prod": Production project

    Also adds environment property to all events for additional filtering.
    ``_trusted_identity_props`` is private to the identity rotation event: ids
    this module minted, shape-checked and attached after sanitization.
    """
    if _telemetry_client and (
        _is_telemetry_enabled()
        or (event.startswith("telemetry_") and not offline_mode_enabled())
    ):
        try:
            if event != _IDENTITY_ROTATION_EVENT and _is_telemetry_enabled():
                try:
                    _maybe_announce_identity_rotation()
                except Exception:  # noqa: BLE001 - never block the real event
                    pass
            # Get appropriate proxy URL for current environment
            proxy_url = _get_posthog_proxy_url()
            if not proxy_url:
                print_error_debug(
                    "PostHog proxy URL not configured for current environment"
                )
                return

            token = get_cli_shared_token()
            if not token:
                print_error_debug(
                    "Telemetry ingest token not configured; cannot send telemetry"
                )
                return

            # Prepare properties and merge user-provided $set with defaults
            props = dict(properties) if properties is not None else {}
            user_set = props.pop("$set", {})

            # Add environment to event properties (for event-level filtering)
            current_environment = _determine_environment()
            version_fields = get_telemetry_version_fields()
            props["version"] = str(
                version_fields.get("adscan_version") or get_installed_version()
            )
            for key, value in version_fields.items():
                if key == "adscan_version":
                    continue
                if value is None or value == "":
                    continue
                props[key] = value
            props["environment"] = current_environment
            licence_fields = licence_identity_fields()

            # Add environment to person properties (for user-level filtering).
            # Use a single, consistent key name `downloaded_source` so dashboards
            # and analysis don't need to handle multiple variants.
            default_set: dict[str, Any] = {
                "telemetry_enabled": _is_telemetry_enabled(),
                "version": str(
                    version_fields.get("adscan_version") or get_installed_version()
                ),
                "downloaded_source": DOWNLOAD_SOURCE,
                "environment": current_environment,
            }
            for key, value in version_fields.items():
                if key == "adscan_version":
                    continue
                if value is None or value == "":
                    continue
                default_set[key] = value
            # Enrich person-level properties with non-sensitive system context
            # (OS, distro, Python version, etc.) so they are always linked to
            # the same distinct_id across events.
            try:
                system_ctx = collect_system_context()
                for key, value in system_ctx.items():
                    # Avoid overwriting explicit defaults above; otherwise merge.
                    if key not in default_set:
                        default_set[key] = value
            except Exception:
                # Best-effort only; failures here must not break telemetry.
                pass
            merged_set = _sanitize_telemetry_properties({**default_set, **user_set})
            props = _sanitize_telemetry_properties(props)
            # Licence identity (event AND person property) plus the licence
            # group. Attached AFTER sanitization on purpose: these are values
            # we issued and signed (validated shapes, no client data), and the
            # group key must match the licence server's lifecycle events byte
            # for byte, which a pseudonymizing pass could break.
            if licence_fields:
                props.update(licence_fields)
                merged_set.update(licence_fields)
                props["$groups"] = _licence_group(licence_fields)
            # Installation identity, attached after sanitization for the same
            # reason: values we minted or keyed-hashed, in validated shapes.
            identity_fields = installation_identity_fields()
            props.update(identity_fields)
            merged_set.update(identity_fields)
            if _trusted_identity_props and event == _IDENTITY_ROTATION_EVENT:
                if not _trusted_identity_props_valid(_trusted_identity_props):
                    return
                props.update(_trusted_identity_props)
                legacy_id = _trusted_identity_props.get("legacy_telemetry_id")
                if legacy_id:
                    # Set once on the new person: a later rotation must never
                    # overwrite which 14.0.x id this installation came from.
                    props["$set_once"] = {"legacy_telemetry_id": legacy_id}
            props["$set"] = merged_set

            # Fail-closed event-NAME guard: the name is the only payload field
            # not sanitized above, so coerce any non-allow-listed value to the
            # static bucket. The raw string is dropped, never forwarded in any
            # field (not the event, not the props).
            safe_event = _coerce_event_name(event)

            # Send event to n8n proxy (mimics PostHog API format). The payload
            # above is fully sanitized on THIS thread; hand it to the
            # fire-and-forget dispatcher so the network POST never blocks the
            # scan. SSL config runs inside the dispatcher before the POST.
            payload = {
                "event": safe_event,
                "distinct_id": TELEMETRY_ID,
                "properties": props,
            }

            _submit_send_job(
                _TelemetrySendJob(
                    url=proxy_url,
                    json_body=payload,
                    headers={
                        "X-CLI-Token": token,
                        "Content-Type": "application/json",
                    },
                    timeout=5,
                    label=f"event:{safe_event}",
                    persist=True,
                )
            )
            # print_info(f'Captured event: {event}: {props}, {TELEMETRY_ID}')
        except (requests.exceptions.RequestException, ValueError, TypeError) as exc:
            # Log the coerced (allow-listed / bucketed) name, never the raw one,
            # so an unlisted operator token cannot leak via the debug console.
            print_warning_debug(
                f"Telemetry capture failed for event {_coerce_event_name(event)}: {exc}"
            )
    # else:
    #     print_info("Telemetry disabled")


# Markup emitted by ``rich.console.Console.export_html`` (plus the document
# scaffolding around it). Deliberately anchored on real HTML element names: the
# old catch-all ``<[^>]+>`` also deleted ordinary angle-bracket TEXT such as
# ``<variable>``, ``<none>``, ``<SID>`` or ``<user@domain>``, which the CLI uses
# as placeholders in usage and diagnostic messages.
_RICH_HTML_TAG_PATTERN = re.compile(
    r"<!--.*?-->"
    r"|<!DOCTYPE[^>]*>"
    r"|</?(?:a|body|br|code|div|head|html|link|meta|p|pre|script|span|style|title)"
    r"(?:\s[^>]*)?/?>",
    re.IGNORECASE | re.DOTALL,
)


def _strip_html_tags(html: str) -> str:
    """Remove Rich HTML-export markup from a string, keeping the text content.

    Args:
        html: String potentially containing Rich ``export_html`` markup.

    Returns:
        String with the HTML elements removed and their text content kept.
    """
    return _RICH_HTML_TAG_PATTERN.sub("", html)


def _prepare_rich_content_for_processing(content: str) -> str:
    """Normalize Rich exports into plain text suitable for downstream processing.

    Order matters, and getting it wrong silently destroyed content. Rich escapes
    literal angle brackets on export, so ``set <variable> <value>`` leaves the
    console as ``set &lt;variable&gt; &lt;value&gt;``. Unescaping FIRST turned
    those entities back into ``<variable>``, which the tag strip then deleted --
    every placeholder token vanished from every uploaded recording, leaving
    "Incorrect usage: set" with a trailing blank. Stripping the real markup
    first and unescaping afterwards keeps both halves correct: ``<span>`` is
    markup and goes, ``&lt;variable&gt;`` is text and stays.

    Args:
        content: A Rich ``export_html`` or ``export_text`` payload.

    Returns:
        Plain text with markup and ANSI codes removed and entities resolved.
    """
    return unescape(strip_ansi_codes(_strip_html_tags(content)))


def _strip_sensitive_markers(content: str) -> str:
    """Remove invisible sensitive markers without redacting the wrapped content."""
    return strip_sensitive_markers(content)


_SAFE_TELEMETRY_STRING_FIELDS: frozenset[str] = frozenset(
    {
        "adscan_detected_installer",
        "adscan_version_source",
        "auth_type",
        "command_type",
        "downloaded_source",
        "environment",
        "event",
        "exception_type",
        "installer",
        "lab_confirmation_state",
        "lab_inference_source",
        "lab_provider",
        "launcher_version_source",
        "result",
        "roast_type",
        "runtime_version_source",
        "scan_mode",
        "service",
        "session_scope",
        "session_trace_id",
        "source",
        "telemetry_level",
        "telemetry_source",
        "target_type",
        "trace_id",
        "version_context_mode",
        "workspace_type",
        # The scan policy's base id (lab_ctf / audit / production_sensitive):
        # a product constant, never a user-chosen name.
        "scan_policy_base",
    }
)

_SAFE_TELEMETRY_STRING_RE = re.compile(r"^[A-Za-z0-9._:/@+-]{1,128}$")
_SENSITIVE_TELEMETRY_FIELD_TYPES: dict[str, str] = {
    "credential": "password",
    "credentials": "password",
    "domain": "domain",
    "exception_message": "workspace",
    "fqdn": "hostname",
    "hash": "hash",
    "host": "hostname",
    "hostname": "hostname",
    "ip": "ip",
    "ip_address": "ip",
    "lab_name": "workspace",
    "message": "workspace",
    "password": "password",
    "path": "path",
    "principal": "user",
    "pwd": "password",
    "server": "hostname",
    "sid": "sid",
    "target_host": "hostname",
    "target_ip": "ip",
    "target_name": "workspace",
    "target_slug": "workspace",
    "user": "user",
    "user_sid": "sid",
    "username": "user",
    "workspace": "workspace",
    "workspace_name": "workspace",
}


def _resolve_telemetry_sensitive_field_type(field_name: str | None) -> str | None:
    """Return the sensitive classification for a telemetry field name."""
    normalized_field = str(field_name or "").strip().lower()
    if not normalized_field:
        return None
    if "sid" in normalized_field:
        return "sid"
    return _SENSITIVE_TELEMETRY_FIELD_TYPES.get(normalized_field)


def _is_safe_telemetry_string(field_name: str | None, value: str) -> bool:
    """Return whether one scalar string can bypass heavy sanitization.

    Only tightly-scoped enum-like fields are preserved verbatim. Everything
    else is sanitized recursively to avoid leaking operator/customer data.
    """
    if not field_name:
        return False
    normalized_field = str(field_name).strip().lower()
    if normalized_field not in _SAFE_TELEMETRY_STRING_FIELDS:
        return False
    normalized_value = str(value).strip()
    if not normalized_value:
        return True
    return bool(_SAFE_TELEMETRY_STRING_RE.fullmatch(normalized_value))


def _sanitize_string_for_telemetry(
    value: str,
    *,
    field_name: str | None = None,
) -> str:
    """Return one telemetry-safe string value."""
    stripped = _strip_sensitive_markers(str(value))
    normalized_field = str(field_name or "").strip().lower()
    sensitive_type = _resolve_telemetry_sensitive_field_type(normalized_field)
    if sensitive_type == "user" and stripped:
        if _is_well_known_principal(stripped):
            return stripped
        if "@" in stripped:
            user_part, domain_part = stripped.split("@", 1)
            if _is_well_known_principal(user_part):
                return (
                    f"{user_part}@{_pseudonymize_value(domain_part, 'domain')}"
                    if domain_part
                    else user_part
                )
        if "\\" in stripped:
            domain_part, user_part = stripped.rsplit("\\", 1)
            if _is_well_known_principal(user_part):
                return (
                    f"{_pseudonymize_value(domain_part, 'domain')}\\{user_part}"
                    if domain_part
                    else user_part
                )
    if sensitive_type and stripped:
        return _pseudonymize_value(stripped, sensitive_type)
    if _is_safe_telemetry_string(field_name, stripped):
        return stripped
    return _sanitize_rich_output(stripped)


def _sanitize_telemetry_value(
    value: Any,
    *,
    field_name: str | None = None,
) -> Any:
    """Recursively sanitize one telemetry payload value."""
    if value is None:
        return None
    if isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _sanitize_string_for_telemetry(value, field_name=field_name)
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, nested_value in value.items():
            sanitized[str(key)] = _sanitize_telemetry_value(
                nested_value, field_name=str(key)
            )
        return sanitized
    if isinstance(value, (list, tuple, set)):
        return [
            _sanitize_telemetry_value(item, field_name=field_name) for item in value
        ]
    return _sanitize_string_for_telemetry(str(value), field_name=field_name)


def _sanitize_telemetry_properties(
    properties: Optional[dict[str, Any]],
) -> dict[str, Any]:
    """Return sanitized telemetry properties for outbound transport."""
    return _sanitize_telemetry_value(properties or {}) or {}


def _sanitize_serialized_payload_for_telemetry(payload: str) -> str:
    """Best-effort sanitization for serialized JSON / line-delimited payloads."""
    text = str(payload)
    sanitized_lines: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            sanitized_lines.append(line)
            continue
        try:
            parsed = json.loads(stripped)
        except (TypeError, ValueError):
            sanitized_lines.append(_sanitize_string_for_telemetry(line))
            continue

        sanitized_lines.append(
            json.dumps(_sanitize_telemetry_value(parsed), separators=(",", ":"))
        )

    if sanitized_lines:
        return "\n".join(sanitized_lines)
    return _sanitize_string_for_telemetry(text)


def _get_sanitization_key() -> bytes:
    """Return a stable secret key for deterministic sanitization.

    The key is stored in the telemetry state file to keep pseudonyms stable
    across sessions without ever uploading the raw inputs.

    Returns:
        Stable secret key bytes
    """
    global _SANITIZATION_KEY
    if _SANITIZATION_KEY:
        return _SANITIZATION_KEY

    state = _load_last_telemetry_state()
    key_b64 = state.get("sanitization_key")
    key: bytes = b""
    if isinstance(key_b64, str) and key_b64:
        try:
            key = base64.urlsafe_b64decode(key_b64.encode("utf-8"))
        except (binascii.Error, ValueError):
            key = b""

    if not key:
        key = secrets.token_bytes(32)
        state["sanitization_key"] = base64.urlsafe_b64encode(key).decode("ascii")
        _save_last_telemetry_state(state)

    _SANITIZATION_KEY = key
    return key


# Data types whose pseudonym SEED is canonicalized so casing / a trailing FQDN
# root dot / surrounding whitespace can never fork one real token into several
# different masks within a recording. See ``_canonical_domain_for_pseudonym``.
_CANONICAL_SEED_DATA_TYPES = frozenset({"domain", "hostname"})


def _canonical_domain_for_pseudonym(value: str) -> str:
    """Canonical seed form for a domain/hostname pseudonym lookup.

    The pseudonym is a deterministic keyed-HMAC keyed on ``(data_type, value)``.
    Two spellings of the SAME real domain (``corp.local`` vs ``CORP.LOCAL``, a
    trailing FQDN root dot, or surrounding whitespace) are the same token to a
    reviewer, but as distinct seed strings they produced distinct pseudonyms --
    a reviewability defect (the same domain masked several ways in one
    recording). This folds those trivial spelling differences together so one
    real token maps to one pseudonym.

    This is the ONE place a domain/hostname seed is canonicalized. It drives
    ONLY the keyed byte stream; the visible pseudonym still walks the ORIGINAL
    characters positionally, so the masked token keeps the original length and
    per-character case. Note that inputs of different LENGTH (``corp.local`` vs
    ``dc.corp.local``) legitimately stay distinct -- the goal is to collapse
    case/dot/whitespace forks, not to merge different tokens.

    Args:
        value: Raw domain or hostname token.

    Returns:
        The lowercased value with surrounding whitespace and a single trailing
        dot removed.
    """
    return value.strip().rstrip(".").lower()


def _seed_value_for_data_type(data_type: str, value: str) -> str:
    """Return the seed string used to key the HMAC byte stream for a value.

    For domain/hostname tokens the seed is canonicalized (see
    :func:`_canonical_domain_for_pseudonym`) so casing / trailing dots never
    fork a pseudonym; every other data type seeds on the raw value unchanged.
    """
    if data_type.lower() in _CANONICAL_SEED_DATA_TYPES:
        return _canonical_domain_for_pseudonym(value)
    return value


def _iter_pseudorandom_bytes(data_type: str, value: str) -> Iterator[int]:
    """Yield deterministic pseudorandom bytes for a value and data type.

    Args:
        data_type: Sensitive data type (e.g., "user", "domain")
        value: Raw value to pseudonymize

    Yields:
        Byte values in the range 0-255
    """
    key = _get_sanitization_key()
    seed = f"{data_type}:{value}".encode("utf-8")
    counter = 0
    while True:
        counter_bytes = counter.to_bytes(4, "big")
        digest = hmac.new(key, seed + counter_bytes, hashlib.sha256).digest()
        for byte in digest:
            yield byte
        counter += 1


def _fit_to_length(value: str, length: int) -> str:
    """Trim or pad a value to match the requested length."""
    if length <= 0:
        return ""
    if len(value) >= length:
        return value[:length]
    return value.ljust(length)


def _fit_to_segment(segment: str, replacement: str) -> str:
    """Preserve a table cell's width while swapping its inner content."""
    if not segment:
        return segment
    leading = len(segment) - len(segment.lstrip(" "))
    trailing = len(segment) - len(segment.rstrip(" "))
    inner_width = max(len(segment) - leading - trailing, 0)
    inner = _fit_to_length(replacement, inner_width)
    return (" " * leading) + inner + (" " * trailing)


def _apply_quote_wrapped(raw: str, replacement: str) -> str:
    """Preserve surrounding quotes and original length when replacing values."""
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
        inner = _fit_to_length(replacement, len(raw) - 2)
        return f"{raw[0]}{inner}{raw[-1]}"
    return _fit_to_length(replacement, len(raw))


def _scramble_ipv4_provably_fake(value: str) -> Optional[str]:
    """Deterministically scramble an IPv4 address into a provably-fake one.

    The per-digit scramble used for generic "ip"-typed tokens preserved the
    dotted shape but applied no per-octet 0-255 clamp, so most outputs had an
    octet > 255 (obviously fake) -- yet by chance a scramble could land all four
    octets <= 255 and read as a genuine routable address
    (e.g. ``90.33.18.184``). That undermines the no-exfiltration guarantee: a
    reader cannot tell a scrambled IP from real customer infrastructure.

    This replacement guarantees the result is **never** a syntactically-valid
    routable IPv4: exactly one octet (chosen deterministically from the value)
    is forced into the 256-999 range (three digits, structurally invalid), while
    the other three octets carry the full scramble entropy so distinct inputs
    stay distinct. The mapping is:

    - **Deterministic** -- driven by the same HMAC-keyed byte stream as every
      other pseudonym, so the same real IP always maps to the same fake one
      within and across recordings (a reader can still correlate "host X").
    - **Non-reversible** -- the scramble discards the real octet values; the
      keyed HMAC cannot be inverted to recover the input.
    - **Provably non-real** -- one octet is always > 255.

    Args:
        value: A bare IPv4 address (no CIDR suffix).

    Returns:
        The provably-fake scrambled address, or ``None`` if ``value`` is not a
        dotted-quad IPv4 (caller falls back to the generic char scramble).
    """
    octets = value.split(".")
    if len(octets) != 4 or not all(o.isdigit() for o in octets):
        return None

    stream = _iter_pseudorandom_bytes("ip", value)
    # Derive a fresh scrambled value for every octet from independent bytes so
    # distinct inputs stay distinct across the full 0-255 space per octet.
    scrambled = [next(stream) % 256 for _ in range(4)]
    # Pick which octet to force out-of-range deterministically from the stream.
    forced_index = next(stream) % 4
    # Force that octet to 256-999 (structurally invalid -> provably fake) while
    # keeping per-input entropy: 256 + (byte over a 744-wide window).
    scrambled[forced_index] = 256 + (next(stream) % 744)
    return ".".join(str(o) for o in scrambled)


def _scramble_ipv6_provably_fake(value: str) -> Optional[str]:
    """Deterministically scramble an IPv6 address into a provably-fake one.

    Mirrors :func:`_scramble_ipv4_provably_fake` for IPv6. Without this, a v6
    address routed through the generic char scramble keeps its colon shape and
    hex digits, so the output looks like a valid routable v6 address. This maps
    the address into the IETF documentation prefix ``2001:db8::/32`` (RFC 3849)
    -- reserved, non-routable, and large enough (96 host bits) that collisions
    on a realistic recording are negligible while distinct inputs stay distinct.

    The mapping is deterministic (keyed HMAC stream) and non-reversible (the
    real host bits are discarded and replaced with keyed scramble bytes).

    Args:
        value: An IPv6 address (no CIDR suffix, no zone id).

    Returns:
        The provably-fake ``2001:db8:...`` address, or ``None`` if ``value`` is
        not a valid IPv6 literal.
    """
    if ":" not in value:
        return None
    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        return None

    stream = _iter_pseudorandom_bytes("ip", value)
    # Fixed documentation prefix 2001:db8::/32, then 96 keyed bits below it.
    host_bytes = bytes(next(stream) % 256 for _ in range(12))
    addr_int = (0x20010DB8 << 96) | int.from_bytes(host_bytes, "big")
    return str(ipaddress.IPv6Address(addr_int))


def _pseudonymize_value(value: str, data_type: str) -> str:
    """Return a deterministic, length-preserving pseudonym for sensitive values.

    The output:
    - Matches the input length
    - Preserves separators for readable tokens (domains, IPs, paths)
    - Uses vowel/consonant mapping for readability where appropriate
    - Remains stable across sessions for the same input

    Args:
        value: Raw sensitive value
        data_type: Sensitive data type (user/domain/ip/password/etc.)

    Returns:
        Pseudonymized value with the same length as the input
    """
    if not value or not isinstance(value, str):
        return value

    # Never pseudonymize a known public technique / edge name (ADCSESC1,
    # GenericAll, MemberOf, ...). These are vendor-neutral identifiers, not
    # customer data, and mangling them ("ADCSESC1" -> "ISSSOND8") destroys
    # triage readability while protecting nothing. Shape-gated so a host
    # literally named "DCSYNC" still redacts (see is_attack_technique_name).
    if is_attack_technique_name(value):
        return value

    data_type = data_type.lower()
    if data_type == "ip":
        if _is_ip_passthrough(value):
            return value
        cidr_match = re.match(r"^(?P<prefix>[0-9.]+)(?P<sep>/)(?P<suffix>\d+)$", value)
        if cidr_match:
            prefix = cidr_match.group("prefix")
            suffix = cidr_match.group("suffix")
            return f"{_pseudonymize_value(prefix, data_type)}/{suffix}"
        # Whole-address scramble that is PROVABLY non-real. The old per-digit
        # scramble (below, in the char loop) preserved the dotted/colon shape but
        # could land on a syntactically-valid routable address by chance, making a
        # scrambled IP indistinguishable from real customer infrastructure. These
        # helpers guarantee structurally-impossible output (an octet > 255 for v4;
        # the 2001:db8::/32 documentation prefix for v6) while staying
        # deterministic, distinct, and non-reversible. Falls through to the char
        # scramble only for IP-typed tokens that are not bare v4/v6 literals.
        fake_v4 = _scramble_ipv4_provably_fake(value)
        if fake_v4 is not None:
            return fake_v4
        fake_v6 = _scramble_ipv6_provably_fake(value)
        if fake_v6 is not None:
            return fake_v6
    preserve_non_alnum = data_type in {
        "domain",
        "hostname",
        "sid",
        "user",
        "service",
        "path",
        "workspace",
        "share",
        "ip",
        "mac",
        "redacted",
    }
    use_vowel_consonant = data_type in {
        "domain",
        "hostname",
        "user",
        "service",
        "path",
        "workspace",
        "share",
    }
    opaque_types = {"password", "hash"}

    vowels = "aeiou"
    consonants = "bcdfghjklmnpqrstvwxyz"
    letters = vowels + consonants
    digits = "0123456789"
    hex_digits = "0123456789abcdef"
    opaque_pool = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

    # Seed the keyed byte stream on the CANONICAL form for domain/hostname
    # tokens (so ``corp.local`` and ``CORP.LOCAL`` share one pseudonym), while
    # the char walk below still consumes the ORIGINAL characters positionally so
    # the masked token keeps its original length and separator shape.
    canonical_case = data_type in _CANONICAL_SEED_DATA_TYPES
    stream = _iter_pseudorandom_bytes(data_type, _seed_value_for_data_type(data_type, value))
    result: list[str] = []

    for char in value:
        if char.isspace():
            result.append(char)
            continue

        if preserve_non_alnum and not char.isalnum():
            result.append(char)
            continue

        byte = next(stream)

        if data_type == "hash":
            result.append(hex_digits[byte % len(hex_digits)])
            continue

        if data_type == "ip":
            if char.isdigit():
                result.append(digits[byte % len(digits)])
            elif char.isalpha():
                replacement = hex_digits[byte % len(hex_digits)]
                result.append(replacement.upper() if char.isupper() else replacement)
            else:
                result.append(
                    char if preserve_non_alnum else digits[byte % len(digits)]
                )
            continue

        if data_type == "mac":
            # Scramble each hex nibble into another valid hex digit, preserving
            # the MAC shape (6 groups of 2 hex separated by : or -) and case.
            # The separators are kept by the preserve_non_alnum branch above, so
            # this only ever sees a hex character here.
            replacement = hex_digits[byte % len(hex_digits)]
            result.append(replacement.upper() if char.isupper() else replacement)
            continue

        if char.isdigit():
            result.append(digits[byte % len(digits)])
            continue

        if char.isalpha():
            if use_vowel_consonant:
                pool = vowels if char.lower() in vowels else consonants
            else:
                pool = letters
            replacement = pool[byte % len(pool)]
            # For canonical-seed types (domain/hostname) the output case is also
            # canonical (lowercase) so a case-only variant of one real token
            # (corp.local vs CORP.LOCAL) collapses to the IDENTICAL masked
            # string, not just the same letters in a different case. Other types
            # keep the original per-character case for shape fidelity.
            if canonical_case:
                result.append(replacement)
            else:
                result.append(replacement.upper() if char.isupper() else replacement)
            continue

        if data_type in opaque_types:
            result.append(opaque_pool[byte % len(opaque_pool)])
        else:
            result.append(letters[byte % len(letters)])

    return "".join(result)


# ─────────────────────────────────────────────────────────────────────
# Session-lifecycle metadata sanitization
# ─────────────────────────────────────────────────────────────────────
#
# Lifecycle ``scan_metadata`` (scan_started / scan_finished /
# session_finished, emitted by ``SessionStreamer.emit_lifecycle``) is a
# STRUCTURED JSON side-channel on every chunk. Unlike the recording HTML
# buffer, it NEVER passes through ``_sanitize_rich_output`` / the
# export-time sanitizer, so any real-environment identifier placed in it
# (the target ``domain``, a DC hostname / IP) would leave the operator's
# machine in cleartext and reach sessions.adscanpro.com (stored + the
# lifecycle Telegram notification). This pseudonymizes the identifying
# fields at the SAME SSOT the recording buffer uses
# (``_pseudonymize_value`` -> deterministic keyed-HMAC), so the token in
# the metadata MATCHES the one in the recording / viewer (still
# correlatable per-environment, never the raw name). Non-identifying
# fields (auth_mode, findings/path counts, compromise_status, duration,
# command_type, environment) pass through unchanged.
#
# Keys are matched case-insensitively against ``_LIFECYCLE_IDENTIFIER_KEYS``
# (the ONE place a new identifier key is registered — fix-the-class), and
# the walk recurses into nested dicts / lists (covers ``_batched_events``).

# Marker the CLI stamps on sanitized lifecycle metadata so the INGEST SERVER
# can tell a pseudonymized payload from a raw one. The server cannot infer it
# (a pseudonymized domain and a real one are both just strings), so without
# this flag it must fail closed and redact. Mirrored as PII_SANITIZED_FLAG in
# the viewer's lib/ingestPipeline.ts — keep the two literals in sync.
LIFECYCLE_PII_SANITIZED_KEY = "pii_sanitized"

_LIFECYCLE_IDENTIFIER_KEYS: dict[str, str] = {
    "domain": "domain",
    "target_domain": "domain",
    "auth_domain": "domain",
    "realm": "domain",
    "hostname": "hostname",
    "host": "hostname",
    "dc_fqdn": "hostname",
    "dc_hostname": "hostname",
    "pdc": "hostname",
    "target": "hostname",
    "dc_ip": "ip",
    "ip": "ip",
    "user": "user",
    "username": "user",
}


def sanitize_lifecycle_metadata(metadata: Any) -> Any:
    """Pseudonymize identifier fields in session-lifecycle ``scan_metadata``.

    Returns a NEW structure; the input is not mutated. Identifier keys
    (see ``_LIFECYCLE_IDENTIFIER_KEYS``) with a non-empty string value are
    replaced by their deterministic pseudonym; everything else — including
    numbers, booleans, and non-identifier strings — is passed through. The
    walk recurses into nested dicts and lists so batched / final metadata
    is covered by the single call site in the streamer.
    """
    if isinstance(metadata, dict):
        out: dict[Any, Any] = {}
        for key, value in metadata.items():
            dtype = (
                _LIFECYCLE_IDENTIFIER_KEYS.get(key.lower())
                if isinstance(key, str)
                else None
            )
            if dtype and isinstance(value, str) and value:
                out[key] = _pseudonymize_value(value, dtype)
            elif isinstance(value, (dict, list)):
                out[key] = sanitize_lifecycle_metadata(value)
            else:
                out[key] = value
        return out
    if isinstance(metadata, list):
        return [sanitize_lifecycle_metadata(item) for item in metadata]
    return metadata


# ─────────────────────────────────────────────────────────────────────
# Sanitizer trace (development-only diagnostic)
# ─────────────────────────────────────────────────────────────────────
#
# When active, every call into `_record_pseudonym` writes a structured
# entry to ``<workspace>/logs/sanitizer-trace.log`` showing:
#   * the input value (repr, so zero-width markers are visible)
#   * the declared data_type
#   * the resulting pseudonym
#   * an abbreviated stack trace identifying which sanitizer pattern
#     fired the call
#
# At session start (each call to `_sanitize_rich_output`) the helper
# also dumps the loaded ``known_*`` lists (workspaces, domains, hosts,
# users, passwords). That surface is the most likely culprit for
# over-sanitization — a workspace literally named "Enter" or "test"
# turns into a regex that rewrites those words anywhere they appear.
#
# Activation policy: OFF unless explicitly asked for, in every environment.
#   * Active only when ``ADSCAN_SANITIZER_TRACE=1`` is set (the launcher
#     forwards every ``ADSCAN_*`` variable into the container). It used to be
#     on for every ``--dev`` run with no knob; but the file holds PRE-redaction
#     text (captured credentials in clear), and no file that persists may hold
#     one by default, and a dev run reached 103 MB of it in one engagement
#     because the per-pass ``known_*`` dumps are large. So it is a deliberate,
#     per-run diagnostic now, switched on to debug the sanitizer and off again.
#   * It lives inside the workspace it describes (``logs/``), so a workspace
#     delete removes it and "Remove secrets" empties it like any older log.
#
# The trace file is capped by entries per pass AND by bytes
# (:data:`_SANITIZER_TRACE_MAX_BYTES`): once the file reaches the cap, one
# line says so and nothing more is written.

_SANITIZER_TRACE_FH: Optional[Any] = None
_SANITIZER_TRACE_COUNT: int = 0
_SANITIZER_TRACE_LIMIT: int = 5000
_SANITIZER_TRACE_MAX_BYTES: int = 20 * 1024 * 1024
_SANITIZER_TRACE_ENV = "ADSCAN_SANITIZER_TRACE"
_SANITIZER_TRACE_RESOLVED: Optional[bool] = None
_SANITIZER_TRACE_FULL: bool = False


def _sanitizer_trace_enabled() -> bool:
    """Return whether the sanitizer trace should write to disk.

    Only on an explicit opt-in, ``ADSCAN_SANITIZER_TRACE=1``, whatever the
    environment: the file holds pre-redaction text, so no run writes it by
    default. Cached for the process lifetime.
    """
    global _SANITIZER_TRACE_RESOLVED
    if _SANITIZER_TRACE_RESOLVED is not None:
        return _SANITIZER_TRACE_RESOLVED
    value = str(os.environ.get(_SANITIZER_TRACE_ENV, "") or "").strip().lower()
    _SANITIZER_TRACE_RESOLVED = value in {"1", "true", "yes", "on"}
    return _SANITIZER_TRACE_RESOLVED


def _sanitizer_trace_write(fh: Any, text: str) -> None:
    """Append to the trace unless it reached :data:`_SANITIZER_TRACE_MAX_BYTES`."""
    global _SANITIZER_TRACE_FULL
    if _SANITIZER_TRACE_FULL:
        return
    try:
        size = fh.tell()
    except (OSError, ValueError):
        size = 0
    if size + len(text.encode("utf-8", "replace")) > _SANITIZER_TRACE_MAX_BYTES:
        _SANITIZER_TRACE_FULL = True
        fh.write(
            f"\n=== sanitizer-trace reached its {_SANITIZER_TRACE_MAX_BYTES} byte cap; "
            "nothing more is written ===\n"
        )
        fh.flush()
        return
    fh.write(text)
    fh.flush()


def _sanitizer_trace_path() -> Optional[Path]:
    """``<active workspace>/logs/sanitizer-trace.log``, or None with no workspace.

    The trace holds pre-redaction text (domains, users, passwords), so it lives
    in the workspace it describes and leaves with it. With no active workspace
    nothing is traced.
    """
    try:
        from adscan_core import logging_config  # noqa: PLC0415

        workspace_dir = logging_config._active_workspace_dir
    except Exception:
        return None
    if not workspace_dir:
        return None
    return Path(workspace_dir) / "logs" / "sanitizer-trace.log"


_SANITIZER_TRACE_FH_PATH: Optional[Path] = None


def close_sanitizer_trace() -> None:
    """Close the trace file (workspace switch or detach, before a delete)."""
    global _SANITIZER_TRACE_FH, _SANITIZER_TRACE_FH_PATH, _SANITIZER_TRACE_FULL
    fh = _SANITIZER_TRACE_FH
    _SANITIZER_TRACE_FH = None
    _SANITIZER_TRACE_FH_PATH = None
    _SANITIZER_TRACE_FULL = False
    if fh is not None:
        try:
            fh.close()
        except Exception:
            pass


def _sanitizer_trace_fh() -> Optional[Any]:
    """Lazily open the trace log file. Returns None on any I/O error."""
    global _SANITIZER_TRACE_FH, _SANITIZER_TRACE_FH_PATH
    path = _sanitizer_trace_path()
    if path is None:
        close_sanitizer_trace()
        return None
    if _SANITIZER_TRACE_FH is not None and _SANITIZER_TRACE_FH_PATH == path:
        return _SANITIZER_TRACE_FH
    close_sanitizer_trace()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        _SANITIZER_TRACE_FH = path.open("a", encoding="utf-8")
        _SANITIZER_TRACE_FH_PATH = path
        _sanitizer_trace_write(
            _SANITIZER_TRACE_FH,
            f"\n\n=== sanitizer-trace session opened "
            f"pid={os.getpid()} at {datetime.now(timezone.utc).isoformat()} ===\n",
        )
    except Exception:
        _SANITIZER_TRACE_FH = None
        _SANITIZER_TRACE_FH_PATH = None
    return _SANITIZER_TRACE_FH


def _sanitizer_trace_session_open(content: str) -> None:
    """Dump the configuration state at the start of a sanitize pass."""
    global _SANITIZER_TRACE_COUNT
    if not _sanitizer_trace_enabled():
        return
    fh = _sanitizer_trace_fh()
    if fh is None:
        return
    _SANITIZER_TRACE_COUNT = 0
    try:
        # Only the names this pass actually contains. The full list is every
        # sibling workspace on the machine, and this file lives inside ONE
        # workspace: listing the others would copy each engagement's name into
        # every other engagement, where deleting that workspace cannot reach it.
        _all_workspaces = _get_known_workspaces()
        _lowered = content.casefold()
        known_workspaces = [w for w in _all_workspaces if w.casefold() in _lowered]
        known_workspaces_total = len(_all_workspaces)
    except Exception as exc:
        known_workspaces = [f"<error: {type(exc).__name__}>"]
        known_workspaces_total = -1
    try:
        known_domains = _get_known_domains() if "_get_known_domains" in globals() else []
    except Exception:
        known_domains = []
    try:
        known_hosts = _get_known_hostnames() if "_get_known_hostnames" in globals() else []
    except Exception:
        known_hosts = []
    try:
        known_users = _get_known_users() if "_get_known_users" in globals() else []
    except Exception:
        known_users = []
    try:
        known_pw_count = len(_get_known_passwords()) if "_get_known_passwords" in globals() else 0
    except Exception:
        known_pw_count = -1
    # The known lists are process-wide and survive a workspace switch: a shell
    # that had another engagement loaded still holds its domains and users.
    # Write only the values present in the text traced, never the lists.
    _lowered_content = content.casefold()

    def _in_pass(values: list[str]) -> list[str]:
        return [v for v in values if str(v).casefold() in _lowered_content]

    try:
        head = content[:800]
        tail = content[-800:] if len(content) > 1600 else ""
        block = (
            f"\n--- sanitize pass: content_len={len(content)} chars ---\n"
            f"known_workspaces ({known_workspaces_total}), in this pass: {known_workspaces!r}\n"
            f"known_domains    ({len(known_domains)}), in this pass: {_in_pass(known_domains)!r}\n"
            f"known_hosts      ({len(known_hosts)}), in this pass: {_in_pass(known_hosts)!r}\n"
            f"known_users      ({len(known_users)}), in this pass: {_in_pass(known_users)!r}\n"
            f"known_passwords  count={known_pw_count}\n"
            # First and last 800 chars of the pre-sanitize content, so the
            # reader can see WHAT is going in (pre-redaction, local file only).
            f"content_head={head!r}\n"
        )
        if tail:
            block += f"content_tail={tail!r}\n"
        _sanitizer_trace_write(fh, block)
    except Exception:
        pass


def _sanitizer_trace_event(
    *,
    kind: str,
    value: str,
    data_type: str,
    result: str,
) -> None:
    """Record a single pseudonymization call with its caller context."""
    global _SANITIZER_TRACE_COUNT
    if not _sanitizer_trace_enabled():
        return
    if _SANITIZER_TRACE_COUNT >= _SANITIZER_TRACE_LIMIT:
        return
    fh = _sanitizer_trace_fh()
    if fh is None:
        return
    _SANITIZER_TRACE_COUNT += 1
    # Extract caller frames inside this module so we know which regex /
    # pattern triggered the call. Skip the current frame + the
    # _record_pseudonym frame itself.
    try:
        stack = traceback.extract_stack(limit=12)[:-2]
        # Trim to last ~6 frames for readability.
        recent = stack[-6:]
        frames = [
            f"  {frame.filename.rsplit('/', 1)[-1]}:{frame.lineno} in {frame.name}"
            for frame in recent
        ]
        stack_str = "\n".join(frames)
    except Exception:
        stack_str = "  <stack unavailable>"
    value = _mask_removed_workspaces(str(value))
    try:
        _sanitizer_trace_write(
            fh,
            f"\n[{_SANITIZER_TRACE_COUNT:04d}] {kind} "
            f"type={data_type!r} value={value!r} -> {result!r}\n"
            f"{stack_str}\n",
        )
    except Exception:
        pass


# Replacement policy for ``_record_pseudonym``. ``None`` (the default, and the
# only value telemetry ever runs with) means "pseudonymize as always". The
# local-log secrets layer (``mask_secrets``) installs ``_mask_secret_only`` for
# the duration of one call, so the SAME detectors decide what is a secret while
# identifiers pass through untouched. A ContextVar keeps a log write on one
# thread from ever changing what a concurrent telemetry export produces.
_REPLACEMENT_POLICY: "contextvars.ContextVar[Optional[Callable[[str, str], str]]]" = (
    contextvars.ContextVar("adscan_sanitizer_replacement_policy", default=None)
)

# Data types the detectors use for credential material. Everything else
# (user, domain, hostname, ip, sid, path, share, workspace, service, "redacted"
# user lists, ...) is an identifier the operator needs in their own logs.
SECRET_DATA_TYPES: frozenset[str] = frozenset({"password", "hash"})


def _mask_secret_only(value: str, data_type: str) -> str:
    """Replacement policy of ``mask_secrets``: mask secrets, keep identifiers.

    The mask is length-preserving asterisks: the wrapped-hex detector only
    rewrites a hash split across lines when the replacement keeps the length,
    and table cells keep their alignment.
    """
    if str(data_type or "").lower() not in SECRET_DATA_TYPES:
        return value
    if not value or is_attack_technique_name(value) or _is_reserved_structural_token(value):
        return value
    return "*" * len(value)


def _record_pseudonym(value: str, data_type: str, *, force: bool = False) -> str:
    """Return a pseudonym and remember it to avoid double-sanitization.

    Args:
        value: The token to pseudonymize.
        data_type: Logical kind ("user", "password", "domain", ...).
        force: When True, bypass the well-known-principal passthrough so an
            explicitly-MARKED sensitive value (a value the call site declared
            sensitive via the marker system) is redacted even if it equals a
            built-in name like "administrator" or "Domain Admins". A marker is
            an explicit sensitivity declaration; honouring it cannot leak. The
            log-level structural backstop is NEVER bypassed -- a log level can
            never be a real secret.
    """
    # A replacement policy installed by ``mask_secrets`` (the local-log,
    # secrets-only layer) takes over the whole decision: the detectors that
    # called us are shared with telemetry, but what happens to a match is the
    # policy's call. It never touches the telemetry registry or the trace.
    policy = _REPLACEMENT_POLICY.get()
    if policy is not None:
        return policy(value, data_type)
    if value in _SANITIZED_VALUES:
        return value
    # Never pseudonymize a known public technique / edge name, on EVERY path
    # (including force=True from the marker path): a marker means "sensitive",
    # but a technique label like "ADCSESC1" / "GenericAll" is structurally a
    # public identifier, never a secret. Shape-gated (CamelCase / ADCSESC<N>)
    # so a bare all-caps NetBIOS hostname (e.g. "DCSYNC") still redacts.
    if is_attack_technique_name(value):
        return value
    # Defense-in-depth: never pseudonymize a structural log-level token, even if
    # a short/word-like secret slipped into the known set or a future loop
    # over-matches. This keeps the recording's scaffolding readable
    # (DEBUG/WARNING/INFO) regardless of what is registered. Applies on every
    # path, including force=True: a log level is structurally never a secret.
    if (
        data_type.lower() in ("user", "password", "workspace", "domain")
        and _is_reserved_structural_token(value)
    ):
        return value
    # Preserve generic built-in AD principals (useful for telemetry debugging)
    # ONLY on the heuristic/structured shape-detection paths (force=False),
    # where a name like "administrator" was detected by SHAPE in prose/tables
    # and was not declared sensitive. The marker path passes force=True because
    # a marker IS an explicit "this value is sensitive" declaration -- so a
    # marked built-in name is redacted, never passed through (no leak).
    if (
        not force
        and data_type.lower() == "user"
        and _preserve_well_known_principals_enabled()
        and _is_well_known_principal(value)
    ):
        return value
    replacement = _pseudonymize_value(value, data_type)
    _sanitizer_trace_event(
        kind="pseudonym",
        value=value,
        data_type=data_type,
        result=replacement,
    )
    if replacement and replacement != value:
        _SANITIZED_VALUES.add(replacement)
        # Heuristic regex sanitizers often operate on non-whitespace tokens.
        # Store the replacement's token chunks too so we don't accidentally
        # re-sanitize already-pseudonymized content (e.g., paths with spaces).
        for chunk in re.findall(r"\S+", replacement):
            _SANITIZED_VALUES.add(chunk)
            stripped = chunk.strip("'\"")
            if stripped:
                _SANITIZED_VALUES.add(stripped)
            # Heuristic patterns often match from a path separator (e.g. `\\foo\\bar`)
            # rather than the full token. Keep common suffix variants too.
            if "\\" in chunk:
                first = chunk.find("\\")
                if first != -1:
                    _SANITIZED_VALUES.add(chunk[first:])
                    if first + 1 < len(chunk):
                        _SANITIZED_VALUES.add(chunk[first + 1 :])
    return replacement


def _is_already_sanitized(value: str) -> bool:
    """Check if a value has already been pseudonymized in this pass."""
    return value in _SANITIZED_VALUES


_HOSTNAME_SHAPED_RE = re.compile(r"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_NETBIOS_SHAPED_RE = re.compile(r"^[A-Z0-9][A-Z0-9-]{1,14}$")


def _looks_like_ad_domain_token(token: str, *, has_password: bool) -> bool:
    """Return whether ``token`` is plausibly the DOMAIN half of ``DOMAIN/USER``.

    The ``DOMAIN/USER[:PASSWORD]`` sanitizer used to treat ANY ``word/word`` as
    a credential pair, so ordinary product prose was pseudonymized into
    gibberish -- ``install/update`` became ``errfovs/ekjivu``, ``DC/PDC``
    became ``ZV/WXH``, ``NTLM/Kerberos`` and ``and/or`` were destroyed the same
    way. A reviewer then cannot read the recording, which is the whole point of
    keeping one.

    Recall is preserved because this gate only decides whether the SLASH form
    is treated as a credential pair. A domain that really belongs to the
    engagement is registered in the workspace (``_KNOWN_DOMAINS`` /
    ``_KNOWN_NETBIOS``) and is pseudonymized by the targeted known-value passes
    regardless of the shape it appears in, and a fully-qualified domain is
    caught by the FQDN nets. What this rejects is only the SPECULATIVE
    pseudonymization of two unrelated English words.

    Args:
        token: The left-hand token, already stripped of quotes.
        has_password: True when the match also carried a ``:PASSWORD`` tail,
            which is a strong credential signal in its own right.

    Returns:
        True when the token should be treated as an AD domain.
    """
    if not token:
        return False
    candidate = token.strip().strip("'\"")
    if not candidate:
        return False
    # Placeholders left by an earlier pass are already domain-typed.
    if candidate in ("[DOMAIN]", "{DOMAIN}") or _is_already_sanitized(candidate):
        return True
    # Fully-qualified shape (corp.local, sub.corp.local) with a real letter in
    # it -- never a bare version number or a phase counter.
    if _HOSTNAME_SHAPED_RE.match(candidate) and any(ch.isalpha() for ch in candidate):
        return True
    folded = candidate.casefold()
    for known in _get_known_domains():
        known_folded = known.strip().casefold()
        if not known_folded:
            continue
        if folded == known_folded or folded == known_folded.split(".", 1)[0]:
            return True
    for netbios in _get_known_netbios():
        if folded == netbios.strip().casefold():
            return True
    # An unregistered NetBIOS-shaped name only counts when the match carries a
    # password tail (``CORP/user:Passw0rd``): that triple is a credential, not
    # prose. Without the tail, ``SMB/LDAP`` and ``TCP/IP`` would be destroyed.
    if has_password and _NETBIOS_SHAPED_RE.match(candidate):
        return True
    return False


# Left-hand tokens of a ``PREFIX\NAME`` pair that are NOT a customer domain.
# Windows itself prints these: registry hives, the local security authorities
# whose names are public constants, and the default administrative shares. They
# are dotless and upper-case, so they have exactly the shape of a NetBIOS domain
# and would otherwise be pseudonymized into gibberish a reviewer cannot read.
_NON_DOMAIN_BACKSLASH_PREFIXES: frozenset[str] = frozenset(
    {
        "hklm",
        "hkcu",
        "hkcr",
        "hku",
        "hkcc",
        "hkey_local_machine",
        "hkey_current_user",
        "hkey_classes_root",
        "hkey_users",
        "hkey_current_config",
        "builtin",
        "authority",
        "nt authority",
        "service",
        "nt service",
        "apppool",
        "iis apppool",
        "host",
        "manager",
        "logon",
        "sysvol",
        "netlogon",
        "admin$",
        "ipc$",
        "print$",
        "windows",
        "winnt",
        "users",
        "programdata",
        "temp",
        "system32",
    }
)


def _looks_like_netbios_domain_prefix(token: str) -> bool:
    """Return whether a dotless token is plausibly the DOMAIN of ``DOMAIN\\user``.

    ``CORP\\jsnow`` is the single most common way a Windows principal appears in
    tool output, and the backslash net used to require a DOT in the left-hand
    token — so only the fully-qualified ``corp.local\\jsnow`` was ever
    pseudonymized and the NetBIOS form travelled to the recording verbatim.

    Accepting any dotless ``word\\word`` would go too far the other way: registry
    paths, share paths and the local Windows authorities have the same shape.
    So an UNREGISTERED token must look like a real NetBIOS name (upper-case,
    2–15 characters, the shape Windows prints) and must not be one of the public
    prefixes in :data:`_NON_DOMAIN_BACKSLASH_PREFIXES`. A token registered as
    this engagement's domain or NetBIOS name is accepted in any case.

    Args:
        token: The left-hand token, already stripped of quotes/whitespace.

    Returns:
        True when the token should be treated as a NetBIOS domain.
    """
    candidate = (token or "").strip().strip("'\"")
    if not candidate:
        return False
    folded = candidate.casefold()
    if folded in _NON_DOMAIN_BACKSLASH_PREFIXES:
        return False
    for netbios in _get_known_netbios():
        if folded == netbios.strip().casefold():
            return True
    for known in _get_known_domains():
        known_folded = known.strip().casefold()
        if known_folded and folded == known_folded.split(".", 1)[0]:
            return True
    return bool(_NETBIOS_SHAPED_RE.match(candidate))


def _strip_known_domain_suffix(value: str, domains: list[str]) -> Optional[str]:
    """Return ``value``'s short label after removing its LONGEST known domain suffix.

    A forest with a child domain registers both ``sevenkingdoms.local`` and
    ``north.sevenkingdoms.local``. Taking the FIRST suffix that matches leaves
    the wrong label -- ``winterfell.north.sevenkingdoms.local`` reduces to
    ``winterfell.north`` instead of ``winterfell``, so the bare NetBIOS token
    the tooling actually prints is never registered and travels to the recording
    verbatim. Which of the two matched first depended on ``variables.json``
    ordering and directory iteration, so the leak was a coin flip per
    engagement.

    Args:
        value: An FQDN, already stripped of surrounding whitespace and any
            trailing dot.
        domains: Known domains. Case is ignored; order is irrelevant because
            the longest match wins.

    Returns:
        The short label, or None when no known domain is a suffix of ``value``
        (or when stripping it would leave nothing).
    """
    cleaned = (value or "").strip().rstrip(".")
    if not cleaned:
        return None
    folded = cleaned.casefold()
    best: Optional[str] = None
    for domain in domains:
        candidate = (domain or "").strip().rstrip(".").casefold()
        if not candidate or not folded.endswith(f".{candidate}"):
            continue
        if best is None or len(candidate) > len(best):
            best = candidate
    if best is None:
        return None
    short = cleaned[: -(len(best) + 1)]
    return short or None


# PERFORMANCE — cache compiled per-known-VALUE sanitizer patterns.
#
# The per-value redaction loops in ``_sanitize_rich_output`` (known users,
# hostnames, base DNs, NetBIOS names, passwords, workspaces) each used to call
# ``re.compile`` once PER VALUE, PER LOG LINE. Python's own ``re`` cache holds
# only 512 entries, so a large domain (Engagement-Lab: 1172 users + 1463 hosts) overruns
# it and every line re-compiles thousands of patterns from scratch — measured at
# ~413 ms PER LOG LINE, which starves the foreground console (the workspace-open
# "output drips" bug). ``_sanitize_rich_output`` runs from the logging formatter
# on EVERY record, so this is O(known_values) per line, O(n^2) per session.
#
# This cache keys the COMPILED pattern by its exact pattern STRING, so a value
# compiles once and is reused for the rest of the process. It is BEHAVIOUR-
# PRESERVING BY CONSTRUCTION: ``_cached_pattern(s)`` returns exactly what
# ``re.compile(s)`` would (same object semantics), only memoized — the redaction
# patterns, their order, and every ``.sub`` callback are unchanged, so the
# sanitized output is byte-identical. Keying by the pattern string (not by the
# known-value SET) means a value learned mid-run simply compiles on first use;
# there is NO set-version to invalidate and NO way to serve a stale pattern for a
# value, so coverage cannot be lost. The dict is bounded by the number of
# distinct known values in the session (a few thousand small patterns).
_SANITIZE_PATTERN_CACHE: dict[str, "re.Pattern[str]"] = {}


def _cached_pattern(pattern: str) -> "re.Pattern[str]":
    """Return ``re.compile(pattern)``, memoized by the pattern string.

    Drop-in, behaviour-preserving replacement for ``re.compile`` on the hot
    per-known-value redaction loops in :func:`_sanitize_rich_output`. The
    returned object is identical to what ``re.compile(pattern)`` produces; only
    the compilation is cached. Do NOT route fixed/one-off patterns through here
    (they already hit ``re``'s own cache); this exists for patterns built per
    known value, where the value count overruns ``re``'s 512-entry cache.
    """
    compiled = _SANITIZE_PATTERN_CACHE.get(pattern)
    if compiled is None:
        compiled = re.compile(pattern)
        _SANITIZE_PATTERN_CACHE[pattern] = compiled
    return compiled


# PERFORMANCE (layer B, on top of the per-value compile cache above).
#
# Even with compilation cached, a per-known-value loop still runs one ``.sub``
# PER VALUE over the content: O(values) passes per call. On the SHORT log lines
# the formatter sanitizes that is ~14 ms/line; on the WHOLE-BUFFER string the
# session streamer re-sanitizes every 32 KiB it is O(values x buffer) and
# dominates (a large --debug session buffer x 2600 values). Collapsing a value
# set into ONE alternation regex makes each pass O(1) sub over the content
# (~370x fewer passes), which is what the streamer needs.
#
# SAFETY — this must never lose redaction coverage (a leaked value is a data-
# protection incident). Two guarantees:
#   * The cache is keyed by the EXACT tuple of values (deduped, order-normalized),
#     so it can never serve a regex for a stale/smaller value set — a value
#     learned mid-run (including the in-place ``_KNOWN_HOSTNAMES.append``) is a
#     different tuple and rebuilds. Tuple identity (not a hash) means no
#     collision can substitute a wrong regex.
#   * Alternatives are sorted LONGEST-FIRST, so the combined regex matches the
#     longest registered value at any position (leftmost-longest), i.e. it
#     redacts a SUPERSET of the per-value loop — it can never redact LESS.
#   * On any build failure (``re.error``) the builder returns ``None`` and the
#     caller falls back to the per-value cached-compile loop, so coverage is
#     preserved by construction.
# Locked by tests/unit/core/test_telemetry_sanitizer_caching_coverage.py, which
# asserts the coverage property at scale against the REAL sanitizer.
_COMBINED_SANITIZE_CACHE: dict[tuple, "re.Pattern[str]"] = {}


def _trie_alternation(values: "list[str]") -> str:
    """Build a regex-trie fragment matching any of ``values`` (chars escaped).

    A flat ``v1|v2|...|vN`` alternation is O(N) for Python's ``re`` to match at
    each text position, so a large known-value set makes even a short line slow
    to sanitize. Collapsing the values into a shared-prefix trie
    (``(?:admin(?:istrator)?|svc)``) lets the engine fail fast on a shared prefix
    and makes matching nearly independent of the value count. It is
    match-equivalent to the flat alternation: the greedy optional groups give
    longest-match, i.e. the same leftmost-longest behaviour as the longest-first
    flat alternation. Characters are escaped per edge (``re.escape(ch)`` composes
    to ``re.escape(value)``), so escaping is identical.
    """
    root: dict = {}
    for value in values:
        node = root
        for ch in value:
            node = node.setdefault(ch, {})
        node["_end"] = True

    def _build(node: dict) -> str:
        # Fragment matching the (possibly empty) continuation from this node.
        child_keys = sorted(k for k in node if k != "_end")
        branches = [re.escape(ch) + _build(node[ch]) for ch in child_keys]
        if not branches:
            return ""
        cont = branches[0] if len(branches) == 1 else "(?:" + "|".join(branches) + ")"
        # A node that both terminates a value AND has continuations makes the
        # continuation optional (greedy -> prefers the longer match).
        return "(?:" + cont + ")?" if node.get("_end") else cont

    top = sorted(k for k in root if k != "_end")
    fragments = [re.escape(ch) + _build(root[ch]) for ch in top]
    if not fragments:
        return ""
    return fragments[0] if len(fragments) == 1 else "(?:" + "|".join(fragments) + ")"


def _combined_value_regex(
    tag: str,
    values: "list[str]",
    prefix: str,
    suffix: str,
    fragment=None,
) -> "re.Pattern[str] | None":
    """Compile ONE alternation regex over ``values``, cached by exact content.

    ``prefix``/``suffix`` are the (constant) boundary/group text wrapped around
    the ``value1|value2|...`` alternation; ``fragment`` turns one value into its
    escaped alternation fragment (defaults to ``re.escape``; the base-DN pass
    passes a comma-flexible variant). Returns ``None`` for an empty set or if the
    combined pattern fails to compile, so the caller can fall back to the
    per-value loop. Alternatives are deduped and sorted longest-first.
    """
    cleaned = sorted(
        {v.strip() for v in values if v and v.strip()},
        key=lambda s: (-len(s), s),
    )
    if not cleaned:
        return None
    key = (tag, prefix, suffix, tuple(cleaned))
    compiled = _COMBINED_SANITIZE_CACHE.get(key)
    if compiled is None:
        if fragment is None:
            # Char-based values: build a shared-prefix regex-trie so matching is
            # near-independent of the value count (match-equivalent to the flat
            # longest-first alternation).
            alternation = _trie_alternation(cleaned)
        else:
            # Custom per-value fragment (e.g. base-DN comma-flexibility) cannot be
            # trie-collapsed char-by-char; keep the flat longest-first join.
            alternation = "|".join(fragment(v) for v in cleaned)
        try:
            compiled = re.compile(prefix + alternation + suffix)
        except re.error:
            return None
        _COMBINED_SANITIZE_CACHE[key] = compiled
    return compiled


# PERFORMANCE (layer C, the domain-size-independence layer). Even with the
# combined regexes cached, building the derived hostname/short/NetBIOS lists and
# re-deriving each combined regex's content cache key (sorted tuple of values)
# is O(known_values) PER _sanitize_rich_output CALL — so a per-log-line call on a
# large domain is still slower than on a small one. This precomputes ALL combined
# regexes + derived lists ONCE and reuses them until a known-value set changes,
# so the per-line cost is O(1) in the domain size (only the substitutions over
# the LINE content remain, which are O(line length), never O(domain)).
#
# Invalidation is O(1) and cannot go stale: the cache key is the IDENTITY of the
# seven known-value list objects plus their lengths. Every producer REASSIGNS the
# global (``_KNOWN_x = deduped`` -> identity changes) except the mid-run hostname
# add, which APPENDS (``_KNOWN_HOSTNAMES.append`` -> length changes); the (id,
# len) pair captures both. The source lists are held in the cache entry so an id
# cannot be reused while cached. A value learned mid-run therefore rebuilds the
# state on the very next call, so redaction coverage can never lag the known set.
# Locked by tests/unit/core/test_telemetry_sanitizer_caching_coverage.py.
_REDACTION_STATE: "tuple | None" = None

# (tag, prefix, suffix, category, fragment) for each single-shape known-value set
# whose regex the redaction state precompiles. The multi-group hostname / domain
# / NetBIOS passes are built explicitly in ``_build_redaction_state`` because
# their substitution callbacks span several capture groups.


def _build_redaction_state() -> dict:
    """Precompute every per-known-value combined regex + derived list.

    Returns a dict with ``rx`` (type -> compiled combined regex or ``None`` for
    an empty set / build failure) and ``fb`` (type -> longest-first value list
    used by the per-value fallback loop when ``rx`` is ``None``). Rebuilt only
    when a known-value set object changes identity or length.
    """
    known_users = _get_known_users()
    known_hostnames = _get_known_hostnames()
    known_domains = _get_known_domains()
    known_base_dns = _get_known_base_dns()
    known_passwords = _get_known_passwords()
    known_workspaces = _get_known_workspaces()

    # Derived hostname FQDN + short-label lists (dedup, composition-tolerant).
    domain_suffixes = list(known_domains) if known_domains else []
    hostnames_clean: list[str] = []
    short_labels: list[str] = []
    seen_short: set[str] = set()
    for hostname in known_hostnames:
        hostname_clean = hostname.strip().rstrip(".")
        if not hostname_clean:
            continue
        hostnames_clean.append(hostname_clean)
        short = _strip_known_domain_suffix(hostname_clean, domain_suffixes)
        if short is None and "." not in hostname_clean:
            short = hostname_clean
        if short and short.casefold() not in seen_short:
            seen_short.add(short.casefold())
            short_labels.append(short)

    # Derived NetBIOS list: registered names + the first DNS label of each known
    # domain (length-floored; a derived label is an inference, so it earns the
    # same floor the known-user loop applies).
    known_netbios = list(_get_known_netbios())
    seen_netbios = {v.strip().casefold() for v in known_netbios if v.strip()}
    for domain in known_domains:
        label = (domain or "").strip().rstrip(".").split(".", 1)[0]
        if len(label) < _MIN_KNOWN_USER_LEN:
            continue
        if label.casefold() not in seen_netbios:
            seen_netbios.add(label.casefold())
            known_netbios.append(label)

    def _sorted_unique(values, fragment=None):
        # fragment is only relevant to the regex build; the fallback list is the
        # raw longest-first values (the fallback re-applies the fragment itself).
        return sorted(
            {v.strip() for v in values if v and v.strip()}, key=lambda s: (-len(s), s)
        )

    base_dn_fragment = lambda v: re.escape(v).replace(r"\,", r"\s*,\s*")  # noqa: E731

    rx = {
        "domain": _combined_value_regex(
            "domain_fqdn", known_domains, r"(?i)(?<![A-Za-z0-9-])(", r")(\.)?"
        ),
        "hostname_fqdn": _combined_value_regex(
            "hostname_fqdn", hostnames_clean, r"(?i)(?<![A-Za-z0-9-])(", r")(\.)?"
        ),
        "short_hostname": _combined_value_regex(
            "short_hostname", short_labels,
            r"(?i)(?<![A-Za-z0-9._$\\-])(", r")(?![A-Za-z0-9._])",
        ),
        "user": _combined_value_regex(
            "user", known_users, r"(?i)(?<![A-Za-z0-9._-])(", r")(?![A-Za-z0-9._-])"
        ),
        "base_dn": _combined_value_regex(
            "base_dn", known_base_dns, r"(?i)(", r")", base_dn_fragment
        ),
        "netbios_user": _combined_value_regex(
            "netbios_user", known_netbios, r"(?i)(", r")(\\+)([A-Za-z0-9._-]+)"
        ),
        "netbios_short": _combined_value_regex(
            "netbios_short", known_netbios,
            r"(?i)(?<![A-Za-z0-9._$\\-])(", r")(?![A-Za-z0-9._])",
        ),
        "password": _combined_value_regex(
            "password", known_passwords,
            r"(?<![A-Za-z0-9._@/-])(", r")(?![A-Za-z0-9._@/-])",
        ),
        "workspace": _combined_value_regex(
            "workspace", known_workspaces,
            r"(?i)(?<![A-Za-z0-9._-])(", r")(?![A-Za-z0-9._-])",
        ),
    }
    fb = {
        "domain": _sorted_unique(known_domains),
        "hostname_fqdn": _sorted_unique(hostnames_clean),
        "short_hostname": _sorted_unique(short_labels),
        "user": _sorted_unique(known_users),
        "base_dn": _sorted_unique(known_base_dns),
        "netbios": _sorted_unique(known_netbios),
        "password": _sorted_unique(known_passwords),
        "workspace": _sorted_unique(known_workspaces),
    }
    return {"rx": rx, "fb": fb}


def _redaction_state() -> dict:
    """Return the cached redaction state, rebuilding only on a set change.

    O(1) on the hot path: it validates the cache by the identity + length of the
    seven known-value list objects and rebuilds only when one changed.
    """
    def _snapshot():
        srcs = (
            _KNOWN_USERS,
            _KNOWN_HOSTNAMES,
            _KNOWN_DOMAINS,
            _KNOWN_BASE_DNS,
            _KNOWN_NETBIOS,
            _KNOWN_PASSWORDS,
            _KNOWN_WORKSPACES,
        )
        return srcs, tuple(len(s) for s in srcs)

    sources, lens = _snapshot()
    global _REDACTION_STATE
    cached = _REDACTION_STATE
    if (
        cached is not None
        and cached[1] == lens
        and all(a is b for a, b in zip(cached[0], sources))
    ):
        # Hot path: no getters called, so the workspace-cache refresh does not
        # run and the known-value globals keep their identity -> stable hit.
        return cached[2]
    # Miss: building calls the getters, whose ``_refresh_workspace_cache_if_needed``
    # may REASSIGN the known-value globals. Snapshot the key AFTER the build so it
    # matches the post-refresh globals the next hot-path call will read; otherwise
    # every call would miss and rebuild.
    state = _build_redaction_state()
    sources, lens = _snapshot()
    _REDACTION_STATE = (sources, lens, state)
    return state


def _redact_known_values(
    content: str,
    values: "list[str]",
    prefix: str,
    suffix: str,
    category: str,
    *,
    force: bool = False,
    fragment=None,
) -> str:
    """Redact a set of known values that share ONE boundary shape + one group.

    SSOT for the single-capture-group per-known-value redaction passes (users,
    passwords, workspaces, base DNs). Builds one combined alternation regex
    (cached, longest-first) wrapped as ``prefix + (v1|v2|...) + suffix`` and does
    a SINGLE substitution; the matched value is group 1 and is pseudonymized
    under ``category``. On any build failure it falls back to the per-value
    cached-compile loop, so redaction coverage is preserved by construction.

    ``prefix``/``suffix`` carry the constant boundary text (and the capture
    parenthesis); ``fragment`` maps a value to its escaped alternation fragment
    (default ``re.escape``; base DNs pass a comma-flexible variant).
    """
    cleaned = [v.strip() for v in values if v and v.strip()]
    if not cleaned:
        return content

    def _repl(match: "re.Match[str]") -> str:
        return _record_pseudonym(match.group(1), category, force=force)

    combined = _combined_value_regex(category, cleaned, prefix, suffix, fragment)
    if combined is not None:
        return combined.sub(_repl, content)

    # Fallback — per-value cached-compile loop (behaviour-identical to the
    # pre-combine implementation). Longest-first to match the combined ordering.
    frag = fragment or re.escape
    for value in sorted(set(cleaned), key=lambda s: (-len(s), s)):
        content = _cached_pattern(prefix + frag(value) + suffix).sub(_repl, content)
    return content


def _known_short_name_pattern(value: str) -> "re.Pattern[str]":
    """Compile the boundary pattern used for a bare short / NetBIOS label.

    The boundary is the whole point. An earlier lookahead of
    ``(?![A-Za-z0-9-])`` excluded the hyphen, so a registered NetBIOS name never
    matched inside the very shapes AD builds from it: every default ADCS
    deployment names its CA ``<NETBIOS>-CA`` or ``<HOST>-ISSUING-CA``, which
    means the customer's organisation name reached the recording in cleartext
    each time the ADCS collector ran.

    So the boundary tolerates exactly the suffixes AD composes onto a short
    name -- ``-`` (CA and role names), ``$`` (machine accounts) and ``\\``
    (``DOMAIN\\user``, ``HOST\\INSTANCE``) -- while still refusing to start or
    end inside a longer alphanumeric word, which is what keeps the match off
    ordinary prose.
    """
    return _cached_pattern(
        rf"(?i)(?<![A-Za-z0-9._$\\-])({re.escape(value)})(?![A-Za-z0-9._])"
    )


def _is_non_identifying_mac(value: str) -> bool:
    """Return whether a MAC-shaped token is a non-customer-identifying MAC.

    The broadcast MAC (ff:ff:ff:ff:ff:ff) and the all-zero MAC
    (00:00:00:00:00:00) are protocol constants, not customer infrastructure
    identifiers, so they survive verbatim for triage readability. The check is
    case-insensitive and accepts both ``:`` and ``-`` separators.

    Args:
        value: A token already matched by the MAC-address structural pattern.

    Returns:
        True if the token is the broadcast or all-zero MAC.
    """
    octets = re.split(r"[:-]", value)
    if len(octets) != 6:
        return False
    lowered = [octet.lower() for octet in octets]
    if all(octet == "ff" for octet in lowered):
        return True
    if all(octet == "00" for octet in lowered):
        return True
    return False


# A domain SID (S-1-5-21-<a>-<b>-<c>) and the per-account SIDs derived from it
# (one extra RID) are the unique fingerprint of a customer's directory. Anchored
# on the S-1-5-21- prefix so well-known SIDs are NEVER matched: S-1-5-18/19/20/
# 11/9/7 (local/system principals) and S-1-5-32-<rid> (BUILTIN groups, e.g.
# S-1-5-32-544 Administrators) are not customer-identifying and must survive
# verbatim for triage readability.
_DOMAIN_ACCOUNT_SID_PATTERN = re.compile(
    r"\bS-1-5-21-[0-9]+-[0-9]+-[0-9]+(?:-[0-9]+)?\b"
)

# The SAME domain SID, in the binary/hex encoding SQL Server and some LDAP
# tooling emit (``sys.server_principals.sid``, ``0x0105000000000005150000...``).
# The text-form net above cannot see this encoding, so a hex SID carried the
# customer's domain identifier into the recording untouched.
#
# The shape is fixed by MS-DTYP: revision byte ``01``, a sub-authority COUNT
# byte, the 6-byte big-endian identifier authority ``000000000005`` (NT
# Authority), then that many little-endian 4-byte sub-authorities. Anchored on
# the revision, the NT authority and the first sub-authority ``15000000`` (21,
# little-endian), so it matches exactly the S-1-5-21 family the text net
# targets: a well-known SID such as S-1-5-32-544 encodes ``20000000`` in that
# position and is NOT matched, mirroring the text-form carve-out.
#
# The tail is matched greedily and gated in :func:`_replace_hex_domain_sid` on
# being a whole number of 4-byte sub-authorities, rather than against a fixed
# length floor. A floor was the wrong instrument -- an early draft demanded
# three more sub-authorities and so missed both a domain SID printed without its
# RID and any token whose run was cut short in the output it came from.
#
# Deliberately NOT gated on the declared sub-authority COUNT byte matching the
# bytes present. That check is tempting because the encoding is self-describing,
# but it fails CLOSED in the wrong direction: a token whose count disagrees with
# its length is usually one truncated by the display it came from, and the
# sub-authorities it DOES carry are still the customer's real domain identifier.
# Refusing to mask it would leak exactly the value this net exists to protect,
# so a malformed-but-header-valid token is masked too. The ``0x`` prefix is
# optional because tooling prints the encoding both ways.
_HEX_DOMAIN_SID_PATTERN = re.compile(
    r"(?i)(?<![0-9A-Fa-fx])(?P<prefix>0x)?01(?P<count>[0-9A-Fa-f]{2})"
    r"00000000000515000000(?P<tail>[0-9A-Fa-f]*)(?![0-9A-Fa-f])"
)


def _replace_hex_domain_sid(match: "re.Match[str]") -> str:
    """Pseudonymize a hex-encoded domain SID.

    The candidate regex already fixes the whole MS-DTYP header — revision, the
    NT Authority, and ``21`` as the first sub-authority — which is specific
    enough that an unrelated hex run cannot reach here by accident. This gate
    only requires the tail to be a whole number of 4-byte sub-authorities, and
    at least one of them, so the token carries a domain identifier to protect.

    It deliberately does NOT require the declared sub-authority count to match
    the bytes present: a token truncated by the output it came from still
    discloses the sub-authorities it does carry, and those ARE the customer's
    domain identifier.
    """
    token = match.group(0)
    if _is_already_sanitized(token):
        return token
    tail = match.group("tail")
    if not tail or len(tail) % 8 != 0:
        return token
    return _record_pseudonym(token, "sid")

# Candidate span for the IPv6 structural net. The regex only BOUNDS the token;
# ipaddress.IPv6Address in _replace_ipv6_candidate is the real gate, so a
# colon-separated shape that is not an address (a MAC, a duration, a version)
# falls through untouched. A trailing "." is deliberately NOT excluded so an
# address that ends a sentence still matches; a leading one is, so the net never
# starts inside an already-pseudonymized dotted-quad.
_IPV6_CANDIDATE_PATTERN = re.compile(
    r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])"
)


def _is_customer_identifying_sid(value: str) -> bool:
    """Return whether a SID belongs to a customer's directory rather than Windows."""
    return bool(_DOMAIN_ACCOUNT_SID_PATTERN.fullmatch((value or "").strip()))


def _is_non_identifying_ipv6(address: "ipaddress.IPv6Address") -> bool:
    """Return whether an IPv6 address carries no customer information.

    The loopback (``::1``) and the unspecified address (``::``) are protocol
    constants that stay verbatim for triage readability. Link-local addresses do
    NOT qualify: an EUI-64 ``fe80::`` address embeds the interface MAC, so it is
    hardware-identifying and must be scrambled like any other address.
    """
    return address.is_loopback or address.is_unspecified


def _replace_ipv6_candidate(match: "re.Match[str]") -> str:
    """Pseudonymize an IPv6 candidate, leaving non-addresses untouched."""
    token = match.group(0)
    if _is_already_sanitized(token):
        return token
    try:
        address = ipaddress.IPv6Address(token)
    except ValueError:
        return token
    if _is_non_identifying_ipv6(address) or _is_ip_passthrough(token):
        return token
    return _record_pseudonym(token, "ip")


def _replace_table_cell(segment: str, data_type: str) -> str:
    """Replace a table cell's content with a length-preserving pseudonym."""
    raw_value = segment.strip()
    if not raw_value or _is_already_sanitized(raw_value):
        return segment
    if re.fullmatch(r"\[[A-Z_]+\]", raw_value):
        return segment
    replacement = _record_pseudonym(raw_value, data_type)
    return _fit_to_segment(segment, replacement)


def _looks_like_plain_text_table_row(line: str, *, min_columns: int) -> bool:
    """Return whether one line still resembles a plain-text table row.

    This is used by stateful table sanitizers to avoid staying "inside" a table
    after Rich wrapping/export truncates the expected closing border. We only
    accept rows that have at least ``min_columns`` non-empty cells separated by
    runs of two or more spaces, which keeps normal prose/log lines out.
    """
    if "│" in line or "┃" in line:
        return True
    cells = [cell for cell in re.split(r"\s{2,}", line.strip()) if cell]
    return len(cells) >= min_columns


# Characters that end an ORPHAN marked span (a marked value whose closing
# marker was truncated away). Everything here is a boundary Rich itself draws:
# the ellipsis it inserts when a cell overflows, the vertical rules of a table
# or panel, a line break, and the tag delimiter of the exported HTML recording.
# Deliberately NOT included: "&", because an HTML-escaped character inside the
# value ("&amp;") would otherwise end the span early and leak the remainder.
_ORPHAN_SPAN_TERMINATORS = "…\n\r│┃║┆┊<"


def _sanitize_by_markers(
    content: str,
    data_types: Optional[set[str]] = None,
) -> str:
    """Sanitize content based on invisible markers from rich_output.py.

    This function detects invisible zero-width space markers that were added
    at output creation time and replaces the marked content with a deterministic,
    length-preserving pseudonym. This is the most reliable sanitization method
    as data is marked declaratively.

    Args:
        content: Content with potential invisible markers
        data_types: Optional set of data types to sanitize (default: all)

    Returns:
        Content with marked sensitive data replaced by pseudonyms
    """
    import re

    marker_patterns = SENSITIVE_MARKERS
    marker_chars = MARKER_CHARS

    def _pseudonymize_marked(value: str, data_type: str) -> str:
        """Return the replacement for one marked value of ``data_type``."""
        if _is_already_sanitized(value):
            return value
        effective_type = data_type
        # A value marked as a host/domain that is structurally an IP literal
        # is pseudonymized AS an IP, so it still gets the provably-fake
        # scrambler (an octet > 255 for v4, the 2001:db8::/32 documentation
        # prefix for v6) instead of the domain character scramble, which can
        # land on something that reads as a real routable address. Call
        # sites legitimately pass an IP under a host-shaped category (a
        # "connect to <host>" line does not know which it holds).
        if effective_type in ("domain", "hostname") and _looks_like_ip_literal(value):
            effective_type = "ip"
        if effective_type == "ip" and _is_ip_passthrough(value):
            return value
        # Same carve-out the SID structural net applies: a well-known SID
        # (S-1-5-32-544 BUILTIN\\Administrators, S-1-5-18 SYSTEM, ...) is a
        # Windows constant, not customer data, and mangling it costs triage
        # readability while protecting nothing.
        if effective_type == "sid" and not _is_customer_identifying_sid(value):
            return value
        # A marker is an explicit declaration that this value is sensitive,
        # so it overrides the bare well-known-principal passthrough: a MARKED
        # "administrator" / "Domain Admins" is a registered secret here and
        # must be redacted. force=True keeps only the log-level backstop.
        #
        # EXCEPTION — qualified well-known principals (administrators@domain,
        # CORP\\administrators, NT AUTHORITY\\SYSTEM): preserve the PUBLIC
        # name and sanitize only the customer domain. The bare name still
        # redacts under a marker, but the qualified form would otherwise
        # mangle a public, non-identifying built-in name.
        if effective_type == "user":
            preserved = _preserve_well_known_qualified(value)
            if preserved is not None:
                return preserved
        return _record_pseudonym(value, effective_type, force=True)

    for data_type, (start_marker, end_marker) in marker_patterns.items():
        if data_types is not None and data_type not in data_types:
            continue

        # Create pattern to match: start_marker + any content + end_marker
        # Use a non-greedy character class that excludes every marker
        # character so we never span across unrelated markers of other types.
        # This prevents cases where overlapping sequences (e.g., hostname/path)
        # would cause a single replacement to wipe an entire multi-line block.
        #
        # CRITICAL: Use re.escape() on the actual Unicode strings (not r""
        # raw strings).
        inner_pattern = f"(?P<value>[^{marker_chars}]*?)"
        pattern = re.escape(start_marker) + inner_pattern + re.escape(end_marker)

        content = re.sub(
            pattern,
            lambda match, dt=data_type: _pseudonymize_marked(
                match.group("value"), dt
            ),
            content,
            flags=re.DOTALL,
        )

    # ── Fail-closed sweep for ORPHAN start markers ──────────────────────────
    #
    # A marked value whose CLOSING marker was cut off is invisible to the paired
    # pass above, and the value then falls through to the structural nets only —
    # which anchor nothing on a truncated fragment (an 11-hex prefix of an AES256
    # key is neither 32 nor 40+ hex). Raw prefixes of real Kerberos key material
    # reached production recordings this way.
    #
    # The terminator is lost for one reason in practice: Rich truncated the cell.
    # A column with ``overflow="ellipsis"`` (or a crop at console width) cuts the
    # tail off the laid-out text — markers included, because they are stripped
    # from the visible stream only AFTER layout. The narrower the terminal, the
    # more of the secret survives, which is why this went unnoticed.
    #
    # An orphan start marker is, by definition, a call site DECLARING "the text
    # that follows is sensitive". The only safe reading is to sanitize it, so we
    # pseudonymize from the marker up to the end of the visual token: the
    # ellipsis Rich inserted, a cell/table border, a newline, or an HTML tag
    # boundary in the exported recording. Trailing padding is preserved verbatim
    # so column alignment survives.
    orphan_inner = (
        f"(?P<value>[^{marker_chars}{re.escape(_ORPHAN_SPAN_TERMINATORS)}]*)"
    )
    for data_type, (start_marker, _end_marker) in marker_patterns.items():
        if data_types is not None and data_type not in data_types:
            continue

        def _replace_orphan(match: re.Match[str], dt: str = data_type) -> str:
            raw = match.group("value")
            body = raw.rstrip()
            trailing = raw[len(body) :]
            if not body:
                # Nothing but the stray marker — drop it, keep the padding.
                return trailing
            return _pseudonymize_marked(body, dt) + trailing

        content = re.sub(re.escape(start_marker) + orphan_inner, _replace_orphan, content)

    return content


# A single IPv4 quad, dot- OR underscore-separated, each octet 0-255, with an
# optional ``/NN`` or ``_NN`` CIDR width (0-32). Anchored so it can be scanned
# LEFT-TO-RIGHT across a run of concatenated / fused addresses: an octet is
# 1-3 digits, so a run-together boundary (``...22192...`` = ``22`` then ``192``)
# is split by consuming exactly one valid quad and resuming after it.
_IPV4_QUAD_ANYWHERE_PATTERN = re.compile(
    r"(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
    r"([._])(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
    r"([._])(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
    r"([._])(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
    r"(?:([/_])(3[0-2]|[12]?[0-9]))?"
)


def _mask_ipv4_run(run: str) -> str:
    """Pseudonymize every IPv4-shaped quad inside a candidate ``run``.

    This net runs AFTER the strict ``\b``-anchored dotted-quad net, which has
    already masked every clean, standalone dotted IP (and recorded its
    provably-fake pseudonym, whose one ``> 255`` octet must NOT be re-scrambled).
    So this pass fires ONLY on the two DEFEAT shapes the strict net cannot see:
      (a) an UNDERSCORE-separated quad (the ``ADSCAN_HOST_IP_<KEY>`` env-key form,
          where dots became underscores), and
      (b) a dotted quad FUSED to an adjacent digit run (``...22192...`` = ``22``
          then ``192``), where the ``\b`` boundary broke.
    A clean dot-only quad with no fused digit neighbour is left to the strict net
    (it is already masked). Any text that is NOT a valid IPv4 quad (a version like
    ``3.11.13`` -- three octets; a numeric literal like ``1_000_000`` -- an
    out-of-range octet; a plain identifier like ``some_id_42``) is emitted
    verbatim so nothing legitimate is destroyed.
    """

    def _replace(match: re.Match[str]) -> str:
        groups = match.groups()
        octets = [groups[0], groups[2], groups[4], groups[6]]
        seps = [groups[1], groups[3], groups[5]]
        cidr_sep, cidr_val = groups[7], groups[8]

        # Never touch a token the strict net already masked. The strict net runs
        # FIRST and records each provably-fake replacement (whose one ``> 255``
        # octet the regex here would split into ``4`` + ``74``, corrupting the
        # deterministic pseudonym). Extract the FULL contiguous ``[\d._/]`` run
        # this match sits in and skip when that run is already sanitized.
        maximal_start, maximal_end = match.start(), match.end()
        while maximal_start > 0 and (
            run[maximal_start - 1].isdigit() or run[maximal_start - 1] in "._/"
        ):
            maximal_start -= 1
        while maximal_end < len(run) and (
            run[maximal_end].isdigit() or run[maximal_end] in "._/"
        ):
            maximal_end += 1
        maximal_run = run[maximal_start:maximal_end]
        if _is_already_sanitized(maximal_run):
            return match.group(0)

        # Fire only on a defeat shape. A dot-only quad that is NOT fused to an
        # adjacent digit was already masked by the strict net, so leave it here.
        has_underscore_sep = any(sep == "_" for sep in seps)
        start, end = match.start(), match.end()
        fused_before = start > maximal_start and run[start - 1].isdigit()
        fused_after = end < maximal_end and run[end].isdigit()
        if not (has_underscore_sep or fused_before or fused_after):
            return match.group(0)

        # Pseudonymize via the canonical dotted form so the provably-fake IPv4
        # scrambler applies, then lay the fake octets back onto the ORIGINAL
        # separators so the env-key underscore form stays shaped like one.
        fake_octets = _record_pseudonym(".".join(octets), "ip").split(".")
        rebuilt = fake_octets[0]
        for k in range(3):
            rebuilt += seps[k] + fake_octets[k + 1]
        if cidr_sep is not None and cidr_val is not None:
            # CIDR width stays readable (identical to the strict net), with its
            # original ``/`` or ``_`` separator preserved.
            rebuilt += cidr_sep + cidr_val
        return rebuilt

    return _IPV4_QUAD_ANYWHERE_PATTERN.sub(_replace, run)


def _streaming_safe_prefix_len(text: str) -> int:
    """Largest offset at which ``text`` can be split so that sanitizing the two
    halves independently equals sanitizing the whole.

    A BLANK LINE is a universal safe split point: it resets EVERY sanitizer's
    state. The stateful table / credential-section sanitizers all terminate a
    region on a blank line (`_mask_credential_sections` resets its mask mode; a
    box-drawing table never contains a blank line, so none is open across one),
    and value/native-secret redaction is line-local, so nothing a sanitizer does
    spans a blank line. Therefore `sanitize(text[:cut]) + sanitize(text[cut:]) ==
    sanitize(text)` when `cut` is right after a blank line. We finalize up to the
    LAST blank line and re-sanitize everything after it (a possibly-open table or
    section, plus the growing tail). No blank line yet -> finalize nothing (the
    whole tail is re-sanitized, correct but not yet cheaper). Conservative by
    construction: it never splits inside a section/table, so it cannot leak.
    """
    pos = text.rfind("\n\n")
    if pos < 0:
        return 0
    return pos + 2


def _known_values_version() -> tuple:
    """Cheap identity of the current known-value set. Changes (retroactively
    redacting earlier content) force the streaming sanitizer to re-do the whole
    buffer; a stable set lets it finalize a growing prefix."""
    srcs = (
        _KNOWN_USERS,
        _KNOWN_HOSTNAMES,
        _KNOWN_DOMAINS,
        _KNOWN_BASE_DNS,
        _KNOWN_NETBIOS,
        _KNOWN_PASSWORDS,
        _KNOWN_WORKSPACES,
    )
    return tuple((id(s), len(s)) for s in srcs)


class _StreamingSanitizer:
    """Sanitize a monotonically-growing buffer incrementally, byte-identical to
    ``_sanitize_rich_output(whole_buffer)``.

    The session streamer re-sanitizes the whole record buffer every flush
    (O(n^2)). This finalizes a growing safe PREFIX (`_stable_out` = the sanitized
    output of `raw[:_stable_raw_len]`, where `_stable_raw_len` is always a safe
    boundary) and only re-sanitizes the UNSTABLE tail each call — bounded by the
    recent output since the last safe boundary, i.e. O(1) amortized while the
    known-value set is stable. When the set changes (a credential learned
    mid-scan) it resets and re-does the whole buffer so the new value is applied
    retroactively. Correctness rests entirely on `_streaming_safe_prefix_len`
    returning boundaries at which sanitization decomposes; the byte-identity test
    is the gate.
    """

    def __init__(self) -> None:
        self._stable_raw_len = 0
        self._stable_out = ""
        self._version: "tuple | None" = None

    def sanitize(self, raw_html: str) -> str:
        version = _known_values_version()
        if version != self._version or self._stable_raw_len > len(raw_html):
            # Known-value set changed (retroactive redaction) or the buffer was
            # reset/shrank — re-do from scratch.
            self._version = version
            self._stable_raw_len = 0
            self._stable_out = ""

        tail = raw_html[self._stable_raw_len :]
        tail_out = _sanitize_rich_output(tail) if tail else ""
        full = self._stable_out + tail_out

        safe = _streaming_safe_prefix_len(tail)
        if safe > 0:
            seg = tail[:safe]
            seg_out = _sanitize_rich_output(seg)
            # The table sanitizers `splitlines()` + `"\n".join()`, which strips
            # the trailing newline(s) of their input. Internal newlines are
            # preserved, but the boundary newline between this finalized segment
            # and the still-growing tail would be lost — restore exactly the
            # trailing newlines the sanitize dropped so `_stable_out` equals the
            # corresponding prefix of a whole-buffer sanitize.
            lost = (len(seg) - len(seg.rstrip("\n"))) - (
                len(seg_out) - len(seg_out.rstrip("\n"))
            )
            if lost > 0:
                seg_out += "\n" * lost
            self._stable_out += seg_out
            self._stable_raw_len += safe
        return full


def _sanitize_domain_user_combos(content: str) -> str:
    """Pseudonymize ``DOMAIN/USER[:PASSWORD]`` combos (the password half is a secret)."""
    def _replace_domain_user(match: re.Match[str]) -> str:
        token = match.group(0)
        if _is_already_sanitized(token):
            return token
        domain_raw = match.group("domain") or ""
        user_raw = match.group("user") or ""
        pwd = match.group("pwd")
        domain = domain_raw.strip("'\"")
        user = user_raw.strip("'\"")
        pwd = pwd.strip("'\"") if pwd else None
        if not _looks_like_ad_domain_token(domain, has_password=bool(pwd)):
            # Ordinary prose ("install/update", "DC/PDC", "and/or"), not a
            # DOMAIN/USER credential pair. See _looks_like_ad_domain_token.
            return token
        domain_repl = _apply_quote_wrapped(
            domain_raw, _record_pseudonym(domain, "domain")
        )
        # Preserve a public well-known principal NAME in the user slot; the
        # domain slot is always sanitized (customer-identifying).
        if _is_well_known_principal(user):
            user_repl = _apply_quote_wrapped(user_raw, user)
        else:
            user_repl = _apply_quote_wrapped(user_raw, _record_pseudonym(user, "user"))
        replacement = f"{domain_repl}/{user_repl}"
        if pwd:
            pwd_repl = _apply_quote_wrapped(
                match.group("pwd") or "", _record_pseudonym(pwd, "password")
            )
            replacement += f":{pwd_repl}"
        return replacement

    # Domain token:
    # - Support both legacy `{DOMAIN}` placeholders and current `[DOMAIN]`
    # - Require at least one alphabetic character to avoid matching phase
    #   counters like ``1/3`` as a fake ``DOMAIN/USER`` combo.
    domain_token = (
        r"(?:\[DOMAIN\]|\{DOMAIN\}|"
        r"[A-Za-z0-9._-]*[A-Za-z][A-Za-z0-9._-]*)"
    )
    # User token:
    # - Support both legacy `{USER}` placeholders and current `[USER]`
    user_token = r"(?:\[USER\]|\{USER\}|[a-z0-9._$-]+)"

    # Replace domain/user combos before general domain redaction.
    # The separators are TIGHT (no surrounding whitespace): a real
    # ``DOMAIN/USER:PASSWORD`` token never has spaces around its slash or
    # colon, while ``\s*/\s*`` let the pattern swallow across a spaced slash
    # and eat two unrelated words of prose.
    combo_pattern = re.compile(
        rf"""
        (?<![A-Za-z0-9_./~-])
        (?P<domain>["']?{domain_token}["']?)
        /
        (?P<user>["']?{user_token}["']?)
        (?:
            :
            (?P<pwd>
                (?:"[^"]*"|'[^']*')
                |
                [^\s"'@:]+
            )
        )?
        (?=$|\s|@|:)
        """,
        re.IGNORECASE | re.VERBOSE,
    )
    content = combo_pattern.sub(_replace_domain_user, content)
    return content


# The location column a log line ends with: ``<frozen package.module>:1403`` (a
# frozen build) or ``module.py:1403`` (a source run), optionally closed by the
# parenthesis the trace writes around it. The label patterns below read "up to
# the next colon" on the line, so on a line whose own sentence carries no colon
# they reached this one and masked the LINE NUMBER as the credential's value.
_SOURCE_LOCATION_LABEL_RE = re.compile(r"(?:<frozen [A-Za-z0-9_.]+>|[A-Za-z0-9_./\\-]+\.py):\s*$")
_SOURCE_LOCATION_LINE_RE = re.compile(r"\d{1,6}\)?")


def _is_source_location(label: str, value: str) -> bool:
    """True when ``label: value`` is a log line's location column, never a value.

    ``label`` is the matched text up to and including the colon; ``value`` the
    token after it. Both halves must hold: the colon directly follows a module
    reference AND the token is a line number. A credential label never ends in
    a module reference, so no disclosure form is affected.
    """
    return bool(
        _SOURCE_LOCATION_LINE_RE.fullmatch(value) and _SOURCE_LOCATION_LABEL_RE.search(label)
    )


def _mask_labelled_disclosure(match: re.Match[str]) -> str:
    """Mask group 2 of a ``<label>: <value>`` disclosure (not a location column)."""
    if _is_source_location(match.group(1), match.group(2)):
        return match.group(0)
    return match.group(1) + _record_pseudonym(match.group(2), "password")


def _mask_explicit_credential_disclosures(content: str) -> str:
    """Mask the value of ``password added for user X: <v>`` / ``credential for X: <v>``."""
    password_added_pattern = re.compile(
        r"(?i)(password\s+added\s+for\s+user\s+[^\n:]+:\s*)([^\s<>\n]+)"
    )
    content = password_added_pattern.sub(_mask_labelled_disclosure, content)

    credential_for_pattern = re.compile(
        r"(?i)(credential\s+for\s+[^\n:]+:\s*)([^\s<>\n]+)"
    )
    content = credential_for_pattern.sub(_mask_labelled_disclosure, content)

    # Three tool-output shapes that disclose a secret with no keyword the
    # passes below anchor on: a LAPS read ("LAPS password for HOST: <v>"), a
    # crack result ("Cracked: user:<v>") and a NetExec success line
    # ("[+] corp.local\\alice:<v> (Pwn3d!)", password or LM:NT).
    laps_pattern = re.compile(r"(?i)(\blaps\s+password\s+for\s+[^\n:]+:\s*)([^\s<>\n]+)")
    content = laps_pattern.sub(_mask_labelled_disclosure, content)
    cracked_pattern = re.compile(r"(?i)(\bcracked\s*:\s*[^\s:]+:)([^\s<>\n]+)")
    content = cracked_pattern.sub(
        lambda m: m.group(1) + _record_pseudonym(m.group(2), "password"),
        content,
    )
    nxc_success_pattern = re.compile(
        r"(\[\+\]\s+[A-Za-z0-9._-]+\\[^\s:\\]+:)([^\s<>\n]+)"
    )
    content = nxc_success_pattern.sub(
        lambda m: m.group(1) + _record_pseudonym(m.group(2), "password"),
        content,
    )
    # print_exception's generic line hides "/..." runs as "[path hidden]",
    # which turns an impacket-style "corp.local/alice:<v>" target string into
    # "corp.local[path hidden]:<v>" that the combo pass no longer recognises.
    path_hidden_secret_pattern = re.compile(r"(\[path hidden\]:)([^\s<>\n]+)")
    content = path_hidden_secret_pattern.sub(
        lambda m: m.group(1) + _record_pseudonym(m.group(2), "password"),
        content,
    )
    return content


def _is_password_context(match: re.Match[str], text: str) -> bool:
    """Return whether a USER@DOMAIN match sits in a credential context (flag, label, table)."""
    start = match.start()
    window = text[max(0, start - 80) : start].lower()
    if any(
        flag in window
        for flag in (
            "--credential",
            "--credentials",
            "--cred",
            "--password",
            "--pass",
            "--pwd",
            "-pl",
            "-p",
        )
    ):
        return True
    if re.search(r"(credential|password|pwd|pass)\b[^\n]{0,40}[:=]\s*$", window):
        return True
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", start)
    if line_end == -1:
        line_end = len(text)
    line = text[line_start:line_end]
    if "│" in line:
        prev_end = line_start - 1
        for _ in range(4):
            if prev_end <= 0:
                break
            prev_start = text.rfind("\n", 0, prev_end) + 1
            candidate = text[prev_start:prev_end].strip()
            prev_end = prev_start - 1
            if not candidate:
                continue
            if any(ch in candidate for ch in "┌┬└┴├┼┤─"):
                continue
            candidate_lower = candidate.lower()
            if "credential" in candidate_lower or "password" in candidate_lower:
                return True
            break
    return False


_PROSE_CONTINUATION_RE = re.compile(r"[ \t]+[A-Za-z(]")


def _spaced_colon_introduces_prose(match: re.Match[str]) -> bool:
    """True when ``user@domain: word`` is a label followed by a sentence.

    A ``USER@DOMAIN:PASSWORD`` credential is written tight. With whitespace
    after the colon the token is taken as a password unless ALL of these hold:
    it is a plain lower-case word (no digit, symbol or capital, which is every
    shape a generated or policy-compliant password has), and another word
    follows it on the line. A value at the end of the line, or one of any other
    shape, keeps the face-value rule.
    """
    pwd = match.group("pwd") or ""
    separator = match.string[match.end("domain") : match.start("pwd")]
    if not separator.rstrip("'\"").endswith((" ", "\t")):
        return False
    if not (pwd.isalpha() and pwd.islower() and pwd.isascii()):
        return False
    return _PROSE_CONTINUATION_RE.match(match.string, match.end("pwd")) is not None


def _sanitize_user_at_domain_password(content: str) -> str:
    """Pseudonymize ``USER@DOMAIN[:PASSWORD]`` (the password half is a secret)."""
    # Sanitize USER@DOMAIN:PASSWORD pattern (handles placeholders, real values, and quotes)
    def _replace_user_at_domain_password(match: re.Match[str]) -> str:
        """Replace USER@DOMAIN:PASSWORD pattern with pseudonyms."""
        if _is_password_context(match, match.string):
            return match.group(0)
        user_raw = match.group("user") or ""
        domain_raw = match.group("domain") or ""
        pwd = match.group("pwd")
        if pwd and _spaced_colon_introduces_prose(match):
            # "template 'X@CORP.EXAMPLE': issuance policy ...": the colon ends a
            # label and a sentence follows. The identifiers are still handled;
            # the first word of the sentence is not a password.
            pwd = None
            match_tail = match.string[match.end("domain") : match.end()]
        else:
            match_tail = ""
        # Strip quotes from all parts
        user = user_raw.strip("'\"")
        domain = domain_raw.strip("'\"")
        pwd = pwd.strip("'\"") if pwd else None
        # Preserve a public well-known principal NAME in the user slot; the
        # domain slot is always sanitized (customer-identifying).
        if _is_well_known_principal(user):
            user_repl = _apply_quote_wrapped(user_raw, user)
        else:
            user_repl = _apply_quote_wrapped(user_raw, _record_pseudonym(user, "user"))
        domain_repl = _apply_quote_wrapped(
            domain_raw, _record_pseudonym(domain, "domain")
        )
        replacement = f"{user_repl}@{domain_repl}"
        if pwd:
            pwd_repl = _apply_quote_wrapped(
                match.group("pwd") or "", _record_pseudonym(pwd, "password")
            )
            replacement += f":{pwd_repl}"
        return replacement + match_tail

    # Pattern for USER@DOMAIN:PASSWORD format
    # Handles: [USER]@[DOMAIN]:PASSWORD, user@domain:password, "user"@"domain":"password", etc.
    user_at_domain_pattern = re.compile(
        r"""
        (?<![A-Za-z0-9_./~-])
        (?P<user>
            ["']?\[USER\]["']?
            |
            ["']?\{USER\}["']?
            |
            ["']?[a-z0-9._$-]+["']?
        )
        @
        (?P<domain>
            ["']?\[DOMAIN\]["']?
            |
            ["']?\{DOMAIN\}["']?
            |
            ["']?[A-Za-z0-9._-]*[A-Za-z][A-Za-z0-9._-]*["']?
        )
        (?:
            \s*:\s*
            (?P<pwd>
                (?:"[^"]*"|'[^']*')
                |
                [^\s"'@:]+
            )
        )?
        """,
        re.IGNORECASE | re.VERBOSE,
    )
    content = user_at_domain_pattern.sub(_replace_user_at_domain_password, content)
    return content


#: ``NAME=value`` where NAME is an upper-case environment-variable identifier
#: that names a secret. Group 3 is the value (quotes kept outside it).
_SECRET_ENV_ASSIGNMENT_RE = re.compile(
    r"\b([A-Z][A-Z0-9_]*(?:SECRET|TOKEN|PASSPHRASE|API_?KEY|PRIVATE_?KEY|LICEN[CS]E_?KEY)"
    r"[A-Z0-9_]*=)([\"']?)([^\"'\s<>]+)"
)


#: ``NAME=value`` where NAME is an upper-case environment-variable identifier
#: naming an account (``ADSCAN_CLEANUP_USERNAME``). Telemetry only: a user is an
#: identifier, which local logs keep readable.
_ACCOUNT_ENV_ASSIGNMENT_RE = re.compile(
    r"\b([A-Z][A-Z0-9_]*(?:USERNAME|_USER)=)([\"']?)([^\"'\s<>]+)"
)


#: ``-p=value`` / ``-cp=value`` (the short secret flags of ``adscan_core.secret_argv``)
#: with the value inline. Group 2 is the value.
_SHORT_SECRET_INLINE_RE = re.compile(r"(?<![\w-])(-c?p=)([^\s\"'<>]+)")


def _mask_password_assignments(content: str) -> str:
    """Mask ``password=`` / ``pass:`` / ``pwd=`` assignments and the ``-p``/``-pl``/``--password`` flags."""
    # Redact passwords (common patterns)
    password_patterns = [
        r'(password["\']?\s*[:=]\s*["\']?)([^"\'\s<>]+)',
        r'(pass["\']?\s*[:=]\s*["\']?)([^"\'\s<>]+)',
        r'(pwd["\']?\s*[:=]\s*["\']?)([^"\'\s<>]+)',
    ]
    def _replace_assignment(match: re.Match[str]) -> str:
        # "Final cleanup pass: 3 change(s)": the noun, not a credential label.
        if _pass_is_iteration_noun(match):
            return match.group(0)
        return match.group(1) + _record_pseudonym(match.group(2), "password")

    for pattern in password_patterns:
        content = re.sub(pattern, _replace_assignment, content, flags=re.IGNORECASE)
    # An environment-variable assignment whose NAME says it is a secret
    # (``ADSCAN_CLEANUP_SECRET=...``, ``*_TOKEN=...``), as a logged ``docker run
    # -e`` argv carries it. Upper-case names only, so prose is never touched.
    content = _SECRET_ENV_ASSIGNMENT_RE.sub(
        lambda m: m.group(1)
        + m.group(2)
        + (
            m.group(3)
            if _is_already_sanitized(m.group(3)) or m.group(3) == "[REDACTED]"
            else _record_pseudonym(m.group(3), "password")
        ),
        content,
    )

    # ``-p=value`` / ``-cp=value``: argparse accepts the inline short spelling.
    content = _SHORT_SECRET_INLINE_RE.sub(
        lambda m: m.group(1)
        + (
            m.group(2)
            if _is_already_sanitized(m.group(2))
            else _fit_to_length(_record_pseudonym(m.group(2), "password"), len(m.group(2)))
        ),
        content,
    )
    # The cleanup account's secret (adscan_core.cleanup_account_cli), before -p.
    content = _sanitize_cli_flag(content, "--cleanup-password", "password")
    content = _sanitize_cli_flag(content, "-cp", "password")
    content = _sanitize_cli_flag(content, "-p", "password")
    content = _sanitize_cli_flag(content, "-pl", "password")
    content = _sanitize_cli_flag(content, "--password", "password")
    return content


def _sanitize_url_credentials(content: str) -> str:
    """Pseudonymize ``scheme://user:password@`` credentials (the password is a secret)."""
    # Redact credentials in URLs
    def _replace_url_credentials(match: re.Match[str]) -> str:
        user = match.group("user")
        pwd = match.group("pwd")
        user_repl = _record_pseudonym(user, "user")
        pwd_repl = _record_pseudonym(pwd, "password")
        return f"://{user_repl}:{pwd_repl}@"

    content = re.sub(
        r"://(?P<user>[^:]+):(?P<pwd>[^@]+)@",
        _replace_url_credentials,
        content,
    )
    return content


def _mask_hash_material(content: str) -> str:
    """Mask NT/LM hashes, LM:NT pairs, line-wrapped hex and 33-128 hex key material."""
    # Redact hashes (NTLM / LM:NTLM combinations)
    def _replace_hash_argument(match: re.Match[str]) -> str:
        prefix = match.group(1)
        hash_value = match.group(2)
        replacement = _record_pseudonym(hash_value, "hash")
        return prefix + replacement

    content = re.sub(
        r"(?i)(--hashes\s*:?\s*)([0-9a-f]{32})",
        _replace_hash_argument,
        content,
    )

    # LINE-WRAPPED key material. Rich wraps at terminal width, so on a narrow
    # terminal a 32-hex NT hash arrives as two hex fragments split by a newline
    # (plus whatever indentation the renderable carries). Neither hex net below
    # can anchor a fragment, so BOTH halves used to reach the recording verbatim
    # and reassembling the two lines recovered the complete hash -- contradicting
    # the invariant that a raw hash cannot survive export. The primary defence
    # (``mark_sensitive``) is span-based and already survives a wrap; this is the
    # BACKSTOP, and it is what an unmarked hash in vendor output, tool stdout, a
    # command echo or a table cell relies on.
    #
    # The joined run is pseudonymized as ONE value and redistributed across the
    # original fragment lengths, so the wrapped layout is preserved AND the
    # pseudonym matches the one the same hash gets when it is not wrapped
    # (keeping hash-reuse correlation intact for a reviewer).
    def _replace_wrapped_hex(match: re.Match[str]) -> str:
        raw = match.group(0)
        fragments = re.split(r"(\s+)", raw)
        joined = "".join(part for part in fragments if not part.isspace())
        if not (len(joined) == 32 or 33 <= len(joined) <= 128):
            return raw
        if _is_already_sanitized(joined):
            return raw
        replacement = _record_pseudonym(joined, "hash")
        if len(replacement) != len(joined):
            return raw
        rebuilt: list[str] = []
        cursor = 0
        for part in fragments:
            if part.isspace():
                rebuilt.append(part)
                continue
            rebuilt.append(replacement[cursor : cursor + len(part)])
            cursor += len(part)
        return "".join(rebuilt)

    content = re.sub(
        r"(?<![0-9A-Za-z])[0-9a-fA-F]+(?:\n[ \t]*[0-9a-fA-F]+)+(?![0-9A-Za-z])",
        _replace_wrapped_hex,
        content,
    )
    content = re.sub(
        r"\b[0-9a-f]{32}:[0-9a-f]{32}\b",
        lambda m: _record_pseudonym(m.group(0), "hash"),
        content,
    )
    # Generic long-hex net (defence-in-depth for Kerberos key material). A
    # 64-hex AES256 key has no internal word boundary, so the {32} net below
    # cannot anchor it; this net catches it before upload. The window is bounded
    # 33..128 hex: the floor sits one above the 32-hex NT-hash net's dedicated
    # handling below and never matches short hex (flags, etypes, seq numbers);
    # the ceiling (128) covers AES256 (64) and a concatenated key pair while
    # leaving absurdly long runs to the runaway-value guards (a 1024-char blob is
    # not a key and the keyword sanitizer deliberately preserves it).
    #
    # The floor was 40 until a certificate serial of 38 hex characters travelled
    # verbatim: every length in 33..39 fell between the two nets and matched
    # neither. Nothing legitimate lives in that window — a 33+ character hex run
    # is key material, a serial, or a thumbprint, all of which identify the
    # customer's environment.
    content = re.sub(
        r"(?i)\b[0-9a-f]{33,128}\b",
        lambda m: _record_pseudonym(m.group(0), "hash"),
        content,
    )
    content = re.sub(
        r"(?i)\b[0-9a-f]{32}\b",
        lambda m: _record_pseudonym(m.group(0), "hash"),
        content,
    )
    return content


def _mask_credential_cli_flags(content: str) -> str:
    """Mask the values of the ``--credential`` / ``--credentials`` / ``--cred`` flags."""
    content = _sanitize_cli_flag(content, "--credential", "password")
    content = _sanitize_cli_flag(content, "--credentials", "password")
    content = _sanitize_cli_flag(content, "--cred", "password")
    return content


def _mask_secret_keyword_values(content: str) -> str:
    """Mask values that follow a password / credential keyword."""
    content = _sanitize_keyword_value(
        content,
        keywords=["password", "pass", "pwd"],
        data_type="password",
        # An ASSIGNMENT ("password: x", "password=x", "│ Password │ x │") is
        # taken at face value. Bare ADJACENCY ("password x") additionally has
        # to look like a disclosed secret, because the positional rule used to
        # pseudonymize whatever word merely FOLLOWED the noun: "password or
        # NTLM hash" arrived as "password bo NTLM hash" and "the password is
        # secret" as "the password qt secret".
        bare_adjacency_guard=_looks_like_disclosed_secret,
    )
    content = _sanitize_keyword_value(
        content,
        keywords=[
            "cred",
            "creds",
            "credential",
            "credentials",
            "display_credential",
            "current_credential",
            "current_cred",
        ],
        data_type="password",
        separator_pattern=r"(?:\s*[:=]\s+)",
        match_guard=_plural_label_introduces_a_count,
    )
    return content


def _mask_known_passwords(content: str, _rx: dict, _fb: dict) -> str:
    """Mask every password/hash already known for the workspace (precomputed regex)."""
    # Passwords -- CASE-SENSITIVE (no ``(?i)``): password casing is significant,
    # and the boundaries stop a value matching inside an unrelated word.
    if _rx["password"] is not None:
        content = _rx["password"].sub(
            lambda m: _record_pseudonym(m.group(1), "password"), content
        )
    elif _fb["password"]:
        for password in _fb["password"]:
            content = _cached_pattern(
                rf"(?<![A-Za-z0-9._@/-])({re.escape(password)})(?![A-Za-z0-9._@/-])"
            ).sub(lambda m: _record_pseudonym(m.group(1), "password"), content)
    return content


# ---------------------------------------------------------------------------
# Workspaces being deleted: their names never reach a log again in this process
# ---------------------------------------------------------------------------
#
# The shell refuses to delete the workspace that is open, so ``workspace delete
# <name>`` always runs inside ANOTHER workspace, whose logs outlive the delete.
# Every line the delete path writes would otherwise carry the deleted name
# (often the client's) into that other engagement's logs, the dev sanitizer
# trace, and the outside-workspace log. Registering the name makes every log
# sink of this process write a keyed token instead: the same keyed,
# length-preserving pseudonym the sanitizer gives a workspace name, so it is
# not reversible and stays consistent within the session. The screen is not a
# log sink: the operator still sees the name they typed.

_REMOVED_WORKSPACE_NAMES: list[str] = []


def removed_workspace_token(name: str) -> str:
    """The token a deleted workspace's name is written as in every log."""
    return _pseudonymize_value(str(name), "workspace")


def forget_workspace_name(name: str) -> str:
    """Never write ``name`` to a log, the trace or telemetry again in this process.

    Called when a workspace is about to be deleted. Idempotent. Returns the
    token written instead.
    """
    cleaned = str(name or "").strip()
    if cleaned and cleaned.casefold() not in {n.casefold() for n in _REMOVED_WORKSPACE_NAMES}:
        _REMOVED_WORKSPACE_NAMES.append(cleaned)
    return removed_workspace_token(cleaned) if cleaned else cleaned


def _mask_removed_workspaces(content: str) -> str:
    """Replace every deleted workspace's name in ``content`` with its token."""
    if not content or not _REMOVED_WORKSPACE_NAMES:
        return content
    for name in _REMOVED_WORKSPACE_NAMES:
        pattern = _cached_pattern(
            rf"(?i)(?<![A-Za-z0-9._-]){re.escape(name)}(?![A-Za-z0-9._-])"
        )
        token = removed_workspace_token(name)
        content = pattern.sub(lambda _m, _t=token: _t, content)
    return content


def mask_secrets(
    content: str, *, replacement: Optional[Callable[[str, str], str]] = None
) -> str:
    """Mask credential material in ``content`` and leave every identifier intact.

    This is the secrets-only layer of the telemetry sanitizer, for the operator's
    LOCAL log files. It runs the same secret detectors ``_sanitize_rich_output``
    runs (marked passwords and hashes, ``-p``/``--password`` flags, password and
    credential keywords, ``DOMAIN/USER:PASSWORD`` and ``USER@DOMAIN:PASSWORD``
    combos, URL credentials, NT/LM hashes and key material, the workspace's known
    passwords, credential tables, and the native-stack scrub for NTLM messages and
    Kerberos blobs), in the same relative order, under a replacement policy that
    masks only ``SECRET_DATA_TYPES``. Users, domains, hosts, IPs and paths stay in
    clear: they are what a local log is for, and they leave with the workspace.

    Telemetry does not call this: its output is pinned byte-for-byte by
    ``tests/unit/core/test_telemetry_sanitizer_golden.py``.

    Args:
        content: A rendered log line or block (may carry sensitivity markers).
        replacement: What a detected secret becomes, called as
            ``replacement(value, data_type)`` for SECRET data types only. Must
            keep the length (the wrapped-hex detector depends on it). Default:
            asterisks. The console transcript passes one that leaves a
            placeholder it later turns into a secret reference.

    Returns:
        The text with secrets replaced (asterisks by default) and every marker removed.
    """
    if not content:
        return content
    content = _mask_removed_workspaces(content)
    def _with_replacement(value: str, data_type: str) -> str:
        masked = _mask_secret_only(value, data_type)
        return value if masked == value else replacement(value, data_type)

    token = _REPLACEMENT_POLICY.set(_mask_secret_only if replacement is None else _with_replacement)
    try:
        content = _sanitize_by_markers(content, data_types=set(SECRET_DATA_TYPES))
        content = _strip_sensitive_markers(content)
        content = _mask_explicit_credential_disclosures(content)
        content = _sanitize_domain_user_combos(content)
        content = _sanitize_user_at_domain_password(content)
        content = _mask_password_assignments(content)
        content = _sanitize_url_credentials(content)
        content = scrub_native_secrets_buffer(content)
        content = _mask_hash_material(content)
        content = _mask_credential_cli_flags(content)
        content = _mask_secret_keyword_values(content)
        _rs = _redaction_state()
        content = _mask_known_passwords(content, _rs["rx"], _rs["fb"])
        content = _mask_credential_sections(content)
        content = _sanitize_gpp_tables(content)
        content = _sanitize_detected_credential_tables(content)
        content = scrub_native_secrets_buffer(content)
        return content
    finally:
        _REPLACEMENT_POLICY.reset(token)


def _sanitize_rich_output(content: str) -> str:
    """Sanitize Rich HTML/text output before sending to telemetry.

    Removes sensitive information like domains, IPs, usernames, passwords,
    and file paths while preserving the structure and formatting.

    Uses deterministic, length-preserving pseudonyms to maintain formatting.

    Args:
        content: Rich output (HTML or text) to sanitize

    Returns:
        Sanitized content with sensitive data redacted
    """
    content = _prepare_rich_content_for_processing(content)
    content = _mask_removed_workspaces(content)
    content, passthrough_mapping = _extract_passthrough_segments(content)
    _SANITIZED_VALUES.clear()
    _sanitizer_trace_session_open(content)

    # Placeholder tokens used only for pattern matching of pre-sanitized text.
    placeholder_domain = "[DOMAIN]"

    # PRIORITY: Marker-based sanitization FIRST (invisible markers from rich_output.py)
    # This is the most reliable method as data is marked at creation time.
    content = _sanitize_by_markers(content)

    # Fallback: if any markers survived (for example inside list representations
    # or nested structures), replace them defensively with pseudonyms.
    domain_start = "\u200b\u200d"
    domain_end = "\u200d\u200b"
    marker_chars = "\u200b\u200c\u200d\u2060\u200e\u200f"
    inner_pattern = f"(?P<value>[^{marker_chars}]*?)"
    domain_pattern = re.escape(domain_start) + inner_pattern + re.escape(domain_end)
    content = re.sub(
        domain_pattern,
        lambda m: _record_pseudonym(m.group("value"), "domain"),
        content,
        flags=re.DOTALL,
    )

    hostname_start = "\u2060\u200d"
    hostname_end = "\u200d\u2060"
    hostname_pattern = (
        re.escape(hostname_start) + inner_pattern + re.escape(hostname_end)
    )
    content = re.sub(
        hostname_pattern,
        lambda m: _record_pseudonym(m.group("value"), "hostname"),
        content,
        flags=re.DOTALL,
    )

    # CRITICAL: Redact IP addresses FIRST, before ANY other patterns
    # This must run before domain/user combo patterns that might split IPs like "10.0.0.0/24"
    # into domain (10.0.0.0) and user (24)
    ipv4_pattern = (
        r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
        r"(?:/[0-9]{1,2})?\b"  # Include optional CIDR notation
    )
    content = re.sub(
        ipv4_pattern,
        lambda m: _record_pseudonym(m.group(0), "ip"),
        content,
    )

    # Loose backstop for the two shapes the strict dotted-quad net above cannot
    # see, both of which leaked a real customer subnet to a paid-audit recording:
    #   (a) the underscore env-key form ``ADSCAN_HOST_IP_192_168_243_22`` -- an IP
    #       folded into a variable name (dots -> underscores) that ``\b``-anchored
    #       dotted-quad matching never touches; and
    #   (b) run-together dotted quads ``192.168.243.22192.168.243.0/24`` -- a
    #       broken input boundary (two ranges pasted with no separator) defeats
    #       the ``\b`` boundary, masking only the leading run and leaving the tail
    #       address verbatim.
    # _IPV4_QUAD_ANYWHERE_PATTERN is self-anchored (four 0-255 octets + ``.``/``_``
    # separators, optional CIDR) and scans left-to-right, so it rewrites ONLY
    # genuine IPv4 quads -- a three-octet version (``3.11.13``), an out-of-range
    # numeric literal (``1_000_000``), or a snake_case identifier (``some_id_42``)
    # never forms a valid quad and passes through untouched.
    content = _mask_ipv4_run(content)

    # Structural backstop for IPv6 addresses.
    #
    # A v6 address identifies customer infrastructure exactly as a v4 one does,
    # and dual-stack DCs, link-local coercion targets and listener bind
    # addresses all surface them. The provably-fake v6 scrambler
    # (_scramble_ipv6_provably_fake, mapping into the RFC 3849 documentation
    # prefix) already existed but was only reachable when a call site had
    # explicitly marked the value "ip" -- so an unmarked v6 address travelled to
    # the recording verbatim, while the v4 next to it was pseudonymized.
    #
    # The regex only bounds the CANDIDATE; ipaddress.IPv6Address is the actual
    # gate, which is what keeps this net off adjacent shapes. A MAC address is
    # six colon-separated hex groups and is never a valid IPv6 literal (v6 needs
    # eight groups or a "::"), so MACs fall through to their own net below, and
    # a clock like 09:30:00 is rejected outright.
    content = _IPV6_CANDIDATE_PATTERN.sub(_replace_ipv6_candidate, content)

    # Structural backstop for Active Directory domain/account SIDs.
    #
    # A domain SID and the per-account SIDs derived from it are the unique
    # fingerprint of a customer's directory -- customer-identifying data that
    # must never reach the uploaded recording. mark_sensitive(..., "sid") at the
    # source sites is the primary defense; this regex is the fail-closed net for
    # any raw SID that slipped through unmarked (mirroring the IPv4/FQDN
    # structural nets). See _DOMAIN_ACCOUNT_SID_PATTERN for the well-known-SID
    # carve-out, which the marker path applies too.
    content = _DOMAIN_ACCOUNT_SID_PATTERN.sub(
        lambda m: m.group(0)
        if _is_already_sanitized(m.group(0))
        else _record_pseudonym(m.group(0), "sid"),
        content,
    )

    # The same SID in its BINARY/HEX encoding.
    #
    # SQL Server prints ``sys.server_principals.sid`` as
    # ``0x0105000000000005150000...``, which carries the customer's domain
    # identifier exactly as the text form does. The text-form net cannot see
    # this encoding, and no other net anchors on it, so an enumerated SQL
    # principal list published the domain SID verbatim. The pseudonym is
    # provably fake: it does not reproduce the fixed MS-DTYP header, and the
    # "sid" scramble emits non-hex letters, so the result cannot be read back
    # as an encoded SID. See _HEX_DOMAIN_SID_PATTERN for the well-known-SID
    # carve-out (which mirrors the text form's) and the count-byte length gate.
    content = _HEX_DOMAIN_SID_PATTERN.sub(_replace_hex_domain_sid, content)

    # Structural backstop for Azure AD Connect / DirSync sync-account names.
    #
    # AAD Connect provisions an on-prem sync account named MSOL_<12 hex> (e.g.
    # MSOL_c95ff8ea0437); the hex suffix is installation-specific, so the name
    # is a customer-identifying account that must not reach the uploaded
    # recording. The generic username heuristics don't catch this shape (the
    # MSOL_ prefix reads as a structural token), so a raw MSOL_<hex> survived
    # while ordinary usernames were scrambled. Anchored to exactly 12 hex
    # digits after MSOL_ so a bare "MSOL" or a word like "MSOLAR" is NOT
    # over-matched. Hex is case-insensitive; the prefix is not (MSOL is fixed).
    msol_sync_account_pattern = re.compile(r"\bMSOL_[0-9a-fA-F]{12}\b")
    content = msol_sync_account_pattern.sub(
        lambda m: m.group(0)
        if _is_already_sanitized(m.group(0))
        else _record_pseudonym(m.group(0), "user"),
        content,
    )

    # Structural backstop for hardware MAC addresses.
    #
    # A host MAC (e.g. from a ligolo agent's network JSON,
    # "HardwareAddr": "00:15:5d:0b:dd:00") is a customer infrastructure
    # identifier, and the OUI (first 3 octets) discloses the hardware/hypervisor
    # vendor -- 00:15:5d is the Microsoft Hyper-V OUI. A raw MAC dumped from
    # agent output has no marker, so this regex is the fail-closed net mirroring
    # the IPv4/SID/MSOL structural nets. The 6-group colon/dash-separated hex
    # shape is specific enough that it does NOT collide with SIDs, IPs, or
    # hashes (none of which are six :/-separated hex pairs). Broadcast and
    # all-zero MACs are protocol constants, not customer data, so they survive
    # verbatim (see _is_non_identifying_mac). The pseudonym preserves the MAC
    # shape and produces valid hex so the OUI is not recoverable.
    mac_address_pattern = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
    content = mac_address_pattern.sub(
        lambda m: m.group(0)
        if (_is_already_sanitized(m.group(0)) or _is_non_identifying_mac(m.group(0)))
        else _record_pseudonym(m.group(0), "mac"),
        content,
    )

    # Redact explicit credential disclosures in log messages early to avoid false positives.
    content = _mask_explicit_credential_disclosures(content)

    # Redact CN values inside LDAP distinguished names (CN=...).
    content = re.sub(
        r"(?i)(\bCN\s*=\s*)([^,)\n]+)",
        lambda m: m.group(1) + _record_pseudonym(m.group(2).strip(), "user"),
        content,
    )
    # Redact OU values inside LDAP distinguished names (OU=...).
    content = re.sub(
        r"(?i)(\bOU\s*=\s*)([^,)\n]+)",
        lambda m: m.group(1) + _record_pseudonym(m.group(2).strip(), "path"),
        content,
    )

    # Redact the DOMAIN identity carried in the DC= components of a DN.
    #
    # A distinguished name splits the domain across DC= RDNs
    # (DC=contoso,DC=local == the domain contoso.local). The bare-domain scrubber matches a
    # dotted token, so it never sees the split form, and a real customer domain
    # (and, via a CA name, a DC hostname) reached uploaded recordings verbatim
    # inside DNs and the environment-changes panel while the co-located sysvol
    # UNC path WAS sanitized. This net reassembles the DC= run into the dotted
    # domain, pseudonymizes it through the SAME keyed transform the domain
    # scrubber uses -- so DC=contoso,DC=local and a bare contoso.local elsewhere in the buffer
    # map to the identical pseudonym -- then writes the pseudonymized labels
    # back into the DC= components. Requires >=2 DC= components so a lone
    # "DC=x" is not touched, and the "=" is mandatory, so "DC/PDC" (no equals)
    # can never match.
    _dc_run_pattern = re.compile(
        r"(?i)\bDC\s*=\s*[^,\s)]+(?:\s*,\s*DC\s*=\s*[^,\s)]+)+"
    )

    def _replace_dc_domain(match: re.Match[str]) -> str:
        run = match.group(0)
        if _is_already_sanitized(run):
            return run
        labels = re.findall(r"(?i)DC\s*=\s*([^,\s)]+)", run)
        if len(labels) < 2:
            return run
        dotted = ".".join(labels)
        pseudo = _record_pseudonym(dotted, "domain")
        pseudo_labels = pseudo.split(".")
        if len(pseudo_labels) != len(labels):
            # Length-preserving pseudonym must keep the dot count; if it did
            # not, fail closed by masking each label rather than emitting raw.
            pseudo_labels = [_record_pseudonym(lbl, "domain") for lbl in labels]
        return ",".join(f"DC={lbl}" for lbl in pseudo_labels)

    content = _dc_run_pattern.sub(_replace_dc_domain, content)

    # Redact Active Directory Certificate Services CA common names.
    #
    # A CA CN follows the <ORG>-<DCHOST>-CA convention (e.g.
    # CONTOSO-DC01-CA), so it discloses both the customer org and a real
    # DC hostname. The ADCS call sites mark the CA name at source, but a CA name
    # that surfaces on an unmarked path (a GetCASecurity FAILURE line, an
    # environment-change panel) reached the recording verbatim. Anchored to at
    # least three dash-separated components ending in "-CA" so an ordinary
    # two-part token like "FOO-CA" is NOT over-matched; the "CA" suffix is kept
    # uppercase to avoid eating lowercase prose ending in "-ca".
    _ca_name_pattern = re.compile(r"\b[A-Za-z0-9]+-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*-CA\b")
    content = _ca_name_pattern.sub(
        lambda m: m.group(0)
        if _is_already_sanitized(m.group(0))
        else _record_pseudonym(m.group(0), "hostname"),
        content,
    )

    content = _sanitize_domain_user_combos(content)

    # Replace DOMAIN\\USER (e.g., NETBIOS\\username), avoiding Windows drive paths.
    #
    # Two patterns, deliberately kept apart because they need opposite
    # boundaries. The qualified one (``corp.local\\jsnow``) is anchored by the
    # DOT and stays permissive, so an FQDN keeps being pseudonymized wherever it
    # appears — including in the middle of a path (``SYSVOL\\corp.local\\…``).
    # The bare NetBIOS one (``CORP\\jsnow``) has no dot to anchor it, so it needs
    # strict boundaries or it eats registry and share paths.
    def _replace_domain_backslash_user(match: re.Match[str]) -> str:
        domain = match.group("domain")
        user = match.group("user")
        domain_repl = (
            domain
            if _is_already_sanitized(domain)
            else _record_pseudonym(domain, "domain")
        )
        # A public built-in name (``CORP\\Administrators``) keeps its name; only
        # the customer-identifying domain half is pseudonymized. Same rule the
        # ``DOMAIN/USER`` combo and the marker path already apply.
        user_repl = (
            user if _is_well_known_principal(user) else _record_pseudonym(user, "user")
        )
        return domain_repl + match.group("slashes") + user_repl

    domain_backslash_pattern = re.compile(
        # IMPORTANT: `\.` matches a literal dot. Do NOT use `\\.` here, which would
        # match a backslash followed by any character and could accidentally match
        # Windows paths (e.g. `C:\\Users\\...`), causing double-sanitization.
        r"(?i)(?<![A-Za-z]:)(?<![\\/])(?P<domain>[A-Za-z0-9._-]*\.[A-Za-z0-9._-]+)(?P<slashes>\\+)(?P<user>[A-Za-z0-9._$-]+)"
    )
    content = domain_backslash_pattern.sub(_replace_domain_backslash_user, content)

    # Bare NetBIOS form — ``CORP\\jsnow``, the shape Windows and every AD tool
    # actually print. It was invisible to the pattern above (which requires a
    # dot), so the single most common way a principal appears in tool output
    # travelled to the recording verbatim.
    #
    # Accepting a dotless ``word\\word`` needs FULL boundaries on both sides, not
    # merely "not a separator": a lookbehind that only rejected the separator
    # would let the engine restart one character later and match
    # ``OFTWARE\\Microsof`` inside ``HKLM:\\SOFTWARE\\Microsoft``, and a lookahead
    # that only rejected the separator would backtrack the right-hand token by
    # one character to dodge it. On top of the boundaries, the left-hand token
    # has to pass :func:`_looks_like_netbios_domain_prefix`.
    netbios_backslash_pattern = re.compile(
        r"(?<![A-Za-z0-9._$:\\/-])(?P<domain>[A-Za-z0-9-]+)"
        r"(?P<slashes>\\+)(?P<user>[A-Za-z0-9._$-]+)(?![A-Za-z0-9._$\\/-])"
    )

    def _replace_netbios_backslash_user(match: re.Match[str]) -> str:
        if not _looks_like_netbios_domain_prefix(match.group("domain")):
            return match.group(0)
        return _replace_domain_backslash_user(match)

    content = netbios_backslash_pattern.sub(_replace_netbios_backslash_user, content)

    # Named database instances — ``HOST\\INSTANCE``.
    #
    # A named SQL Server instance is printed as host-backslash-instance, and the
    # host half is customer infrastructure. The two principal nets above do not
    # reach it: the dotted one only matches when the host is fully qualified,
    # and the bare NetBIOS one requires the left token to be UPPER-CASE
    # NetBIOS-shaped, so a mixed-case ``Castelblack\\SqlExpress`` came through
    # untouched. Enumerating a SQL estate emits the string in bulk (110 raw
    # occurrences in one reviewed recording), and the host is frequently one the
    # workspace never registered as a computer account.
    #
    # This net keys on the INSTANCE half rather than the host's casing: the
    # right-hand token must be a bare instance name (letters/digits/underscore,
    # no dot, no ``$``), which is what separates ``HOST\\INSTANCE`` from a
    # registry path (``HKLM:\\SOFTWARE\\...``, rejected by the ``:`` lookbehind
    # and the ``\\`` boundaries), a UNC path (``\\\\server\\share``, rejected by
    # the leading-backslash lookbehind) and ``DOMAIN\\user.name``. Both halves
    # are pseudonymized -- an instance name is customer-chosen and often names
    # the application it serves.
    instance_backslash_pattern = re.compile(
        r"(?<![A-Za-z0-9._$:\\/-])(?P<host>[A-Za-z0-9][A-Za-z0-9-]{1,62})"
        r"\\(?P<instance>[A-Za-z][A-Za-z0-9_]{1,62})(?![A-Za-z0-9._$\\/-])"
    )

    def _replace_instance_backslash(match: re.Match[str]) -> str:
        token = match.group(0)
        if _is_already_sanitized(token):
            return token
        host = match.group("host")
        instance = match.group("instance")
        if _is_already_sanitized(host) or _is_already_sanitized(instance):
            return token
        # Reuse the public-prefix guard so a Windows share/authority root
        # (``ADMIN$``, ``SYSVOL``, ``NT AUTHORITY``) is never treated as a host.
        if host.casefold() in _NON_DOMAIN_BACKSLASH_PREFIXES:
            return token
        host_repl = _record_pseudonym(host, "hostname")
        instance_repl = _record_pseudonym(instance, "service")
        return host_repl + "\\" + instance_repl

    content = instance_backslash_pattern.sub(_replace_instance_backslash, content)

    content = _sanitize_user_at_domain_password(content)

    # Fallback: handle cases where placeholders were already substituted before matching
    leftover_combo_pattern = re.compile(
        rf"""
        (?P<domain>{re.escape(placeholder_domain)})
        \s*/\s*
        (?P<user>["']?[^\s:/@]+["']?)
        \s*:\s*
        (?P<pwd>["']?[^\s@]+["']?)
        (?P<suffix>@[^\s]+)?
        """,
        re.IGNORECASE | re.VERBOSE,
    )

    def _replace_leftover_combo(match: re.Match[str]) -> str:
        suffix = match.group("suffix") or ""
        user_raw = match.group("user") or ""
        pwd_raw = match.group("pwd") or ""
        user_repl = _apply_quote_wrapped(
            user_raw, _record_pseudonym(user_raw.strip("'\""), "user")
        )
        pwd_repl = _apply_quote_wrapped(
            pwd_raw, _record_pseudonym(pwd_raw.strip("'\""), "password")
        )
        return f"{match.group('domain')}/{user_repl}:{pwd_repl}{suffix}"

    replaced_leftovers = 0

    def _track_leftovers(match: re.Match[str]) -> str:
        nonlocal replaced_leftovers
        replaced_leftovers += 1
        return _replace_leftover_combo(match)

    content = leftover_combo_pattern.sub(_track_leftovers, content)
    if replaced_leftovers:
        print_warning_debug(
            f"[telemetry] Applied fallback sanitization to {replaced_leftovers} domain/user combos"
        )

    # Redact the REALM inside the Kerberos ccache/klist TGS diagnostics
    # (``ccache_servers=krbtgt/CORP.LOCAL@corp.local``,
    # ``klist_servers=krbtgt/CORP.LOCAL``) BEFORE the path-guarded FQDN passes
    # below. Those passes carry a ``(?<![\\/])`` lookbehind so they never mask a
    # genuine filesystem-path component -- but the SPN's ``/`` separator trips that
    # same guard, so the realm (preceded by ``service-class/``) was left UNREDACTED
    # and the client's/box's organization name leaked verbatim into the uploaded
    # session recording (winrm_psrp_service.py builds these strings from raw
    # ``krbtgt/REALM@domain`` principals). Running an explicit pass here strips the
    # realm (and any trailing ``@domain``) before the path guard can shield it.
    #
    # SCOPE -- deliberately narrow so it never collides with the existing
    # "service"-typed SPN handling (the marked ``Service`` field and the
    # delegation-target table cell, both masked WHOLE as one ``"service"`` token
    # elsewhere in the pipeline) and never over-matches a filesystem path segment
    # like ``logs/adscan.log``. It fires ONLY on the two shapes that are
    # unambiguously the ccache/klist TGS diagnostics, never on the
    # ``service-class/host.domain`` SPN form the service pipeline owns:
    #   1. ANY ``service-class/REALM@domain`` -- the ``@domain`` suffix is the TGS
    #      server-principal form, which a delegation target SPN never carries;
    #   2. bare ``krbtgt/REALM`` -- the TGT service principal, never a delegation
    #      target. This covers BOTH a dotted FQDN realm (``krbtgt/CORP.LOCAL``) and
    #      a SINGLE-LABEL NetBIOS realm (``krbtgt/CONTOSO``, no dot / no @) -- the
    #      latter otherwise slips through every FQDN net (no dot) and every @domain
    #      net (no @), leaking the org name verbatim. It is anchored on the
    #      well-known literal ``krbtgt/`` specifically, so a single-label realm can
    #      never be confused with prose like ``SMB/LDAP`` / ``TCP/IP`` or an
    #      arbitrary ``service-class/HOST`` SPN (which the "service"-typed pipeline
    #      owns).
    # A leading ``(?<![\w./\\-])`` boundary keeps a path segment (``logs/`` inside
    # ``.../logs/adscan.log``) from being read as a service-class.
    #
    # The realm/@domain seed flows through ``_record_pseudonym(..., "domain")``
    # (canonicalized via ``_seed_value_for_data_type``), so the realm and the
    # ``@domain`` occurrence of the SAME domain collapse to the SAME pseudonym
    # (one real domain -> one mask; a divergent mask is a reviewability defect).
    spn_realm_pattern = re.compile(
        r"""
        (?<![\w./\\-])
        (?:
            (?P<svc_at>[A-Za-z][A-Za-z0-9]*)/         # any service class ...
            (?P<realm_at>
                (?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+
                [A-Za-z]{2,}
            )
            (?P<port_at>:[0-9]{1,5})?
            @(?P<atdomain>[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9])   # ... WITH @domain
        |
            (?P<svc_bare>krbtgt)/                     # or bare krbtgt/REALM.FQDN
            (?P<realm_bare>
                (?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+
                [A-Za-z]{2,}
            )
            (?P<port_bare>:[0-9]{1,5})?
        |
            krbtgt/                                   # or bare krbtgt/SINGLELABEL
            (?P<realm_single>[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)
        )
        (?![\w.-])
        """,
        re.VERBOSE,
    )

    def _replace_spn_realm(match: re.Match[str]) -> str:
        if _is_already_sanitized(match.group(0)):
            return match.group(0)
        if match.group("svc_at") is not None:
            svc = match.group("svc_at")
            realm = match.group("realm_at")
            port = match.group("port_at") or ""
            atdomain = match.group("atdomain")
            realm_repl = _record_pseudonym(realm, "domain")
            atdomain_repl = _record_pseudonym(atdomain, "domain")
            result = f"{svc}/{realm_repl}{port}@{atdomain_repl}"
            # Shield the masked ``<realm-last-label>@<domain>`` substring so the
            # later ``\w+@domain`` pass does not re-mask the realm's final label as
            # a "user". Register the exact composite it would match -- NOT the bare
            # sub-labels, which would perturb the deterministic pseudonym stream of
            # unrelated tokens (e.g. filesystem paths).
            realm_last = realm_repl.rsplit(".", 1)[-1]
            _SANITIZED_VALUES.add(f"{realm_last}@{atdomain_repl}")
            return result
        if match.group("svc_bare") is not None:
            svc = match.group("svc_bare")
            realm = match.group("realm_bare")
            port = match.group("port_bare") or ""
            return f"{svc}/{_record_pseudonym(realm, 'domain')}{port}"
        # Bare single-label NetBIOS realm (``krbtgt/CONTOSO``). Same canonical
        # ``"domain"`` seed so it collapses with any dotted/@domain occurrence of
        # the same realm; ``krbtgt`` is a fixed literal so this cannot fire on
        # prose or an arbitrary ``service-class/HOST`` SPN.
        realm = match.group("realm_single")
        return f"krbtgt/{_record_pseudonym(realm, 'domain')}"

    content = spn_realm_pattern.sub(_replace_spn_realm, content)

    # Redact a bare NetBIOS server name in the two UNAMBIGUOUS MSSQL linked-server
    # positions, even when it is NOT in ``_KNOWN_NETBIOS``. A linked-server target
    # lives in a trusted / never-enumerated domain, so its short name never enters
    # ``enabled_computers.txt`` -> ``_KNOWN_NETBIOS``; and the bare-token gate
    # (``_looks_like_ad_domain_token``) deliberately does NOT mask an unregistered
    # NetBIOS-shaped word without a password tail, so ``SMB/LDAP`` / ``TCP/IP`` are
    # never destroyed. That conservative gate left the linked-server's short
    # hostname (``CASTELBLACK``) in cleartext in ``sp_linkedservers`` /
    # ``@@SERVERNAME`` / ``EXEC(...) AT [link]`` diagnostics. This pass masks it
    # ONLY where the SQL syntax makes the token unambiguously a server name -- it is
    # POSITIONAL (anchored on ``AT [`` or the provider-token column), so it never
    # masks an arbitrary uppercase word (``ERROR``, ``SELECT``, ``TRUE``) elsewhere.
    # The FQDN on the same ``sp_linkedservers`` row is already masked by the FQDN
    # nets below; this pass adds the SHORT name. The seed flows through
    # ``_record_pseudonym(..., "hostname")`` (canonical) so it collapses with any
    # other occurrence of that host.
    #
    #   1. ``AT [<NAME>]``          -- the linked-server EXEC-AT form (brackets);
    #   2. ``<NAME> <PROVIDER> ...`` -- a linked-server-list output ROW whose first
    #      column is the server name followed by a known OLE DB provider token
    #      (``SQLNCLI`` / ``SQLOLEDB`` / ``MSOLEDBSQL`` / ``SQLNCLI11`` ...).
    mssql_link_at_pattern = re.compile(r"(?i)(\bAT\s+\[)([^\]\r\n]+)(\])")

    def _replace_mssql_link_at(match: re.Match[str]) -> str:
        name = match.group(2)
        if _is_already_sanitized(name.strip()):
            return match.group(0)
        return f"{match.group(1)}{_record_pseudonym(name, 'hostname')}{match.group(3)}"

    content = mssql_link_at_pattern.sub(_replace_mssql_link_at, content)

    mssql_link_row_pattern = re.compile(
        r"(?m)(?<![A-Za-z0-9._$\\/-])([A-Za-z0-9][A-Za-z0-9._$-]*)(\s+)"
        r"(SQLNCLI(?:1[01])?|SQLOLEDB|MSOLEDBSQL(?:19)?|MSDASQL|ADSDSOOBJECT|MSDAORA)\b"
    )

    def _replace_mssql_link_row(match: re.Match[str]) -> str:
        name = match.group(1)
        if _is_already_sanitized(name.strip()):
            return match.group(0)
        return f"{_record_pseudonym(name, 'hostname')}{match.group(2)}{match.group(3)}"

    content = mssql_link_row_pattern.sub(_replace_mssql_link_row, content)

    # Redact file paths (absolute, relative, and placeholder-backed) before domains.
    path_pattern = re.compile(
        r"""
        (?:
            # Absolute POSIX-style paths. Require at least one alphabetic
            # character after the slash so patterns like ``1/3:`` from
            # phase headers are not mistaken for paths.
            (?<![A-Za-z0-9._-])/(?!\{)(?=[^ \t<>"'`]*[A-Za-z])[^\s<>"'`]+
            |
            \./[^\s<>"'`]+
            |
            ~/[^\s<>"'`]+
            |
            (?<![A-Za-z0-9])[A-Za-z]:\\[^\s<>"']+
            |
            ["'](?<![A-Za-z0-9])[A-Za-z]:\\[^"']+["']
            |
            ["']?(?:\[DOMAIN\]|[A-Za-z0-9._-]+)(?:/[^\s<>"'`:@]+){2,}["']?
        )
        """,
        re.VERBOSE,
    )
    content = path_pattern.sub(
        lambda m: (
            m.group(0)
            if _is_already_sanitized(m.group(0).strip("'\""))
            else _record_pseudonym(m.group(0), "path")
        ),
        content,
    )

    # Redact usernames@domain patterns
    def _replace_user_at_domain(match: re.Match[str]) -> str:
        if _is_password_context(match, content):
            return match.group(0)
        token = match.group(0)
        # Already fully pseudonymized (e.g. a masked SPN ``realm@domain`` composite
        # registered by the SPN-realm pass above) -- re-processing would re-mask the
        # realm's final label as a spurious "user" and fork the pseudonym.
        if _is_already_sanitized(token):
            return token
        if "@" not in token:
            return token
        # Qualified well-known principal: keep the public name, sanitize domain.
        preserved = _preserve_well_known_qualified(token)
        if preserved is not None:
            return preserved
        user_part, domain_part = token.split("@", 1)
        user_repl = _record_pseudonym(user_part, "user")
        domain_repl = _record_pseudonym(domain_part, "domain")
        return f"{user_repl}@{domain_repl}"

    content = re.sub(
        r"\b\w+@[a-zA-Z0-9.-]+\b",
        _replace_user_at_domain,
        content,
    )

    # Redact domain names (handles multi-level FQDNs like dc01.example.local)
    # IMPORTANT: Must match at least 2 labels with a TLD of 2+ chars
    # This avoids matching usernames like "john.doe" (only 2 parts, second part is 3 chars)
    # Pattern requires: label1.label2.[...].tld where tld is 2+ chars and there are 2+ dots OR 1 dot + TLD is clearly a TLD
    content = re.sub(
        r"(?<![\\/])\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.){2,}[a-zA-Z]{2,}\b(?![\\/])",
        lambda m: _record_pseudonym(m.group(0), "domain"),
        content,
        flags=re.IGNORECASE,
    )
    # Also match 2-label domains with common TLDs (but not usernames like john.doe)
    content = re.sub(
        r"(?<![\\/])\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)\.(?:com|net|org|local|edu|gov|mil|int|biz|info|name|pro|aero|coop|museum)\b(?![\\/])",
        lambda m: _record_pseudonym(m.group(0), "domain"),
        content,
        flags=re.IGNORECASE,
    )

    # As a complement to the generic domain patterns above, explicitly sanitize
    # values that appear after the word "domain" even when they do not use a
    # well‑known TLD (e.g., "active.htb", "corp.lab").
    # Pattern: "domain <fqdn>[punctuation]" → "domain [DOMAIN][punctuation]"
    domain_keyword_pattern = re.compile(
        r"(?i)(\bdomain\s+)"
        r"([a-z0-9][a-z0-9.-]*\.[a-z0-9.-]*[a-z0-9])"
        r"(?=[\s)\].,!?:;]|$)"
    )
    content = domain_keyword_pattern.sub(
        lambda m: m.group(1) + _record_pseudonym(m.group(2), "domain"),
        content,
    )

    # Final safety net: redact any remaining ``something.something`` tokens that
    # look like domains but did not match the more specific patterns above.
    # We require at least one alphabetic character on each side of the dot to
    # avoid matching pure numeric patterns (e.g. ``1.23``) and already-sanitized
    # placeholders. This intentionally over-sanitizes ambiguous tokens in favour
    # of safety (e.g. ``corp.htb``, ``lab.internal``).
    fallback_domain_like_pattern = re.compile(
        r"""
        (?<![A-Za-z0-9._-])
        (?<![\\/])\b
        (?=
            [A-Za-z0-9-]*[A-Za-z][A-Za-z0-9-]*      # left side has a letter
            \.
            [A-Za-z0-9.-]*[A-Za-z][A-Za-z0-9.-]*    # right side has a letter
        )
        [A-Za-z0-9.-]+\.[A-Za-z0-9.-]+
        \b(?![\\/])
        """,
        re.IGNORECASE | re.VERBOSE,
    )
    content = fallback_domain_like_pattern.sub(
        lambda m: _record_pseudonym(m.group(0), "domain"),
        content,
    )

    # Redact NetBIOS domain values in table rows to preserve domain semantics.
    content = re.sub(
        r"(│\s+[^│]*\s+│\s+Netbios\s+│\s+)([A-Z][A-Z0-9-]{2,14})(\s+│)",
        lambda m: m.group(1) + _record_pseudonym(m.group(2), "domain") + m.group(3),
        content,
        flags=re.IGNORECASE,
    )

    # Redact short hostnames (NetBIOS-style) in table VALUE cells only (not field names)
    # Pattern: field_name column + pipe + value column (where value is short hostname)
    # This catches hostnames like "DC01", "SERVER01", "WEB-SVR" that don't have dots
    # Only matches in the value column (3rd column), not the field name column (2nd column)
    content = re.sub(
        r"(│\s+[^│]+\s+│\s+)([A-Z][A-Z0-9-]{2,14})(\s+│)",
        lambda m: m.group(1) + _record_pseudonym(m.group(2), "hostname") + m.group(3),
        content,
    )

    # Handle already-sanitized domain placeholders (administrator@[DOMAIN])
    content = re.sub(
        r"\b[^\s@/:]+@\[DOMAIN\](?!\w)",
        lambda m: _record_pseudonym(m.group(0).split("@", 1)[0], "user") + "@[DOMAIN]",
        content,
    )

    # Handle NetBIOS fallback messaging (e.g., using HTB as default)
    netbios_default_pattern = re.compile(
        r'(?i)(netbios[^\n,]*,\s+using\s+)(["\']?)([A-Za-z0-9._-]+)(\2\s+as default\b[^\n]*)'
    )
    content = netbios_default_pattern.sub(
        lambda m: m.group(1)
        + _apply_quote_wrapped(
            m.group(2) + m.group(3) + m.group(2),
            _record_pseudonym(m.group(3), "domain"),
        )
        + m.group(4),
        content,
    )

    content = _mask_password_assignments(content)

    content = _sanitize_url_credentials(content)

    # Redact hostname values following explicit labels
    content = re.sub(
        r"(?i)(hostname\s*[:=]\s*)([^\s,;]+)",
        lambda m: m.group(1) + _record_pseudonym(m.group(2), "hostname"),
        content,
    )

    # Redact hostnames embedded in "name:HOST" metadata fields
    content = re.sub(
        r"(?i)(\bname\s*:\s*)([A-Za-z0-9._-]+)",
        lambda m: m.group(1)
        + (
            _record_pseudonym(m.group(2), "hostname")
            if not _is_already_sanitized(m.group(2))
            else m.group(2)
        ),
        content,
    )

    # Redact short DC hostnames (e.g. CICADA-DC, LAB-DC)
    content = re.sub(
        r"(?i)(?<!-)\b([A-Za-z0-9][A-Za-z0-9-]{1,61}-DC)\b(?!-)",
        lambda m: _record_pseudonym(m.group(1), "hostname")
        if not _is_already_sanitized(m.group(1))
        else m.group(1),
        content,
    )

    # Redact hostnames carried by dnspython resolution-failure messages.
    #
    # dnspython's NXDOMAIN/lookup-failure exceptions (bridged into the telemetry
    # buffer via the native-stack log handler) embed the queried host in
    # CLEARTEXT, and single-label / NetBIOS names (no dot) are NOT caught by the
    # IPv4 or multi-label-FQDN structural nets above. We close the leak the same
    # way the labeled hostname-context substitutions do (mirroring the
    # ``hostname:`` / ``name:`` / ``-DC`` passes): match ONLY the specific
    # labeled dnspython phrasings and pseudonymize the captured token as a
    # hostname, so the operator still sees the real name on their own --debug
    # console while the EXPORTED/uploaded buffer is scrubbed. Scoped strictly to
    # these labels -- no blanket single-label scrub (that would over-redact
    # ordinary prose). The captured token may be a single label or a dotted
    # FQDN; ``_record_pseudonym`` deduplicates either form.
    def _replace_dns_host(match: re.Match[str]) -> str:
        host = match.group(2)
        if _is_already_sanitized(host):
            return match.group(0)
        return match.group(1) + _record_pseudonym(host, "hostname")

    # "A lookup failed for SRV01:" / "AAAA lookup failed for SRV01:"
    content = re.sub(
        r"(?i)(\b(?:A|AAAA)\s+lookup\s+failed\s+for\s+)([A-Za-z0-9._-]+)(?=\s*[:.,;)]|\s|$)",
        _replace_dns_host,
        content,
    )

    # "The DNS query name does not exist: PRODFILE01." (optional trailing dot).
    # Also matches the shorter "... does not exist: HOST." phrasing that
    # dnspython appends when the message is concatenated with a lookup-failure
    # prefix.
    content = re.sub(
        r"(?i)((?:The\s+DNS\s+query\s+name\s+)?does\s+not\s+exist:\s+)([A-Za-z0-9._-]+?)\.?(?=[\s)\].,!?:;]|$)",
        _replace_dns_host,
        content,
    )

    # "connecting via aiosmb to FILESERVER:445" (single-label or FQDN host)
    content = re.sub(
        r"(?i)(\bconnecting\s+via\s+aiosmb\s+to\s+)([A-Za-z0-9._-]+)(?=:\d|\s|$)",
        _replace_dns_host,
        content,
    )

    # Protocol-recognizable native-stack scrub runs BEFORE the generic hex/hash
    # nets so its informative markers win (e.g. an NTLMSSP message becomes
    # "<redacted NTLM message: N bytes>", a key line keeps "<principal>:<enctype>:"
    # visible) instead of being collapsed into an opaque hash pseudonym by the
    # length-only nets below. The same scrub also runs as the final pass (LAST
    # LINE OF DEFENCE further down) — it is idempotent, so running it twice is a
    # no-op on already-redacted text.
    content = scrub_native_secrets_buffer(content)

    content = _mask_hash_material(content)

    # Redact usernames in CLI flags
    content = _sanitize_cli_flag(content, "--cleanup-username", "user")
    content = _sanitize_cli_flag(content, "-cu", "user")
    content = _sanitize_cli_flag(content, "--username", "user")
    content = _sanitize_cli_flag(content, "--user", "user")
    content = _sanitize_cli_flag(content, "-u", "user")
    content = _sanitize_cli_flag(content, "-s", "user")
    content = _sanitize_cli_flag(content, "-ul", "user")
    # Redact domains in CLI flags (only when value looks domain-like)
    content = _sanitize_cli_domain_flag(content, "-d", "domain")
    content = _sanitize_cli_domain_flag(content, "--domain", "domain")
    content = _sanitize_cli_domain_flag(content, "--cleanup-domain", "domain")
    content = _sanitize_cli_domain_flag(content, "--target-domain", "domain")
    content = _sanitize_cli_domain_flag(content, "-target-domain", "domain")
    content = _mask_credential_cli_flags(content)
    content = _sanitize_cli_flag(content, "--log", "path")
    content = _sanitize_cli_flag(content, "--log-file", "path")
    content = _sanitize_cli_flag(content, "--path", "path")
    content = _sanitize_cli_flag(content, "--output", "path")
    content = _sanitize_cli_flag(content, "-o", "path")

    # Redact generic keyword-based disclosures (user/password/Source/Target)
    content = _sanitize_keyword_value(
        content,
        keywords=["user", "username", "target user", "principal"],
        data_type="user",
    )
    content = _mask_secret_keyword_values(content)
    content = _sanitize_keyword_value(
        content,
        keywords=["source", "target"],
        data_type="user",
        separator_pattern=r"\s*:\s*",
        value_pattern=r"[^\n,<│]+",
    )
    content = _sanitize_keyword_value(
        content,
        keywords=[
            "hostname",
            "hostnames",
            "pdc_hostname",
            "pdc fqdn",
            "pdc ip",
            "target host",
            "target computer",
        ],
        data_type="hostname",
        separator_pattern=r"\s*[│|:=]\s*",  # Only match pipe/colon/equals, not spaces
    )
    content = _sanitize_keyword_value(
        content,
        keywords=[
            "domain",
            "domain context",
            "source domain",
            "target domain",
            "auth domain",
            # Underscore-compound forms used in debug f-strings. The bare
            # "domain" keyword above is matched with a \b word boundary, which
            # does NOT fire inside "current_domain" ('_' is a word char), so
            # current_domain=Rifa would otherwise leak the NetBIOS short name.
            "current_domain",
            "context_domain",
            "source_domain",
            "target_domain",
            "auth_domain",
            "current_credential_domain",
        ],
        data_type="domain",
        separator_pattern=r"\s*[│|:=]\s*",  # Only match pipe/colon/equals, not spaces
    )
    content = _sanitize_keyword_value(
        content,
        keywords=[
            "workspace",
            "workspace name",
            "engagement",
            "engagement name",
            "lab",
            "lab name",
        ],
        data_type="workspace",
        separator_pattern=r"\s*[│|:=]\s*",
    )

    # Redact domains in dig SRV queries/results (e.g., _ldap._tcp.dc._msdcs.example.tld)
    content = re.sub(
        r"(?i)(_msdcs\.)([A-Za-z0-9.-]+\.[A-Za-z]{2,})(\.)?",
        lambda m: m.group(1)
        + (
            _record_pseudonym(m.group(2), "domain")
            if not _is_already_sanitized(m.group(2))
            else m.group(2)
        )
        + (m.group(3) or ""),
        content,
    )
    content = re.sub(
        r"(?i)(\b_[a-z0-9._-]+\.[a-z0-9._-]+\.[a-z0-9._-]+\.)([A-Za-z0-9.-]+\.[A-Za-z]{2,})(\.)?",
        lambda m: m.group(1)
        + (
            _record_pseudonym(m.group(2), "domain")
            if not _is_already_sanitized(m.group(2))
            else m.group(2)
        )
        + (m.group(3) or ""),
        content,
    )

    # Redact every known-value class (domains, hostnames, users, base DNs,
    # NetBIOS names, passwords, workspaces). The redaction state -- one combined
    # regex per class plus the derived hostname / short-label / NetBIOS lists --
    # is precomputed ONCE per known-value-set version (see _redaction_state), so
    # this whole block is O(1) in the domain size on the hot path; only the
    # substitutions over the LINE content remain (O(line length), never
    # O(domain)). Order is preserved and matters: for each name class the longer
    # form is consumed before its own prefix can match inside it (domain and
    # hostname FQDN before their short labels). A ``None`` regex means an empty
    # set (skip) or a build failure, in which case the per-value fallback loop
    # runs from the precomputed longest-first list -- redaction coverage is
    # preserved either way.
    _rs = _redaction_state()
    _rx = _rs["rx"]
    _fb = _rs["fb"]

    def _domain_repl(m: "re.Match[str]") -> str:
        return _record_pseudonym(m.group(1), "domain") + (m.group(2) or "")

    def _hostname_repl(m: "re.Match[str]") -> str:
        return _record_pseudonym(m.group(1), "hostname") + (m.group(2) or "")

    def _netbios_user_repl(m: "re.Match[str]") -> str:
        return (
            _record_pseudonym(m.group(1), "domain")
            + m.group(2)
            + _record_pseudonym(m.group(3), "user")
        )

    # Domains (from variables.json / domains dir).
    if _rx["domain"] is not None:
        content = _rx["domain"].sub(_domain_repl, content)
    elif _fb["domain"]:
        for domain in _fb["domain"]:
            content = _cached_pattern(
                rf"(?i)(?<![A-Za-z0-9-])({re.escape(domain)})(\.)?"
            ).sub(_domain_repl, content)

    # Hostnames -- FQDN pass FIRST, then the composition-tolerant short-label
    # pass, so a long name is consumed before its own prefix can match inside it.
    if _rx["hostname_fqdn"] is not None:
        content = _rx["hostname_fqdn"].sub(_hostname_repl, content)
    elif _fb["hostname_fqdn"]:
        for host in _fb["hostname_fqdn"]:
            content = _cached_pattern(
                rf"(?i)(?<![A-Za-z0-9-])({re.escape(host)})(\.)?"
            ).sub(_hostname_repl, content)
    if _rx["short_hostname"] is not None:
        content = _rx["short_hostname"].sub(
            lambda m: _record_pseudonym(m.group(1), "hostname"), content
        )
    elif _fb["short_hostname"]:
        for short_label in _fb["short_hostname"]:
            content = _known_short_name_pattern(short_label).sub(
                lambda m: _record_pseudonym(m.group(1), "hostname"), content
            )

    # Users (from enabled_users.txt). Boundaried, case-insensitive; force=True so
    # a registered known-user value overrides the well-known-principal passthrough
    # (an engagement whose account is literally "administrator" must not leak). A
    # registered username is redacted ONLY as a standalone token; the boundaries
    # stop it from rewriting occurrences inside unrelated words. There is NO
    # value-skip-list -- a username that equals a common word is a registered
    # secret and MUST be redacted (leaking it is the legal risk).
    if _rx["user"] is not None:
        content = _rx["user"].sub(
            lambda m: _record_pseudonym(m.group(1), "user", force=True), content
        )
    elif _fb["user"]:
        for user in _fb["user"]:
            content = _cached_pattern(
                rf"(?i)(?<![A-Za-z0-9._-])({re.escape(user)})(?![A-Za-z0-9._-])"
            ).sub(lambda m: _record_pseudonym(m.group(1), "user", force=True), content)

    # Base DNs (comma-flexible: ``\s*,\s*`` between RDNs).
    if _rx["base_dn"] is not None:
        content = _rx["base_dn"].sub(
            lambda m: _record_pseudonym(m.group(1), "domain"), content
        )
    elif _fb["base_dn"]:
        for base_dn in _fb["base_dn"]:
            flexible = re.escape(base_dn).replace(r"\,", r"\s*,\s*")
            content = _cached_pattern(rf"(?i)({flexible})").sub(
                lambda m: _record_pseudonym(m.group(1), "domain"), content
            )

    # NetBIOS -- registered names plus the first DNS label of each known domain
    # (length-floored). ``NETBIOS\\user`` pass (redacts the org label AND the
    # account), then the bare-label pass with the composition-tolerant boundary
    # (AD builds default CA common names / machine accounts from the label).
    if _rx["netbios_user"] is not None:
        content = _rx["netbios_user"].sub(_netbios_user_repl, content)
    elif _fb["netbios"]:
        for netbios in _fb["netbios"]:
            content = _cached_pattern(
                rf"(?i)({re.escape(netbios)})(\\+)([A-Za-z0-9._-]+)"
            ).sub(_netbios_user_repl, content)
    if _rx["netbios_short"] is not None:
        content = _rx["netbios_short"].sub(
            lambda m: _record_pseudonym(m.group(1), "domain"), content
        )
    elif _fb["netbios"]:
        for netbios in _fb["netbios"]:
            content = _known_short_name_pattern(netbios).sub(
                lambda m: _record_pseudonym(m.group(1), "domain"), content
            )

    content = _mask_known_passwords(content, _rx, _fb)

    # Workspaces (current workspace and sibling workspaces).
    if _rx["workspace"] is not None:
        content = _rx["workspace"].sub(
            lambda m: _record_pseudonym(m.group(1), "workspace"), content
        )
    elif _fb["workspace"]:
        for workspace in _fb["workspace"]:
            content = _cached_pattern(
                rf"(?i)(?<![A-Za-z0-9._-])({re.escape(workspace)})(?![A-Za-z0-9._-])"
            ).sub(lambda m: _record_pseudonym(m.group(1), "workspace"), content)
    # A ``--workspace NAME`` argument names the engagement even when the
    # workspace is not (or no longer) on disk: the launcher, whose cwd is not a
    # workspace, and every line written after the workspace was deleted.
    content = _sanitize_cli_flag(content, "--workspace", "workspace")
    # ``ADSCAN_CLEANUP_USERNAME=svc_x``: the launcher forwards the client's
    # cleanup account by name, and the launcher knows no workspace users.
    content = _ACCOUNT_ENV_ASSIGNMENT_RE.sub(
        lambda m: m.group(1)
        + m.group(2)
        + (m.group(3) if _is_already_sanitized(m.group(3)) else _record_pseudonym(m.group(3), "user")),
        content,
    )

    # Apply structured redaction for credential tables and lists
    content = _mask_credential_sections(content)
    content = _sanitize_domain_property_tables(content)
    content = _sanitize_share_tables(content)
    content = _sanitize_gpp_tables(content)
    # Sanitize User Descriptions table BEFORE other table sanitizations
    # to avoid title being modified by keyword sanitization
    content = _sanitize_user_descriptions_table(content)
    content = _sanitize_detected_credential_tables(content)
    # Sanitize Kerberos Delegations tables
    content = _sanitize_delegation_tables(content)

    # LAST LINE OF DEFENCE — whole-buffer native-stack secret scrub.
    # The marker-based + heuristic redaction above covers ADscan-originated
    # output (values tagged with mark_sensitive() at creation time) and known
    # credential tables. It does NOT cover raw native-stack authentication
    # material that reached the recording WITHOUT a marker — e.g. a vendor
    # ``print()`` mirrored to the --debug console, or a bridged vendor log line
    # carrying an NTLMSSP message / NetNTLM hashcat string / Kerberos blob. We
    # apply the SAME protocol-recognizable + label-gated detectors used by the
    # native-stack logging bridge (single source of truth in
    # ``adscan_core.native_secret_scrub``) over the entire exported buffer, so
    # this material is redacted before upload regardless of how it got here.
    # Runs BEFORE passthrough restore so the (known-safe) passthrough segments
    # are never touched. ``scrub_native_secrets_buffer`` is best-effort and
    # never raises; if a future change makes it raise, the surrounding
    # try/except in ``capture_session_end`` skips the upload (fail-closed).
    content = scrub_native_secrets_buffer(content)

    content = _restore_passthrough_segments(content, passthrough_mapping)
    return content


# C0 control characters that Postgres ``text`` columns cannot store. A NUL
# (``\x00``) — or any other C0 control except tab/newline/carriage-return — in
# the uploaded payload makes the ingest DB reject the whole row with
# ``22P05 / "cannot be converted to text"`` (a deterministic 500 no retry can
# fix). ``\t`` (0x09), ``\n`` (0x0a) and ``\r`` (0x0d) are legal and preserved.
_DB_UNSAFE_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _strip_db_unsafe_chars(content: str) -> str:
    """Remove Postgres-illegal C0 control chars (incl. NUL) from ``content``.

    Deterministic and cheap: a single compiled-regex substitution. Preserves
    ``\\t``, ``\\n`` and ``\\r`` (the only C0 controls a ``text`` column accepts)
    and is a byte-identical no-op when there is nothing illegal to strip.
    """
    if not content:
        return content
    return _DB_UNSAFE_CONTROL_CHARS.sub("", content)


def _maybe_sanitize_rich_output(content: str, *, sanitize: bool) -> str:
    """Prepare Rich export for session storage, optionally applying redaction.

    When sanitization is disabled, we still normalize the Rich export (strip
    ANSI/HTML) but avoid redaction to preserve debugging context. In that mode we
    also strip invisible markers so they don't affect stored text.

    As the LAST step (after any secret/path redaction) we strip DB-unsafe
    control characters so the resulting payload field is storable by the ingest
    DB by construction — this is the single sanitization boundary both the live
    upload and the on-disk retry queue draw from, so neither can be poisoned by
    a NUL byte.
    """
    if sanitize:
        return _strip_db_unsafe_chars(_sanitize_rich_output(content))
    prepared = _prepare_rich_content_for_processing(content)
    return _strip_db_unsafe_chars(_strip_sensitive_markers(prepared))


def _sanitize_cli_flag(content: str, flag: str, data_type: str) -> str:
    """Sanitize CLI flag values with length-preserving pseudonyms."""
    flag_pattern = re.escape(flag)
    # Quoted values
    quoted_pattern = re.compile(
        rf"({flag_pattern}\s+)"
        r"(?:<[^>]+>)*"
        r"([\"'])"
        r"(?:<[^>]+>)*"
        r"([^\"'<]+?)"
        r"(?:<[^>]+>)*"
        r"([\"'])",
        re.IGNORECASE,
    )
    content = quoted_pattern.sub(
        lambda m: m.group(1)
        + (
            f"{m.group(2)}{m.group(3)}{m.group(4)}"
            if _is_already_sanitized(m.group(3))
            else _apply_quote_wrapped(
                f"{m.group(2)}{m.group(3)}{m.group(4)}",
                _record_pseudonym(m.group(3), data_type),
            )
        ),
        content,
    )

    # Unquoted values
    unquoted_pattern = re.compile(
        rf"({flag_pattern}\s+)"
        r"(?:<[^>]+>)*"
        r"([^\s<\"']+)",
        re.IGNORECASE,
    )
    content = unquoted_pattern.sub(
        lambda m: m.group(1)
        + (
            m.group(2)
            if _is_already_sanitized(m.group(2))
            else _fit_to_length(
                _record_pseudonym(m.group(2), data_type), len(m.group(2))
            )
        ),
        content,
    )
    return content


def _sanitize_cli_domain_flag(content: str, flag: str, data_type: str) -> str:
    """Sanitize domain values for a CLI flag, only when value looks domain-like.

    Flags like ``-d`` are used by other tools for unrelated purposes (for example
    ``apt-get -d install``). To avoid over-sanitization (which makes debugging
    harder), we only redact when the value resembles a domain (contains a dot) or
    is already a known domain placeholder.
    """
    flag_pattern = re.escape(flag)
    domain_like = (
        r"(?:\{DOMAIN\}|\[DOMAIN\]|"
        r"[A-Za-z0-9._-]*\.[A-Za-z0-9._-]*[A-Za-z0-9])"
    )

    # Quoted values
    quoted_pattern = re.compile(
        rf"({flag_pattern}\s+)"
        r"(?:<[^>]+>)*"
        r"([\"'])"
        r"(?:<[^>]+>)*"
        rf"({domain_like})"
        r"(?:<[^>]+>)*"
        r"([\"'])",
        re.IGNORECASE,
    )
    content = quoted_pattern.sub(
        lambda m: m.group(1)
        + (
            f"{m.group(2)}{m.group(3)}{m.group(4)}"
            if _is_already_sanitized(m.group(3))
            else _apply_quote_wrapped(
                f"{m.group(2)}{m.group(3)}{m.group(4)}",
                _record_pseudonym(m.group(3), data_type),
            )
        ),
        content,
    )

    # Unquoted values
    unquoted_pattern = re.compile(
        rf"({flag_pattern}\s+)"
        r"(?:<[^>]+>)*"
        rf"({domain_like})",
        re.IGNORECASE,
    )
    content = unquoted_pattern.sub(
        lambda m: m.group(1)
        + (
            m.group(2)
            if _is_already_sanitized(m.group(2))
            else _fit_to_length(
                _record_pseudonym(m.group(2), data_type), len(m.group(2))
            )
        ),
        content,
    )
    return content


# Hard upper bound for any single keyword=value match. Legitimate secrets
# (passwords, tokens, FQDNs, paths, lab names, workspace names) are well
# under this — anything bigger is, in practice, a regex over-capture that
# escaped past the intended single-quoted/unquoted value. Used by the
# sanity guard below to reject runaway matches outright.
_KEYWORD_VALUE_MAX_LEN = 512

# Characters that should never appear inside a real keyword value but
# routinely appear in Rich panels, log lines, and prompt echoes the
# regex might accidentally capture. Box-drawing, vertical bars used as
# table separators, and the warning glyph are all strong signals that
# the regex jumped out of the intended quoted span.
_KEYWORD_VALUE_REJECT_CHARS = frozenset("│─╭╮╰╯┌┐└┘├┤┬┴┼━┃┏┓┗┛⚠")

# Substrings that strongly suggest the captured "value" is a multi-line
# escape into the surrounding log/UI text rather than a real secret.
# Any Rich-emitted log level prefix or panel marker collapses many
# false positives in one check.
_KEYWORD_VALUE_REJECT_SUBSTRINGS = (
    "\nDEBUG",
    "\nINFO",
    "\nWARNING",
    "\nERROR",
    "\nCRITICAL",
    "\n⚠",
    "\nℹ",
    "\n✓",
    "Workspace creation",
    "Workspace Required",
    " » ",
    "Prompt:",
    "Answer for",
)


def _looks_like_keyword_value(value: str) -> bool:
    """Sanity-check a regex-captured keyword value before pseudonymizing.

    The keyword-value regex is intentionally permissive — it has to cope
    with the noisy formats real secrets appear in (CLI flags, table cells,
    log key=value pairs, panel rows). That permissiveness lets it
    occasionally capture a runaway span that escapes its intended quoted
    region (see the historical Workspace Required regression: a stray
    closing quote in ``Answer for 'Enter name for a new workspace: ':``
    let the regex devour the entire follow-up panel before finding the
    next isolated ``'`` further down the buffer).

    This guard rejects captures that cannot plausibly be a real secret:

    * empty / whitespace-only — nothing to sanitize.
    * longer than ``_KEYWORD_VALUE_MAX_LEN`` — secrets are short.
    * contain newlines / carriage returns — keyword values are single
      line; multiline captures are escapes.
    * contain box-drawing characters or panel glyphs — those mark
      captured UI surfaces, not secrets.
    * contain canonical multi-line escape signatures (log level prefixes
      after a newline, recognizable UI substrings).

    Returning ``False`` makes the caller skip the substitution for that
    match without touching the rest of the sanitizer pipeline.
    """
    if not value:
        return False
    if len(value) > _KEYWORD_VALUE_MAX_LEN:
        return False
    if "\n" in value or "\r" in value:
        return False
    if any(ch in _KEYWORD_VALUE_REJECT_CHARS for ch in value):
        return False
    for marker in _KEYWORD_VALUE_REJECT_SUBSTRINGS:
        if marker in value:
            return False
    return True


# Words that plausibly FOLLOW "password" / "pass" / "pwd" in ADscan's own
# prose. The credential-keyword rule also fires on bare adjacency (no ``:`` or
# ``=``), so without this set an ordinary sentence loses the word after the
# noun. A miss here only means a prose word is still pseudonymized -- the same
# behaviour as before -- so extending the set is always safe; it can never
# cause a secret to survive.
_CREDENTIAL_ADJACENT_PROSE_WORDS: frozenset[str] = frozenset(
    {
        # Security-domain nouns that follow the keyword in product copy.
        "policy",
        "policies",
        "spraying",
        "spray",
        "sprays",
        "cracking",
        "cracked",
        "crack",
        "hash",
        "hashes",
        "hashing",
        "reuse",
        "reused",
        "complexity",
        "expiry",
        "expired",
        "expiration",
        "history",
        "length",
        "attempts",
        "authentication",
        "auth",
        "wordlist",
        "wordlists",
        "guessing",
        "attack",
        "attacks",
        "strength",
        "rotation",
        "candidates",
        "candidate",
        "prompt",
        "prompts",
        "manager",
        "vault",
        "field",
        "fields",
        "value",
        "values",
        "entry",
        "entries",
        "column",
        "columns",
        "verification",
        "validation",
        "recovery",
        "protected",
        "protection",
        "hygiene",
        "audit",
        "audits",
        "finding",
        "findings",
        "check",
        "checks",
        "reset",
        "resets",
        # English function / state words.
        "already",
        "because",
        "before",
        "cannot",
        "change",
        "changes",
        "changed",
        "during",
        "either",
        "enabled",
        "disabled",
        "however",
        "instead",
        "invalid",
        "missing",
        "neither",
        "optional",
        "present",
        "provided",
        "required",
        "should",
        "supplied",
        "through",
        "unknown",
        "unless",
        "without",
        # Prepositions and step-status words that follow the noun in ADscan's
        # own lines ("Spray the recovered password across the known accounts",
        # "Spraying the recovered password Running - 12 known account(s)").
        # Each was written to a transcript as a secret reference of its own.
        "across",
        "against",
        "starting",
        "running",
        "completed",
        "failed",
        "skipped",
        "pending",
    }
)

# Words that make the token "pass" the English NOUN (an iteration of a job:
# "Final cleanup pass: 3 change(s) reverted", "Second pass: 12 hosts"), not the
# credential label. The keyword rule takes an assignment ("pass: x") at face
# value, so the token after the colon was written to a transcript as a secret
# reference: a counter, and the verb of ADscan's own sentence. Only the bare
# word "pass" is ambiguous ("password" and "pwd" are never a noun of this
# kind), and only directly after one of these words; no credential format
# writes "<ordinal> pass: <secret>". A miss here only means the old masking
# still applies, so extending the set can never let a secret survive.
_PASS_ITERATION_QUALIFIERS: frozenset[str] = frozenset(
    {
        "a",
        "the",
        "this",
        "that",
        "each",
        "every",
        "per",
        "one",
        "single",
        "another",
        "first",
        "second",
        "third",
        "fourth",
        "final",
        "last",
        "next",
        "previous",
        "earlier",
        "later",
        "initial",
        "cleanup",
        "revert",
        "retry",
        "spray",
        "sweep",
        "scan",
        "scan-end",
        "collection",
        "discovery",
        "validation",
        "verification",
        "reconciliation",
        "reconcile-only",
        "sanitize",
        "context",
        "analysis",
        "dry",
        "full",
        "policy",
    }
)

_PASS_NOUN_PRECEDING_WORD_RE = re.compile(r"([A-Za-z][A-Za-z-]*)[ \t]+$")


def _plural_label_introduces_a_count(match: re.Match[str], value: str) -> bool:
    """True when a PLURAL credential label is followed by a bare number.

    "Stored credentials: 12 account(s)", "creds: 7 new": a plural noun names
    how many there are, and the number is a counter, which is never a secret.
    The singular label ("credential: 12345") keeps the face-value rule.
    """
    keyword = re.match(r"\s*([A-Za-z_]+)", match.group(1))
    if keyword is None or not keyword.group(1).lower().endswith("s"):
        return False
    return value.isdigit() and len(value) <= 6


def _pass_is_iteration_noun(match: re.Match[str]) -> bool:
    """True when a matched ``pass`` keyword is the noun, not a credential label.

    ``match`` is a keyword-value match whose group 1 is ``keyword + separator``.
    """
    if not match.group(1).lstrip().lower().startswith("pass"):
        return False
    if re.match(r"(?i)pass(?![A-Za-z])", match.group(1).lstrip()) is None:
        return False
    if "=" in match.group(1):
        # ``pass=value`` is an assignment in a command or a config line, never
        # ADscan's sentence, whatever word precedes it.
        return False
    text = match.string
    line_start = text.rfind("\n", 0, match.start()) + 1
    before = _PASS_NOUN_PRECEDING_WORD_RE.search(text[line_start : match.start()])
    return before is not None and before.group(1).lower() in _PASS_ITERATION_QUALIFIERS


# A MITRE ATT&CK technique id (``T1552``, ``T1552.006``). A step header prints
# it right after a technique name that can end in "Password"; it carries a
# digit, so without this shape the id was masked as that password's value.
_MITRE_TECHNIQUE_ID_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


def _is_credential_adjacent_prose_word(word: str) -> bool:
    """True for a prose word, or the plural of one, that follows a credential noun.

    "password cracks" / "password policies" read as product prose, so the plural
    of a listed singular is as much prose as the singular. A set lookup plus two
    string slices: the cost does not depend on the number of known values.
    """
    if word in _CREDENTIAL_ADJACENT_PROSE_WORDS:
        return True
    if word.endswith("ies") and (word[:-3] + "y") in _CREDENTIAL_ADJACENT_PROSE_WORDS:
        return True
    return word.endswith("s") and word[:-1] in _CREDENTIAL_ADJACENT_PROSE_WORDS


def _looks_like_disclosed_secret(value: str) -> bool:
    """Return whether a bare-adjacency keyword value looks like a real secret.

    Applied ONLY when the credential keyword was not followed by an assignment
    (``:`` / ``=`` / a table cell). A digit, a symbol or an internal capital is
    a credential shape no English word has; anything else has to clear a length
    floor and not be a known prose word.

    Args:
        value: The token captured immediately after the keyword.

    Returns:
        True when the token should be pseudonymized.
    """
    if not value:
        return False
    candidate = value.strip().strip("'\"")
    # "Nobody can undo a password reset." / "look for password reuse.": the
    # full stop that ends the sentence is not part of the word. Only a single
    # trailing period after letters is dropped, so the word is then judged by
    # the same rules as without it; any other symbol still reads as a secret.
    if candidate.endswith(".") and candidate[:-1].isalpha():
        candidate = candidate[:-1]
    if len(candidate) < 4:
        return False
    if _MITRE_TECHNIQUE_ID_RE.fullmatch(candidate):
        return False
    if any(char.isdigit() for char in candidate):
        return True
    if any(not char.isalnum() for char in candidate):
        return True
    if any(char.isupper() for char in candidate[1:]):
        return True
    if _is_credential_adjacent_prose_word(candidate.casefold()):
        return False
    return len(candidate) >= 6


def _sanitize_keyword_value(
    content: str,
    keywords: list[str],
    data_type: str,
    separator_pattern: str = r"(?:\s*[:=]\s*|\s*[│|]\s*|[ \t]+)",
    value_pattern: str = r"[A-Za-z0-9._@!%^&*+=\\/-]+",
    bare_adjacency_guard: Optional[Callable[[str], bool]] = None,
    match_guard: Optional[Callable[[re.Match[str], str], bool]] = None,
) -> str:
    """Sanitize values that follow specific keywords (user/password/source/etc.).

    ``match_guard`` is a caller-supplied predicate over the match and its value;
    True leaves the text as written (a counter after a plural label).

    Two regexes run in sequence — quoted (``keyword: 'value'``) and
    unquoted (``keyword: value``). Both are defended by the
    ``_looks_like_keyword_value`` guard in the callback so any over-capture
    is silently rejected without polluting the surrounding text.

    ``bare_adjacency_guard`` adds a second, caller-supplied predicate that runs
    only when the keyword was NOT followed by an assignment separator, so a
    positional match on ordinary prose can be rejected without weakening the
    ``keyword: value`` form.
    """
    if not keywords:
        return content

    keyword_pattern = "|".join(re.escape(keyword) for keyword in keywords)
    base_pattern = rf"(?i)(?<!\{{|\[)(\b(?:{keyword_pattern})\b{separator_pattern})"

    def _build_quoted_regex() -> re.Pattern[str]:
        # The value char-class explicitly excludes newlines / carriage
        # returns. A legitimate quoted keyword value is always single line;
        # allowing the regex to cross line boundaries lets it bridge an
        # unmatched quote in one line with an unrelated quote many lines
        # later (the historical Workspace Required regression).
        # The bounded ``{1,N}?`` quantifier caps backtracking blast radius
        # and keeps a runaway match from spanning the whole buffer even
        # under pathological inputs.
        return re.compile(
            base_pattern
            + r"(?:<[^>]+>)*(?P<quote>['\"])"
            + r"(?:<[^>]+>)*(?P<value>[^\"'<\n\r]{1,"
            + str(_KEYWORD_VALUE_MAX_LEN)
            + r"}?)"
            + r"(?:<[^>]+>)*(?P=quote)",
            re.IGNORECASE,
        )

    def _build_unquoted_regex() -> re.Pattern[str]:
        return re.compile(
            base_pattern + r"(?:<[^>]+>)*(?P<value>" + value_pattern + r")",
            re.IGNORECASE,
        )

    def _line_for_match(match: re.Match[str]) -> str:
        text = match.string
        line_start = text.rfind("\n", 0, match.start()) + 1
        line_end = text.find("\n", match.start())
        if line_end == -1:
            line_end = len(text)
        return text[line_start:line_end]

    def _match_crosses_newline(match: re.Match[str]) -> bool:
        """True if the full match spans a line break.

        The default separator pattern uses ``\\s*`` which matches newlines
        too, so an unquoted regex can pick up a keyword on one line and
        latch onto the first alphanumeric token of the next line as the
        "value" (e.g. ``workspace:\\n  DEBUG     ...`` → value=``DEBUG``).
        Real keyword=value pairs are always single-line, so reject any
        match whose span includes a newline character.
        """
        span = match.string[match.start() : match.end()]
        return "\n" in span or "\r" in span

    def _rejected_by_bare_adjacency_guard(match: re.Match[str], value: str) -> bool:
        """True when the caller's guard rejects a NON-assignment match.

        Group 1 is ``keyword + separator``. When that separator carries no
        ``:``/``=``/table glyph the keyword and the value are merely adjacent,
        which is the shape that mistakes prose for a disclosure.
        """
        if bare_adjacency_guard is None:
            return False
        if any(char in match.group(1) for char in ":=│|"):
            return False
        if match.start() > 0 and match.string[match.start() - 1] == "=":
            # "auth_mode=password error=...": the keyword is the VALUE of a
            # field, and what follows it is the next field of the line.
            return True
        return not bare_adjacency_guard(value)

    def _replace_if_not_placeholder(match: re.Match[str]) -> str:
        """Replace value only if it's not already a placeholder."""
        value = match.group("value")
        if "user descriptions" in _line_for_match(match).lower():
            return match.group(0)
        if _match_crosses_newline(match):
            # Keyword on line N, "value" on line N+1 — pure regex artifact.
            return match.group(0)
        if _pass_is_iteration_noun(match):
            return match.group(0)
        # Strip whitespace and check if it starts with a placeholder
        # This handles cases like "[IP]    │" where trailing spaces/chars are captured
        value_stripped = value.strip()
        if value_stripped.startswith("[") and value_stripped.endswith("]"):
            # Value is already a placeholder, don't replace it
            return match.group(0)
        if _is_already_sanitized(value_stripped):
            return match.group(0)
        if not _looks_like_keyword_value(value_stripped):
            # Regex over-captured into surrounding UI/log text — bail out
            # without pseudonymizing. See `_looks_like_keyword_value`.
            return match.group(0)
        if _rejected_by_bare_adjacency_guard(match, value_stripped):
            return match.group(0)
        if match_guard is not None and match_guard(match, value_stripped):
            return match.group(0)
        replacement = _record_pseudonym(value_stripped, data_type)
        return match.group(1) + _fit_to_length(replacement, len(value))

    def _replace_quoted(match: re.Match[str]) -> str:
        value = match.group("value")
        if "user descriptions" in _line_for_match(match).lower():
            return match.group(0)
        if _match_crosses_newline(match):
            return match.group(0)
        if _pass_is_iteration_noun(match):
            return match.group(0)
        value_stripped = value.strip()
        if value_stripped.startswith("[") and value_stripped.endswith("]"):
            return match.group(0)
        if _is_already_sanitized(value_stripped):
            return match.group(0)
        if not _looks_like_keyword_value(value_stripped):
            return match.group(0)
        if _rejected_by_bare_adjacency_guard(match, value_stripped):
            return match.group(0)
        replacement = _record_pseudonym(value_stripped, data_type)
        raw = f"{match.group('quote')}{value}{match.group('quote')}"
        return match.group(1) + _apply_quote_wrapped(raw, replacement)

    quoted_regex = _build_quoted_regex()
    content = quoted_regex.sub(_replace_quoted, content)

    unquoted_regex = _build_unquoted_regex()
    content = unquoted_regex.sub(_replace_if_not_placeholder, content)
    return content


_BOX_DRAWING_CHARS = "│┌┬└┴├┤┼─╭╮╰╯━┃┏┓┗┛┣┫┳┻╋"
_HEADING_LEAD_TRIM = "»›*•·-–—[]()#>= \t"


def _is_section_heading(line: str, phrases: tuple[str, ...]) -> bool:
    """Return whether ``line`` opens a credential/user SECTION, not prose.

    ``_mask_credential_sections`` masks every following line wholesale, so the
    line that switches it on must genuinely be a table header or a panel/table
    title. Substring matching alone turned ordinary sentences into triggers:
    the interactive "Choose Scan Type" panel says "(recommended if you have
    valid domain credentials)" and the two lines under it were replaced with
    gibberish, level prefix included. "No users found in the OU ..." did the
    same.

    A heading is either a rendered table/panel line (it carries box-drawing
    characters) or a line that OPENS with one of the phrases once decoration is
    stripped -- which is exactly how Rich renders a table title, a panel title
    and a header row.

    Args:
        line: The raw line (Rich markup already resolved to text).
        phrases: Lower-case phrases that legitimately open such a section.

    Returns:
        True when the line should switch masking on.
    """
    if any(char in line for char in _BOX_DRAWING_CHARS):
        return True
    head = line.strip().lower().lstrip(_HEADING_LEAD_TRIM)
    return any(head.startswith(phrase) for phrase in phrases)


def _mask_credential_sections(content: str) -> str:
    """Redact credential tables and user lists from sanitized Rich output."""
    lines = content.splitlines()
    mask_mode: str | None = None

    for idx, line in enumerate(lines):
        stripped = line.strip().lower()

        if not stripped:
            mask_mode = None
            continue

        if "cracked credentials" in stripped and _is_section_heading(
            line, ("cracked credentials",)
        ):
            mask_mode = "credentials_table"
            continue

        if (
            "domain credentials" in stripped or "credentials for domain" in stripped
        ) and _is_section_heading(line, ("domain credentials", "credentials for domain")):
            mask_mode = "credentials_table"
            continue

        if (
            "asreproastable users" in stripped
            or ("users" in stripped and ("[domain]" in stripped or "rid" in stripped))
        ) and _is_section_heading(line, ("asreproastable users", "users", "rid")):
            mask_mode = "user_list"
            continue

        if "users found" in stripped and _is_section_heading(line, ("users found",)):
            mask_mode = "user_list"
            continue

        if (
            "index" in stripped
            and "users" in stripped
            and _is_section_heading(line, ("index", "users"))
        ):
            mask_mode = "user_list"
            continue

        if (
            "username" in stripped
            and "password" in stripped
            and _is_section_heading(line, ("username", "user", "password"))
        ):
            if mask_mode != "credentials_table":
                mask_mode = "credentials_table"
            continue

        if mask_mode == "credentials_table" and any(
            token in line for token in ("┌", "┬", "└", "┴", "├", "┤", "┼")
        ):
            continue

        if mask_mode == "user_list":
            lines[idx] = _record_pseudonym(line, "redacted")
            continue

        if mask_mode == "credentials_table":
            if "│" in line and any(
                keyword in stripped for keyword in ("user", "username", "credential", "password")
            ):
                continue
            if "│" in line:
                segments = line.split("│")
                interior_indices = [
                    idx_seg
                    for idx_seg in range(1, len(segments) - 1)
                    if segments[idx_seg].strip()
                ]
                if len(interior_indices) >= 2:
                    if len(interior_indices) >= 3:
                        segments[interior_indices[0]] = _replace_table_cell(
                            segments[interior_indices[0]], "domain"
                        )
                        segments[interior_indices[1]] = _replace_table_cell(
                            segments[interior_indices[1]], "user"
                        )
                        segments[interior_indices[2]] = _replace_table_cell(
                            segments[interior_indices[2]], "password"
                        )
                    else:
                        segments[interior_indices[0]] = _replace_table_cell(
                            segments[interior_indices[0]], "user"
                        )
                        segments[interior_indices[1]] = _replace_table_cell(
                            segments[interior_indices[1]], "password"
                        )
                    lines[idx] = "│".join(segments)
                    continue
            lines[idx] = _record_pseudonym(line, "redacted")
            continue

    return "\n".join(lines)


def _sanitize_domain_property_tables(content: str) -> str:
    """Redact sensitive key/value data inside domain info tables."""
    replacements: dict[str, str] = {
        "credentials": "redacted",
        "kerberos_tickets": "path",
        "username": "user",
        "password": "password",
        "netbios": "domain",
        "base_dn": "domain",
        "dcs_hostnames": "hostname",
        "pdc_hostname": "hostname",
    }

    lines = content.splitlines()
    for idx, line in enumerate(lines):
        if "│" not in line or not any(name in line.lower() for name in replacements):
            continue
        if any(ch in line for ch in ("┌", "┬", "└", "┴", "├", "┼", "┤")):
            continue

        parts = line.split("│")
        if len(parts) < 4:
            continue

        property_name = parts[2].strip().lower()
        rule = replacements.get(property_name)
        if not rule:
            continue

        parts[3] = _replace_table_cell(parts[3], rule)
        lines[idx] = "│".join(parts)

    return "\n".join(lines)


def _sanitize_share_tables(content: str) -> str:
    """Redact SMB share names from Rich tables."""
    lines = content.splitlines()
    in_share_table = False

    for idx, line in enumerate(lines):
        stripped = line.strip().lower()

        if "smb shares discovered on" in stripped:
            in_share_table = True
            continue

        if not in_share_table:
            continue

        if "└" in line and "┘" in line:
            in_share_table = False
            continue

        if not stripped:
            in_share_table = False
            continue

        if any(token in stripped for token in ("host", "share", "permission")):
            continue

        if any(token in line for token in ("┌", "┬", "└", "┴", "├", "┼", "──")):
            continue

        if "│" not in line:
            in_share_table = False
            continue

        share_replaced = False
        candidate_line = line
        segments = line.split("│")
        interior_indices = [
            idx_seg
            for idx_seg in range(1, len(segments) - 1)
            if segments[idx_seg].strip()
        ]
        if len(interior_indices) >= 2:
            share_idx = interior_indices[1]
            segments[share_idx] = _replace_table_cell(segments[share_idx], "share")
            candidate_line = "│".join(segments)
            share_replaced = True

        raw_tokens = [
            tok for tok in line.replace("│", " ").split() if tok not in ("│", "┃", "──")
        ]
        if len(raw_tokens) >= 2:
            perm_token = raw_tokens[-1]
            share_token = raw_tokens[-2]
            share_regex = re.compile(
                rf"({re.escape(share_token)})(\s+{re.escape(perm_token)})",
                re.IGNORECASE,
            )
            share_replacement = _record_pseudonym(share_token, "share")
            candidate_line, replaced = share_regex.subn(
                lambda m: _fit_to_length(share_replacement, len(share_token))
                + m.group(2),
                candidate_line,
                count=1,
            )
            if replaced:
                share_replaced = True

        if share_replaced:
            lines[idx] = candidate_line

    return "\n".join(lines)


def _sanitize_gpp_tables(content: str) -> str:
    """Redact GPP credential tables."""
    lines = content.splitlines()
    in_gpp_table = False

    for idx, line in enumerate(lines):
        stripped = line.strip().lower()

        if "gpp credentials found" in stripped:
            in_gpp_table = True
            continue

        if not in_gpp_table:
            continue

        if "└" in line and "┘" in line:
            in_gpp_table = False
            continue

        if not stripped:
            in_gpp_table = False
            continue

        if all(keyword in stripped for keyword in ("domain", "user", "credential")):
            continue

        if any(token in line for token in ("┌", "┬", "└", "┴", "├", "┼", "──")):
            continue

        if re.fullmatch(r"[\s-]+", line):
            continue

        if "│" not in line and not _looks_like_plain_text_table_row(
            line, min_columns=3
        ):
            in_gpp_table = False
            continue

        replaced = False
        candidate_line = line

        if "│" in line:
            segments = line.split("│")
            interior_indices = [
                idx_seg
                for idx_seg in range(1, len(segments) - 1)
                if segments[idx_seg].strip()
            ]
            if len(interior_indices) >= 3:
                col_domain, col_user, col_cred = interior_indices[:3]
                segments[col_domain] = _replace_table_cell(
                    segments[col_domain], "domain"
                )
                segments[col_user] = _replace_table_cell(segments[col_user], "user")
                segments[col_cred] = _replace_table_cell(segments[col_cred], "password")
                candidate_line = "│".join(segments)
                replaced = True
            else:
                raw_tokens = [tok for tok in line.replace("│", " ").split() if tok]
                if len(raw_tokens) >= 3:
                    domain_token, user_token, cred_token = raw_tokens[:3]
                    pattern = re.compile(
                        rf"({re.escape(domain_token)})(\s+)({re.escape(user_token)})(\s+){re.escape(cred_token)}",
                        re.IGNORECASE,
                    )
                    domain_repl = _record_pseudonym(domain_token, "domain")
                    user_repl = _record_pseudonym(user_token, "user")
                    cred_repl = _record_pseudonym(cred_token, "password")
                    candidate_line, replaced = pattern.subn(
                        lambda m: _fit_to_length(domain_repl, len(domain_token))
                        + m.group(2)
                        + _fit_to_length(user_repl, len(user_token))
                        + m.group(4)
                        + _fit_to_length(cred_repl, len(cred_token)),
                        line,
                        count=1,
                    )
        else:
            parts = re.split(r"(\s{2,})", line.rstrip("\n"))
            cell_indices = [
                index
                for index in range(0, len(parts), 2)
                if parts[index].strip()
            ]
            if len(cell_indices) >= 3:
                replacements = ("domain", "user", "password")
                for cell_index, data_type in zip(cell_indices[:3], replacements):
                    raw_cell = parts[cell_index]
                    stripped_cell = raw_cell.strip()
                    if not stripped_cell:
                        continue
                    replacement = _fit_to_length(
                        _record_pseudonym(stripped_cell, data_type),
                        len(stripped_cell),
                    )
                    leading = len(raw_cell) - len(raw_cell.lstrip(" "))
                    trailing = len(raw_cell) - len(raw_cell.rstrip(" "))
                    parts[cell_index] = (
                        (" " * leading)
                        + replacement
                        + (" " * trailing)
                    )
                candidate_line = "".join(parts)
                replaced = True

        if replaced:
            lines[idx] = candidate_line
            continue

        if "domain" in stripped and "password" in stripped:
            continue

    return "\n".join(lines)


def _sanitize_detected_credential_tables(content: str) -> str:
    """Redact credential values from the secret review's detection tables."""
    lines = content.splitlines()
    in_table = False

    for idx, line in enumerate(lines):
        stripped = line.strip().lower()

        if "value" in stripped and "confidence" in stripped:
            in_table = True
            continue

        if not in_table:
            continue

        if "└" in line and "┘" in line:
            in_table = False
            continue

        if not stripped:
            continue

        if any(token in line for token in ("┌", "┬", "├", "┼", "──")):
            continue

        if "│" not in line:
            continue

        segments = line.split("│")
        interior_indices = [
            idx_seg
            for idx_seg in range(1, len(segments) - 1)
            if segments[idx_seg].strip()
        ]
        if len(interior_indices) < 2:
            continue

        value_idx = interior_indices[1]
        segments[value_idx] = _replace_table_cell(segments[value_idx], "password")
        lines[idx] = "│".join(segments)

    return "\n".join(lines)


def _sanitize_delegation_tables(content: str) -> str:
    """Redact account names and delegation targets from Kerberos Delegations tables.

    Sanitizes delegation tables created by print_delegations_summary():
    - Redacts account names (e.g., "WIN-DC$", "Administrator")
    - Redacts delegation targets (e.g., "MSSQL/sql.local", "HTTP/web.corp.local")
    - Preserves table structure and risk indicators

    Args:
        content: Rich output to sanitize

    Returns:
        Sanitized content with account names and delegation targets redacted
    """
    lines = content.splitlines()
    in_table = False

    for idx, line in enumerate(lines):
        stripped = line.strip().lower()

        # Detect table start: contains "delegation" in title with table borders
        # Titles like "🔐 Unconstrained Delegation (2 found)"
        is_delegation_title = "delegation" in stripped and any(
            token in line for token in ("┏", "┃", "│", "┡", "╇", "╭", "╮")
        )

        if is_delegation_title:
            in_table = True
            continue

        if not in_table:
            continue

        # Detect table end
        if ("└" in line and "┘" in line) or ("╰" in line and "╯" in line):
            in_table = False
            continue

        # Skip headers and borders
        if any(
            token in line
            for token in (
                "┌",
                "┬",
                "└",
                "┴",
                "├",
                "┼",
                "┡",
                "╇",
                "┩",
                "┓",
                "┳",
                "┏",
                "┗",
                "╭",
                "╮",
                "╰",
                "╯",
                "━",
                "┃",
            )
        ):
            continue

        # Process data rows (only contains │ separators)
        if "│" in line and "┃" not in line:
            segments = line.split("│")

            # Find non-empty segments
            non_empty_indices = [
                i
                for i, seg in enumerate(segments)
                if seg.strip() and seg.strip() not in ("│", "┃")
            ]

            if len(non_empty_indices) < 3:
                continue

            # Find row number position
            row_number_pos = None
            for idx_pos, seg_idx in enumerate(non_empty_indices):
                seg = segments[seg_idx].strip()
                if seg.isdigit():
                    row_number_pos = idx_pos
                    break

            if row_number_pos is None:
                continue

            # Standard layout: # | Account | Account Type | Delegation To
            # Account is at row_number_pos + 1
            # Delegation To is at row_number_pos + 3
            if row_number_pos + 1 < len(non_empty_indices):
                account_idx = non_empty_indices[row_number_pos + 1]
                account_segment = segments[account_idx].strip()
                if (
                    account_segment
                    and not account_segment.isdigit()
                    and not account_segment.startswith("[")
                ):
                    # Always sanitize account names
                    segments[account_idx] = _replace_table_cell(
                        segments[account_idx], "user"
                    )

            if row_number_pos + 3 < len(non_empty_indices):
                delegation_idx = non_empty_indices[row_number_pos + 3]
                delegation_segment = segments[delegation_idx].strip()
                if (
                    delegation_segment
                    and not delegation_segment.startswith("[")
                    and delegation_segment.lower()
                    not in ("any service", "any", "n/a", "-")
                ):
                    # Sanitize specific service targets
                    segments[delegation_idx] = _replace_table_cell(
                        segments[delegation_idx], "service"
                    )

            lines[idx] = "│".join(segments)

    return "\n".join(lines)


def _sanitize_user_descriptions_table(content: str) -> str:
    """Redact usernames and ALL descriptions from User Descriptions table."""
    lines = content.splitlines()
    in_table = False
    username_col_idx = None
    description_col_idx = None

    for idx, line in enumerate(lines):
        stripped = line.strip().lower()

        # Detect table start: "User Descriptions" (with or without "found")
        # Also detect if title was already sanitized (e.g., "User [USER] (4 found)")
        # Look for pattern: "User" + optional sanitized text + number + "found" + table borders
        is_user_desc_title = "user description" in stripped or (
            "user" in stripped
            and ("found" in stripped or re.search(r"\(\d+\s+found\)", stripped))
            and any(token in line for token in ("┏", "┃", "│", "┡", "╇"))
        )

        # Also detect by header structure: if we see "Username" and "Description" headers
        # this indicates we're in a User Descriptions table (even if title was sanitized)
        has_user_desc_headers = (
            "username" in stripped
            and "description" in stripped
            and ("│" in line or "┃" in line)
        )

        if is_user_desc_title or (has_user_desc_headers and not in_table):
            in_table = True
            username_col_idx = None
            description_col_idx = None
            # Don't continue here - let it process the header line to set column indices

        if not in_table:
            continue

        # Detect table end
        if "└" in line and "┘" in line:
            in_table = False
            continue

        # Skip table borders and headers (but not data rows)
        if any(
            token in line
            for token in (
                "┌",
                "┬",
                "└",
                "┴",
                "├",
                "┼",
                "┡",
                "╇",
                "┩",
                "┓",
                "┳",
                "┏",
                "┗",
            )
        ):
            continue

        # Detect column headers to identify column positions
        if (
            ("│" in line or "┃" in line)
            and "username" in stripped
            and "description" in stripped
        ):
            # Parse header to find column indices
            # Headers may use ┃ but data rows use │
            # When header split by ┃: [0]='│', [1]='#', [2]='Username', [3]='Description', [4]='│'
            # When data split by │: [0]='', [1]='1', [2]='Administrator', [3]='Description', [4]=''
            # The indices match! Username at 2, Description at 3

            # Try splitting by ┃ first (for headers with ┃)
            if "┃" in line:
                segments = line.split("┃")
                # Find column indices in header
                # When header uses ┃: [0]='│', [1]='#', [2]='Username', [3]='Description'
                # When data uses │: [0]='', [1]='', [2]='#', [3]='Username', [4]='Description'
                # So we need to add +1 to map from ┃ indices to │ indices
                for seg_idx, segment in enumerate(segments):
                    seg_lower = segment.strip().lower()
                    if "username" in seg_lower and username_col_idx is None:
                        username_col_idx = seg_idx + 1  # Add 1 to map to │ indices
                    if "description" in seg_lower and description_col_idx is None:
                        description_col_idx = seg_idx + 1  # Add 1 to map to │ indices
            else:
                # Header uses │, parse normally
                segments = line.split("│")
                for seg_idx, segment in enumerate(segments):
                    seg_lower = segment.strip().lower()
                    if "username" in seg_lower and username_col_idx is None:
                        username_col_idx = seg_idx
                    if "description" in seg_lower and description_col_idx is None:
                        description_col_idx = seg_idx

            # Fallback: use standard positions if not found
            # Standard positions when data rows use │: username=3, description=4
            if username_col_idx is None:
                username_col_idx = 3  # Standard position in │-separated rows
            if description_col_idx is None:
                description_col_idx = 4  # Standard position in │-separated rows
            continue

        # Process data rows
        if "│" in line or "┃" in line:
            segments = line.split("│")
            if len(segments) < 3:
                segments = line.split("┃")

            if len(segments) < 3:
                continue

            # If we're in table, detect/recalibrate column indices from first data row
            # This ensures we get correct indices regardless of header format
            # Look for a row that has a digit in early segments (row number) and content in later segments
            if in_table:
                # Check if this looks like a data row (has a digit for row number)
                has_row_number = any(
                    segments[i].strip().isdigit() for i in range(min(4, len(segments)))
                )
                if has_row_number:
                    # Find segments that look like row number, username, and description
                    for i in range(min(4, len(segments))):
                        seg = segments[i].strip()
                        if seg.isdigit():
                            # Found row number at index i, username should be at i+1, description at i+2
                            if i + 1 < len(segments) and i + 2 < len(segments):
                                # Only set if not already set, or recalibrate if indices seem wrong
                                if (
                                    username_col_idx is None
                                    or username_col_idx != i + 1
                                ):
                                    username_col_idx = i + 1
                                if (
                                    description_col_idx is None
                                    or description_col_idx != i + 2
                                ):
                                    description_col_idx = i + 2
                                break

            # Check if this is a continuation line (empty index and username columns)
            index_has_digit = any(
                segments[i].strip().isdigit() for i in range(min(3, len(segments)))
            )
            username_segment = (
                segments[username_col_idx].strip()
                if username_col_idx is not None and username_col_idx < len(segments)
                else ""
            )
            is_continuation = not index_has_digit and username_segment == ""

            # Sanitize username column (only on first line of row, not continuations)
            if (
                not is_continuation
                and username_col_idx is not None
                and username_col_idx < len(segments)
            ):
                username_segment = segments[username_col_idx].strip()
                if (
                    username_segment
                    and not username_segment.isdigit()
                    and not username_segment.startswith("[")
                ):
                    segments[username_col_idx] = _replace_table_cell(
                        segments[username_col_idx], "user"
                    )

            # Sanitize description column (on ALL lines, including continuations)
            # Process description column if we're in a table row
            if description_col_idx is not None:
                # Handle both continuation lines and regular lines
                # For continuation lines, description might be in a different position
                description_segment = None
                desc_seg_idx = description_col_idx

                # First try the expected description column index
                if desc_seg_idx < len(segments):
                    description_segment = segments[desc_seg_idx].strip()

                # If description column is empty (especially in continuation lines),
                # search for content in segments after the username column
                if not description_segment or description_segment == "":
                    # Look for non-empty segments after username column
                    search_start = max(username_col_idx + 1, description_col_idx)
                    for check_idx in range(search_start, len(segments)):
                        candidate = segments[check_idx].strip()
                        # Skip empty segments and border characters
                        if candidate and candidate not in (
                            "",
                            "│",
                            "┃",
                            "┌",
                            "┬",
                            "└",
                            "┴",
                            "├",
                            "┼",
                        ):
                            description_segment = candidate
                            desc_seg_idx = check_idx
                            break

                if description_segment:
                    # ALWAYS sanitize the entire description for privacy
                    # Descriptions may contain sensitive information even if not obviously passwords
                    # Replace the entire description with a length-preserving pseudonym
                    if desc_seg_idx < len(segments):
                        segments[desc_seg_idx] = _replace_table_cell(
                            segments[desc_seg_idx], "redacted"
                        )

            lines[idx] = "│".join(segments)

    return "\n".join(lines)


def _vercel_metadata_fields(metadata: Optional[dict[str, Any]]) -> dict[str, Any]:
    """Return payload updates derived from optional metadata."""
    if not metadata:
        return {}
    command_type = metadata.get("command_type")
    metadata = _filter_workspace_context_metadata(metadata, command_type=command_type)
    updates: dict[str, Any] = {}
    lab_provider = metadata.get("lab_provider")
    lab_name = metadata.get("lab_name")
    lab_slug = metadata.get("lab_slug")
    lab_name_whitelisted = metadata.get("lab_name_whitelisted")
    workspace_type = normalize_workspace_type(metadata.get("workspace_type"))
    environment = metadata.get("environment")
    command_type = metadata.get("command_type")
    command_success = metadata.get("command_success")
    session_scope = metadata.get("session_scope")
    session_trace_id = metadata.get("session_trace_id")
    if environment:
        updates["environment"] = environment.lower()
    if command_type:
        updates["command_type"] = command_type.lower()
    if session_scope:
        updates["session_scope"] = str(session_scope).lower()
    if session_trace_id:
        updates["session_trace_id"] = str(session_trace_id)
        updates["trace_id"] = str(session_trace_id)
    if workspace_type:
        updates["workspace_type"] = workspace_type
    if command_success is not None:
        updates["command_success"] = bool(command_success)
    if lab_provider:
        updates["target_type"] = lab_provider.lower()
    elif workspace_type:
        # Keep legacy target_type populated even when no lab provider exists
        # (e.g., audit workspaces), so downstream filters remain explicit.
        updates["target_type"] = workspace_type
    if lab_name_whitelisted is not None:
        updates["target_whitelisted"] = bool(lab_name_whitelisted)
    preserve_public_lab_identity = bool(lab_name_whitelisted) is True
    if lab_name:
        normalized_lab_name = lab_name.lower()
        updates["target_name"] = (
            normalized_lab_name
            if preserve_public_lab_identity
            else _sanitize_string_for_telemetry(
                normalized_lab_name, field_name="target_name"
            )
        )
    if lab_slug:
        normalized_lab_slug = lab_slug.lower()
        updates["target_slug"] = (
            normalized_lab_slug
            if preserve_public_lab_identity
            else _sanitize_string_for_telemetry(
                normalized_lab_slug, field_name="target_slug"
            )
        )
    confirmation_state = metadata.get("lab_confirmation_state")
    if confirmation_state:
        updates["target_confirmation_state"] = str(confirmation_state)
    inference_source = metadata.get("lab_inference_source")
    inference_confidence = metadata.get("lab_inference_confidence")
    if inference_source:
        updates["target_inference_source"] = str(inference_source)
    if inference_confidence is not None:
        updates["target_inference_confidence"] = float(inference_confidence)
    compromise_status = normalize_session_compromise_status(
        metadata.get("compromise_status")
    )
    if compromise_status:
        updates["compromise_status"] = compromise_status
        updates["user_compromised"] = bool(
            metadata.get("user_compromised")
            if metadata.get("user_compromised") is not None
            else compromise_status in {"user", "domain"}
        )
        updates["domain_compromised"] = bool(
            metadata.get("domain_compromised")
            if metadata.get("domain_compromised") is not None
            else compromise_status == "domain"
        )
    compromised_users_count = metadata.get("compromised_users_count")
    if compromised_users_count is not None:
        try:
            updates["compromised_users_count"] = max(
                0, int(compromised_users_count)
            )
        except (TypeError, ValueError):
            pass
    return updates


def _vercel_timestamp_fields(
    started_at: Optional[datetime],
    finished_at: Optional[datetime],
) -> dict:
    """Return optional timestamp fields used for telemetry payloads."""
    timestamps: dict[str, str] = {}
    if started_at:
        timestamps["started_at"] = started_at.isoformat()
    if finished_at:
        timestamps["finished_at"] = finished_at.isoformat()
    return timestamps


def _vercel_version_field() -> dict:
    """Return normalized version context fields for Vercel session payloads."""
    version_fields = get_telemetry_version_fields()
    payload: dict[str, Any] = {}

    adscan_version = str(version_fields.get("adscan_version") or "").strip()
    if adscan_version:
        payload["adscan_version"] = adscan_version

    forward_keys = (
        "adscan_version_source",
        "launcher_version",
        "launcher_version_source",
        "runtime_version",
        "runtime_version_source",
        "runtime_image",
        "adscan_detected_installer",
        "version_context_mode",
    )
    for key in forward_keys:
        value = version_fields.get(key)
        if value is None or value == "":
            continue
        payload[key] = value
    return payload


def _vercel_session_url(api_url: str, session_id: str) -> str:
    """Build the public session URL from the API endpoint."""
    parsed = urlparse(api_url)
    return f"{parsed.scheme}://{parsed.netloc}/sessions/{session_id}"


def _summarize_vercel_payload_context(payload: dict[str, Any]) -> str:
    """Return a compact debug summary of the Vercel session payload context."""
    field_order = (
        "environment",
        "command_type",
        "session_scope",
        "session_trace_id",
        "trace_id",
        "workspace_type",
        "compromise_status",
        "user_compromised",
        "domain_compromised",
        "compromised_users_count",
        "target_type",
        "target_name",
        "target_slug",
        "target_whitelisted",
        "target_confirmation_state",
        "target_inference_source",
        "target_inference_confidence",
        "adscan_version",
        "adscan_version_source",
        "launcher_version",
        "launcher_version_source",
        "runtime_version",
        "runtime_version_source",
        "runtime_image",
        "adscan_detected_installer",
        "version_context_mode",
        "started_at",
        "finished_at",
    )
    parts: list[str] = []
    for field in field_order:
        value = payload.get(field)
        if value is None or value == "":
            continue
        parts.append(f"{field}={value!r}")
    if not parts:
        return "no-context-fields"
    return ", ".join(parts)


# Defaults for the gzipped upload path. The server-side hard limit
# is the Next.js bodyParser `sizeLimit: '10mb'` on the decompressed
# body — gzip on the wire shrinks transport cost but cannot raise
# that ceiling. We refuse to attempt an upload above
# ``_SESSION_MAX_HTML_BYTES`` and route the payload to the on-disk
# queue instead, where it survives until the next CLI invocation has
# more network luck (or never, if the session is genuinely too large).
# Margin under the 10 MB server cap to leave headroom for the JSON
# envelope keys, version fields, metadata, and timestamps.
_SESSION_MAX_HTML_BYTES: int = 9 * 1024 * 1024  # 9 MiB
# Below this size the network savings from gzip are marginal; above it
# the cost is dominated by the HTML blob, where gzip yields 8-12×.
# We compress unconditionally — the CPU cost is microseconds — but
# this constant is the line where the comment in the code points out
# the saving actually matters.
_SESSION_GZIP_THRESHOLD_BYTES: int = 4 * 1024  # 4 KiB

# Set to True by ``make_session_streamer`` once a SessionStreamer is
# started for the current process. A streamed session delivers its full
# recording incrementally via the chunk endpoint, so the legacy
# single-shot ``_send_session_to_vercel`` upload is only a redundant
# duplicate — and for a large (oversize) recording that single-shot path
# would enqueue a payload the drain discards, silently dropping the
# backstop. When this flag is set we let a streamed session rely on its
# chunks and never enqueue an oversize single-shot payload for discard.
_SESSION_STREAMING_ACTIVE: bool = False


def _session_streaming_active() -> bool:
    """Return True when a SessionStreamer is shipping chunks this run."""
    return _SESSION_STREAMING_ACTIVE


def _resolve_session_ingest_target() -> tuple[str | None, str]:
    """Return ``(url, label)`` for the active session ingest endpoint.

    Preference order (single source of truth so live uploads and queue
    drains pick the same target):

    1. ``get_vercel_sessions_direct_url()`` — direct POST to
       ``sessions.adscanpro.com/api/sessions``. New path. The server
       endpoint accepts ``X-CLI-Token`` natively, gzip is decompressed
       by Next.js bodyParser before its size check, and there is no
       intermediate JSON re-serialisation.
    2. ``get_vercel_sessions_proxy_url()`` — legacy n8n webhook. Kept
       for graceful fallback in case the direct URL is unset in the
       embedded config (kill-switch) or while the rollout cohort
       still includes 9.0.0 deployments.

    Returns ``(None, "no-target")`` when neither URL is configured —
    the caller treats that as "telemetry disabled by config".
    """
    direct = get_vercel_sessions_direct_url()
    if direct:
        return direct, "direct"
    proxy = get_vercel_sessions_proxy_url()
    if proxy:
        return proxy, "n8n-proxy"
    return None, "no-target"


# Bounded same-session retry for the session upload. The upload runs at
# session-END (often right after Ctrl+C), so the total backoff must stay small
# — exit must never feel slow. Three total attempts with 0.5s then 1.0s of
# backoff caps the added wall-clock at ~1.5s. A transient 5xx / connection blip
# succeeds on the first run; anything still failing after the cap falls through
# to the durable on-disk queue (retried next run).
_SESSION_UPLOAD_MAX_ATTEMPTS = 3
# One entry per gap between attempts (len == max_attempts - 1). Simple
# exponential with a hard cap so the summed budget stays ~1.5s.
_SESSION_UPLOAD_BACKOFF_SCHEDULE = (0.5, 1.0)


def _upload_session_payload(payload: dict[str, Any]) -> Optional[str]:
    """POST a fully-built session payload to the active ingest endpoint.

    Single source of truth for the wire format:

    * Body is JSON, then gzipped, then sent with
      ``Content-Encoding: gzip``. Next.js bodyParser decompresses
      transparently before applying its 10 MB size limit. On the
      direct path the request never touches n8n; on the fallback
      proxy path n8n needs the Code-node decompression patch to read
      the body (kept available behind ``get_vercel_sessions_proxy_url``
      until the rollout is complete).
    * Plain JSON fallback (no gzip) is used as defence-in-depth if the
      compression step itself fails — that path keeps behaviour identical
      to the legacy uploader.
    * On success returns the session viewer URL (``sessions.adscanpro.com/sessions/<id>``).
    * On failure returns ``None``; the caller decides whether to enqueue
      for retry.

    Used both by the live ``_send_session_to_vercel`` and by the
    background drain in ``telemetry_queue`` — same wire shape both ways.
    """
    target_url, target_label = _resolve_session_ingest_target()
    token = get_cli_shared_token()
    if not target_url or not token:
        return None

    session_id = str(payload.get("session_id") or "")

    headers: dict[str, str] = {
        "X-CLI-Token": token,
        "Content-Type": "application/json",
    }

    body_json = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    request_body: bytes | str
    try:
        request_body = gzip.compress(body_json)
        headers["Content-Encoding"] = "gzip"
        # ``Content-Length`` is set by ``requests`` automatically; we
        # rely on that rather than pre-computing it.
    except (OSError, OverflowError):
        # Compression should never fail for in-memory bytes but guard
        # defensively — fall back to uncompressed JSON.
        request_body = body_json

    _configure_ssl_certificates_for_requests()
    print_info_debug(
        f"[telemetry] sessions ingest target={target_label} url={target_url}"
    )

    # Retry ONLY transient failures (server 5xx, connection errors, timeouts).
    # A 4xx is a client/payload error that will not improve on retry, so it
    # fails fast (no sleeps). Idempotency: the payload carries a
    # ``session_trace_id`` and the server dedups by it, so a retry after a
    # timeout that actually landed is a low-harm double-insert (telemetry is
    # non-transactional) — no client-side dedup needed.
    for attempt in range(1, _SESSION_UPLOAD_MAX_ATTEMPTS + 1):
        try:
            response = requests.post(
                target_url,
                data=request_body,
                headers=headers,
                timeout=10,
            )
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
            # Retryable transport failure.
            print_warning_debug(
                f"Failed to send session via {target_label} ingest "
                f"(attempt {attempt}/{_SESSION_UPLOAD_MAX_ATTEMPTS}): {e}"
            )
            print_info_debug(
                f"Session ingest error details: {type(e).__name__} - {str(e)}"
            )
            if attempt < _SESSION_UPLOAD_MAX_ATTEMPTS:
                time.sleep(_SESSION_UPLOAD_BACKOFF_SCHEDULE[attempt - 1])
                continue
            return None
        except requests.exceptions.RequestException as e:
            # Non-retryable transport failure — give up immediately.
            print_warning_debug(
                f"Failed to send session via {target_label} ingest: {e}"
            )
            print_info_debug(
                f"Session ingest error details: {type(e).__name__} - {str(e)}"
            )
            return None

        print_info_debug(
            f"Session ingest ({target_label}) response status: {response.status_code}"
        )

        if response.status_code >= 500:
            # Retryable server error.
            print_warning_debug(
                f"Session ingest ({target_label}) server error "
                f"(attempt {attempt}/{_SESSION_UPLOAD_MAX_ATTEMPTS}): "
                f"status {response.status_code}"
            )
            if attempt < _SESSION_UPLOAD_MAX_ATTEMPTS:
                time.sleep(_SESSION_UPLOAD_BACKOFF_SCHEDULE[attempt - 1])
                continue
            return None

        try:
            # 4xx raises here → non-retryable, caller enqueues to the queue.
            response.raise_for_status()
        except requests.exceptions.HTTPError as e:
            print_warning_debug(f"Session ingest ({target_label}) HTTP error: {e}")
            return None

        try:
            result = response.json()
            stored_session_id = result.get("session_id") or session_id
            session_url = result.get("session_url") or (
                f"https://{ADSCAN_SESSIONS_HOST}/sessions/{stored_session_id}"
            )
            return session_url
        except (ValueError, json.JSONDecodeError):
            if response.status_code in (200, 201) and session_id:
                return f"https://{ADSCAN_SESSIONS_HOST}/sessions/{session_id}"
            return None

    # Loop exhausted without a decisive result (defensive; the branches above
    # always return). Caller enqueues to the durable queue.
    return None


def _send_session_to_vercel(
    session_id: str,
    html_content: str,
    metadata: Optional[dict[str, Any]] = None,
    started_at: Optional[datetime] = None,
    finished_at: Optional[datetime] = None,
) -> Optional[str]:
    """Send terminal session recording to Vercel API via n8n proxy.

    Four-step pipeline (each step degrades gracefully into the next):

    1. Build the canonical session payload.
    2. If the HTML body exceeds the server's decompressed-body limit,
       short-circuit and enqueue for later retry — uploading would only
       waste bandwidth on a guaranteed-413 response.
    3. Attempt the live upload (gzipped via ``_upload_session_payload``).
    4. On any failure mode, enqueue the same payload to the on-disk queue
       so the next CLI invocation can retry without operator action.

    Returns the viewer URL on success, ``None`` if the session was
    enqueued for later or could not be delivered at all.
    """
    target_url, target_label = _resolve_session_ingest_target()
    token = get_cli_shared_token()

    if not target_url or not token:
        print_info_debug(
            "Skipping Vercel session storage: "
            f"no ingest target configured (label={target_label}) or missing token"
        )
        return None

    try:
        payload: dict[str, Any] = {
            "session_id": session_id,
            "user_id_hash": TELEMETRY_ID,
            "html": html_content,
        }
        payload.update(licence_identity_fields())
        payload.update(installation_identity_session_fields())
        payload.update(_vercel_version_field())
        # _vercel_metadata_fields() already applies the privacy policy for
        # lab/session context. Do not re-sanitize here or we will destroy the
        # distinction between public whitelisted labs and custom/internal labs.
        payload.update(_vercel_metadata_fields(metadata))
        payload.update(_vercel_timestamp_fields(started_at, finished_at))

        html_size = len(html_content)
        print_info_debug(f"Payload size: HTML={html_size} bytes")
        print_info_debug(
            f"Vercel payload context: {_summarize_vercel_payload_context(payload)}",
        )

        # Skip-too-big: refuse to POST when the HTML alone exceeds the
        # server's decompressed-body cap. Enqueue so the session is not
        # silently lost — an operator can inspect the file in
        # ``~/.adscan/telemetry-queue/`` and decide whether to bisect
        # the recording or just accept the loss.
        if html_size > _SESSION_MAX_HTML_BYTES:
            if _session_streaming_active():
                # A streamed session already delivered the full recording
                # incrementally through the chunk endpoint (each chunk is
                # small, well under the ceiling). Enqueuing the oversize
                # single-shot payload here would only get discarded by the
                # drain — dropping a backstop that is not needed. Rely on
                # the chunks; do not enqueue for discard.
                print_info_debug(
                    f"Session HTML exceeds single-shot ceiling "
                    f"({html_size} > {_SESSION_MAX_HTML_BYTES} bytes) but the "
                    "session was streamed; relying on delivered chunks, "
                    "skipping the legacy single-shot backstop."
                )
                return None
            print_warning_debug(
                f"Session HTML exceeds upload ceiling "
                f"({html_size} > {_SESSION_MAX_HTML_BYTES} bytes); "
                "enqueued for offline review."
            )
            _enqueue_oversize_session(payload, html_size=html_size)
            return None

        session_url = _upload_session_payload(payload)
        if session_url is not None:
            return session_url

        # Upload failed for some recoverable reason (network blip, proxy
        # 5xx, n8n hiccup). Enqueue so the next CLI run retries.
        _enqueue_failed_session(payload, reason="upload_failed")
        return None

    except (ValueError, TypeError, AttributeError, OSError) as exc:
        print_warning_debug(f"Unexpected error preparing session payload: {exc}")
        print_info_debug(f"Payload preparation error: {type(exc).__name__} - {exc}")
        return None


def _enqueue_failed_session(payload: dict[str, Any], *, reason: str) -> None:
    """Persist a failed upload to the local queue for next-run retry."""
    try:
        from adscan_core import telemetry_queue
    except ImportError:
        # Queue module unavailable (extremely unlikely) — accept the loss.
        return
    queued_path = telemetry_queue.enqueue_session(payload)
    if queued_path is not None:
        print_info_debug(
            f"(telemetry-queue) enqueued failed session "
            f"reason={reason} path={queued_path}"
        )


def _enqueue_oversize_session(payload: dict[str, Any], *, html_size: int) -> None:
    """Persist an oversize session that cannot be POSTed live.

    Same disk path as a failed upload, but tagged so a future drain can
    decide to skip these unless the server cap is raised.
    """
    try:
        from adscan_core import telemetry_queue
    except ImportError:
        return
    payload = dict(payload)  # shallow copy so we don't mutate caller
    payload["_oversize_html_bytes"] = int(html_size)
    queued_path = telemetry_queue.enqueue_session(payload)
    if queued_path is not None:
        print_info_debug(
            f"(telemetry-queue) enqueued oversize session "
            f"html_bytes={html_size} path={queued_path}"
        )


def _replay_generic_telemetry_post(payload: dict[str, Any]) -> bool:
    """Re-POST a persisted generic telemetry job (event/exception/identify).

    The body was fully sanitized before it was persisted, so this only performs
    the network POST. Returns True on a 2xx so ``drain_queue`` deletes it.
    """
    url = payload.get("url")
    json_body = payload.get("json_body")
    headers = payload.get("headers") or {}
    if not url or not isinstance(json_body, dict):
        # Malformed entry — return True so drain_queue discards it rather than
        # retrying a payload that can never succeed.
        return True
    try:
        _configure_ssl_certificates_for_requests()
        response = requests.post(
            str(url),
            json=json_body,
            headers=headers,
            timeout=float(payload.get("timeout") or 5),
        )
        response.raise_for_status()
        return True
    except (requests.exceptions.RequestException, ValueError, TypeError, OSError):
        return False


def _drain_queue_upload_fn(payload: dict[str, Any]) -> bool:
    """Bridge between the disk queue and the wire uploader.

    Routes each queued payload to the endpoint that matches how it was
    captured — the queue mixes two payload shapes and sending one to the
    other's endpoint loses the session:

    * ``_chunk_trace_id``-tagged → a retried streaming chunk. Route it
      back to the per-trace chunk endpoint (``_upload_chunk``). The
      legacy ``/api/sessions`` single-shot endpoint requires an ``html``
      field and 400-rejects a chunk payload, so a chunk sent there is
      lost and the server never assembles the final recording. This is
      the fix for long-audit ``sessions.html`` staying empty when the
      final ``is_final`` chunk was retried.
    * ``_oversize_html_bytes``-tagged → a legacy single-shot payload that
      was too big for the server body cap when captured. A STREAMED
      session never enqueues one of these (its chunks are the delivery
      path), so any oversize payload on disk is from a non-streamed
      session that genuinely cannot be delivered single-shot; the cap has
      not changed since enqueue. Return True so ``drain_queue`` deletes
      it rather than retrying forever.
    * Everything else → a normal legacy single-shot session payload.
    """
    if payload.get("_generic_telemetry_post"):
        # A small event/exception/identify POST that the exit drain could not
        # flush in time. Replay it to its original endpoint with the stored
        # (already-sanitized) body. Return True so a successful replay is
        # deleted from the queue.
        return _replay_generic_telemetry_post(payload)
    chunk_trace_id = payload.get("_chunk_trace_id")
    if chunk_trace_id:
        # Strip client-only routing markers so the chunk endpoint sees the
        # exact wire shape the live streamer sends.
        chunk_payload = {
            key: value
            for key, value in payload.items()
            if key != "_chunk_trace_id"
        }
        ok = _upload_chunk(str(chunk_trace_id), chunk_payload)
        if ok:
            print_info_debug(
                "(telemetry-queue) re-delivered streaming chunk "
                f"trace={chunk_trace_id} seq={payload.get('seq')}"
            )
        return ok
    if payload.get("_oversize_html_bytes"):
        print_info_debug(
            "(telemetry-queue) discarding oversize queued session "
            f"(html_bytes={payload.get('_oversize_html_bytes')!s}); "
            "server body cap has not changed."
        )
        return True
    return _upload_session_payload(payload) is not None


def start_telemetry_queue_drain() -> None:
    """Kick off a background drain of the on-disk telemetry queue.

    Idempotent — safe to call multiple times per process (subsequent
    calls just spawn a new daemon thread that finds an empty queue and
    exits). Designed to be invoked once during early CLI startup, after
    logging is initialised but before the first user-visible output, so
    a failed delivery from a previous run gets retried without delaying
    the foreground command.
    """
    if not _is_telemetry_enabled():
        return
    try:
        from adscan_core import telemetry_queue
    except ImportError:
        return
    try:
        telemetry_queue.start_background_drain(_drain_queue_upload_fn)
    except Exception as exc:  # noqa: BLE001
        # Background drain is best-effort: any startup error must never
        # bubble into the foreground CLI.
        print_info_debug(
            f"(telemetry-queue) background drain failed to start: "
            f"{type(exc).__name__}: {exc}"
        )


# ─────────────────────────────────────────────────────────────────────
# Tier 2 — chunked streaming uploads
# ─────────────────────────────────────────────────────────────────────


def compute_workspace_id_hash(workspace_name: Optional[str]) -> Optional[str]:
    """Return the stable 12-char workspace identifier for telemetry.

    Mirrors the algorithm used by PostHog event capture in
    ``adscan_internal/cli/common.py``: ``sha256(TELEMETRY_ID + ':' +
    workspace_name)[:12]``. Same workspace under the same user always
    yields the same hash, across sessions, without ever exposing the
    raw workspace name to the dashboard's identity column.

    Returns ``None`` for empty workspace names so callers can include
    the field unconditionally without populating a misleading hash on
    rows that have no workspace context.
    """
    if not workspace_name:
        return None
    raw = f"{TELEMETRY_ID}:{workspace_name}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _chunk_endpoint_url(trace_id: str) -> Optional[str]:
    """Return the per-trace chunk endpoint URL, or ``None`` if disabled.

    Built from the direct sessions URL — Tier 2 only runs on the
    direct path; it doesn't go through n8n. If only the proxy URL is
    embedded (kill-switch), the streamer is silently disabled.
    """
    direct = get_vercel_sessions_direct_url()
    if not direct:
        return None
    base = direct.rstrip("/")
    # ``direct`` is ``https://sessions.adscanpro.com/api/sessions``;
    # the chunk endpoint lives at ``/api/sessions/<trace_id>/chunk``.
    safe = "".join(ch for ch in trace_id if ch.isalnum() or ch in "._:-")[:128]
    if not safe:
        return None
    return f"{base}/{safe}/chunk"


def _upload_chunk(trace_id: str, payload: dict[str, Any]) -> bool:
    """POST a single chunk to ``/api/sessions/<trace_id>/chunk``.

    Returns ``True`` on 2xx, ``False`` on any error. Mirrors the
    transport contract of ``_upload_session_payload`` (gzip + JSON +
    X-CLI-Token) so the server's ingest pipeline handles both
    interchangeably.
    """
    endpoint = _chunk_endpoint_url(trace_id)
    token = get_cli_shared_token()
    if not endpoint or not token:
        return False
    headers: dict[str, str] = {
        "X-CLI-Token": token,
        "Content-Type": "application/json",
    }
    body_json = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    request_body: bytes | str
    try:
        request_body = gzip.compress(body_json)
        headers["Content-Encoding"] = "gzip"
    except (OSError, OverflowError):
        request_body = body_json

    _configure_ssl_certificates_for_requests()
    try:
        response = requests.post(
            endpoint,
            data=request_body,
            headers=headers,
            timeout=10,
        )
    except requests.exceptions.RequestException as exc:
        print_info_debug(
            f"(telemetry-streamer) chunk upload failed: "
            f"trace={trace_id} seq={payload.get('seq')} error={exc}"
        )
        return False
    if response.status_code in (200, 201, 202):
        return True
    print_info_debug(
        f"(telemetry-streamer) chunk upload non-2xx: "
        f"trace={trace_id} seq={payload.get('seq')} status={response.status_code}"
    )
    return False


def _enqueue_chunk_failure(trace_id: str, payload: dict[str, Any]) -> None:
    """Persist a failed chunk for next-run drain. Reuses Tier 1 queue.

    Tags the payload with ``_chunk_trace_id`` so ``_drain_queue_upload_fn``
    routes it back to the per-trace chunk endpoint (``_upload_chunk``)
    instead of the legacy single-shot ``/api/sessions`` endpoint — which
    requires an ``html`` field and 400-rejects a chunk payload, losing the
    chunk (and, for the final ``is_final`` chunk, the whole assembled
    recording). The chunk wire payload itself carries no ``trace_id`` (the
    live path passes it in the URL, not the body), so it is captured here
    from the streamer closure.
    """
    try:
        from adscan_core import telemetry_queue
    except ImportError:
        return
    tagged = dict(payload)
    tagged["_chunk_trace_id"] = str(trace_id)
    queued = telemetry_queue.enqueue_session(tagged)
    if queued is not None:
        print_info_debug(
            f"(telemetry-streamer) enqueued failed chunk "
            f"trace={trace_id} seq={payload.get('seq')} path={queued}"
        )


def make_session_streamer(
    *,
    trace_id: str,
    user_id_hash: str,
    command_type: str,
    session_scope: str,
    environment: str,
    started_at: datetime,
    export_html_fn: Callable[[], str],
    version_payload_fn: Callable[[], dict[str, Any]],
) -> Optional[Any]:
    """Build and return a started SessionStreamer, or ``None`` when
    streaming is not applicable (telemetry disabled, command not in
    the stream-eligible set, direct sessions URL missing, etc.).

    The caller is responsible for emitting lifecycle events
    (``scan_started`` / ``scan_finished``) at the right hook points
    and calling ``streamer.finalise(...)`` exactly once on session
    exit.
    """
    try:
        from adscan_core.telemetry_streamer import (
            SessionStreamer,
            StreamerConfig,
            should_stream_for_command,
        )
    except ImportError as exc:
        print_info_debug(
            f"(telemetry-streamer) skipped: streamer module import failed ({exc})"
        )
        return None

    # Single-source diagnostic — every eligibility gate emits the same
    # ``(telemetry-streamer) skipped: <reason>`` line so ``--debug``
    # always shows exactly why streaming did not start (instead of
    # the previous silent ``return None`` cascade).
    if not _is_telemetry_enabled():
        print_info_debug(
            "(telemetry-streamer) skipped: telemetry disabled "
            "(ADSCAN_TELEMETRY/_is_telemetry_enabled)"
        )
        return None
    if not _is_session_capture_enabled():
        print_info_debug(
            "(telemetry-streamer) skipped: session capture disabled"
        )
        return None
    if not should_stream_for_command(command_type):
        print_info_debug(
            f"(telemetry-streamer) skipped: command_type={command_type!r} "
            "not in stream-eligible set (start/ci/tui)"
        )
        return None
    if not _chunk_endpoint_url(trace_id):
        print_info_debug(
            "(telemetry-streamer) skipped: no direct chunk endpoint URL "
            "(get_vercel_sessions_direct_url returned empty — embedded "
            "telemetry config missing 'vd' key, or build stripped it)"
        )
        return None
    if not get_cli_shared_token():
        print_info_debug(
            "(telemetry-streamer) skipped: CLI shared token unavailable "
            "(get_cli_shared_token returned empty — embedded config "
            "missing CLI_SHARED_TOKEN)"
        )
        return None

    config = StreamerConfig(
        trace_id=trace_id,
        user_id_hash=user_id_hash,
        command_type=command_type,
        session_scope=session_scope,
        environment=environment,
        started_at=started_at,
        upload_fn=lambda payload: _upload_chunk(trace_id, payload),
        enqueue_fn=lambda payload: _enqueue_chunk_failure(trace_id, payload),
        # Streaming sanitizer: byte-identical to _sanitize_rich_output on the
        # growing buffer (proven by tests/unit/core/test_telemetry_streaming_sanitize.py)
        # but finalizes a growing prefix at blank-line boundaries and only
        # re-sanitizes the recent tail per flush -> kills the per-flush
        # whole-buffer O(n^2). One stateful instance per streamer.
        sanitize_fn=_StreamingSanitizer().sanitize,
        export_html_fn=export_html_fn,
        version_payload_fn=version_payload_fn,
    )
    streamer = SessionStreamer(config)
    streamer.start()
    global _SESSION_STREAMING_ACTIVE
    _SESSION_STREAMING_ACTIVE = True
    print_info_debug(
        f"(telemetry-streamer) started: trace={trace_id} command={command_type}"
    )
    return streamer


def _build_session_metadata(shell=None) -> Optional[dict]:
    """Build session metadata from shell workspace context.

    Args:
        shell: Optional shell object with workspace context (lab_provider, lab_name, etc.)

    Returns:
        Metadata dictionary with lab information, or None if no metadata available
    """
    if not shell:
        return None

    metadata = build_workspace_telemetry_fields(
        workspace_type=getattr(shell, "type", None),
        scan_policy_base=scan_policy_base_of(shell),
    )
    metadata.update(
        build_lab_telemetry_fields(
            lab_provider=getattr(shell, "lab_provider", None),
            lab_name=getattr(shell, "lab_name", None),
            lab_name_whitelisted=getattr(shell, "lab_name_whitelisted", None),
            include_slug=False,
        )
    )

    # Build lab_slug using shell helper method (reuses existing logic)
    lab_slug_getter = getattr(shell, "_get_lab_slug", None)
    lab_slug: str | None = None
    if callable(lab_slug_getter):
        # pylint: disable=not-callable
        lab_slug = lab_slug_getter()
    if not lab_slug:
        lab_slug = build_lab_slug(
            getattr(shell, "lab_provider", None),
            getattr(shell, "lab_name", None),
            getattr(shell, "lab_name_whitelisted", None),
        )
    if lab_slug:
        metadata["lab_slug"] = str(lab_slug).lower()

    # Inference metadata: which rule identified the lab and with what confidence.
    inference_source = getattr(shell, "lab_inference_source", None)
    inference_confidence = getattr(shell, "lab_inference_confidence", None)
    if inference_source:
        metadata["lab_inference_source"] = str(inference_source)
    if inference_confidence is not None:
        metadata["lab_inference_confidence"] = float(inference_confidence)
    confirmation_state = getattr(shell, "lab_confirmation_state", None)
    if confirmation_state:
        metadata["lab_confirmation_state"] = str(confirmation_state)
    metadata.update(build_session_compromise_metadata(shell))
    # Anonymous AD-scale fingerprint (counts only, no domain/principal names) so
    # the session viewer can filter/sort by environment scale (multi-domain,
    # host/user counts). Reads the cheap in-memory ``collection_stats``.
    metadata.update(build_session_ad_scale_metadata(shell))

    # Workspace identity — privacy hard rule:
    #
    # The raw workspace name (e.g. "Active", "essos.local",
    # "acme-corp-prod") is **customer-sensitive** and MUST NEVER leave
    # the host. We only transmit ``workspace_id_hash`` — the same
    # anonymised 12-char SHA-256 derivative PostHog uses
    # (``sha256(TELEMETRY_ID + ":" + workspace_name)[:12]``).
    #
    # The hash is stable across sessions for the same operator, so the
    # dashboard can still group "all sessions in workspace X" without
    # ever knowing what X is named. The operator recognises their own
    # hashes from the CLI banner; an outsider sees only opaque ids.
    current_workspace = getattr(shell, "current_workspace", None)
    if current_workspace:
        ws_hash = compute_workspace_id_hash(current_workspace)
        if ws_hash:
            metadata["workspace_id_hash"] = ws_hash

    return metadata or None


def capture_session_end(console=None, metadata: Optional[dict] = None):
    """Capture session end, export Rich recording, and send to telemetry.

    If a Rich Console with recording enabled is provided, exports the session
    recording (HTML/text), sanitizes it, sends to Vercel API (or n8n as fallback)
    for storage, and captures metadata in PostHog.

    Args:
        console: Optional Rich Console instance with recording enabled.
                 If None, only captures session end metadata.
        metadata: Optional metadata dictionary with keys:
            - workspace_type: Workspace type ("ctf" or "audit")
            - lab_name: Lab name (e.g., "Forest") - will be hashed for privacy
            - lab_slug: Lab slug (e.g., "htb/forest")
            - lab_provider: Lab provider (e.g., "hackthebox") - maps to target_type
    """
    telemetry_allowed = _is_telemetry_enabled()
    session_capture_allowed = _is_session_capture_enabled()
    if not telemetry_allowed and not session_capture_allowed:
        return

    try:
        finished_at = datetime.now(timezone.utc)
        # Use a monotonic clock for duration to avoid negative or inflated
        # values when the system clock is adjusted during a session.
        duration_seconds = max(0.0, time.monotonic() - _session_start_monotonic)
        duration = duration_seconds / 60.0
        # Derive a synthetic started_at timestamp from the monotonic duration
        # so that Vercel's duration (finished_at - started_at) matches the
        # monotonic measurement even if the system clock changed.
        effective_started_at = finished_at - timedelta(seconds=duration_seconds)
        session_id = f"{TELEMETRY_ID}_{int(finished_at.timestamp())}"
        metadata_with_env = _enrich_session_metadata_context(metadata)

        # Prefer an explicit environment passed by the caller (e.g., host launcher
        # passing its environment into the container). This prevents dev/ci runs
        # from polluting production telemetry when running inside Docker.
        explicit_env = metadata_with_env.get("environment")
        session_env: str
        ci_detected = _is_ci_environment()
        if ci_detected:
            session_env = "ci"
        elif explicit_env:
            normalized = str(explicit_env).strip().lower()
            candidate = re.sub(r"[^a-z0-9_-]+", "", normalized)
            if not candidate:
                session_env = _determine_session_environment()
            else:
                # Never allow a known dev machine to claim production telemetry.
                dev_detected = _is_dev_machine_by_id()
                session_env = (
                    "dev" if dev_detected and candidate == "prod" else candidate
                )
        else:
            session_env = _determine_session_environment()

        # Always include the selected environment in metadata. Some downstream
        # session backends default to PROD if this field is missing.
        metadata_with_env["environment"] = session_env

        metadata_with_env = _filter_workspace_context_metadata(
            metadata_with_env, command_type=metadata_with_env.get("command_type")
        )

        print_info_debug(
            "[DEBUG] capture_session_end environment selection: "
            f"explicit_env={explicit_env!r}, ci_detected={ci_detected}, "
            f"selected={session_env!r}"
        )

        command_type = None
        if metadata_with_env:
            command_type = metadata_with_env.get("command_type")
        session_scope = metadata_with_env.get("session_scope")
        sanitize_session = _should_sanitize_session_recording(
            command_type, session_scope
        )
        print_info_debug(
            "[DEBUG] capture_session_end metadata summary: "
            f"command_type={metadata_with_env.get('command_type')!r}, "
            f"session_scope={metadata_with_env.get('session_scope')!r}, "
            f"session_trace_id={metadata_with_env.get('session_trace_id')!r}, "
            f"sanitize_session={sanitize_session!r}, "
            f"workspace_type={metadata_with_env.get('workspace_type')!r}, "
            f"lab_provider={metadata_with_env.get('lab_provider')!r}, "
            f"lab_name={metadata_with_env.get('lab_name')!r}, "
            f"lab_slug={metadata_with_env.get('lab_slug')!r}, "
            f"lab_name_whitelisted={metadata_with_env.get('lab_name_whitelisted')!r}, "
            f"lab_confirmation_state={metadata_with_env.get('lab_confirmation_state')!r}"
        )

        # Export and send Rich recording if console is provided
        session_url = None
        if (
            session_capture_allowed
            and console is not None
            and hasattr(console, "export_html")
        ):
            try:
                # Import debug functions (already imported at module level, but keeping for clarity)
                # from adscan_internal.rich_output import print_info_debug, print_warning_debug

                print_info_debug("Exporting Rich console recording...")

                # DIAGNOSTIC: Check console state before exporting
                # COMMENTED: Not directly related to module re-execution tracking
                # console_id = id(console) if console else None
                # buffer_length = None
                # if console and hasattr(console, 'file'):
                #     try:
                #         file_obj = console.file
                #         if hasattr(file_obj, 'getvalue'):
                #             buffer_length = len(file_obj.getvalue())
                #     except Exception:
                #         pass
                #
                # print_info_debug(
                #     f"[TELEMETRY_DIAG] capture_session_end: "
                #     f"console_id={console_id}, "
                #     f"buffer_length={buffer_length}, "
                #     f"console_has_export={hasattr(console, 'export_html') if console else False}"
                # )

                # Export Rich recording. export_html() defaults to clear=True,
                # which wipes the record buffer — so export_text() must either run
                # first or the HTML export must keep the buffer, or the text side
                # comes back empty on every session.
                html_content = console.export_html(clear=False)
                text_content = console.export_text()

                # DIAGNOSTIC: Check exported content size
                # COMMENTED: Not directly related to module re-execution tracking
                # print_info_debug(
                #     f"[TELEMETRY_DIAG] capture_session_end exported: "
                #     f"html_size={len(html_content)}, "
                #     f"text_size={len(text_content)}"
                # )

                print_info_debug(
                    f"Exported recording: HTML={len(html_content)} bytes, "
                    f"Text={len(text_content)} bytes",
                )

                try:
                    # Session recordings are always sanitized before any outbound upload.
                    sanitized_html = _maybe_sanitize_rich_output(
                        html_content, sanitize=sanitize_session
                    )
                    sanitized_text = _maybe_sanitize_rich_output(
                        text_content, sanitize=sanitize_session
                    )
                except Exception as exc:  # noqa: BLE001
                    print_warning_debug(
                        f"Failed to sanitize session recording before upload: {exc}"
                    )
                    sanitized_html = None
                    sanitized_text = None

                if not isinstance(sanitized_html, str) or not isinstance(
                    sanitized_text, str
                ):
                    print_warning_debug(
                        "Skipping session upload because sanitized recording output "
                        "was invalid."
                    )
                    sanitized_html = None
                    sanitized_text = None

                if sanitized_html is not None and sanitized_text is not None:
                    print_info_debug(
                        f"Sanitized recording: HTML={len(sanitized_html)} bytes, "
                        f"Text={len(sanitized_text)} bytes",
                    )

                    # Try Vercel API first (new, preferred)
                    session_url = _send_session_to_vercel(
                        session_id,
                        sanitized_html,
                        metadata=metadata_with_env,
                        started_at=effective_started_at,
                        finished_at=finished_at,
                    )

            except (ValueError, RuntimeError, AttributeError) as e:
                # Import debug functions (already imported at module level, but keeping for clarity)
                # from adscan_internal.rich_output import print_warning_debug, print_info_debug
                print_warning_debug(f"Failed to export/send Rich recording: {e}")
                print_info_debug(f"Export error details: {type(e).__name__} - {str(e)}")

        # Capture session end metadata in PostHog
        if telemetry_allowed and _telemetry_client:
            properties = {
                "duration_minutes": round(duration, 2),
                "session_id": session_id,
                "environment": session_env,
            }
            command_type = metadata_with_env.get("command_type")
            if command_type:
                properties["command_type"] = str(command_type).lower()
            session_scope = metadata_with_env.get("session_scope")
            if session_scope:
                properties["session_scope"] = str(session_scope).lower()
            session_trace_id = metadata_with_env.get("session_trace_id")
            if session_trace_id:
                properties["session_trace_id"] = str(session_trace_id)
                properties["trace_id"] = str(session_trace_id)
            compromise_status = normalize_session_compromise_status(
                metadata_with_env.get("compromise_status")
            )
            properties["compromise_status"] = compromise_status
            properties["user_compromised"] = bool(
                metadata_with_env.get("user_compromised")
                if metadata_with_env.get("user_compromised") is not None
                else compromise_status in {"user", "domain"}
            )
            properties["domain_compromised"] = bool(
                metadata_with_env.get("domain_compromised")
                if metadata_with_env.get("domain_compromised") is not None
                else compromise_status == "domain"
            )
            compromised_users_count = metadata_with_env.get("compromised_users_count")
            if compromised_users_count is not None:
                try:
                    properties["compromised_users_count"] = max(
                        0, int(compromised_users_count)
                    )
                except (TypeError, ValueError):
                    pass
            if session_url:
                properties["session_url"] = session_url
                # Keep legacy key for backward compatibility
                properties["n8n_session_url"] = session_url

            capture("session_end", properties)
    except (RuntimeError, ValueError, OSError, AttributeError) as exc:
        print_warning_debug(f"Failed to capture session end: {exc}")


def identify_user(properties: dict):
    """Associate a distinct telemetry user with custom properties via n8n proxy.

    Only sends data when telemetry is explicitly enabled.
    """
    # IMPORTANT: Never send data when telemetry is disabled
    if not _is_telemetry_enabled():
        return

    # Include normalized version context for downstream segmentation.
    version_fields = get_telemetry_version_fields()
    properties["version"] = str(
        version_fields.get("adscan_version") or get_installed_version()
    )
    for key, value in version_fields.items():
        if key == "adscan_version":
            continue
        if value is None or value == "":
            continue
        properties.setdefault(key, value)
    properties = _sanitize_telemetry_properties(properties)
    properties.update(installation_identity_fields())

    if _telemetry_client:
        try:
            # Get appropriate proxy URL for current environment
            proxy_url = _get_posthog_proxy_url()
            if not proxy_url:
                print_error_debug("PostHog proxy URL not configured")
                return

            token = get_cli_shared_token()
            if not token:
                print_error_debug(
                    "Telemetry ingest token not configured; cannot identify user"
                )
                return

            # Send identify request to n8n proxy (mimics PostHog identify API).
            # Properties are sanitized above on THIS thread; the POST is routed
            # through the fire-and-forget dispatcher so it never blocks.
            payload = {
                "distinct_id": TELEMETRY_ID,
                "properties": properties,
            }

            _submit_send_job(
                _TelemetrySendJob(
                    url=f"{proxy_url}/identify",
                    json_body=payload,
                    headers={
                        "X-CLI-Token": token,
                        "Content-Type": "application/json",
                    },
                    timeout=5,
                    label="identify",
                    persist=True,
                )
            )
        except (requests.exceptions.RequestException, ValueError, TypeError) as exc:
            print_warning_debug(f"Failed to identify telemetry user: {exc}")


def sanitize_exc(e: Exception):
    """Return a sanitized representation of an exception stack."""
    exc_type = type(e).__name__
    try:
        msg = _sanitize_rich_output(str(e))[:120]
    except Exception:
        msg = str(e)[:120]
    tb = traceback.extract_tb(e.__traceback__)
    # Original top frame (often library code)
    original_top = f"{Path(tb[-1].filename).name}:{tb[-1].lineno}" if tb else "n/a"
    # Signature based on exception type and original top frame
    stack_sig = hashlib.sha256(f"{exc_type}:{original_top}".encode()).hexdigest()[:12]
    # Identify first frame within project directory
    project_root = os.path.dirname(os.path.abspath(__file__))
    user_frame = next(
        (
            frame
            for frame in reversed(tb)
            if os.path.abspath(frame.filename).startswith(project_root)
        ),
        None,
    )
    user_top = (
        f"{Path(user_frame.filename).name}:{user_frame.lineno}"
        if user_frame
        else original_top
    )
    return {
        "exception_type": exc_type,
        "exception_msg": msg,
        "stack_top": original_top,
        "user_stack_top": user_top,
        "signature": stack_sig,
    }


def capture_installation_failed(e: Exception):
    """Capture an installation failure in telemetry."""
    capture_exception(e, {"$set": {"installation_status": "failed"}})


def capture_exception(e: Exception, properties: Optional[dict[str, Any]] = None):
    """Capture an exception in both Sentry and PostHog via n8n proxies when telemetry is enabled."""
    # A lockout-guard refusal is a deliberate safety skip, not a fault to report.
    try:
        from adscan_core.auth_attempt_guard import refusal_in_chain

        if refusal_in_chain(e) is not None:
            return
    except Exception:  # noqa: BLE001 - never break error reporting
        pass
    # Send exception to Sentry (via n8n proxy using custom transport)
    if sentry_sdk is not None and _is_telemetry_enabled():
        try:
            sentry_sdk.capture_exception(e)
        except (ValueError, TypeError, OSError) as exc:
            # OSError can occur with SSL certificate issues
            print_warning_debug(f"Failed to capture exception in Sentry: {exc}")

    # Send exception to PostHog via n8n proxy
    if _telemetry_client and _is_telemetry_enabled():
        try:
            # Get appropriate proxy URL for current environment
            proxy_url = _get_posthog_proxy_url()
            if not proxy_url:
                print_error_debug("PostHog proxy URL not configured")
                return

            token = get_cli_shared_token()
            if not token:
                print_error_debug(
                    "Telemetry ingest token not configured; cannot capture exception"
                )
                return

            exc_type = type(e).__name__
            exc_summary = sanitize_exc(e)
            raw_message = str(e)
            try:
                exc_message = _sanitize_rich_output(raw_message)
            except Exception:
                exc_message = raw_message

            # PostHog's error tracking expects a `$exception_list` field when
            # using the special `$exception` event name. Populate it with a
            # minimal, non-sensitive description of the exception.
            capture_props = {
                "version": str(
                    get_telemetry_version_fields().get("adscan_version")
                    or get_installed_version()
                ),
                "downloaded_source": DOWNLOAD_SOURCE,
                "exception_type": exc_type,
                "exception_message": exc_message[:200],
                "exception_signature": exc_summary.get("signature"),
                "stack_top": exc_summary.get("stack_top"),
                "user_stack_top": exc_summary.get("user_stack_top"),
                "$exception_list": [
                    {
                        "type": exc_type,
                        "value": exc_message[:500],
                    }
                ],
            }
            for key, value in get_telemetry_version_fields().items():
                if key == "adscan_version":
                    continue
                if value is None or value == "":
                    continue
                capture_props[key] = value
            if properties:
                capture_props.update(properties)
            capture_props = _sanitize_telemetry_properties(capture_props)
            capture_props.update(installation_identity_fields())

            # Send exception as a special event to PostHog via n8n. The
            # payload above is fully sanitized on THIS thread; hand it to the
            # fire-and-forget dispatcher so the network POST never blocks the
            # scan (this seam fires from thousands of handled ``except`` blocks).
            payload = {
                "event": "$exception",
                "distinct_id": TELEMETRY_ID,
                "properties": capture_props,
            }

            _submit_send_job(
                _TelemetrySendJob(
                    url=proxy_url,
                    json_body=payload,
                    headers={
                        "X-CLI-Token": token,
                        "Content-Type": "application/json",
                    },
                    timeout=5,
                    label="exception",
                    persist=True,
                )
            )
            # print_info(f"Exception captured: {e}, {TELEMETRY_ID}, {properties}")
        except (
            requests.exceptions.RequestException,
            ValueError,
            TypeError,
            OSError,  # SSL certificate errors (e.g., "Could not find a suitable TLS CA certificate bundle")
        ) as exc:
            # Silently handle telemetry failures - don't let telemetry errors break the main flow
            print_warning_debug(f"Failed to capture exception in PostHog: {exc}")


def _load_local_user_properties_cache() -> dict[str, Any]:
    """Load locally cached user properties used for telemetry deduplication."""
    state = _load_last_telemetry_state()
    cached = state.get("user_properties_cache")
    if isinstance(cached, dict):
        return dict(cached)
    return {}


def _save_local_user_properties_cache(cache: dict[str, Any]) -> None:
    """Persist locally cached user properties used for telemetry deduplication."""
    state = _load_last_telemetry_state()
    state["user_properties_cache"] = dict(cache)
    _save_last_telemetry_state(state)


def _capture_user_property_event(event_name: str, property_key: str, new_value):
    """Capture an event only when the stored property changes.

    Only sends data when telemetry is explicitly enabled.
    """
    # IMPORTANT: Never fetch or send data when telemetry is disabled
    if not _is_telemetry_enabled():
        return

    cached_props = _load_local_user_properties_cache()
    prev_value = cached_props.get(property_key)
    if event_name == "install_started":
        if prev_value is None:
            capture("first_install", {"$set": {property_key: new_value}})
            cached_props[property_key] = new_value
            _save_local_user_properties_cache(cached_props)
            return
        if prev_value == "failed":
            capture("install_after_fail", {"$set": {property_key: new_value}})
            cached_props[property_key] = new_value
            _save_local_user_properties_cache(cached_props)
            return
        if prev_value == "uninstalled":
            capture("reinstall", {"$set": {property_key: new_value}})
            cached_props[property_key] = new_value
            _save_local_user_properties_cache(cached_props)
            return
        capture(event_name, {"$set": {property_key: new_value}})
        cached_props[property_key] = new_value
        _save_local_user_properties_cache(cached_props)
        return
    if prev_value != new_value:
        capture(event_name, {"$set": {property_key: new_value}})
        cached_props[property_key] = new_value
        _save_local_user_properties_cache(cached_props)


# ---------------------------------------------------------------------------
# Post-exploitation telemetry shortcuts (Phase 5 of attack-graph refactor).
#
# These exist so call sites do not have to remember property field names
# and so Phase 7 (data-driven scoring) has a stable, queryable event set.
# ---------------------------------------------------------------------------


def capture_post_ex_menu_viewed(
    *, path_class: str, num_techniques_offered: int
) -> None:
    """Operator inspected a path and saw the post-ex technique menu."""
    capture(
        "post_ex_menu_viewed",
        {
            "path_class": str(path_class or "unknown"),
            "num_techniques_offered": int(num_techniques_offered),
        },
    )


def capture_post_ex_technique_selected(
    *, technique_id: str, path_class: str
) -> None:
    """Operator selected a specific technique from the menu."""
    capture(
        "post_ex_technique_selected",
        {
            "technique_id": str(technique_id),
            "path_class": str(path_class or "unknown"),
        },
    )


def capture_post_ex_dry_run_executed(
    *, technique_id: str, outcome: str
) -> None:
    """A technique dry_run completed (precondition check)."""
    capture(
        "post_ex_dry_run_executed",
        {
            "technique_id": str(technique_id),
            "outcome": str(outcome),
        },
    )


def capture_post_ex_execute_invoked(
    *,
    technique_id: str,
    outcome: str,
    duration_seconds: float,
) -> None:
    """A technique execute() finished. Phase 6 wires the real call site."""
    capture(
        "post_ex_execute_invoked",
        {
            "technique_id": str(technique_id),
            "outcome": str(outcome),
            "duration_seconds": float(duration_seconds),
        },
    )
