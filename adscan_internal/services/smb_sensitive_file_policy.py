"""Shared file-selection policy for SMB sensitive-data hunting flows."""

from __future__ import annotations

from typing import Final


TEXT_LIKE_CREDENTIAL_EXTENSIONS: tuple[str, ...] = (
    ".bat",
    ".cfg",
    ".cmd",
    ".conf",
    ".config",
    ".csv",
    ".env",
    ".ini",
    ".json",
    ".log",
    ".ps1",
    ".psd1",
    ".psm1",
    ".properties",
    ".reg",
    ".sh",
    ".sql",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
)

DOCUMENT_LIKE_CREDENTIAL_EXTENSIONS: tuple[str, ...] = (
    ".doc",
    ".docx",
    ".odt",
    ".pdf",
    ".ppt",
    ".pptx",
    ".rtf",
    ".xls",
    ".xlsm",
    ".xlsx",
)

DIRECT_SECRET_ARTIFACT_EXTENSIONS: tuple[str, ...] = (
    ".pfx",
    ".pem",
    ".key",
    ".rsa",
    ".pub",
    ".kdb",
    ".kdbx",
)

#: Artifacts the heavy phase reads with a dedicated analyser. Packet captures
#: are not here: no analyser reads them, so a copy cost transfer and disk and
#: yielded nothing. VM disk images are not here either: the VM disk review reads
#: them sparsely over SMB (``vm_artifact_service``), without a copy.
HEAVY_ARTIFACT_EXTENSIONS: tuple[str, ...] = (
    ".zip",
    ".dmp",
)

DOCUMENT_CREDENTIAL_MAX_FILESIZE_BYTES: Final[int] = 10 * 1024 * 1024

#: Largest memory dump the heavy phase copies and parses. A dump is copied
#: whole (the parser runs in its own process on a file), so this bounds the
#: disk it takes and what the parser may load. A dump above it is not read and
#: its share is declared read in part (``resource_coverage``). An LSASS
#: minidump is tens to hundreds of MB; a full-memory dump is the host's RAM.
MEMORY_DUMP_MAX_BYTES_DEFAULT: Final[int] = 2 * 1024 * 1024 * 1024
#: Operator override of :data:`MEMORY_DUMP_MAX_BYTES_DEFAULT`, in MiB.
MEMORY_DUMP_MAX_MB_ENV: Final[str] = "ADSCAN_SHARE_REVIEW_DUMP_MAX_MB"


def resolve_memory_dump_max_bytes() -> int:
    """The largest memory dump a review copies and parses (SSOT).

    ``ADSCAN_SHARE_REVIEW_DUMP_MAX_MB`` overrides the default; an empty,
    non-numeric or non-positive value keeps it.
    """
    import os  # noqa: PLC0415

    raw = os.environ.get(MEMORY_DUMP_MAX_MB_ENV, "").strip()
    if raw:
        try:
            value = int(float(raw) * 1024 * 1024)
        except ValueError:
            value = 0
        if value > 0:
            return value
    return MEMORY_DUMP_MAX_BYTES_DEFAULT

SENSITIVE_FILE_WRAPPER_EXTENSIONS: tuple[str, ...] = (
    ".bak",
    ".backup",
    ".old",
    ".orig",
    ".tmp",
    ".save",
)

SMB_SENSITIVE_FILE_PROFILE_TEXT_ONLY: Final[str] = "text_only"
SMB_SENSITIVE_FILE_PROFILE_DOCUMENTS_ONLY: Final[str] = "documents_only"
SMB_SENSITIVE_FILE_PROFILE_TEXT_AND_DOCUMENTS: Final[str] = "text_and_documents"
DEFAULT_SMB_SENSITIVE_FILE_PROFILE: Final[str] = SMB_SENSITIVE_FILE_PROFILE_TEXT_ONLY
SMB_SENSITIVE_BENCHMARK_SCOPE_TEXT_ONLY: Final[str] = "text_only"
SMB_SENSITIVE_BENCHMARK_SCOPE_BINARY_ONLY: Final[str] = "binary_only"
SMB_SENSITIVE_BENCHMARK_SCOPE_ALL_SUPPORTED: Final[str] = "all_supported"
SMB_SENSITIVE_BENCHMARK_SCOPE_DOCUMENTS_DEPTH_EXPERIMENTAL: Final[str] = (
    "documents_depth_experimental"
)

SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS: Final[str] = "text_credentials"
SMB_SENSITIVE_SCAN_PHASE_DIRECT_SECRET_ARTIFACTS: Final[str] = "direct_secret_artifacts"
SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS: Final[str] = "document_credentials"
SMB_SENSITIVE_SCAN_PHASE_HEAVY_ARTIFACTS: Final[str] = "heavy_artifacts"

SMB_SENSITIVE_FILE_PROFILES: Final[
    dict[str, dict[str, tuple[str, ...]]]
] = {
    SMB_SENSITIVE_FILE_PROFILE_TEXT_ONLY: {
        "text_like": TEXT_LIKE_CREDENTIAL_EXTENSIONS,
        "document_like": (),
    },
    SMB_SENSITIVE_FILE_PROFILE_DOCUMENTS_ONLY: {
        "text_like": (),
        "document_like": DOCUMENT_LIKE_CREDENTIAL_EXTENSIONS,
    },
    SMB_SENSITIVE_FILE_PROFILE_TEXT_AND_DOCUMENTS: {
        "text_like": TEXT_LIKE_CREDENTIAL_EXTENSIONS,
        "document_like": DOCUMENT_LIKE_CREDENTIAL_EXTENSIONS,
    },
}

SMB_SENSITIVE_SCAN_PHASES: Final[
    dict[str, dict[str, object]]
] = {
    SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS: {
        "label": "Text credential scan",
        "description": "Fast pass over text-like files with the share secret engine.",
        "kind": "credentials",
        "profile": SMB_SENSITIVE_FILE_PROFILE_TEXT_ONLY,
    },
    SMB_SENSITIVE_SCAN_PHASE_DIRECT_SECRET_ARTIFACTS: {
        "label": "High-value artifact scan",
        "description": "Search for direct secret-bearing artifacts like PFX/KDBX.",
        "kind": "artifacts",
        "extensions": DIRECT_SECRET_ARTIFACT_EXTENSIONS,
    },
    SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS: {
        "label": "Document credential scan",
        "description": "Search office/PDF-style files for embedded credentials.",
        "kind": "credentials",
        "profile": SMB_SENSITIVE_FILE_PROFILE_DOCUMENTS_ONLY,
    },
    SMB_SENSITIVE_SCAN_PHASE_HEAVY_ARTIFACTS: {
        "label": "Heavy artifact scan",
        "description": "Search ZIP archives and memory dumps with deeper analysis.",
        "kind": "artifacts",
        "extensions": HEAVY_ARTIFACT_EXTENSIONS,
    },
}


def get_sensitive_file_profile(
    profile: str = DEFAULT_SMB_SENSITIVE_FILE_PROFILE,
) -> dict[str, tuple[str, ...]]:
    """Return extension groups for one supported sensitive-data profile."""
    normalized = str(profile or "").strip().lower() or DEFAULT_SMB_SENSITIVE_FILE_PROFILE
    selected = SMB_SENSITIVE_FILE_PROFILES.get(normalized)
    if selected is None:
        selected = SMB_SENSITIVE_FILE_PROFILES[DEFAULT_SMB_SENSITIVE_FILE_PROFILE]
    return {
        "text_like": tuple(selected.get("text_like", ())),
        "document_like": tuple(selected.get("document_like", ())),
    }


def get_sensitive_file_extensions(
    profile: str = DEFAULT_SMB_SENSITIVE_FILE_PROFILE,
) -> tuple[str, ...]:
    """Return merged unique suffixes for one sensitive-data profile."""
    profile_groups = get_sensitive_file_profile(profile)
    return tuple(
        dict.fromkeys(
            profile_groups["text_like"] + profile_groups["document_like"]
        )
    )


def get_sensitive_phase_definition(phase: str) -> dict[str, object]:
    """Return metadata for one supported production SMB sensitive-data phase."""
    normalized = str(phase or "").strip().lower()
    selected = SMB_SENSITIVE_SCAN_PHASES.get(normalized)
    if selected is None:
        selected = SMB_SENSITIVE_SCAN_PHASES[SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS]
    return dict(selected)


def get_sensitive_phase_extensions(phase: str) -> tuple[str, ...]:
    """Return suffix list for one artifact or credential phase."""
    definition = get_sensitive_phase_definition(phase)
    profile = str(definition.get("profile", "") or "").strip().lower()
    if profile:
        return get_sensitive_file_extensions(profile)
    extensions = definition.get("extensions", ())
    if not isinstance(extensions, tuple):
        return ()
    return tuple(str(ext) for ext in extensions)


def get_sensitive_phase_max_file_size_bytes(phase: str) -> int | None:
    """Return an optional max file size budget for one sensitive-data phase."""
    normalized = str(phase or "").strip().lower()
    if normalized == SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS:
        return DOCUMENT_CREDENTIAL_MAX_FILESIZE_BYTES
    if normalized == SMB_SENSITIVE_SCAN_PHASE_HEAVY_ARTIFACTS:
        return resolve_memory_dump_max_bytes()
    return None


def get_production_sensitive_scan_phase_sequence() -> tuple[str, ...]:
    """Return default ordered production phase sequence for SMB share analysis."""
    return (
        SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS,
        SMB_SENSITIVE_SCAN_PHASE_DIRECT_SECRET_ARTIFACTS,
        SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS,
        SMB_SENSITIVE_SCAN_PHASE_HEAVY_ARTIFACTS,
    )


def _casefolded_suffixes(path: str) -> list[str]:
    """The suffixes of a path's file name, lower case (``a/b.tar.gz`` -> ``.tar``, ``.gz``).

    Same answer as ``pathlib.Path(path).suffixes`` for a file name, computed on
    the string: this runs once per listed file of a share, and ``pathlib``
    interns every path part it parses, which grows with the listing.
    """
    name = path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if name.endswith("."):
        return []
    return [f".{part.casefold()}" for part in name.lstrip(".").split(".")[1:]]


def resolve_effective_sensitive_extension(
    path: str,
    *,
    allowed_extensions: tuple[str, ...] | set[str] | None = None,
) -> str:
    """Resolve the meaningful extension for backup-like filenames.

    Examples:
        ``Groups.xml`` -> ``.xml``
        ``Groups.xml.bak`` -> ``.xml``
        ``vault.kdbx.old`` -> ``.kdbx``
        ``report.txt`` -> ``.txt``
    """
    suffixes = _casefolded_suffixes(str(path or ""))
    if not suffixes:
        return ""
    normalized_allowed = {
        str(extension).strip().casefold()
        for extension in (allowed_extensions or ())
        if str(extension).strip()
    }
    for suffix in reversed(suffixes):
        if normalized_allowed and suffix in normalized_allowed:
            return suffix
        if suffix not in SENSITIVE_FILE_WRAPPER_EXTENSIONS:
            return suffix
    return suffixes[-1]


def get_sensitive_benchmark_profile(scope: str) -> str:
    """Map a benchmark scope into one shared secret review profile."""
    normalized = str(scope or "").strip().lower()
    if normalized == SMB_SENSITIVE_BENCHMARK_SCOPE_BINARY_ONLY:
        return SMB_SENSITIVE_FILE_PROFILE_DOCUMENTS_ONLY
    if normalized == SMB_SENSITIVE_BENCHMARK_SCOPE_DOCUMENTS_DEPTH_EXPERIMENTAL:
        return SMB_SENSITIVE_FILE_PROFILE_DOCUMENTS_ONLY
    if normalized == SMB_SENSITIVE_BENCHMARK_SCOPE_ALL_SUPPORTED:
        return SMB_SENSITIVE_FILE_PROFILE_TEXT_AND_DOCUMENTS
    return SMB_SENSITIVE_FILE_PROFILE_TEXT_ONLY


__all__ = [
    "DEFAULT_SMB_SENSITIVE_FILE_PROFILE",
    "DIRECT_SECRET_ARTIFACT_EXTENSIONS",
    "DOCUMENT_CREDENTIAL_MAX_FILESIZE_BYTES",
    "DOCUMENT_LIKE_CREDENTIAL_EXTENSIONS",
    "HEAVY_ARTIFACT_EXTENSIONS",
    "MEMORY_DUMP_MAX_BYTES_DEFAULT",
    "MEMORY_DUMP_MAX_MB_ENV",
    "SENSITIVE_FILE_WRAPPER_EXTENSIONS",
    "SMB_SENSITIVE_FILE_PROFILES",
    "SMB_SENSITIVE_FILE_PROFILE_DOCUMENTS_ONLY",
    "SMB_SENSITIVE_FILE_PROFILE_TEXT_AND_DOCUMENTS",
    "SMB_SENSITIVE_FILE_PROFILE_TEXT_ONLY",
    "SMB_SENSITIVE_BENCHMARK_SCOPE_ALL_SUPPORTED",
    "SMB_SENSITIVE_BENCHMARK_SCOPE_BINARY_ONLY",
    "SMB_SENSITIVE_BENCHMARK_SCOPE_DOCUMENTS_DEPTH_EXPERIMENTAL",
    "SMB_SENSITIVE_BENCHMARK_SCOPE_TEXT_ONLY",
    "SMB_SENSITIVE_SCAN_PHASE_DIRECT_SECRET_ARTIFACTS",
    "SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS",
    "SMB_SENSITIVE_SCAN_PHASE_HEAVY_ARTIFACTS",
    "SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS",
    "SMB_SENSITIVE_SCAN_PHASES",
    "TEXT_LIKE_CREDENTIAL_EXTENSIONS",
    "get_sensitive_benchmark_profile",
    "get_production_sensitive_scan_phase_sequence",
    "resolve_effective_sensitive_extension",
    "resolve_memory_dump_max_bytes",
    "get_sensitive_phase_definition",
    "get_sensitive_phase_extensions",
    "get_sensitive_phase_max_file_size_bytes",
    "get_sensitive_file_extensions",
    "get_sensitive_file_profile",
]
