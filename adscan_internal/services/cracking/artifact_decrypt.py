"""Open a cracked protected document in memory and review its contents.

After a password-protected document found on a share is cracked, this reopens it
with the recovered password, decrypts it IN MEMORY, and yields the decrypted
content as secret review byte targets so the SAME secret analysis a readable share
document gets runs on the contents. A cracked ``passwords.xlsx`` then yields the
credentials inside it, not just its own password.

The decrypted content never leaves memory: there is no cleartext copy written
beside the original. The protected copy stays on disk as evidence under the
existing retention rules, and this module reads it, decrypts to a buffer, and
discards the buffer when the scan is done.

Three format families, dispatched by the document's recorded protection/format:

* Office (OOXML agile/standard packages and the OLE 97 Word/Excel/PowerPoint
  encryptions) via ``msoffcrypto-tool`` — one ``load_key``/``decrypt`` covers
  every Office protection the share review cracks today.
* PDF via ``pypdf`` — decrypt with the recovered password, then its extracted
  text is the content.
* ZIP via the standard library ``zipfile`` — ZipCrypto members are decrypted
  with the password and each member is reviewed through the normal routing.
  WinZip AES is not decryptable by the standard library; it is declared, never
  silently skipped.

A KeePass database found on a share is handled by its own flow
(``keepass_artifact_service`` + ``PentestShell._process_keepass_artifact``),
which already opens the entries with ``pykeepass`` and sends each one through the
credential store, so it is intentionally NOT handled here.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import secrets
import shutil
import tempfile
import threading
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from adscan_internal.services.office_artifact_service import (
    PROTECTION_EXCEL97,
    PROTECTION_OOXML,
    PROTECTION_PDF,
    PROTECTION_PPT97,
    PROTECTION_WORD97,
)

#: Office protections msoffcrypto can decrypt from the recovered password.
_OFFICE_PROTECTIONS: frozenset[str] = frozenset(
    {PROTECTION_OOXML, PROTECTION_WORD97, PROTECTION_EXCEL97, PROTECTION_PPT97}
)

#: WinZip AES encryption the standard library cannot decrypt.
_ZIP_AES_COMPRESS_TYPE = 99


@dataclass(frozen=True)
class DecryptedTarget:
    """One in-memory piece of decrypted content, ready for secret analysis."""

    content: bytes
    #: A display path for the finding (the original document, or a member path).
    file_path: str
    #: The extension the secret review keys document decoding on (``.xlsx``...).
    file_type: str
    #: True for an opaque binary document (Office/PDF), False for plain text /
    #: a decrypted archive member whose own type decides.
    binary: bool = True


@dataclass
class DecryptedContent:
    """The outcome of decrypting one cracked document for content review."""

    targets: list[DecryptedTarget] = field(default_factory=list)
    #: Non-empty when some or all of the content could not be decrypted for
    #: review (an unsupported encryption, a wrong password, a damaged file).
    unsupported_reason: str = ""


def _ext(path: str) -> str:
    return os.path.splitext(str(path))[1].casefold()


def decrypt_office_bytes(path: str, password: str) -> bytes | None:
    """Decrypt an encrypted Office document to its cleartext bytes, in memory.

    Covers both the OOXML encrypted package (agile/standard) and the OLE 97
    Word/Excel/PowerPoint encryptions. Returns ``None`` when the password is
    wrong or the file cannot be read; never raises.
    """
    try:
        import msoffcrypto  # type: ignore  # pylint: disable=import-error

        with open(path, "rb") as handle:
            office_file = msoffcrypto.OfficeFile(handle)
            office_file.load_key(password=password)
            out = io.BytesIO()
            office_file.decrypt(out)
            return out.getvalue()
    except Exception:  # noqa: BLE001 - a bad password / damaged file is not fatal
        return None


def extract_pdf_text(path: str, password: str) -> str | None:
    """Return the extracted text of a password-protected PDF, in memory.

    Returns ``None`` when the password does not open it or no text could be
    extracted; never raises.
    """
    try:
        from pypdf import PdfReader  # type: ignore  # pylint: disable=import-error

        reader = PdfReader(path)
        if getattr(reader, "is_encrypted", False):
            if reader.decrypt(password) == 0:
                return None
        parts: list[str] = []
        for page in reader.pages:
            text = page.extract_text() or ""
            if text:
                parts.append(text)
        joined = "\n".join(parts).strip()
        return joined or None
    except Exception:  # noqa: BLE001 - pypdf raises a wide family on damaged files
        return None


def iter_zip_members(path: str, password: str) -> Iterator[tuple[str, bytes]]:
    """Yield ``(member_path, bytes)`` for each decryptable ZipCrypto member.

    WinZip AES members (compress type 99) cannot be decrypted by the standard
    library and are skipped; the caller declares them. Directories and empty
    members are skipped. Never raises on one bad member.
    """
    try:
        with zipfile.ZipFile(path) as archive:
            pwd = password.encode("utf-8", errors="replace")
            for info in archive.infolist():
                if info.is_dir() or info.file_size == 0:
                    continue
                if info.compress_type == _ZIP_AES_COMPRESS_TYPE:
                    continue
                try:
                    data = archive.read(info, pwd=pwd)
                except Exception:  # noqa: BLE001 - one bad member never stops the rest
                    continue
                if data:
                    yield info.filename, data
    except Exception:  # noqa: BLE001 - a damaged archive yields nothing
        return


def _zip_has_aes_member(path: str) -> bool:
    try:
        with zipfile.ZipFile(path) as archive:
            return any(
                info.compress_type == _ZIP_AES_COMPRESS_TYPE
                for info in archive.infolist()
            )
    except Exception:  # noqa: BLE001
        return False


def build_decrypted_targets(
    *,
    path: str,
    document_format: str,
    protection: str,
    password: str,
) -> DecryptedContent:
    """Decrypt one cracked document and return its content for secret analysis.

    ``path`` is the retained evidence copy on disk, ``document_format`` the
    extension (``xlsx``, ``pdf``, ``zip`` ...) and ``protection`` the recorded
    protection type. The password is the recovered secret. Content is decrypted
    in memory; nothing is written to disk.
    """
    if not path or not password or not os.path.isfile(path):
        return DecryptedContent(unsupported_reason="")

    fmt = str(document_format or "").strip().lower().lstrip(".")
    original = Path(path).name

    if protection in _OFFICE_PROTECTIONS:
        content = decrypt_office_bytes(path, password)
        if content is None:
            return DecryptedContent(
                unsupported_reason="the recovered password did not open the document"
            )
        return DecryptedContent(
            targets=[
                DecryptedTarget(
                    content=content,
                    file_path=original,
                    file_type=f".{fmt}" if fmt else _ext(path),
                    binary=True,
                )
            ]
        )

    if protection == PROTECTION_PDF or fmt == "pdf":
        text = extract_pdf_text(path, password)
        if not text:
            return DecryptedContent(
                unsupported_reason="the recovered password did not open the document"
            )
        return DecryptedContent(
            targets=[
                DecryptedTarget(
                    content=text.encode("utf-8", errors="replace"),
                    file_path=f"{original}.txt",
                    file_type=".txt",
                    binary=False,
                )
            ]
        )

    if fmt == "zip":
        members = list(iter_zip_members(path, password))
        targets = [
            DecryptedTarget(
                content=data,
                file_path=f"{original}!/{name}",
                file_type=_ext(name) or ".txt",
                binary=bool(_ext(name)),
            )
            for name, data in members
        ]
        reason = ""
        if not targets and _zip_has_aes_member(path):
            reason = "the archive uses WinZip AES, which cannot be opened for review"
        return DecryptedContent(targets=targets, unsupported_reason=reason)

    return DecryptedContent(unsupported_reason="")


#: Review scratch directories currently open in this process (real paths).
_LIVE_SCRATCH_DIRS: set[str] = set()
_LIVE_SCRATCH_LOCK = threading.Lock()


@contextlib.contextmanager
def document_review_scratch(workspace_dir: str | os.PathLike[str] | None):
    """A scratch directory for decrypted plaintext, removed on exit.

    On the Enterprise appliance (``sealing_required()``) it resolves inside the
    memory-backed secret runtime directory the sealing SSOT provides (a
    ``cracking/`` sub-path via ``secret_runtime_path``), so the decrypted content
    never lands on the appliance's disk in clear. Everywhere else it is an
    ordinary temp directory. It is removed on success, on error and on a stop.
    """
    from adscan_core import workspace_runtime_files as runtime_files
    from adscan_core import workspace_sealing as sealing

    token = secrets.token_hex(8)
    directory: str | None = None
    try:
        if workspace_dir and sealing.sealing_required():
            directory = runtime_files.secret_runtime_path(
                workspace_dir, f"cracking/doc-review-{token}"
            )
            os.makedirs(directory, exist_ok=True)
        else:
            directory = tempfile.mkdtemp(prefix="adscan-doc-review-")
        with _LIVE_SCRATCH_LOCK:
            _LIVE_SCRATCH_DIRS.add(os.path.realpath(directory))
        yield directory
    finally:
        if directory:
            with _LIVE_SCRATCH_LOCK:
                _LIVE_SCRATCH_DIRS.discard(os.path.realpath(directory))
            if os.path.isdir(directory):
                shutil.rmtree(directory, ignore_errors=True)


def _in_live_scratch(path: str) -> bool:
    real = os.path.realpath(path)
    with _LIVE_SCRATCH_LOCK:
        live = tuple(_LIVE_SCRATCH_DIRS)
    return any(real == d or real.startswith(d.rstrip(os.sep) + os.sep) for d in live)


#: Where a protected member taken out of a review scratch is kept: inside the
#: domain's cracking store, which the sealing SSOT keeps in memory (sealed) on the
#: appliance and which is part of the workspace everywhere else.
PROTECTED_MEMBERS_SUBDIR = ("cracking", "protected_members")


def persist_if_in_review_scratch(
    path: str,
    *,
    workspace_dir: str | os.PathLike[str] | None,
    domain: str,
) -> str:
    """A path to ``path`` that outlives the review scratch it may sit in.

    A protected file extracted into :func:`document_review_scratch` (a member of
    a cracked archive) is removed when the review ends, but a crack handed to a
    background job settles later and reopens the document to review its
    contents. Such a file is copied into the domain's own cracking store first
    (resolved through the sealing SSOT, so it stays sealed on the appliance) and
    the copy's path is returned. Any other path is returned unchanged.
    """
    if not path or not workspace_dir or not domain or not _in_live_scratch(path):
        return path
    from adscan_core import workspace_runtime_files as runtime_files

    with open(path, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()[:12]
    name = "".join(
        ch for ch in Path(path).name if ch.isalnum() or ch in ("_", "-", ".")
    ).lstrip(".") or "member"
    relative = "/".join(("domains", domain, *PROTECTED_MEMBERS_SUBDIR, f"{digest}_{name}"))
    destination = runtime_files.secret_runtime_path(workspace_dir, relative)
    os.makedirs(os.path.dirname(destination), exist_ok=True)
    shutil.copyfile(path, destination)
    return destination


#: EKU OID that makes a certificate usable for Kerberos PKINIT (TLS client auth).
_EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
#: The Smartcard Logon / PKINIT EKUs that also enable client authentication.
_EKU_PKINIT = frozenset(
    {"1.3.6.1.4.1.311.20.2.2", "1.3.6.1.5.2.3.4", "2.5.29.37.0"}
)


@dataclass(frozen=True)
class PfxDescription:
    """What a recovered PKCS#12 (PFX) bundle contains, for an artefact finding."""

    subject: str = ""
    issuer: str = ""
    eku_oids: tuple[str, ...] = ()
    has_private_key: bool = False
    #: True when an EKU makes the certificate usable for Kerberos PKINIT.
    client_auth: bool = False


def describe_pfx(path: str, password: str) -> PfxDescription | None:
    """Parse a recovered PFX and describe its certificate for an artefact finding.

    Returns the subject, issuer, EKU OIDs, whether a private key is present and
    whether an EKU enables Kerberos PKINIT (client authentication). Returns
    ``None`` when the bundle cannot be opened; never raises.
    """
    try:
        from cryptography.hazmat.primitives.serialization import pkcs12
        from cryptography import x509

        with open(path, "rb") as handle:
            key, cert, _extra = pkcs12.load_key_and_certificates(
                handle.read(), (password or "").encode("utf-8", errors="replace")
            )
        if cert is None:
            return PfxDescription(has_private_key=key is not None)
        oids: list[str] = []
        try:
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            oids = [usage.dotted_string for usage in eku]
        except x509.ExtensionNotFound:
            oids = []
        client_auth = (
            _EKU_CLIENT_AUTH in oids
            or bool(_EKU_PKINIT.intersection(oids))
            or not oids  # no EKU restriction = usable for any purpose
        )
        return PfxDescription(
            subject=cert.subject.rfc4514_string(),
            issuer=cert.issuer.rfc4514_string(),
            eku_oids=tuple(oids),
            has_private_key=key is not None,
            client_auth=client_auth,
        )
    except Exception:  # noqa: BLE001 - a bad password / damaged bundle is not fatal
        return None


def _safe_name(file_path: str, index: int) -> str:
    """A flat, safe filename for one decrypted target, keeping its extension.

    The decrypted content is scanned by path (the engine opens Office documents
    only from a real file), so each target needs its own file. A zip member path
    (``doc.zip!/dir/secret.txt``) is flattened and every path separator removed so
    nothing escapes the scratch directory.
    """
    base = str(file_path or "").replace("!/", "__").replace("/", "__").replace("\\", "__")
    base = base.strip().strip(".") or f"content_{index}"
    name, ext = os.path.splitext(base)
    name = "".join(ch for ch in name if ch.isalnum() or ch in ("_", "-", ".")) or f"content_{index}"
    return f"{index:03d}_{name}{ext}"


def write_decrypted_targets_to_dir(
    targets: list[DecryptedTarget],
    directory: str,
) -> list[str]:
    """Write decrypted targets to ``directory`` for a path-based scan.

    Returns the written file paths. The caller owns ``directory`` and removes it
    as soon as the scan ends, so the decrypted content is never persisted beside
    the original.
    """
    written: list[str] = []
    for index, target in enumerate(targets):
        destination = os.path.join(directory, _safe_name(target.file_path, index))
        with open(destination, "wb") as handle:
            handle.write(target.content)
        written.append(destination)
    return written


__all__ = [
    "DecryptedContent",
    "DecryptedTarget",
    "PfxDescription",
    "build_decrypted_targets",
    "decrypt_office_bytes",
    "describe_pfx",
    "document_review_scratch",
    "extract_pdf_text",
    "iter_zip_members",
    "persist_if_in_review_scratch",
    "write_decrypted_targets_to_dir",
]
