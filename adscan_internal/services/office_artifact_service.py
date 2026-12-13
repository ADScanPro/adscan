"""Password-protected documents: the one detector.

Detection (:func:`classify_document_container`) is the single answer to "is this
document protected with a password, damaged, or readable?" for every ADscan path
that meets a document: the share review's document phase, the artifact phases,
the file analyzer and archive contents. It reads only the container's own
structure, never the content:

* **protected**: an OOXML file (docx, xlsx, pptx and their macro variants) that is
  a compound file holding ``EncryptionInfo`` and ``EncryptedPackage`` (how Office
  stores an encrypted package); an OpenDocument file whose manifest carries
  ``encryption-data``; a Word 97-2003 document whose file header has
  ``fEncrypted`` set; an Excel 97-2003 workbook whose globals carry a
  ``FILEPASS`` record; a PowerPoint 97-2003 file with an ``EncryptedSummary``
  stream; a PDF that needs a password to open (one that opens without a password
  and only restricts printing or editing is readable, so it is not protected);
* **damaged**: a zip container without a readable central directory, a compound
  file whose sectors run past the end of the file, a PDF without its end marker.

A file whose type cannot be placed is never judged. The earlier check (a file
that is not a valid zip is encrypted) called every truncated docx and every plain
Word 97 or Excel 97 file encrypted, and it read only the first 4 KB, so any docx
above that size counted as encrypted as well.

Cracking is not done here. the hash is read in-process and cracking
cracking job cracks it (hashcat on Linux, John as the Windows CPU fallback,
bounded by the policy's cracking effort), for the protections the extractor
handles (:data:`CRACKABLE_PROTECTIONS`); see
``share_document_readability.office_recovery_hooks``. A recovered password feeds
the credential pipeline at the drain; opening the document with it and
reviewing its contents is not done yet, so a cracked document's contents stay
unreviewed.
"""

from __future__ import annotations

import io
import os
import struct
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from adscan_internal.services.base_service import BaseService


_OFFICE_ENCRYPTED_EXTENSIONS: frozenset[str] = frozenset({
    ".xlsx", ".xlsm", ".xls",
    ".docx", ".doc",
    ".pptx", ".ppt",
})

#: What the container check says about a document.
CONTAINER_PROTECTED = "protected"
CONTAINER_DAMAGED = "damaged"

#: Protection types, recorded so the right recovery step can be chosen.
PROTECTION_OOXML = "ooxml_encrypted_package"
PROTECTION_ODF = "odf_encrypted"
PROTECTION_WORD97 = "word97_encrypted"
PROTECTION_WORD97_XOR = "word97_xor_obfuscated"
PROTECTION_EXCEL97 = "excel97_encrypted"
PROTECTION_EXCEL97_XOR = "excel97_xor_obfuscated"
PROTECTION_PPT97 = "powerpoint97_encrypted"
PROTECTION_PDF = "pdf_user_password"

#: Protections the in-process extractor turns into a crackable hash. XOR obfuscation (Office 95
#: era) has no hash to extract; OpenDocument and PDF use other converters, which
#: ADscan does not run yet.
CRACKABLE_PROTECTIONS: frozenset[str] = frozenset(
    {PROTECTION_OOXML, PROTECTION_WORD97, PROTECTION_EXCEL97, PROTECTION_PPT97}
)

#: Document suffixes the detector judges, with the container each must be.
_ZIP_SUFFIXES = frozenset(
    {".docx", ".docm", ".dotx", ".xlsx", ".xlsm", ".xltx", ".pptx", ".pptm", ".potx",
     ".odt", ".ods", ".odp", ".odg"}
)
_OOXML_SUFFIXES = frozenset(
    {".docx", ".docm", ".dotx", ".xlsx", ".xlsm", ".xltx", ".pptx", ".pptm", ".potx"}
)
_OLE_SUFFIXES = frozenset({".doc", ".dot", ".xls", ".xlt", ".ppt", ".pot"})
_PDF_SUFFIXES = frozenset({".pdf"})
DOCUMENT_SUFFIXES = _ZIP_SUFFIXES | _OLE_SUFFIXES | _PDF_SUFFIXES

_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ZIP_MAGIC = b"PK\x03\x04"
_EMPTY_ZIP_MAGIC = b"PK\x05\x06"
_PDF_MAGIC = b"%PDF"

#: How far into a PDF's tail the end marker is looked for. Writers may append a
#: few bytes of padding after ``%%EOF``.
_PDF_TAIL_BYTES = 2048
#: Bytes of a PDF scanned per read for an ``/Encrypt`` entry before pypdf is asked
#: whether an empty password opens it. A trailer sits at the end, and a
#: cross-reference stream may sit anywhere, so the file is streamed in chunks.
_PDF_SCAN_CHUNK = 1024 * 1024

#: Upper bound on the compound-file sectors read to walk the directory. A real
#: document's directory is a handful of sectors; a file that needs more is
#: either huge or crafted, and is left unjudged.
_MAX_DIRECTORY_SECTORS = 4096
#: Upper bound on FAT sectors loaded (each maps 128 sectors of 512 bytes, so
#: this covers files up to about 1 GB).
_MAX_FAT_SECTORS = 16384


@dataclass(frozen=True)
class DocumentContainerVerdict:
    """A document the container check could place as protected or damaged."""

    state: str
    protection: str = ""
    format: str = ""
    size: int = 0

    @property
    def protected(self) -> bool:
        return self.state == CONTAINER_PROTECTED

    @property
    def crackable(self) -> bool:
        return self.protection in CRACKABLE_PROTECTIONS


def _suffix(path: str) -> str:
    return os.path.splitext(str(path))[1].casefold()


def _read_head(handle: Any, size: int) -> bytes:
    handle.seek(0)
    return handle.read(size)


class _CompoundFile:
    """The minimum of a compound file (MS-CFB) needed to list streams and read a stream's head.

    Raises :class:`ValueError` when the structure points past the end of the
    file (a cut copy) and :class:`OverflowError` when it is larger than the
    bounds above (left unjudged).
    """

    def __init__(self, handle: Any, file_size: int, *, partial: bool = False) -> None:
        self._fh = handle
        self._file_size = file_size
        header = _read_head(handle, 512)
        if len(header) < 512 or header[:8] != _OLE_MAGIC:
            raise ValueError("compound file header incomplete")
        sector_shift = struct.unpack_from("<H", header, 0x1E)[0]
        if sector_shift not in (9, 12):
            raise ValueError("compound file sector size invalid")
        self.sector_size = 1 << sector_shift
        num_fat = struct.unpack_from("<I", header, 0x2C)[0]
        self._first_dir = struct.unpack_from("<I", header, 0x30)[0]
        self._mini_sector_size = 1 << struct.unpack_from("<H", header, 0x20)[0]
        self._mini_cutoff = struct.unpack_from("<I", header, 0x38)[0]
        self._first_minifat = struct.unpack_from("<I", header, 0x3C)[0]
        self._num_minifat = struct.unpack_from("<I", header, 0x40)[0]
        self._minifat: list[int] | None = None
        first_difat = struct.unpack_from("<I", header, 0x44)[0]
        num_difat = struct.unpack_from("<I", header, 0x48)[0]
        if num_fat > _MAX_FAT_SECTORS:
            raise OverflowError("compound file allocation table too large")
        fat_sectors = [
            s for s in struct.unpack_from("<109I", header, 0x4C) if s < 0xFFFFFFFA
        ]
        next_difat = first_difat
        per_difat = self.sector_size // 4 - 1
        for _ in range(min(num_difat, _MAX_FAT_SECTORS)):
            if next_difat >= 0xFFFFFFFA:
                break
            block = self._sector(next_difat)
            values = struct.unpack_from(f"<{per_difat + 1}I", block, 0)
            fat_sectors.extend(v for v in values[:per_difat] if v < 0xFFFFFFFA)
            next_difat = values[per_difat]
        fat_sectors = fat_sectors[:num_fat]
        self._fat: list[int] = []
        for sector in fat_sectors:
            block = self._sector(sector)
            self._fat.extend(struct.unpack_from(f"<{self.sector_size // 4}I", block, 0))
        # A copy cut short still has its allocation table when that sits early
        # in the file; the sectors it marks in use must all exist.
        last_used = -1
        for index in range(len(self._fat) - 1, -1, -1):
            if self._fat[index] != 0xFFFFFFFF:
                last_used = index
                break
        if (
            not partial
            and last_used >= 0
            and (last_used + 2) * self.sector_size > file_size
        ):
            raise ValueError("compound file shorter than its allocation table")

    def _sector(self, index: int) -> bytes:
        offset = (index + 1) * self.sector_size
        if offset + self.sector_size > self._file_size:
            raise ValueError("compound file sector past the end of the file")
        self._fh.seek(offset)
        return self._fh.read(self.sector_size)

    def _chain(self, start: int, limit: int) -> Iterable[int]:
        sector = start
        for _ in range(limit):
            if sector >= 0xFFFFFFFA:
                return
            if sector >= len(self._fat):
                raise ValueError("compound file chain past the allocation table")
            yield sector
            sector = self._fat[sector]
        raise OverflowError("compound file chain too long")

    def streams(self) -> dict[str, tuple[int, int]]:
        """Stream name -> (start sector, size), for every stream of the directory."""
        entries: dict[str, tuple[int, int]] = {}
        for sector in self._chain(self._first_dir, _MAX_DIRECTORY_SECTORS):
            block = self._sector(sector)
            for offset in range(0, self.sector_size, 128):
                raw = block[offset : offset + 128]
                name_len = struct.unpack_from("<H", raw, 0x40)[0]
                kind = raw[0x42]
                if kind not in (1, 2, 5) or not 2 <= name_len <= 64:
                    continue
                name = raw[: name_len - 2].decode("utf-16-le", errors="replace")
                start = struct.unpack_from("<I", raw, 0x74)[0]
                size = struct.unpack_from("<I", raw, 0x78)[0]
                entries[name] = (start, size)
        return entries

    def read_stream(self, name: str, max_bytes: int) -> bytes | None:
        """The first ``max_bytes`` of stream ``name`` (mini stream included), or ``None``.

        Used by the in-process hash extractors, which need small streams
        (``EncryptionInfo``, a Word table stream head) that live in the mini
        stream. Bounded by ``max_bytes``, never by the stream's own size.
        """
        entries = self.streams()
        if name not in entries:
            return None
        start, size = entries[name]
        want = min(size, max_bytes)
        if want <= 0:
            return b""
        if size < self._mini_cutoff:
            root = entries.get("Root Entry")
            if root is None:
                raise ValueError("compound file has no root entry")
            minifat = self._load_minifat()
            mini_stream = self._read_chain(root[0], root[1])
            out = bytearray()
            sector = start
            for _ in range(want // self._mini_sector_size + 2):
                if sector >= 0xFFFFFFFA or len(out) >= want:
                    break
                offset = sector * self._mini_sector_size
                if offset + self._mini_sector_size > len(mini_stream):
                    raise ValueError("mini stream sector past the root stream")
                out.extend(mini_stream[offset : offset + self._mini_sector_size])
                if sector >= len(minifat):
                    raise ValueError("mini stream chain past the mini allocation table")
                sector = minifat[sector]
            return bytes(out[:want])
        return self._read_chain(start, want)

    def _read_chain(self, start: int, want: int) -> bytes:
        out = bytearray()
        limit = self._file_size // self.sector_size + 2
        for sector in self._chain(start, limit):
            out.extend(self._sector(sector))
            if len(out) >= want:
                break
        return bytes(out[:want])

    def _load_minifat(self) -> list[int]:
        if self._minifat is None:
            values: list[int] = []
            if self._first_minifat < 0xFFFFFFFA:
                for sector in self._chain(self._first_minifat, max(1, self._num_minifat) + 1):
                    values.extend(
                        struct.unpack_from(f"<{self.sector_size // 4}I", self._sector(sector), 0)
                    )
            self._minifat = values
        return self._minifat

    def stream_head(self, start: int, size: int, want: int) -> bytes:
        """The first ``want`` bytes of a regular (not mini) stream, or ``b""``."""
        if size < 4096:  # held in the mini stream; not needed for the checks here
            return b""
        out = bytearray()
        for sector in self._chain(start, max(1, want // self.sector_size + 2)):
            out.extend(self._sector(sector))
            if len(out) >= want:
                break
        return bytes(out[:want])


def _classify_ole(
    handle: Any, size: int, suffix: str, *, partial: bool = False
) -> tuple[str, str] | None:
    try:
        cfb = _CompoundFile(handle, size, partial=partial)
        streams = cfb.streams()
    except OverflowError:
        return None
    except (ValueError, struct.error, IndexError):
        return CONTAINER_DAMAGED, ""
    if "EncryptedPackage" in streams and "EncryptionInfo" in streams:
        return CONTAINER_PROTECTED, PROTECTION_OOXML
    if suffix in _OOXML_SUFFIXES:
        # An OOXML name on a compound file without an encrypted package is not a
        # package Office can open as such; leave it to the scanner.
        return None
    try:
        if "WordDocument" in streams:
            start, length = streams["WordDocument"]
            fib = cfb.stream_head(start, length, 32)
            if len(fib) >= 12 and struct.unpack_from("<H", fib, 0)[0] == 0xA5EC:
                flags = struct.unpack_from("<H", fib, 0x0A)[0]
                if flags & 0x0100:
                    return CONTAINER_PROTECTED, (
                        PROTECTION_WORD97_XOR if flags & 0x8000 else PROTECTION_WORD97
                    )
            return None
        for name in ("Workbook", "Book"):
            if name in streams:
                start, length = streams[name]
                head = cfb.stream_head(start, length, 4096)
                offset = 0
                # Walk the first records of the workbook globals: FILEPASS
                # (0x002F) follows BOF when the workbook is protected.
                for _ in range(64):
                    if offset + 4 > len(head):
                        break
                    record, rec_len = struct.unpack_from("<HH", head, offset)
                    if record == 0x002F:
                        # wEncryptionType: 0 is XOR obfuscation, 1 is RC4 or CryptoAPI.
                        kind = (
                            struct.unpack_from("<H", head, offset + 4)[0]
                            if offset + 6 <= len(head)
                            else 1
                        )
                        return CONTAINER_PROTECTED, (
                            PROTECTION_EXCEL97_XOR if kind == 0 else PROTECTION_EXCEL97
                        )
                    if record == 0x000A:  # EOF of the globals
                        break
                    offset += 4 + rec_len
                return None
        if "EncryptedSummary" in streams and "PowerPoint Document" in streams:
            return CONTAINER_PROTECTED, PROTECTION_PPT97
    except OverflowError:
        return None
    except (ValueError, struct.error, IndexError):
        return CONTAINER_DAMAGED, ""
    return None


def _classify_zip(source: Any, suffix: str) -> tuple[str, str] | None:
    try:
        with zipfile.ZipFile(source) as archive:
            names = set(archive.namelist())
            if "META-INF/manifest.xml" in names and suffix not in _OOXML_SUFFIXES:
                with archive.open("META-INF/manifest.xml") as handle:
                    manifest = handle.read(1024 * 1024)
                if b"encryption-data" in manifest:
                    return CONTAINER_PROTECTED, PROTECTION_ODF
    except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, KeyError, OSError):
        return CONTAINER_DAMAGED, ""
    except (ValueError, NotImplementedError, RuntimeError):
        return None
    return None


def _pdf_needs_password(source: Any) -> bool | None:
    """True when an empty password does not open the PDF; None when unknown."""
    try:
        from pypdf import PdfReader  # noqa: PLC0415 - only for PDFs that declare encryption
    except ImportError:
        return None
    try:
        reader = PdfReader(source, strict=False)
        if not reader.is_encrypted:
            return False
        return not bool(reader.decrypt(""))
    except Exception as exc:  # noqa: BLE001 - an unparseable PDF stays unjudged here
        message = str(exc).lower()
        if "password" in message or "decrypt" in message:
            return True
        return None


def _classify_pdf(handle: Any, size: int) -> tuple[str, str] | None:
    handle.seek(max(0, size - _PDF_TAIL_BYTES))
    tail = handle.read(_PDF_TAIL_BYTES)
    if b"%%EOF" not in tail:
        return CONTAINER_DAMAGED, ""
    handle.seek(0)
    carry = b""
    declares_encryption = False
    while True:
        chunk = handle.read(_PDF_SCAN_CHUNK)
        if not chunk:
            break
        if b"/Encrypt" in carry + chunk:
            declares_encryption = True
            break
        carry = chunk[-16:]
    if not declares_encryption:
        return None
    handle.seek(0)
    if _pdf_needs_password(handle):
        return CONTAINER_PROTECTED, PROTECTION_PDF
    return None


def _classify_handle(
    handle: Any, size: int, suffix: str, *, partial: bool = False
) -> tuple[str, str] | None:
    """The verdict for an open binary handle; ``suffix`` empty means judge by magic only.

    ``partial`` is for the head of a larger file: a compound file is then judged
    from the streams its head lists and is never called damaged for ending early,
    and a zip or PDF (whose directory sits at the end) is not judged at all.
    """
    magic = _read_head(handle, 8)
    if size == 0:
        return (CONTAINER_DAMAGED, "") if suffix else None
    if magic.startswith(_OLE_MAGIC[:4]):
        if magic != _OLE_MAGIC:
            return CONTAINER_DAMAGED, ""
        verdict = _classify_ole(handle, size, suffix, partial=partial)
        if partial and verdict is not None and verdict[0] == CONTAINER_DAMAGED:
            return None
        return verdict
    if partial:
        return None
    if magic.startswith((_ZIP_MAGIC, _EMPTY_ZIP_MAGIC)) and (
        not suffix or suffix in _ZIP_SUFFIXES
    ):
        handle.seek(0)
        return _classify_zip(handle, suffix)
    if magic.startswith(_PDF_MAGIC) and (not suffix or suffix in _PDF_SUFFIXES):
        return _classify_pdf(handle, size)
    return None


def classify_document_container(
    path: str | os.PathLike[str],
) -> DocumentContainerVerdict | None:
    """Whether a document is protected with a password or damaged, from its container.

    Returns:
        ``None`` when the document is readable or its type cannot be placed (never
        judged), otherwise a :class:`DocumentContainerVerdict`. Never raises.
    """
    text = os.fspath(path)
    suffix = _suffix(text)
    if suffix not in DOCUMENT_SUFFIXES:
        return None
    try:
        size = os.path.getsize(text)
        with open(text, "rb") as handle:
            verdict = _classify_handle(handle, size, suffix)
    except OSError:
        return None
    if verdict is None:
        return None
    state, protection = verdict
    return DocumentContainerVerdict(
        state=state, protection=protection, format=suffix.lstrip("."), size=int(size)
    )


def classify_document_bytes(
    file_bytes: bytes, *, suffix: str = "", partial: bool = False
) -> DocumentContainerVerdict | None:
    """:func:`classify_document_container` for a document already held in memory.

    Pass ``partial=True`` when ``file_bytes`` is only the head of the file.
    """
    if not file_bytes:
        return None
    normalized = str(suffix or "").casefold()
    if normalized and not normalized.startswith("."):
        normalized = f".{normalized}"
    if normalized and normalized not in DOCUMENT_SUFFIXES:
        return None
    try:
        verdict = _classify_handle(
            io.BytesIO(file_bytes), len(file_bytes), normalized, partial=partial
        )
    except Exception:  # noqa: BLE001 - a document the check cannot read stays unjudged
        return None
    if verdict is None:
        return None
    state, protection = verdict
    return DocumentContainerVerdict(
        state=state,
        protection=protection,
        format=normalized.lstrip("."),
        size=len(file_bytes),
    )


class OfficeArtifactService(BaseService):
    """The detector's entry points for callers that hold a path or the bytes.

    Cracking is not done here: a protected Office file's hash is extracted with
    read in-process and handed to the crack lane
    (``share_document_readability.office_recovery_hooks``).
    """

    @staticmethod
    def is_encrypted_bytes(
        file_bytes: bytes, *, suffix: str = "", partial: bool = False
    ) -> bool:
        """Return True when ``file_bytes`` are a document protected with a password.

        Delegates to :func:`classify_document_bytes`, the one detector. Pass the
        file's suffix when it is known so an OOXML name on a plain compound file
        is not judged by its magic alone.
        """
        verdict = classify_document_bytes(file_bytes, suffix=suffix, partial=partial)
        return bool(verdict and verdict.protected)

    @staticmethod
    def is_encrypted_path(file_path: str) -> bool:
        """Return True when the file at ``file_path`` is protected with a password."""
        verdict = classify_document_container(file_path)
        return bool(verdict and verdict.protected)

    @staticmethod
    def is_office_extension(path: str) -> bool:
        """Return True when the path has a tracked Office extension."""
        return Path(path).suffix.lower() in _OFFICE_ENCRYPTED_EXTENSIONS


OFFICE_ENCRYPTED_EXTENSIONS = _OFFICE_ENCRYPTED_EXTENSIONS

__all__ = [
    "CONTAINER_DAMAGED",
    "CONTAINER_PROTECTED",
    "CRACKABLE_PROTECTIONS",
    "DOCUMENT_SUFFIXES",
    "DocumentContainerVerdict",
    "OFFICE_ENCRYPTED_EXTENSIONS",
    "OfficeArtifactService",
    "PROTECTION_EXCEL97",
    "PROTECTION_EXCEL97_XOR",
    "PROTECTION_ODF",
    "PROTECTION_OOXML",
    "PROTECTION_PDF",
    "PROTECTION_PPT97",
    "PROTECTION_WORD97",
    "PROTECTION_WORD97_XOR",
    "classify_document_bytes",
    "classify_document_container",
]
