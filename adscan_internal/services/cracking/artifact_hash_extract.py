"""Crackable hashes of protected files, extracted in-process (no ``*2john`` script).

A password-protected file found during a review (an Office document, a KeePass
database, a PDF, a ZIP archive, an Ansible Vault, a PKCS#12 bundle) is cracked
offline from a short "hash" line: the salt, verifier and parameters the file
carries. John the Ripper ships one converter per format (``office2john.py``,
``keepass2john``, ``pdf2john.py``, ``zip2john``, ``ansible2john.py``,
``pfx2john.py``) that prints that line. ADscan used to run those converters as
child processes, which tied extraction to a Python or a John build being present
next to the engine (absent on Windows, and on a frozen PRO binary the engine's
own interpreter is not a Python at all).

This module reads the same fields directly, with the libraries the engine already
ships (the engine's compound-file reader, ``pykeepass``'s header construct,
``pypdf``, ``zipfile``, ``asn1crypto``) and returns the line each converter
prints, byte for byte, so both crackers keep loading it. The converters remain
only as the test oracle (``tests/unit/services/cracking/test_artifact_hash_extract.py``).

Every function takes a local path, never raises on a damaged or unsupported file
(it returns ``None`` / an empty list), and reads a bounded amount of the file.

What is deliberately not reproduced:

* the ``:::<summary words>::<path>`` GECOS fields ``office2john`` appends to the
  Office 97-2003 lines (document properties John's single mode may use as
  candidates); the crackable token is identical and the line ends after it;
* the brute-force scan ``office2john`` falls back to for a PowerPoint 97 file
  whose persist directory it cannot follow, and its Access / OneNote heuristics;
* KeePass 1.x (``.kdb``) and 7-Zip archives: no in-process reader yet, so they
  yield no hash (the caller declares the file not recovered).
"""

from __future__ import annotations

import base64
import binascii
import os
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree

from adscan_internal.services.cracking import hash_kind

#: Largest stream or file region read to build one hash. A real verifier sits in
#: the first kilobytes; a PowerPoint 97 persist directory can sit deeper.
_MAX_STREAM_BYTES = 16 * 1024 * 1024
#: Largest encrypted ZIP entry inlined into a hash line (the crackers verify the
#: password against the full entry data).
_MAX_ZIP_ENTRY_BYTES = 4 * 1024 * 1024
#: Largest Ansible Vault or PKCS#12 file read whole.
_MAX_SMALL_FILE_BYTES = 8 * 1024 * 1024

FORMAT_OFFICE = "office"
FORMAT_KEEPASS = "keepass"
FORMAT_PDF = "pdf"
FORMAT_ZIP = "zip"
FORMAT_ANSIBLE = "ansible"
FORMAT_PFX = "pfx"

#: John formats of the families hashcat has no mode for.
_JOHN_ONLY_FORMATS: dict[str, str] = {"pfx": "pfx"}


@dataclass(frozen=True)
class ExtractedHash:
    """One crackable line of a protected file."""

    family: str
    line: str
    token: str
    hashcat_mode: str | None
    john_only_format: str | None = None

    @property
    def john_format(self) -> str | None:
        """The John ``--format`` for this hash, from the hash-kind registry."""
        if self.hashcat_mode:
            kind = hash_kind.kind_for_hashcat_mode(self.hashcat_mode)
            if kind is not None:
                return hash_kind.john_format_for(kind)
        return self.john_only_format


def _hex(data: bytes) -> str:
    return binascii.hexlify(data).decode("ascii")


# ---------------------------------------------------------------- Office ----


def _office_mode(token: str) -> str | None:
    from adscan_internal.services.cracking.office_hash_shapes import (
        office_hashcat_mode,
    )

    return office_hashcat_mode(token)


def _office_hash(name: str, token: str) -> ExtractedHash:
    return ExtractedHash(FORMAT_OFFICE, f"{name}:{token}", token, _office_mode(token))


def _cryptoapi_header(data: bytes, offset: int) -> tuple[int, bytes, bytes, bytes, int]:
    """Parse an RC4 CryptoAPI / Standard header + verifier starting at the header length.

    Returns ``(key_size, salt, verifier, verifier_hash, end_offset)``.
    """
    header_length = struct.unpack_from("<I", data, offset)[0]
    offset += 4
    key_size = struct.unpack_from("<I", data, offset + 16)[0]
    offset += header_length
    salt_size = struct.unpack_from("<I", data, offset)[0]
    offset += 4
    if salt_size != 16:
        raise ValueError("unexpected salt size")
    salt = data[offset : offset + 16]
    offset += 16
    verifier = data[offset : offset + 16]
    offset += 16
    hash_size = struct.unpack_from("<I", data, offset)[0]
    offset += 4
    verifier_hash = data[offset : offset + hash_size]
    offset += hash_size
    if len(verifier_hash) != hash_size:
        raise ValueError("verifier hash cut short")
    return key_size, salt, verifier, verifier_hash, offset


def _office_new(name: str, info: bytes) -> ExtractedHash | None:
    major, minor, flags = struct.unpack_from("<hhI", info, 0)
    if flags == 16:  # fExternal: an external cryptographic provider
        return None
    if major == 4 and minor == 4:
        if flags != 0x40:
            return None
        xml = info[8:]
        if b"<!DOCTYPE" in xml or b"<!ENTITY" in xml:
            return None
        root = ElementTree.fromstring(xml)
        tag = "{http://schemas.microsoft.com/office/2006/keyEncryptor/password}encryptedKey"
        for node in root.iter(tag):
            attrs = node.attrib
            algorithm = attrs.get("hashAlgorithm")
            version = {"SHA1": 2010, "SHA512": 2013}.get(str(algorithm))
            if version is None or "AES" not in str(attrs.get("cipherAlgorithm", "")):
                return None
            salt = base64.decodebytes(attrs["saltValue"].encode())
            hash_input = base64.decodebytes(attrs["encryptedVerifierHashInput"].encode())
            hash_value = base64.decodebytes(attrs["encryptedVerifierHashValue"].encode())
            token = (
                f"$office$*{version}*{int(attrs['spinCount'])}*{int(attrs['keyBits'])}"
                f"*{int(attrs['saltSize'])}*{_hex(salt)}*{_hex(hash_input)}*{_hex(hash_value)[:64]}"
            )
            return _office_hash(name, token)
        return None
    key_size, salt, verifier, verifier_hash, _ = _cryptoapi_header(info, 8)
    token = (
        f"$office$*2007*{len(verifier_hash)}*{key_size}*16*{_hex(salt)}"
        f"*{_hex(verifier)}*{_hex(verifier_hash)[:64]}"
    )
    return _office_hash(name, token)


def _rc4_cryptoapi_type(key_size: int, *, container: str) -> int | None:
    """``$oldoffice$`` type for an RC4 CryptoAPI key size, as ``office2john`` assigns it."""
    if container == "excel":
        return 3 if key_size == 40 else 4
    if key_size == 128:
        return 4
    if key_size == 40 or (key_size == 0 and container == "powerpoint"):
        return 3
    if key_size == 56 and container == "word":
        return 5
    return None


def _oldoffice_token(kind: int, salt: bytes, verifier: bytes, verifier_hash: bytes, extra: bytes = b"") -> str:
    token = f"$oldoffice${kind}*{_hex(salt)}*{_hex(verifier)}*{_hex(verifier_hash)}"
    if extra:
        token += f"*{_hex(extra)}"
    return token


def _office_excel97(name: str, workbook: bytes) -> ExtractedHash | None:
    offset = 0
    while offset + 4 <= len(workbook):
        record, length = struct.unpack_from("<HH", workbook, offset)
        data = workbook[offset + 4 : offset + 4 + length]
        offset += 4 + length
        if record != 0x002F:
            continue
        if length == 4 or data[:2] == b"\x00\x00":
            return None  # XOR obfuscation: no crackable verifier
        if data[:6] == b"\x01\x00\x01\x00\x01\x00":
            body = data[6:]
            return _office_hash(
                name, _oldoffice_token(0, body[:16], body[16:32], body[32:48])
            )
        if data[:4] in (b"\x01\x00\x02\x00", b"\x01\x00\x03\x00", b"\x01\x00\x04\x00"):
            key_size, salt, verifier, verifier_hash, _ = _cryptoapi_header(data, 10)
            kind = _rc4_cryptoapi_type(key_size, container="excel")
            if kind is None or len(verifier_hash) != 20:
                return None
            extra = workbook[1024:1056] if kind == 3 else b""
            return _office_hash(name, _oldoffice_token(kind, salt, verifier, verifier_hash, extra))
        return None
    return None


def _office_word97(name: str, cfb, fib: bytes) -> ExtractedHash | None:
    if len(fib) < 12 or fib[:2] != b"\xec\xa5":
        return None
    flags = fib[11]
    if not flags & 1 or flags & 128:
        return None  # not encrypted, or XOR obfuscation
    table = cfb.read_stream("1Table" if flags & 2 else "0Table", 1024)
    if not table or len(table) < 4:
        return None
    major, minor = struct.unpack_from("<hh", table, 0)
    if major == 1 or minor == 1:
        body = table[4:52]
        return _office_hash(
            name, _oldoffice_token(1, body[:16], body[16:32], body[32:48])
        )
    if major >= 2 and minor == 2:
        key_size, salt, verifier, verifier_hash, end = _cryptoapi_header(table, 8)
        kind = _rc4_cryptoapi_type(key_size, container="word")
        if kind is None or len(verifier_hash) != 20:
            return None
        extra = table[512:544] if kind == 3 and end < 512 else b""
        token = _oldoffice_token(kind, salt, verifier, verifier_hash, extra)
        return _office_hash(name, token)
    return None


def _office_ppt97(name: str, cfb) -> ExtractedHash | None:
    current = cfb.read_stream("Current User", 64)
    document = cfb.read_stream("PowerPoint Document", _MAX_STREAM_BYTES)
    if not current or not document or len(current) < 20:
        return None
    edit_offset = struct.unpack_from("<I", current, 16)[0]
    pos = edit_offset
    rec_type, rec_len = struct.unpack_from("<hI", document, pos + 2)
    if rec_len != 32 or rec_type != 0x0FF5:
        return None
    persist_dir = struct.unpack_from("<I", document, pos + 8 + 12)[0]
    session_ref = struct.unpack_from("<h", document, pos + 8 + 28)[0]
    pos = persist_dir + 8 + 4
    persist_offset = None
    for _ in range(max(0, session_ref)):
        if pos + 4 > len(document):
            return None
        persist_offset = struct.unpack_from("<I", document, pos)[0]
        pos += 4
    if persist_offset is None:
        return None
    pos = persist_offset + 8
    major, minor = struct.unpack_from("<hh", document, pos)
    if not (major >= 2 and minor == 2):
        return None
    key_size, salt, verifier, verifier_hash, _ = _cryptoapi_header(document, pos + 8)
    kind = _rc4_cryptoapi_type(key_size, container="powerpoint")
    if kind is None or len(verifier_hash) != 20:
        return None
    extra = document[:32] if kind == 3 else b""
    return _office_hash(name, _oldoffice_token(kind, salt, verifier, verifier_hash, extra))


def extract_office_hash(path: str) -> ExtractedHash | None:
    """The ``office2john`` line of an encrypted Office file, or ``None``."""
    from adscan_internal.services.office_artifact_service import _CompoundFile

    name = os.path.basename(path)
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as handle:
            cfb = _CompoundFile(handle, size)
            streams = cfb.streams()
            if "EncryptionInfo" in streams:
                info = cfb.read_stream("EncryptionInfo", 1024 * 1024)
                return _office_new(name, info) if info else None
            for stream in ("Workbook", "Book"):
                if stream in streams:
                    workbook = cfb.read_stream(stream, 64 * 1024)
                    return _office_excel97(name, workbook or b"")
            if "WordDocument" in streams:
                return _office_word97(name, cfb, cfb.read_stream("WordDocument", 32) or b"")
            if "PowerPoint Document" in streams:
                return _office_ppt97(name, cfb)
    except (OSError, ValueError, OverflowError, struct.error, IndexError, KeyError,
            binascii.Error, ElementTree.ParseError):
        return None
    return None


# --------------------------------------------------------------- KeePass ----

_KEEPASS_CIPHERS = {"aes256": 0, "twofish": 1, "chacha20": 2}


def extract_keepass_hash(path: str) -> ExtractedHash | None:
    """The ``keepass2john`` line of a KDBX 3.1 or 4 database, or ``None``.

    The header is parsed with ``pykeepass``'s own construct (the ``header`` member
    of its ``KDBX`` struct). Only that member is parsed: the body is where
    ``pykeepass`` derives the key, which needs the password.
    """
    try:
        from pykeepass.kdbx_parsing.kdbx import KDBX
    except ImportError:
        return None
    label = Path(path).stem
    try:
        with open(path, "rb") as handle:
            data = handle.read(64 * 1024)
        parsed = KDBX.subcons[0].parse(data)
        header_bytes = parsed.data
        header = parsed.value
        fields = header.dynamic_header
        end = len(header_bytes)
        cipher = _KEEPASS_CIPHERS.get(str(fields["cipher_id"].data))
        if cipher is None:
            return None
        if header.major_version == 3:
            start_bytes = data[end : end + 32]
            if len(start_bytes) != 32:
                return None
            token = (
                f"$keepass$*2*{int(fields['transform_rounds'].data)}*{cipher}"
                f"*{_hex(fields['master_seed'].data)}*{_hex(fields['transform_seed'].data)}"
                f"*{_hex(fields['encryption_iv'].data)}*{_hex(fields['stream_start_bytes'].data)}"
                f"*{_hex(start_bytes)}"
            )
            mode = hash_kind.hashcat_mode_for(hash_kind.HashKind.KEEPASS)
        elif header.major_version == 4:
            kdf = fields["kdf_parameters"].data.dict
            uuid = bytes(kdf["$UUID"].value)
            seed = bytes(kdf["S"].value)
            if "R" in kdf:
                rounds, memory, version, parallelism = int(kdf["R"].value), 0, 0, 0
            else:
                rounds = int(kdf["I"].value)
                memory = int(kdf["M"].value)
                version = int(kdf["V"].value)
                parallelism = int(kdf["P"].value)
            header_hmac = data[end + 32 : end + 64]
            if len(header_hmac) != 32:
                return None
            token = (
                f"$keepass$*4*{rounds}*{_hex(uuid[:4])}*{memory}*{version}*{parallelism}"
                f"*{_hex(fields['master_seed'].data)}*{_hex(seed)}*{_hex(header_bytes)}"
                f"*{_hex(header_hmac)}"
            )
            mode = hash_kind.hashcat_mode_for(hash_kind.HashKind.KEEPASS_KDBX4)
        else:
            return None
    except Exception:  # noqa: BLE001 - construct raises its own error family
        return None
    return ExtractedHash(FORMAT_KEEPASS, f"{label}:{token}", token, mode)


# ------------------------------------------------------------------- PDF ----

#: Length kept of /U and /O per security handler revision (pdf2john's table).
_PDF_KEY_LENGTH = {2: 32, 3: 32, 4: 32, 5: 48, 6: 48}
_PDF_MODES = {
    revision: hash_kind.hashcat_mode_for(kind)
    for revision, kind in (
        (2, hash_kind.HashKind.PDF_R2),
        (3, hash_kind.HashKind.PDF_R3),
        (4, hash_kind.HashKind.PDF_R3),
        (5, hash_kind.HashKind.PDF_R5),
        (6, hash_kind.HashKind.PDF_R6),
    )
}


def extract_pdf_hash(path: str) -> ExtractedHash | None:
    """The ``pdf2john.py`` line of an encrypted PDF, or ``None``."""
    try:
        from pypdf import PdfReader
    except ImportError:
        return None
    try:
        reader = PdfReader(path, strict=False)
        trailer = reader.trailer
        if "/Encrypt" not in trailer:
            return None
        encrypt = trailer["/Encrypt"].get_object()
        if str(encrypt.get("/Filter", "/Standard")) != "/Standard":
            return None
        revision = int(encrypt["/R"])
        algorithm = int(encrypt.get("/V", 0))
        length = int(encrypt.get("/Length", 40))
        permissions = int(encrypt["/P"])
        encrypt_metadata = encrypt.get("/EncryptMetadata", True)
        document_id = bytes(trailer["/ID"][0].original_bytes)
        max_len = _PDF_KEY_LENGTH.get(revision, 48)
        parts: list[str] = []
        for key in ("/U", "/O", "/OE", "/UE"):
            value = encrypt.get(key)
            if value is None:
                continue
            raw = bytes(value.original_bytes)[:max_len]
            if raw:
                parts.extend([str(len(raw)), raw.hex()])
        fields = [
            f"$pdf${algorithm}",
            revision,
            length,
            permissions,
            str(int(bool(encrypt_metadata))),
            len(document_id),
            document_id.hex(),
            "*".join(parts),
        ]
        token = "*".join(map(str, fields))
    except Exception:  # noqa: BLE001 - pypdf raises a wide family on damaged files
        return None
    return ExtractedHash(FORMAT_PDF, token, token, _PDF_MODES.get(revision))


# ------------------------------------------------------------------- ZIP ----

_WINZIP_SALT_LEN = {1: 8, 2: 12, 3: 16}


def _zip_entry_data(handle, info: zipfile.ZipInfo) -> tuple[bytes, int] | None:
    handle.seek(info.header_offset)
    local = handle.read(30)
    if len(local) != 30 or local[:4] != b"PK\x03\x04":
        return None
    name_len, extra_len = struct.unpack_from("<HH", local, 26)
    data_start = info.header_offset + 30 + name_len + extra_len
    handle.seek(data_start)
    data = handle.read(info.compress_size)
    if len(data) != info.compress_size:
        return None
    return data, data_start - info.header_offset


def _winzip_strength(info: zipfile.ZipInfo) -> int | None:
    extra = info.extra
    pos = 0
    while pos + 4 <= len(extra):
        header_id, size = struct.unpack_from("<HH", extra, pos)
        if header_id == 0x9901 and size >= 7:
            return extra[pos + 4 + 4]
        pos += 4 + size
    return None


def extract_zip_hashes(path: str) -> list[ExtractedHash]:
    """The ``zip2john`` line for the smallest encrypted entry of an archive.

    One line per archive, built from its smallest encrypted entry (the crackers
    check the password against that entry's full data). For an archive holding a
    single encrypted entry the line equals ``zip2john``'s; for several entries
    ``zip2john`` combines up to three into one line, which this does not, and the
    single-entry line it writes is the same family both crackers load.
    """
    zip_name = os.path.basename(path)
    try:
        with zipfile.ZipFile(path) as archive:
            encrypted = [i for i in archive.infolist() if i.flag_bits & 0x1 and not i.is_dir()]
        if not encrypted:
            return []
        entry = min(encrypted, key=lambda info: info.compress_size)
        if entry.compress_size > _MAX_ZIP_ENTRY_BYTES:
            return []
        with open(path, "rb") as handle:
            located = _zip_entry_data(handle, entry)
        if located is None:
            return []
        data, data_offset = located
        if entry.compress_type == 99:
            strength = _winzip_strength(entry)
            salt_len = _WINZIP_SALT_LEN.get(strength or 0)
            if salt_len is None or len(data) < salt_len + 12:
                return []
            salt = data[:salt_len]
            verifier = data[salt_len : salt_len + 2]
            body = data[salt_len + 2 : -10]
            auth = data[-10:]
            token = (
                f"$zip2$*0*{strength}*0*{_hex(salt)}*{_hex(verifier)}*{len(body):x}"
                f"*{_hex(body)}*{_hex(auth)}*$/zip2$"
            )
            line = f"{zip_name}/{entry.filename}:{token}:{entry.filename}:{zip_name}:{zip_name}"
            return [ExtractedHash(FORMAT_ZIP, line, token, hash_kind.hashcat_mode_for(hash_kind.HashKind.WINZIP))]
        if entry.compress_type not in (0, 8):
            return []
        dos_time = (entry.date_time[3] << 11) | (entry.date_time[4] << 5) | (entry.date_time[5] // 2)
        checksum = dos_time if entry.flag_bits & 0x8 else entry.CRC >> 16
        token = (
            f"$pkzip$1*2*2*0*{entry.compress_size:x}*{entry.file_size:x}*{entry.CRC:08x}"
            f"*{entry.header_offset:x}*{data_offset:x}*{entry.compress_type:x}"
            f"*{entry.compress_size:x}*{checksum:04x}*{_hex(data)}*$/pkzip$"
        )
        line = f"{zip_name}/{entry.filename}:{token}:{entry.filename}:{zip_name}::{zip_name}"
        mode = hash_kind.hashcat_mode_for(
            hash_kind.HashKind.PKZIP if entry.compress_type == 8 else hash_kind.HashKind.PKZIP_STORED
        )
        return [ExtractedHash(FORMAT_ZIP, line, token, mode)]
    except (OSError, zipfile.BadZipFile, ValueError, struct.error, NotImplementedError):
        return []


# --------------------------------------------------------- Ansible Vault ----


def extract_ansible_vault_hash(path: str) -> ExtractedHash | None:
    """The ``ansible2john.py`` line of an Ansible Vault file (AES256), or ``None``."""
    name = os.path.basename(path)
    try:
        with open(path, "rb") as handle:
            data = handle.read(_MAX_SMALL_FILE_BYTES)
        if not data.startswith(b"$ANSIBLE_VAULT"):
            return None
        lines = data.splitlines()
        header = lines[0].strip().split(b";")
        if len(header) < 3 or header[2].strip() != b"AES256":
            return None
        salt, checksum, ciphertext = binascii.unhexlify(b"".join(lines[1:])).split(b"\n")
        token = (
            f"$ansible$0*0*{salt.decode('ascii')}*{ciphertext.decode('ascii')}"
            f"*{checksum.decode('ascii')}"
        )
    except (OSError, ValueError, binascii.Error, UnicodeDecodeError):
        return None
    return ExtractedHash(
        FORMAT_ANSIBLE, f"{name}:{token}", token,
        hash_kind.hashcat_mode_for(hash_kind.HashKind.ANSIBLE_VAULT),
    )


def extract_ansible_vault_text_hash(label: str, text: str) -> ExtractedHash | None:
    """The same line for a vault block held in memory (a ``!vault`` YAML value)."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / (label or "vault")
        target.write_text(text, encoding="utf-8")
        return extract_ansible_vault_hash(str(target))


# ---------------------------------------------------------------- PKCS12 ----

_PFX_MAC = {
    "sha1": (1, 20),
    "sha224": (224, 28),
    "sha256": (256, 32),
    "sha384": (384, 48),
    "sha512": (512, 64),
}


def extract_pfx_hash(path: str) -> ExtractedHash | None:
    """The ``pfx2john.py`` line of a password-protected PKCS#12 bundle, or ``None``."""
    try:
        from asn1crypto import pkcs12
    except ImportError:
        return None
    name = os.path.basename(path)
    try:
        with open(path, "rb") as handle:
            data = handle.read(_MAX_SMALL_FILE_BYTES)
        pfx = pkcs12.Pfx.load(data)
        auth_safe = pfx["auth_safe"]
        if auth_safe["content_type"].native != "data":
            return None
        mac_data = pfx["mac_data"]
        if not mac_data:
            return None
        algorithm = mac_data["mac"]["digest_algorithm"]["algorithm"].native
        if algorithm not in _PFX_MAC:
            return None
        numeric, key_length = _PFX_MAC[algorithm]
        salt = mac_data["mac_salt"].native
        iterations = mac_data["iterations"].native
        content = auth_safe["content"].contents
        digest = mac_data["mac"]["digest"].native
        token = (
            f"$pfxng${numeric}${key_length}${iterations}${len(salt)}${_hex(salt)}"
            f"${_hex(content)}${_hex(digest)}"
        )
    except Exception:  # noqa: BLE001 - asn1crypto raises a wide family on bad input
        return None
    return ExtractedHash(
        FORMAT_PFX, f"{name}:{token}:::::{path}", token, None, john_only_format="pfx"
    )


# -------------------------------------------------------------- dispatch ----

_BY_TYPE = {
    "office": lambda p: [h] if (h := extract_office_hash(p)) else [],
    "keepass": lambda p: [h] if (h := extract_keepass_hash(p)) else [],
    "pdf": lambda p: [h] if (h := extract_pdf_hash(p)) else [],
    "zip": extract_zip_hashes,
    "ansible": lambda p: [h] if (h := extract_ansible_vault_hash(p)) else [],
    "pfx": lambda p: [h] if (h := extract_pfx_hash(p)) else [],
}

SUPPORTED_ARTIFACT_TYPES: frozenset[str] = frozenset(_BY_TYPE)


def extract_artifact_hashes(file_type: str, paths: object) -> list[ExtractedHash]:
    """Hashes of one or several files of ``file_type`` (``office``, ``zip``, ...)."""
    extractor = _BY_TYPE.get(str(file_type or "").strip().lower())
    if extractor is None:
        return []
    items = [paths] if isinstance(paths, (str, os.PathLike)) else list(paths or [])
    hashes: list[ExtractedHash] = []
    for item in items:
        hashes.extend(extractor(str(item)))
    return hashes


def write_hash_file(hashes: list[ExtractedHash], hash_file: str) -> bool:
    """Write each hash line to ``hash_file``; ``True`` when at least one was written."""
    lines = [h.line for h in hashes if h.line]
    if not lines:
        return False
    Path(hash_file).parent.mkdir(parents=True, exist_ok=True)
    Path(hash_file).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return True


__all__ = [
    "FORMAT_ANSIBLE",
    "FORMAT_KEEPASS",
    "FORMAT_OFFICE",
    "FORMAT_PDF",
    "FORMAT_PFX",
    "FORMAT_ZIP",
    "SUPPORTED_ARTIFACT_TYPES",
    "ExtractedHash",
    "extract_ansible_vault_hash",
    "extract_ansible_vault_text_hash",
    "extract_artifact_hashes",
    "extract_keepass_hash",
    "extract_office_hash",
    "extract_pdf_hash",
    "extract_pfx_hash",
    "extract_zip_hashes",
    "write_hash_file",
]
