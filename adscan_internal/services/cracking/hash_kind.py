"""Neutral hash-kind registry — the SSOT for hashcat mode ↔ John format mapping.

A :class:`HashKind` is a cracker-agnostic identifier for a family of crackable
hashes (Kerberoast, AS-REP, NetNTLM, NT, ...). Each backend maps a kind to its
own mode/format vocabulary:

- hashcat uses a numeric ``-m`` mode (e.g. ``13100`` for Kerberoast RC4).
- John the Ripper uses a ``--format`` name (e.g. ``krb5tgs``).

Keeping the mapping in ONE place lets the effort engine and the two backends
agree on what a given kind means without duplicating the tables. The old
``_HASHCAT_MODE_TO_JOHN_FORMAT`` dict in ``adscan_internal/cli/cracking.py`` is
now derived from this registry (see that module).

AES roast kinds are the one place hashcat has two modes per kind (AES128 and
AES256, e.g. ``19600``/``19700`` for Kerberoast). This registry picks ONE
canonical mode per kind so the reverse lookup is unambiguous: ``19600`` for
Kerberoast-AES and ``32100`` for AS-REP-AES (the AES128 modes). The AES256 modes
(``19700``/``32200``) still resolve to the same John format via the derived dict
in ``cli/cracking.py`` — they are simply not the canonical representative of the
kind.

``TIMEROAST`` has a hashcat mode (``31300``) but no John format — John cannot
process it. :func:`john_format_for` returns ``None`` for it, an honest capability
gap that Windows CPU-only cracking degrades on.
"""

from __future__ import annotations

from enum import Enum


class HashKind(Enum):
    """Cracker-agnostic identifier for a family of crackable hashes."""

    NETNTLMV2 = "netntlmv2"
    NETNTLMV1 = "netntlmv1"
    KERBEROAST = "kerberoast"
    ASREP = "asrep"
    NT = "nt"
    KERBEROAST_AES = "kerberoast_aes"
    ASREP_AES = "asrep_aes"
    TIMEROAST = "timeroast"
    # Password-protected Office documents (``office2john`` extracts the hash).
    OFFICE_2007 = "office_2007"
    OFFICE_2010 = "office_2010"
    OFFICE_2013 = "office_2013"
    OLD_OFFICE_MD5 = "old_office_md5"
    OLD_OFFICE_SHA1 = "old_office_sha1"
    # Other protected files (``services/cracking/artifact_hash_extract.py``).
    KEEPASS = "keepass"
    KEEPASS_KDBX4 = "keepass_kdbx4"
    PDF_R2 = "pdf_r2"
    PDF_R3 = "pdf_r3"
    PDF_R5 = "pdf_r5"
    PDF_R6 = "pdf_r6"
    PKZIP = "pkzip"
    PKZIP_STORED = "pkzip_stored"
    WINZIP = "winzip"
    ANSIBLE_VAULT = "ansible_vault"


# Canonical hashcat ``-m`` mode per kind. For AES roast kinds this is the AES128
# mode; the AES256 sibling maps to the same John format via the derived dict in
# ``cli/cracking.py`` but is not the canonical representative here.
_HASHCAT_MODE: dict[HashKind, str] = {
    HashKind.NETNTLMV2: "5600",
    HashKind.NETNTLMV1: "5500",
    HashKind.KERBEROAST: "13100",
    HashKind.ASREP: "18200",
    HashKind.NT: "1000",
    HashKind.KERBEROAST_AES: "19600",
    # 32100, not 19800: hashcat's 19800/19900 are the Kerberos PRE-AUTH modes.
    HashKind.ASREP_AES: "32100",
    HashKind.TIMEROAST: "31300",
    HashKind.OFFICE_2007: "9400",
    HashKind.OFFICE_2010: "9500",
    HashKind.OFFICE_2013: "9600",
    HashKind.OLD_OFFICE_MD5: "9700",
    HashKind.OLD_OFFICE_SHA1: "9800",
    HashKind.KEEPASS: "13400",
    HashKind.KEEPASS_KDBX4: "34300",
    HashKind.PDF_R2: "10400",
    HashKind.PDF_R3: "10500",
    HashKind.PDF_R5: "10600",
    HashKind.PDF_R6: "10700",
    HashKind.PKZIP: "17200",
    HashKind.PKZIP_STORED: "17210",
    HashKind.WINZIP: "13600",
    HashKind.ANSIBLE_VAULT: "16900",
}

# John the Ripper ``--format`` per kind. A kind absent from this map has no John
# fallback (``TIMEROAST`` — John cannot crack it).
_JOHN_FORMAT: dict[HashKind, str] = {
    HashKind.NETNTLMV2: "netntlmv2",
    # John jumbo names NetNTLMv1 ``netntlm`` (there is no ``netntlmv1`` format:
    # John answers "No format matched requested name"). Measured on the jumbo
    # build the images ship.
    HashKind.NETNTLMV1: "netntlm",
    HashKind.KERBEROAST: "krb5tgs",
    HashKind.ASREP: "krb5asrep",
    HashKind.NT: "nt",
    # John's ``krb5tgs`` is the RC4 (etype 23) TGS format and loads no AES
    # ticket; the AES TGS format is ``krb5tgs-sha1`` (etype 17/18).
    HashKind.KERBEROAST_AES: "krb5tgs-sha1",
    HashKind.ASREP_AES: "krb5asrep",
    # John jumbo loads every OOXML version with ``office`` and both legacy RC4
    # variants with ``oldoffice`` (the ``$office$`` / ``$oldoffice$`` tokens).
    HashKind.OFFICE_2007: "office",
    HashKind.OFFICE_2010: "office",
    HashKind.OFFICE_2013: "office",
    HashKind.OLD_OFFICE_MD5: "oldoffice",
    HashKind.OLD_OFFICE_SHA1: "oldoffice",
    HashKind.KEEPASS: "keepass",
    HashKind.KEEPASS_KDBX4: "keepass",
    HashKind.PDF_R2: "pdf",
    HashKind.PDF_R3: "pdf",
    HashKind.PDF_R5: "pdf",
    HashKind.PDF_R6: "pdf",
    HashKind.PKZIP: "pkzip",
    HashKind.PKZIP_STORED: "pkzip",
    HashKind.WINZIP: "zip",
    HashKind.ANSIBLE_VAULT: "ansible",
}

# Reverse index: canonical hashcat mode -> kind. Built from ``_HASHCAT_MODE`` so
# the two never drift.
_MODE_TO_KIND: dict[str, HashKind] = {
    mode: kind for kind, mode in _HASHCAT_MODE.items()
}

# Non-canonical AES256 roast modes map to the SAME kind as their AES128 sibling
# (the canonical representative). Kept separate from ``_MODE_TO_KIND`` so
# :func:`kind_for_hashcat_mode`'s documented "canonical only" contract is
# unchanged; :func:`resolve_kind_for_mode` is the superset that also resolves
# these, for dispatch paths that hand a raw hashcat mode to a backend.
_AES256_MODE_TO_KIND: dict[str, HashKind] = {
    "19700": HashKind.KERBEROAST_AES,
    "32200": HashKind.ASREP_AES,
}


def hashcat_mode_for(kind: HashKind) -> str:
    """Return the canonical hashcat ``-m`` mode string for ``kind``.

    Args:
        kind: The neutral hash kind.

    Returns:
        The hashcat mode string (e.g. ``"13100"`` for Kerberoast RC4).
    """
    return _HASHCAT_MODE[kind]


def john_format_for(kind: HashKind) -> str | None:
    """Return the John the Ripper ``--format`` for ``kind``, or ``None``.

    Args:
        kind: The neutral hash kind.

    Returns:
        The John ``--format`` name, or ``None`` when John cannot process the
        kind (e.g. ``TIMEROAST``).
    """
    return _JOHN_FORMAT.get(kind)


def kind_for_hashcat_mode(mode: str) -> HashKind | None:
    """Reverse-resolve a canonical hashcat ``-m`` mode to its :class:`HashKind`.

    Only canonical modes resolve — the AES256 siblings (``19700``/``32200``) are
    not canonical representatives and return ``None`` here (use
    :func:`john_format_for` on the kind, or the derived dict in
    ``cli/cracking.py``, when you need those).

    Args:
        mode: The hashcat mode string.

    Returns:
        The matching :class:`HashKind`, or ``None`` when no kind claims ``mode``.
    """
    return _MODE_TO_KIND.get(mode)


def resolve_kind_for_mode(mode: str) -> HashKind | None:
    """Resolve any hashcat ``-m`` mode (canonical OR AES256 sibling) to its kind.

    Superset of :func:`kind_for_hashcat_mode`: it ALSO resolves the non-canonical
    AES256 roast modes (``19700``/``32200``) to the same kind as their AES128
    sibling. Use this in dispatch paths that hand a raw hashcat mode to a backend
    driven by a :class:`HashKind` (e.g. the CPU/John fallback), where an AES256
    capture must still resolve.

    Args:
        mode: The hashcat mode string.

    Returns:
        The matching :class:`HashKind`, or ``None`` when no kind claims ``mode``.
    """
    normalized = str(mode or "").strip()
    return _MODE_TO_KIND.get(normalized) or _AES256_MODE_TO_KIND.get(normalized)
