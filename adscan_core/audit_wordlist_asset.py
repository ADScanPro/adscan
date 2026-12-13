"""The audit cracking wordlist the Windows build fetches instead of embedding.

The Linux runtime image bakes ``combined_audit_base.txt`` (the real-world audit
base, ~94M frequency-ordered entries) into an image layer. The Windows
distribution does NOT embed it: at roughly a third of a gigabyte compressed it
would dominate the download, and a file that size inside an unsigned binary is
exactly what makes a security tool look like it is padding itself past antivirus
size limits. Instead the corpus is published ONCE as its own release asset and
pinned here, so:

* the exe (whose provenance is attested) carries the expected SHA-256, and a
  downloaded or hand-copied file is accepted only when it matches it;
* it is the SAME corpus the Linux image of the version named below ships, so
  Windows and Linux crack against identical coverage;
* nothing in this module touches the network or the disk. It is pure data,
  stdlib only, so the engine, the build recipe and the public release workflow
  (which renders the download instructions into the release notes) all read
  one definition.

The pinned corpus is a SNAPSHOT cut from a published Linux runtime image
(``corpus_source``): its main component is downloadable only with an account
token and changes upstream every week, so it cannot be rebuilt from upstream.
Changing it is: cut the new snapshot from an image, pin it below under a NEW
tag (both digests, both sizes, the line count), then publish it with
``scripts/audit_wordlist_release.py publish <file>``, which refuses any file
that does not match the pin. The public Windows release workflow refuses to
build or publish until ``scripts/audit_wordlist_release.py check`` confirms the
pinned release exists and matches, so a Windows release can never point at a
wordlist that is not there.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AuditWordlistAsset:
    """One published, integrity-pinned audit wordlist."""

    #: Release tag the asset is attached to (public repository).
    release_tag: str
    #: File name of the compressed asset as published.
    asset_name: str
    #: Download URL of the compressed asset.
    url: str
    #: SHA-256 of the compressed (``.xz``) asset, lowercase hex.
    xz_sha256: str
    #: Size in bytes of the compressed asset.
    xz_size: int
    #: File name the engine resolves once decompressed. Must stay equal to the
    #: crack selector's default audit base (``cracking_wordlist_policy``).
    plain_name: str
    #: SHA-256 of the decompressed wordlist, lowercase hex.
    plain_sha256: str
    #: Size in bytes of the decompressed wordlist.
    plain_size: int
    #: Number of entries (lines) in the decompressed wordlist.
    lines: int
    #: Engine version whose Linux image ships this exact corpus.
    corpus_source: str


PUBLIC_REPOSITORY = "ADScanPro/adscan"

AUDIT_WORDLIST = AuditWordlistAsset(
    release_tag="audit-wordlist-2026.11",
    asset_name="combined_audit_base-2026.11.txt.xz",
    url=(
        "https://github.com/ADScanPro/adscan/releases/download/"
        "audit-wordlist-2026.11/combined_audit_base-2026.11.txt.xz"
    ),
    xz_sha256="fe0be1f8413836af3745dec32cf10e6e2dda5840a50ea88fbe31ce03c933b15c",
    xz_size=262_597_804,
    plain_name="combined_audit_base.txt",
    plain_sha256="6eb2ca91ae04f5f44b8138e1601524302d65438b0484fe6b4ff810efbccb33a9",
    plain_size=972_684_130,
    lines=94_003_577,
    corpus_source="15.0.0",
)

#: The Kaonashi14M lines the audit base lacks, in Kaonashi's own order
#: (``scripts/build_kaonashi14m_delta.sh``; GNU GPL v3, kept as its own file next
#: to the base, never merged into it). Same release as the base: it is defined
#: against that base. Unlike the base it is EMBEDDED in the Windows bundle (24 MB
#: compressed), so there is no first-use download: the Windows recipe fetches this
#: asset, refuses it unless it matches these digests, and bundles it as
#: ``kaonashi14m_delta.txt.xz``. Changing it is: rebuild it against the new base,
#: ``audit_wordlist_release.py pin-delta``, then ``publish``.
KAONASHI_DELTA = AuditWordlistAsset(
    release_tag="audit-wordlist-2026.11",
    asset_name="kaonashi14m_delta-2026.11.txt.xz",
    url=(
        "https://github.com/ADScanPro/adscan/releases/download/"
        "audit-wordlist-2026.11/kaonashi14m_delta-2026.11.txt.xz"
    ),
    xz_sha256="e1a97f0984f98e4d0d0ec049af49616cd7de25c2df998fcc6f1fb9e0b3da5ed2",
    xz_size=24_507_292,
    plain_name="kaonashi14m_delta.txt",
    plain_sha256="ac9109f746eade6c9f2a99603dcb153660f5a9459ca4dd4ddb190a058fe3efe7",
    plain_size=63_478_921,
    lines=5_944_979,
    corpus_source="15.0.0",
)


__all__ = ["AUDIT_WORDLIST", "KAONASHI_DELTA", "AuditWordlistAsset", "PUBLIC_REPOSITORY"]
