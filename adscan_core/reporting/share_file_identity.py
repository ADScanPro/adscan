"""One physical file, one identity: canonical UNC path of a file reachable via several shares.

Two shares can expose the same folder. On a domain controller ``NETLOGON`` IS the
``SYSVOL\\<dns domain>\\scripts`` folder (the Netlogon service creates it that
way), so a logon script reviewed through both shares is ONE file. Recording it
twice makes one secret look like two exposures and lets each copy carry a
different reader set.

This module is the single answer to "which file is this": it maps any UNC path
to a canonical UNC path plus the aliases it is also reachable as. The rule is
general (the share whose local root is the DEEPEST prefix of the file's local
path names it), fed by:

* the share local paths, when the caller knows them (``share_roots``,
  ``{share: local path}`` for the file's host); and
* the domain-controller convention that holds without them: ``NETLOGON`` is
  rooted at ``SYSVOL\\<dns domain>\\scripts``. ``NETLOGON`` is the deeper root,
  so it is the canonical share and the ``SYSVOL`` path is the alias.

Pure stdlib, no I/O. Paths compare case-insensitively (SMB and NTFS do); the
canonical path keeps the case it was first written in.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

_ARCHIVE_MEMBER_SEP = "!/"


@dataclass(frozen=True)
class ShareFileIdentity:
    """The canonical location of one share file and the other UNC paths it has."""

    unc: str
    host: str
    share: str
    aliases: tuple[str, ...] = field(default_factory=tuple)


def _split_unc(unc: str) -> tuple[str, str, list[str], str] | None:
    """``(host, share, tail segments, archive suffix)`` of a UNC path, or ``None``."""
    text = str(unc or "").strip()
    if not text:
        return None
    outer, sep, inner = text.partition(_ARCHIVE_MEMBER_SEP)
    normalized = outer.replace("/", "\\")
    if not normalized.startswith("\\\\"):
        return None
    parts = [segment for segment in normalized[2:].split("\\") if segment]
    if len(parts) < 2:
        return None
    suffix = f"{sep}{inner}" if sep else ""
    return parts[0], parts[1], parts[2:], suffix


def _join_unc(host: str, share: str, tail: Iterable[str], suffix: str) -> str:
    segments = [segment for segment in tail if segment]
    unc = f"\\\\{host}\\{share}"
    if segments:
        unc = unc + "\\" + "\\".join(segments)
    return unc + suffix


def _local_segments(path: str) -> list[str]:
    return [segment for segment in str(path or "").replace("/", "\\").split("\\") if segment]


def _is_dns_domain_segment(segment: str, domain: str | None) -> bool:
    """Whether a ``SYSVOL`` first segment names the DC's own DNS domain folder."""
    text = str(segment or "").strip()
    if not text or "." not in text:
        return False
    wanted = str(domain or "").strip().rstrip(".")
    return not wanted or text.casefold() == wanted.casefold()


def _identity_from_share_roots(
    host: str,
    share: str,
    tail: list[str],
    suffix: str,
    share_roots: Mapping[str, str],
) -> ShareFileIdentity | None:
    """The deepest-root share exposing this file, from the host's share local paths."""
    roots = {str(name).casefold(): (str(name), _local_segments(path)) for name, path in share_roots.items()}
    own = roots.get(share.casefold())
    if own is None or not own[1]:
        return None
    local = [segment.casefold() for segment in own[1]] + [segment.casefold() for segment in tail]
    original = own[1] + tail
    exposing: list[tuple[int, str]] = []
    for name, root in roots.values():
        folded = [segment.casefold() for segment in root]
        if root and local[: len(folded)] == folded:
            exposing.append((len(folded), name))
    if len(exposing) < 2:
        return None
    exposing.sort(key=lambda item: (-item[0], item[1].casefold()))
    depth, canonical_share = exposing[0]
    canonical = _join_unc(host, canonical_share, original[depth:], suffix)
    aliases = tuple(
        _join_unc(host, name, original[root_depth:], suffix)
        for root_depth, name in exposing[1:]
    )
    return ShareFileIdentity(unc=canonical, host=host, share=canonical_share, aliases=aliases)


def share_file_identity(
    unc: str,
    *,
    domain: str | None = None,
    share_roots: Mapping[str, str] | None = None,
) -> ShareFileIdentity | None:
    """The canonical identity of the share file ``unc`` names, or ``None`` for a non-UNC.

    Args:
        unc: The file's UNC path (an archive member keeps its ``!/`` suffix).
        domain: The domain the host belongs to. When given, a ``SYSVOL`` path maps
            to ``NETLOGON`` only when its first folder is that domain; when not,
            any dotted DNS-name folder qualifies.
        share_roots: ``{share name: local path}`` of the file's host, when known.
            Wins over the domain-controller convention.
    """
    split = _split_unc(unc)
    if split is None:
        return None
    host, share, tail, suffix = split
    if share_roots:
        from_roots = _identity_from_share_roots(host, share, tail, suffix, share_roots)
        if from_roots is not None:
            return from_roots
    if (
        share.casefold() == "sysvol"
        and len(tail) >= 3
        and tail[1].casefold() == "scripts"
        and _is_dns_domain_segment(tail[0], domain)
    ):
        canonical = _join_unc(host, "NETLOGON", tail[2:], suffix)
        return ShareFileIdentity(
            unc=canonical,
            host=host,
            share="NETLOGON",
            aliases=(_join_unc(host, share, tail, suffix),),
        )
    if share.casefold() == "netlogon" and str(domain or "").strip():
        # The reverse of the rule above, when the domain names the folder.
        dns_domain = str(domain).strip().rstrip(".")
        return ShareFileIdentity(
            unc=_join_unc(host, "NETLOGON", tail, suffix),
            host=host,
            share="NETLOGON",
            aliases=(_join_unc(host, "SYSVOL", [dns_domain, "scripts", *tail], suffix),),
        )
    return ShareFileIdentity(unc=_join_unc(host, share, tail, suffix), host=host, share=share)


def shares_exposing_file(unc: str, *, domain: str | None = None) -> list[str]:
    """The share names a file is reachable through: the canonical one first."""
    identity = share_file_identity(unc, domain=domain)
    if identity is None:
        return []
    names = [identity.share]
    for alias in identity.aliases:
        split = _split_unc(alias)
        if split is not None and split[1].casefold() not in {n.casefold() for n in names}:
            names.append(split[1])
    return names


def share_file_key(unc: str, *, domain: str | None = None) -> str:
    """A case-insensitive key equal for every UNC path of the same share file."""
    identity = share_file_identity(unc, domain=domain)
    if identity is None:
        return str(unc or "").strip().casefold()
    return identity.unc.casefold()


def merge_aliases(existing: Iterable[str] | None, *more: Iterable[str] | str | None, canonical: str) -> list[str]:
    """Union of alias UNC paths, case-insensitively deduplicated, never the canonical one."""
    seen = {str(canonical or "").casefold()}
    merged: list[str] = []
    for group in (existing, *more):
        if group is None:
            continue
        values = [group] if isinstance(group, str) else list(group)
        for value in values:
            text = str(value or "").strip()
            if text and text.casefold() not in seen:
                seen.add(text.casefold())
                merged.append(text)
    return merged


__all__ = (
    "ShareFileIdentity",
    "merge_aliases",
    "share_file_identity",
    "share_file_key",
    "shares_exposing_file",
)
