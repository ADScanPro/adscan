"""A finding read out of a file names the file the client's administrator opens.

Founder decision 2026-11-17, the other half of the retention setting
(:mod:`adscan_core.downloaded_file_retention`): a scan may now keep no copy of
the client's files at all, and that is the Production-sensitive default, so the
assessment can no longer hand over a copy. Everything the client needs in order
to go and look at the file themselves has to be in the finding:

* the **full locator**, the UNC path (``\\\\FS01\\HR\\Onboarding\\welcome.docx``)
  for a file on a share, the path on the host for a file read on one host;
* the **host** and the **share** as fields of their own, so a renderer, a
  spreadsheet or an integrator can group by server without parsing a path;
* the **line**, when the read found one;
* a **plain reason** why the file was flagged. The detectors name their rules
  (``DOC_CREDENTIALS``, ``ID_PASSWD_PAIR``), which tells a client's
  administrator nothing, so the reason is worded here and the rule name never
  reaches a deliverable.

The records come from the share and host reviews, which already persist them per
hit under ``details.secret_locations`` (``adscan_internal.cli.creds
.build_secret_location_records``). This module is the ONE derivation that turns
them into what a client reads, so the PRO report, the LITE report and the web all
show the same thing; the web backend imports it directly rather than mirroring it
in TypeScript.

The view is an ALLOW-LIST of fields, so a recovered secret that rides along in a
record can never reach a deliverable through it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from adscan_core.reporting.i18n.runtime import gettext as _, trn
from adscan_core.reporting.share_credential_verification import file_readers_view
from adscan_core.reporting.i18n.formatting import join_sentences

#: Where the per-hit records live in a finding's ``details``.
FILE_EVIDENCE_KEY = "secret_locations"

#: Files one finding names to the client. Past this the list stops being
#: something an administrator works through, and the count is stated instead.
MAX_CLIENT_FILE_EVIDENCE = 10


@dataclass(frozen=True)
class FileEvidence:
    """One file a finding was read out of, as the client needs to see it."""

    #: The full path the client opens (UNC on a share, the host path otherwise).
    locator: str
    #: The server holding it (``""`` when the read did not record one).
    host: str
    #: The share it sits in (``""`` for a file read on the host itself).
    share: str
    #: The path inside the share or the host.
    path: str
    #: The line the value was found on, when the read found one.
    line: int | None
    #: Why the file was flagged, in plain words.
    reason: str
    #: Who can read the file and on what proof (``file_readers_view``), or
    #: ``None`` when the record carries no readers (a file not on a share, or a
    #: workspace recorded before readers existed).
    readers: Mapping[str, Any] | None = field(default=None)

    @property
    def suffix(self) -> str:
        """What follows the locator in a rendered line (``""`` when nothing does).

        Names the host when the locator does not already carry it (a file read on
        one host, where the path alone would not say which server), and the line
        when the read found one. Composed here so no renderer writes the words.
        """
        host = self.host if self.host and not self.locator.startswith("\\\\") else ""
        if host and self.line is not None:
            return _(" on {host}, line {line}").format(host=host, line=self.line)
        if host:
            return _(" on {host}").format(host=host)
        if self.line is not None:
            return _(", line {line}").format(line=self.line)
        return ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "locator": self.locator,
            "host": self.host,
            "share": self.share,
            "path": self.path,
            "line": self.line,
            "suffix": self.suffix,
            "reason": self.reason,
            # Names and sentences only: never a SID or a secret.
            "readers": dict(self.readers) if self.readers else None,
        }


# ── Why the file was flagged ─────────────────────────────────────────────────


def flag_reason(detector: Any) -> str:
    """One plain sentence for why a file was flagged.

    Decided by the SHAPE of the detector's name rather than a catalog of every
    rule, so a rule added upstream still reads as words to the client and its
    internal name never reaches a deliverable.
    """
    name = str(detector or "").strip().lower()
    if name.startswith("doc_") or "document" in name:
        return _("The text of the document names a credential.")
    if name.endswith("_pair") or name.endswith("_triple") or "pair" in name:
        return _("The file names an account together with its password.")
    if "private key" in name or name.endswith("_key") or name == "key":
        return _("The file holds a private key.")
    if "hash" in name:
        return _("The file holds a password hash.")
    if "password" in name or "passwd" in name or "credential" in name:
        return _("The file holds a value in a password field.")
    if "token" in name or "secret" in name or "api" in name or "key" in name:
        return _("The file holds a value in a key or token field.")
    return _("The file holds a value shaped like a credential.")


# ── Reading the records ──────────────────────────────────────────────────────


def _records(details: Any) -> list[Mapping[str, Any]]:
    view = details if isinstance(details, Mapping) else {}
    raw = view.get(FILE_EVIDENCE_KEY)
    if not isinstance(raw, list):
        return []
    return [entry for entry in raw if isinstance(entry, Mapping)]


def _unc_parts(locator: str) -> tuple[str, str, str]:
    """``(host, share, path)`` of a UNC locator, empty strings when it is not one."""
    text = str(locator or "").strip()
    if not text.startswith("\\\\"):
        return "", "", ""
    # The archive-member suffix stays on the path, never on the host or share.
    outer, _, member = text.partition("!/")
    parts = [part for part in outer[2:].split("\\") if part]
    if not parts:
        return "", "", ""
    host = parts[0]
    share = parts[1] if len(parts) > 1 else ""
    path = "\\".join(parts[2:])
    if member:
        path = f"{path}!/{member}" if path else f"!/{member}"
    return host, share, path


def _line(raw: Any) -> int | None:
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def build_file_evidence(
    details: Any, *, limit: int = MAX_CLIENT_FILE_EVIDENCE, report_domain: str = ""
) -> tuple[FileEvidence, ...]:
    """The files a finding was read out of, most precise first, capped at ``limit``.

    A record with no locator is dropped (there is nothing for the client to
    open). Host and share are taken from the record when it carries them and
    derived from the UNC path otherwise, so a record written before those fields
    existed still resolves. Deduplicated per ``(locator, line)``.
    """
    out: list[FileEvidence] = []
    seen: set[tuple[str, int | None]] = set()
    for record in _records(details):
        locator = str(record.get("unc") or record.get("path") or "").strip()
        if not locator:
            continue
        line = _line(record.get("line"))
        key = (locator, line)
        if key in seen:
            continue
        seen.add(key)
        host, share, path = _unc_parts(locator)
        out.append(
            FileEvidence(
                locator=locator,
                host=str(record.get("host") or host or "").strip(),
                share=str(record.get("share") or share or "").strip(),
                path=path or locator,
                line=line,
                reason=flag_reason(record.get("detector")),
                readers=file_readers_view(record.get("readers"), report_domain=report_domain),
            )
        )
        if len(out) >= max(0, int(limit)):
            break
    return tuple(out)


def file_evidence_on_shares(details: Any) -> tuple[FileEvidence, ...]:
    """Every file on a SHARE a finding was read out of, uncapped.

    For a surface that places a finding on the shares it came from (the web's
    Shares page): it needs every share and file, not the client list capped at
    :data:`MAX_CLIENT_FILE_EVIDENCE`. A file read on a host itself (no share) is
    left out. Same allow-list of fields, so no recovered value rides along.
    """
    total = len(_records(details))
    return tuple(
        entry
        for entry in build_file_evidence(details, limit=max(total, 1))
        if entry.share
    )


def file_evidence_omitted(details: Any, *, limit: int = MAX_CLIENT_FILE_EVIDENCE) -> int:
    """How many files the cap left out of the client-facing list."""
    total = len(
        {
            (
                str(record.get("unc") or record.get("path") or "").strip(),
                _line(record.get("line")),
            )
            for record in _records(details)
            if str(record.get("unc") or record.get("path") or "").strip()
        }
    )
    return max(0, total - max(0, int(limit)))


def file_evidence_view(
    details: Any, *, limit: int = MAX_CLIENT_FILE_EVIDENCE, report_domain: str = ""
) -> list[dict[str, Any]]:
    """The rows the web and the persisted block read (an allow-list of fields)."""
    return [
        entry.to_dict()
        for entry in build_file_evidence(details, limit=limit, report_domain=report_domain)
    ]


def file_evidence_lines(
    details: Any, *, limit: int = MAX_CLIENT_FILE_EVIDENCE, report_domain: str = ""
) -> list[str]:
    """One client-facing line per file, for the report's notes block.

    Names the locator, the host when the locator does not already carry it, the
    line when there is one, the plain reason and, when recorded, who can read the
    file (worded by the share verification SSOT).
    """
    lines: list[str] = []
    for entry in build_file_evidence(details, limit=limit, report_domain=report_domain):
        line = f"{entry.locator}{entry.suffix}. {entry.reason}"
        if entry.readers and entry.readers.get("line"):
            line = join_sentences((line, entry.readers['line']))
        lines.append(line)
    return lines


def file_evidence_omitted_line(
    details: Any, *, limit: int = MAX_CLIENT_FILE_EVIDENCE
) -> str:
    """One line stating the files the cap left out (``""`` when it left none)."""
    omitted = file_evidence_omitted(details, limit=limit)
    if omitted <= 0:
        return ""
    return trn(
        "{n} further file holds the same kind of value and is listed in the scan data.",
        "{n} further files hold the same kind of value and are listed in the scan data.",
        omitted,
    )


__all__ = (
    "FILE_EVIDENCE_KEY",
    "MAX_CLIENT_FILE_EVIDENCE",
    "FileEvidence",
    "build_file_evidence",
    "file_evidence_lines",
    "file_evidence_omitted",
    "file_evidence_omitted_line",
    "file_evidence_view",
    "flag_reason",
)
