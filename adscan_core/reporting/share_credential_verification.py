"""Verification level of a share-file-credential edge source: the client copy.

A share-file-credential attack step (a Group Policy Preferences password or
autologon secret, or a password recovered from a readable share or file) is
attributed to the principals that could reach the file it lived in. The strength
of that attribution is not uniform: for some principals ADscan confirmed read
access live, for others it evaluated both the share and the file's NTFS
permissions, and for others only ONE of the two permission layers was read: the
share-level permission with the folder's NTFS layer unread, or the root folder's
NTFS permission with the share-level layer unread (the share's own permissions
need local administrator rights on the host, so a lower-privilege scan reads only
the folder). An auditor reading the deliverable needs to know which level they are
looking at, so a partial attribution is never mistaken for a proven one, and the
copy must name the layer that was actually read, never the other one.

The collector records the level as a tag on the edge ``notes.verification``. This
module is the single definition of the client-facing sentence for each tag, and
the predicate for which relations carry one. The PDF report and the paid web
platform both read from here, so the same level is worded identically wherever a
client meets it.

``self_mxac`` semantics matter for the copy and are easy to get wrong. It does
not identify the exact principal. It records that the scanning identity, a
provable member of a broad group such as Everyone or Authenticated Users, read
the file, and it attributes that read to the broad group as a verified floor. So
its sentence says the access was confirmed for the group and calls it a floor,
never "only this principal" and never an exact per-principal mapping.

Pure logic: no IO, no console, no network, no ``adscan_internal`` import. Safe to
import from ``adscan_core``, the LITE runtime, the PRO report renderer and the web
backend alike.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop, tr
from adscan_core.reporting.i18n.formatting import join_sentences

#: The verification tags the share collector stamps on a share-access edge. This
#: module is their single definition: ``adscan_internal.services.collector.
#: share_ntfs_verification`` imports them from here, and the web backend reads them
#: here too. They are stable protocol tokens persisted in edge notes, so a token is
#: never renamed.
VERIFICATION_SELF_MXAC = "self_mxac"
VERIFICATION_NTFS_COMPUTED = "ntfs_computed"
#: Only the SHARE-level permission was read (SRVSVC level 502); the root folder's
#: NTFS permission was not, or could not be evaluated for the principal.
VERIFICATION_SHARE_ACL_ONLY = "share_acl_only"
#: Only the root FOLDER's NTFS permission was read (SMB2 QueryInfo on the share
#: root); the share-level permission was not (level 502 needs local administrator
#: rights). The reverse of ``share_acl_only``: never worded as "share-level".
VERIFICATION_FOLDER_ACL_ONLY = "folder_acl_only"

#: ``notes.source_basis`` of a share-credential step attributed to the account
#: that read the file because no read set was measured for the share. Its tier
#: is ``self_mxac`` (that account's own access, confirmed live), but its source
#: is that one account, not a group, so the group sentence is never shown for it.
SOURCE_BASIS_SCAN_ACCOUNT_READ = "scan_account_read"

#: Why a ``scan_account_read`` step names one account: the client sentence the
#: engine persists in ``notes.verification_reason`` and the edge panel prints.
#: This is the NO-LAYER case (neither the share nor the folder permissions were
#: read). The single-layer case uses :data:`SCAN_ACCOUNT_READ_REASON_SINGLE_LAYER`.
SCAN_ACCOUNT_READ_REASON = gettext_noop(
    "No read set was measured for this share, so the step is attributed to the account "
    "that read the file: its own access is proven, who else can read it is not."
)

#: Why a ``scan_account_read`` step names one account when exactly ONE permission
#: layer was read. One layer alone (the share-level permission with the folder's
#: NTFS layer unread, or the folder's NTFS layer with the share-level unread) is an
#: upper bound on who can read the file, never the effective (share ∩ NTFS) access,
#: so it cannot be the proven source. The layer's principals are kept as
#: unconfirmed leads; the proven source is the account that read the file.
SCAN_ACCOUNT_READ_REASON_SINGLE_LAYER = gettext_noop(
    "Only one permission layer was read for this share (the share-level permission or the "
    "folder's NTFS permission, not both), which is an upper bound on who can read the file "
    "rather than the effective access, so the step is attributed to the account that read "
    "the file: its own access is proven, who else can read it is not."
)

#: Tiers whose access was read from ONE permission layer only, so the shown access
#: is an upper bound of the effective (share ∩ NTFS) access, never the effective
#: access itself. Kept as leads (recall), flagged as not verified.
SINGLE_LAYER_VERIFICATIONS = (VERIFICATION_SHARE_ACL_ONLY, VERIFICATION_FOLDER_ACL_ONLY)

#: Tiers where the recorded access IS the effective access (share ∩ NTFS computed,
#: or confirmed live against the scanning identity's own token).
EFFECTIVE_ACCESS_VERIFICATIONS = (VERIFICATION_NTFS_COMPUTED, VERIFICATION_SELF_MXAC)

#: Every tier, most certain first. The precedence a consumer uses when the same
#: principal reaches a share through edges of several tiers: the folder's NTFS
#: permission ranks above the share-level one because files inherit from the
#: folder, so it is the closer bound of who can read a file kept there.
VERIFICATION_PRECEDENCE = (
    VERIFICATION_SELF_MXAC,
    VERIFICATION_NTFS_COMPUTED,
    VERIFICATION_FOLDER_ACL_ONLY,
    VERIFICATION_SHARE_ACL_ONLY,
)

#: ``sd_source`` values (edge notes) of a share whose access came from its root
#: FOLDER's NTFS DACL because the share's own permissions were not read.
#: ``smb2_path_root`` is the collector's current label; ``smb2_share_root`` is the
#: label collections before 15.0.1 gave the same folder DACL (read through the share
#: root and filed as the share descriptor, then tagged ``ntfs_computed``, an
#: intersection of one object with itself). Both are the folder layer.
FOLDER_LEVEL_SD_SOURCES = frozenset({"smb2_path_root", "smb2_share_root"})

#: The attack-step relations whose source is a principal that could read the file
#: holding the credential, and which therefore carry a verification level. Only
#: these get a label; any other relation is out of scope (no label ever).
SHARE_CREDENTIAL_RELATIONS = (
    "GPPPassword",
    "GPPAutologon",
    "PasswordInShare",
    "PasswordInFile",
)

_SHARE_CREDENTIAL_RELATIONS_LOWER = frozenset(
    r.lower() for r in SHARE_CREDENTIAL_RELATIONS
)

#: Client-facing sentence per level. Authored client-safe: no internal mechanic,
#: no tool or product name, honest about a partial attribution.
_VERIFICATION_LABELS: dict[str, str] = {
    VERIFICATION_SELF_MXAC: gettext_noop(
        "Read access confirmed live for this group, verified with the scanning "
        "identity, which belongs to it. This is a verified floor for the group, "
        "not an exact per-principal mapping."
    ),
    VERIFICATION_NTFS_COMPUTED: gettext_noop(
        "Share and file NTFS permissions were both evaluated for this principal."
    ),
    VERIFICATION_SHARE_ACL_ONLY: gettext_noop(
        "Share-level access only. The file's NTFS permissions could not be "
        "verified, so this attribution is a lead rather than a confirmed read."
    ),
    VERIFICATION_FOLDER_ACL_ONLY: gettext_noop(
        "Folder-level access only. The folder's NTFS permissions were read but the "
        "share permissions were not, so this attribution is a lead rather than a "
        "confirmed read."
    ),
}

#: Short badge and one-line note per single-layer tier, for a share-access row
#: (the web Shares view, the CLI share table). The note names the layer that WAS
#: read and the one that was not.
_SINGLE_LAYER_CAVEATS: dict[str, tuple[str, str]] = {
    VERIFICATION_SHARE_ACL_ONLY: (
        gettext_noop("Share-level only"),
        gettext_noop("Share-level only: NTFS not verified, review recommended"),
    ),
    VERIFICATION_FOLDER_ACL_ONLY: (
        gettext_noop("Folder-level only"),
        gettext_noop("Folder NTFS permissions only, share permissions not read. Review recommended"),
    ),
}
_MIXED_SINGLE_LAYER_CAVEAT = (
    gettext_noop("Not fully verified"),
    gettext_noop("Read from one permission layer only (share or folder), review recommended"),
)


def normalize_share_verification(verification: Any, sd_source: Any = None) -> str:
    """Return the verification tier an edge's notes actually support.

    The tier stamped by the collector is authoritative, with one correction: an
    edge whose ``sd_source`` says its access came from the root FOLDER's NTFS DACL
    was built from the folder layer, whatever tier an older collection tagged it
    with (before 15.0.1 those edges read ``share_acl_only``, or ``ntfs_computed``
    from intersecting the folder DACL with itself). Reading them through this
    function words a 15.0.0 workspace as truthfully as a new one. A live-confirmed
    ``self_mxac`` tier is never changed.

    Args:
        verification: The ``notes.verification`` tag (any case), or ``None``.
        sd_source: The ``notes.sd_source`` of the edge, when known.

    Returns:
        The lower-cased tier, or ``""`` when no tag was recorded.
    """

    tier = str(verification or "").strip().lower()
    if not tier:
        return ""
    source = str(sd_source or "").strip().lower()
    if source in FOLDER_LEVEL_SD_SOURCES and tier in (
        VERIFICATION_SHARE_ACL_ONLY,
        VERIFICATION_NTFS_COMPUTED,
    ):
        return VERIFICATION_FOLDER_ACL_ONLY
    return tier


def verification_rank(verification: Any) -> int:
    """Certainty rank of a tier: higher is more certain; ``-1`` when unknown."""

    tier = str(verification or "").strip().lower()
    if tier not in VERIFICATION_PRECEDENCE:
        return -1
    return len(VERIFICATION_PRECEDENCE) - 1 - VERIFICATION_PRECEDENCE.index(tier)


def share_access_caveat(verifications: Iterable[Any]) -> tuple[str, str]:
    """``(badge, note)`` for a share-access row read from one layer only.

    Args:
        verifications: The tiers of the row's (or principal's) edges.

    Returns:
        The badge and note of the single-layer tier among them, a combined
        caveat when both single-layer tiers appear, or ``("", "")`` when no
        edge was single-layer (the access shown is the effective access).
    """

    tiers = {str(v or "").strip().lower() for v in verifications}
    single = [t for t in SINGLE_LAYER_VERIFICATIONS if t in tiers]
    if not single:
        return "", ""
    badge, note = _MIXED_SINGLE_LAYER_CAVEAT if len(single) > 1 else _SINGLE_LAYER_CAVEATS[single[0]]
    return gettext(badge), gettext(note)


def is_share_credential_relation(relation: Any) -> bool:
    """Return whether a relation is a share-file-credential step in scope.

    Only these relations attribute a recovered credential to the principals that
    could read the file it lived in, so only these ever carry a verification
    level. Case-insensitive; a non-string or unknown relation is out of scope.
    """

    return str(relation or "").strip().lower() in _SHARE_CREDENTIAL_RELATIONS_LOWER


def verification_level_label(verification: Any) -> str:
    """Return the client-facing sentence for a verification tag, or ``""``.

    Args:
        verification: The ``notes.verification`` tag stamped on the edge
            (``"self_mxac"`` / ``"ntfs_computed"`` / ``"folder_acl_only"`` /
            ``"share_acl_only"``), or a missing/unknown value.

    Returns:
        The client-safe sentence for the level, or an empty string when the tag
        is absent or unrecognised. An empty string means the render omits the
        label rather than fabricating a certainty ADscan did not record.
    """

    key = str(verification or "").strip().lower()
    label = _VERIFICATION_LABELS.get(key, "")
    return gettext(label) if label else ""


def _verification_from_step_details(details: Any) -> str:
    """Extract the verification tag from a step's ``details`` (or nested notes)."""

    if not isinstance(details, Mapping):
        return ""
    value = details.get("verification")
    if value:
        return normalize_share_verification(value, details.get("sd_source"))
    # Some display paths carry the raw edge notes nested under ``details["notes"]``
    # rather than spread into ``details`` directly; look there too.
    nested = details.get("notes")
    if isinstance(nested, Mapping):
        return normalize_share_verification(
            nested.get("verification"), nested.get("sd_source")
        )
    return ""


def _source_basis_from_step_details(details: Any) -> str:
    """Extract ``source_basis`` from a step's ``details`` (or nested notes)."""

    if not isinstance(details, Mapping):
        return ""
    value = details.get("source_basis")
    if not value and isinstance(details.get("notes"), Mapping):
        value = details["notes"].get("source_basis")
    return str(value or "").strip().lower()


def _scan_account_read_reason(record: Mapping[str, Any]) -> str:
    """The client sentence for a ``scan_account_read`` source, from what was recorded.

    The engine persists the exact reason in ``verification_reason``: the no-layer
    sentence (:data:`SCAN_ACCOUNT_READ_REASON`) when neither permission layer was
    read, or the single-layer one (:data:`SCAN_ACCOUNT_READ_REASON_SINGLE_LAYER`)
    when exactly one was. Both are translation keys, so the stored English is
    rendered in the report's language. A record that stored no reason (an older
    workspace) falls back to the no-layer sentence.
    """
    stored = str(record.get("verification_reason") or "").strip()
    return gettext(stored) if stored else gettext(SCAN_ACCOUNT_READ_REASON)


def source_verification_label_for_step(step: Any) -> str:
    """Return the source verification label for one attack-path step, or ``""``.

    Reads the step's relation and its ``details`` (where the attack-path SSOT
    spreads the edge notes). Returns the client-facing sentence only when the
    relation is a share-file-credential step AND a recognised verification tag is
    present; otherwise an empty string (out-of-scope relation, or no tag).

    Args:
        step: A raw attack-path step dict with ``action``/``relation`` and an
            optional ``details`` dict.

    Returns:
        The client-safe verification sentence, or ``""``.
    """

    if not isinstance(step, Mapping):
        return ""
    relation = step.get("action") or step.get("relation") or step.get("type") or ""
    if not is_share_credential_relation(relation):
        return ""
    if _source_basis_from_step_details(step.get("details")) == SOURCE_BASIS_SCAN_ACCOUNT_READ:
        # The ``self_mxac`` sentence speaks of a group; this source is the one
        # account that read the file. No sentence beats a wrong one.
        return ""
    return verification_level_label(_verification_from_step_details(step.get("details")))


def _origin_location(origin: Mapping[str, Any]) -> str:
    """Where one recorded origin points: its UNC path, else its logical path.

    The engine records the UNC path of a share file under ``artifact`` and the
    logical path of any other artifact under ``path`` (never a local copy). A
    record with neither names its share only.
    """
    artifact = str(origin.get("artifact") or "").strip()
    if artifact:
        return artifact
    path = str(origin.get("path") or "").strip()
    if path:
        return path
    host = str(origin.get("host") or "").strip()
    share = str(origin.get("share") or "").strip()
    return f"\\\\{host}\\{share}" if host and share else ""


def share_credential_provenance_view(
    relation: Any,
    notes: Any,
    *,
    principal_label: Any = None,
) -> dict[str, Any] | None:
    """Where a share-file credential was found and who can read that file.

    One view for every surface that shows a share-credential step (the web edge
    panel today), read from the edge notes the provenance service writes:

    * ``found_in``: one entry per place the credential was found (``origins``:
      host, share, UNC path, line). An edge recorded before per-file origins
      existed falls back to its ``artifact`` only when that is a UNC path; the
      hosts and shares of a whole review batch are never shown as the file's
      location.
    * ``reader_note``: what the edge's source (one read-capable principal) rests
      on, worded by the verification SSOT of this module; for the account that
      read the file when no read set was measured, :data:`SCAN_ACCOUNT_READ_REASON`.
    * ``other_readers``: the lower-tier read-capable principals the edge carries
      (``other_read_sources``), each with its own tier sentence.

    Args:
        relation: The step's relation; out-of-scope relations return ``None``.
        notes: The edge notes (``graph_notes`` on the web).
        principal_label: Optional callable that turns a raw principal label into
            its client display (the label SSOT of the caller's surface).

    Returns:
        The view, or ``None`` when the relation is out of scope or the notes
        carry nothing to show (no fabrication).
    """

    if not is_share_credential_relation(relation) or not isinstance(notes, Mapping):
        return None

    def _display(raw: Any) -> str:
        text = str(raw or "").strip()
        if not text or principal_label is None:
            return text
        try:
            return str(principal_label(text) or text)
        except Exception:  # noqa: BLE001 - a display helper never hides a reader
            return text

    found_in: list[dict[str, Any]] = []
    seen: set[tuple[str, Any]] = set()
    origins = notes.get("origins")
    for origin in origins if isinstance(origins, list) else ():
        if not isinstance(origin, Mapping):
            continue
        location = _origin_location(origin)
        if not location:
            continue
        line = origin.get("line")
        line = line if isinstance(line, int) and not isinstance(line, bool) and line > 0 else None
        if (location, line) in seen:
            continue
        seen.add((location, line))
        found_in.append(
            {
                "location": location,
                "host": str(origin.get("host") or "").strip(),
                "share": str(origin.get("share") or "").strip(),
                "line": line,
            }
        )
    if not found_in:
        artifact = str(notes.get("artifact") or "").strip()
        if artifact.startswith("\\\\"):
            found_in.append({"location": artifact, "host": "", "share": "", "line": None})

    basis = _source_basis_from_step_details(notes)
    if basis == SOURCE_BASIS_SCAN_ACCOUNT_READ:
        reader_note = _scan_account_read_reason(notes)
    else:
        reader_note = verification_level_label(_verification_from_step_details(notes))

    other_readers: list[dict[str, str]] = []
    others = notes.get("other_read_sources")
    for other in others if isinstance(others, list) else ():
        if not isinstance(other, Mapping):
            continue
        label = _display(other.get("label") or other.get("sid"))
        if not label:
            continue
        tier = normalize_share_verification(other.get("verification"))
        other_readers.append(
            {
                "label": label,
                "verification": tier,
                "verification_label": verification_level_label(tier),
            }
        )

    if not found_in and not reader_note and not other_readers:
        return None
    return {
        "found_in": found_in,
        "source_basis": basis,
        "reader_note": reader_note,
        "other_readers": other_readers,
    }


def _reader_display(entry: Mapping[str, Any], report_domain: str) -> str:
    """A reader's client name through the humanization SSOT (never translated)."""
    from adscan_core.reporting.principal_display import (  # noqa: PLC0415
        humanize_principal_for_prose,
    )

    raw = str(entry.get("label") or entry.get("sid") or "").strip()
    if not raw:
        return ""
    method = str(entry.get("method") or "").strip().lower()
    kind = "user" if method == SOURCE_BASIS_SCAN_ACCOUNT_READ else "group"
    try:
        return humanize_principal_for_prose(label=raw, kind=kind, report_domain=report_domain) or raw
    except Exception:  # noqa: BLE001 - a display helper never hides a reader
        return raw


def file_readers_view(readers: Any, *, report_domain: str = "") -> dict[str, Any] | None:
    """Who can read one file, as a client reads it, from a persisted readers record.

    ``readers`` is the record the provenance service writes on every origin of a
    share-file credential (the attack step's ``origins[*].readers`` and the
    finding's ``secret_locations[*].readers``): ``principals`` (the top tier),
    ``others`` (lower tiers) and, when no read set was measured,
    ``source_basis = scan_account_read`` with its reason. Every proof is worded
    by this module's verification SSOT; every name goes through the
    humanization SSOT, so a directory's own group names stay as the directory
    returns them.

    Returns:
        ``{"readers", "note", "others": [{"readers", "note"}], "line"}``, where
        ``line`` is the one sentence a report prints; ``None`` when the record
        names nobody and states no basis.
    """
    if not isinstance(readers, Mapping):
        return None
    principals = [p for p in readers.get("principals") or () if isinstance(p, Mapping)]
    names: list[str] = []
    for entry in principals:
        name = _reader_display(entry, report_domain)
        if name and name not in names:
            names.append(name)
    if str(readers.get("source_basis") or "").strip().lower() == SOURCE_BASIS_SCAN_ACCOUNT_READ:
        note = _scan_account_read_reason(readers)
    else:
        tiers = [normalize_share_verification(p.get("verification")) for p in principals]
        tiers = [t for t in tiers if t]
        best = max(tiers, key=verification_rank) if tiers else ""
        note = verification_level_label(best)

    groups: list[dict[str, Any]] = []
    for entry in readers.get("others") or ():
        if not isinstance(entry, Mapping):
            continue
        name = _reader_display(entry, report_domain)
        if not name or name in names:
            continue
        tier_note = verification_level_label(normalize_share_verification(entry.get("verification")))
        group = next((g for g in groups if g["note"] == tier_note), None)
        if group is None:
            group = {"readers": [], "note": tier_note}
            groups.append(group)
        if name not in group["readers"]:
            group["readers"].append(name)

    if not names and not note and not groups:
        return None
    parts: list[str] = []
    if names:
        parts.append(tr("Readable by {readers}.", readers=", ".join(names)))
    if note:
        parts.append(note)
    for group in groups:
        parts.append(tr("Also readable by {readers}.", readers=", ".join(group["readers"])))
        if group["note"]:
            parts.append(group["note"])
    return {"readers": names, "note": note, "others": groups, "line": join_sentences(parts)}


__all__ = [
    "EFFECTIVE_ACCESS_VERIFICATIONS",
    "FOLDER_LEVEL_SD_SOURCES",
    "SCAN_ACCOUNT_READ_REASON",
    "SCAN_ACCOUNT_READ_REASON_SINGLE_LAYER",
    "SHARE_CREDENTIAL_RELATIONS",
    "SINGLE_LAYER_VERIFICATIONS",
    "SOURCE_BASIS_SCAN_ACCOUNT_READ",
    "VERIFICATION_FOLDER_ACL_ONLY",
    "VERIFICATION_NTFS_COMPUTED",
    "VERIFICATION_PRECEDENCE",
    "VERIFICATION_SELF_MXAC",
    "VERIFICATION_SHARE_ACL_ONLY",
    "file_readers_view",
    "is_share_credential_relation",
    "normalize_share_verification",
    "share_access_caveat",
    "share_credential_provenance_view",
    "source_verification_label_for_step",
    "verification_level_label",
    "verification_rank",
]
