"""Helpers to build share-origin credential provenance artifacts.

Centralizes creation of:
- ``source_context`` payloads used by spraying flows.
- ``CredentialSourceStep`` lists used by ``add_credential`` attack-graph recording.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import PurePosixPath
from typing import Any

from adscan_core.graph_file_reader import inventory_dir_in
from adscan_core.reporting.share_credential_verification import (
    SINGLE_LAYER_VERIFICATIONS as _SINGLE_LAYER_VERIFICATIONS,
    VERIFICATION_FOLDER_ACL_ONLY as _FOLDER_ACL_ONLY,
    VERIFICATION_NTFS_COMPUTED as _NTFS_COMPUTED,
    VERIFICATION_PRECEDENCE as _VERIFICATION_PRECEDENCE,
    VERIFICATION_SELF_MXAC as _SELF_MXAC,
    VERIFICATION_SHARE_ACL_ONLY as _SHARE_ACL_ONLY,
    SCAN_ACCOUNT_READ_REASON as _SCAN_ACCOUNT_READ_REASON,
    SCAN_ACCOUNT_READ_REASON_SINGLE_LAYER as _SCAN_ACCOUNT_READ_REASON_SINGLE_LAYER,
    SOURCE_BASIS_SCAN_ACCOUNT_READ,
    normalize_share_verification,
)
from adscan_core.reporting.principal_display import resolve_sid_display_name
from adscan_core.reporting.share_file_identity import (
    merge_aliases,
    share_file_identity,
    shares_exposing_file,
)
from adscan_core.reporting.unauthenticated_reach import (
    REACHED_VIA_GUEST_SESSION,
    REACHED_VIA_NULL_SESSION,
)
from adscan_core.rich_output import print_exception
from adscan_internal.services.base_service import BaseService
from adscan_internal.services.well_known_principals import NON_GRANTEE_SIDS
from adscan_internal.services.smb_guest_auth_service import (
    is_credential_less_reader_identity,
)

# The only two honest bind kinds a pre-credential read can carry. A read-set is
# proven over exactly one of them; anything else normalizes to the conservative
# null-session default (today's long-standing behavior).
#: ``source_context`` key: where each candidate of a batch was found
#: (``{candidate: [origin, ...]}``). In memory only; see
#: :meth:`ShareCredentialProvenanceService.candidate_source_context`.
CANDIDATE_ORIGINS_KEY = "candidate_origins"

#: Why a step is attributed to the account that read the file.
def split_smb_loot_path(file_path: str) -> tuple[str, str, str] | None:
    """Return ``(host, share, remote_tail)`` for a local SMB loot path.

    Share spidering mirrors the remote tree locally, so the remote location of a
    recovered secret is recoverable from where its file landed on disk:
    ``…/smb/rclone/<run>/loot/<host>/<share>/<path>`` for the deterministic scan
    and ``…/smb/cifs/mounts/<host>/<share>/<path>`` for the mounted one. Returns
    ``None`` for any other layout (WinRM sensitive files, ad-hoc artifacts).
    """
    normalized = str(file_path or "").strip().replace("\\", "/")
    if not normalized:
        return None
    if "/smb/rclone/" in normalized and "/loot/" in normalized:
        relative = normalized.split("/loot/", 1)[1]
    elif "/smb/cifs/mounts/" in normalized:
        relative = normalized.split("/smb/cifs/mounts/", 1)[1]
    else:
        return None
    parts = [part for part in relative.strip("/").split("/") if part]
    if len(parts) < 2:
        return None
    return parts[0], parts[1], "/".join(parts[2:])


def share_file_origin(artifact: str | None) -> dict[str, str] | None:
    """The host, share and UNC path of the share FILE an artifact names.

    The per-file origin of a credential found in share content: ``{"host",
    "share", "artifact"}`` (``artifact`` is the UNC path). Recognises a UNC path
    (``\\\\host\\share\\...``) and the local loot layouts share spidering
    writes (:func:`split_smb_loot_path`); a member inside an archive keeps its
    ``!/`` suffix. ``None`` for anything else (a label, a host filesystem path),
    so a caller never reads a share out of text that names none.
    """
    text = str(artifact or "").strip()
    if not text:
        return None
    outer, sep, inner = text.partition("!/")
    normalized = outer.replace("\\", "/")
    if normalized.startswith("//"):
        parts = [segment for segment in normalized.split("/") if segment]
        if len(parts) < 2:
            return None
        host, share, tail = parts[0], parts[1], "/".join(parts[2:])
    else:
        split = split_smb_loot_path(outer)
        if split is None:
            return None
        host, share, tail = split
    unc = f"\\\\{host}\\{share}"
    if tail:
        unc = f"{unc}\\" + tail.replace("/", "\\")
    if sep:
        unc = f"{unc}!/{inner}"
    # One physical file, one origin: a file two shares expose (a NETLOGON script
    # is also under SYSVOL) is named by its canonical path, the other kept as an
    # alias (``share_file_identity``, the SSOT).
    identity = share_file_identity(unc)
    if identity is None:
        return {"host": host, "share": share, "artifact": unc}
    record: dict[str, Any] = {
        "host": identity.host,
        "share": identity.share,
        "artifact": identity.unc,
    }
    if identity.aliases:
        record["aliases"] = list(identity.aliases)
    return record


def scan_account_read_tier_notes(
    entry_label: str, auth_username: str | None, *, single_layer: bool = False
) -> dict[str, str]:
    """The tier notes of a step that falls back to the account that read the file.

    When the effective read set could not be proven for a share, the only proven
    reader is the account the file was read with. That is the ``self_mxac`` tier
    (access confirmed live with the scanning identity's own token), recorded as
    such with the reason, so the edge says what its source rests on instead of
    carrying a bare account name. Empty when the fallback is not that account (a
    credential-less perspective resolves to a well-known principal, which the
    reconciliation pass re-sources once a read set exists).

    Args:
        single_layer: ``True`` when exactly ONE permission layer was read (its
            principals are kept as unconfirmed leads elsewhere), ``False`` when
            no layer was read at all. Selects the reason that states the actual
            case.
    """
    account = str(auth_username or "").strip()
    if not account or str(entry_label or "").strip().casefold() != account.casefold():
        return {}
    reason = _SCAN_ACCOUNT_READ_REASON_SINGLE_LAYER if single_layer else _SCAN_ACCOUNT_READ_REASON
    return {
        "verification": _SELF_MXAC,
        "method": SOURCE_BASIS_SCAN_ACCOUNT_READ,
        "source_basis": SOURCE_BASIS_SCAN_ACCOUNT_READ,
        "verification_reason": reason,
    }


def file_readers_record(
    primary: Sequence[Mapping[str, Any]],
    others: Sequence[Mapping[str, Any]],
    *,
    auth_username: str | None,
) -> dict[str, Any]:
    """Who can read one file and on what proof: the record both consumers persist.

    ``primary`` and ``others`` are the two tiers :meth:`ShareCredentialProvenanceService.
    resolve_share_read_set_tiers` returned for the file's share. With a proven
    read set the record names it (``principals``, the top tier, and ``others``).
    Without one it names the account that read the file, tier ``self_mxac`` with
    ``source_basis = scan_account_read`` and the reason: that account's own access
    is proven, who else can read it is not. Never a guess. When exactly one
    permission layer was read, the resolver demotes its principals to ``others``
    (one layer is only an upper bound), so ``primary`` is empty and those
    unconfirmed leads are kept under ``others`` here with their tier, and the
    reason states the single-layer case.

    The attack step's origins (``notes.origins[*].readers``) and the finding's
    ``secret_locations[*].readers`` are both this record, from the same call.
    """

    def _entry(src: Mapping[str, Any]) -> dict[str, str]:
        return {
            "sid": str(src.get("sid") or ""),
            "label": reader_label(src),
            "verification": str(src.get("verification") or ""),
            "method": str(src.get("method") or ""),
        }

    if primary:
        record: dict[str, Any] = {"principals": [_entry(src) for src in primary]}
        primary_sids = {str(src.get("sid") or "") for src in primary}
        extra = [_entry(o) for o in others if str(o.get("sid") or "") not in primary_sids]
        if extra:
            record["others"] = extra
        bounded = next((src.get("readers_bounded") for src in primary if src.get("readers_bounded")), None)
        if bounded:
            # Named one by one up to the bound; the rest are counted, not hidden.
            record["bounded"] = dict(bounded)
        return record
    account = str(auth_username or "").strip()
    # One permission layer read -> its principals arrive as ``others`` (unconfirmed
    # leads kept, never the source); no layer read -> ``others`` is empty. The reason
    # states which case it is.
    leads = [_entry(o) for o in others if str(o.get("sid") or "")]
    single_layer = bool(leads)
    record = {
        "principals": (
            [
                {
                    "sid": "",
                    "label": account,
                    "verification": _SELF_MXAC,
                    "method": SOURCE_BASIS_SCAN_ACCOUNT_READ,
                }
            ]
            if account
            else []
        ),
        "source_basis": SOURCE_BASIS_SCAN_ACCOUNT_READ,
        "verification_reason": (
            _SCAN_ACCOUNT_READ_REASON_SINGLE_LAYER if single_layer else _SCAN_ACCOUNT_READ_REASON
        ),
    }
    if leads:
        record["others"] = leads
    return record


def reader_label(src: Mapping[str, Any]) -> str:
    """The display label of one reader: its recorded name, else the well-known SID's.

    A reader the light share probe measured carries a SID and often no name
    (``Server Operators``, ``SYSTEM``); the humanization SSOT names it, so no
    reader record is ever an empty label. A SID the SSOT does not know keeps the
    SID itself.
    """
    label = str(src.get("label") or "").strip()
    if label:
        return label
    sid = str(src.get("sid") or "").strip()
    return resolve_sid_display_name(sid) or sid


def other_read_source_records(others: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
    """The lower-tier readers an edge carries in ``other_read_sources``, labelled."""
    return [
        {
            "sid": str(other.get("sid") or ""),
            "label": reader_label(other),
            "verification": str(other.get("verification") or ""),
            "method": str(other.get("method") or ""),
        }
        for other in others
    ]


_KNOWN_REACHED_VIA: frozenset[str] = frozenset({REACHED_VIA_NULL_SESSION, REACHED_VIA_GUEST_SESSION})


# ---------------------------------------------------------------------------
# Ambient "this share read is credential-less" scope
# ---------------------------------------------------------------------------
#
# The share-spidering/secret review credential producers (``cli/creds.py``'s
# ``process_cpassword_text`` / ``_store_recovered_securestring_credential``,
# ``cli/smb.py``'s ``_handle_prioritized_findings_actions``) sit ~6-9 stack
# frames below the ONE place that knows whether the CURRENT share enumeration
# is running over a genuinely credential-less bind: ``run_null_shares`` /
# ``run_guest_shares`` in ``cli/smb.py``. The intervening frames
# (``_run_post_mapping_sensitive_data_workflow``, the deterministic
# share-reader method selector, the staged phase runner, ...) are
# ALSO reused by a genuinely AUTHENTICATED caller
# (``run_smb_share_credential_hunt``, driven from the attack-paths context
# with a real domain credential) — so a positional parameter threaded through
# every one of those frames would still need an explicit "no" default at each
# authenticated call site, for zero behavioural gain over an ambient scope.
#
# This mirrors the established pattern in ``attack_graph_service.py``
# (``suppress_dev_engine_picker`` / ``preselect_dev_engine_for_display``):
# "Scope it ... rather than threading an override through every nested call
# site." Re-entrant and asyncio-safe (``ContextVar``-backed) — safe across the
# ``asyncio.run(...)`` boundary the native share walk uses internally.
_ACTIVE_CREDENTIAL_LESS_SHARE_BIND: ContextVar[str | None] = ContextVar(
    "_active_credential_less_share_bind", default=None
)


@contextmanager
def credential_less_share_read_scope(reached_via: str) -> Iterator[None]:
    """Mark every share-secret producer that runs inside this scope as PROVEN
    over a credential-less (guest/null) SMB bind.

    ``run_null_shares`` / ``run_guest_shares`` (``cli/smb.py``) wrap their
    entire post-enumeration credential-hunt call in this scope with the exact
    bind kind (``REACHED_VIA_NULL_SESSION`` / ``REACHED_VIA_GUEST_SESSION``)
    they used to reach the shares. Any credential producer downstream —
    regardless of stack depth — reads it back via
    :func:`current_credential_less_share_bind` and, when set, MUST source its
    edge from the token-filtered measured read-set (never the scanner's own
    bind username) and stamp ``reached_via`` + ``unauthenticated_reachable``.

    Args:
        reached_via: ``REACHED_VIA_NULL_SESSION`` or ``REACHED_VIA_GUEST_SESSION``.
    """
    token = _ACTIVE_CREDENTIAL_LESS_SHARE_BIND.set(reached_via)
    try:
        yield
    finally:
        _ACTIVE_CREDENTIAL_LESS_SHARE_BIND.reset(token)


def current_credential_less_share_bind() -> str | None:
    """Return the active credential-less bind kind, or ``None`` outside the scope.

    ``None`` means "not currently inside a proven credential-less share read"
    — the authenticated default. Never guess; only
    :func:`credential_less_share_read_scope` sets this.
    """
    return _ACTIVE_CREDENTIAL_LESS_SHARE_BIND.get()


def resolve_ambient_share_read_provenance(
    provenance_origin: str,
    *,
    reader_username: str | None,
    shell: object | None = None,
    domain: str | None = None,
) -> tuple[str, str | None, str | None]:
    """Fold the ambient credential-less scope into one provenance decision.

    Every share-secret credential producer (share-secret review hunt,
    AI-triage findings) calls this immediately before
    :meth:`ShareCredentialProvenanceService.build_credential_source_steps` so
    a proven guest/null-session share read is NEVER attributed to the
    caller's own default ``provenance_origin`` (``"share_spidering"``, which
    ``build_credential_source_steps`` treats as an ordinary AUTHENTICATED
    read and therefore never token-filters or stamps
    ``unauthenticated_reachable``).

    Args:
        provenance_origin: The caller's own default origin
            (e.g. ``"share_spidering"``), returned unchanged when the scope
            does not apply to this read.
        reader_username: The identity that ACTUALLY read the file this
            credential came from for THIS producer call — the scan's own
            ``auth_username`` in scope at the call site. REQUIRED (no
            default) so no caller can silently fall back to the broad
            ambient-only behavior. ``credential_less_share_read_scope`` wraps
            an entire downstream credential-hunt chain — a guest session's
            recovered credential can be validated and the newly-owned
            AUTHENTICATED user can read further shares synchronously inside
            the same ``with`` block. Without this discriminator every
            credential recovered anywhere inside that chain would be
            mis-attributed to the guest/null bind, even one a real
            authenticated identity read. See
            :func:`adscan_internal.services.smb_guest_auth_service.is_credential_less_reader_identity`.
        shell: Session shell, forwarded to the guest-username resolver (for a
            per-domain/shell override of the guest transport username).
        domain: Domain, forwarded to the guest-username resolver.

    Returns ``(effective_origin, reached_via, perspective)``:

    * Outside :func:`credential_less_share_read_scope`, OR inside it but
      ``reader_username`` names a real authenticated identity (not the
      credential-less reader) — the caller's own ``provenance_origin``
      unchanged, ``reached_via=None``, ``perspective=None``. Byte-identical
      to today's authenticated path.
    * Inside the scope AND ``reader_username`` names the credential-less
      reader — ``effective_origin="unauth_enrichment"`` (so
      ``build_credential_source_steps`` applies the read-set token filter and
      stamps ``unauthenticated_reachable``), the exact proven bind as
      ``reached_via``, and the matching ``perspective``
      (``"guest"``/``"anonymous"``) so the no-read-set fallback resolves to
      the honest well-known node (GUESTS / ANONYMOUS LOGON) instead of the
      scanner's OWN transport identity (the engagement's generated guest name,
      ``adscan-<8 hex>``, see
      :func:`adscan_internal.services.smb_guest_auth_service.resolve_smb_guest_username`),
      which is never a client account.
    """
    bind = current_credential_less_share_bind()
    if not bind:
        return provenance_origin, None, None

    if not is_credential_less_reader_identity(reader_username, shell=shell, domain=domain):
        # An authenticated identity read this file INSIDE the ambient scope
        # (e.g. a re-entrant credential-hunt chain reading further shares as
        # a newly-owned user). The scope's guest/null attribution belongs to
        # the credential-less reads it was opened for, never to this one.
        return provenance_origin, None, None

    perspective = "guest" if bind == REACHED_VIA_GUEST_SESSION else "anonymous"
    return _UNAUTHENTICATED_REACHABLE_ORIGIN, bind, perspective


def _normalize_reached_via(reached_via: str | None) -> str:
    """Return a known ``reached_via`` token, defaulting to ``null_session``.

    The bind kind that performed the pre-credential read — ``null_session`` or
    ``guest_session``. An empty/unknown value falls back to ``null_session``, so a
    caller that does not know the bind (or a legacy edge) keeps today's behavior.
    """
    token = str(reached_via or "").strip().lower()
    return token if token in _KNOWN_REACHED_VIA else REACHED_VIA_NULL_SESSION


#: Everyone / World — kept as a case-insensitive literal here (rather than
#: importing ``adscan_core.reporting.well_known_principals``) to keep this
#: module's SID-shape checks self-contained; mirrors that module's own
#: ``_EVERYONE_SID`` constant.
_EVERYONE_SID = "S-1-1-0"


def _filter_primary_readset_for_credential_less_token(
    sources: list[dict[str, str]], reached_via: str
) -> list[dict[str, str]]:
    """Filter the PRIMARY read-set tier down to what a credential-less token can use.

    A ``self_mxac``-verified entry is DIRECT, LIVE proof from ADscan's own
    MaximalAccess probe over its own connection — not an ACL-membership
    INFERENCE (the thing the ordinary token filter guards against) — so it is
    exempt from :func:`~adscan_internal.services.collector.share_ntfs_verification.filter_readset_to_token`,
    EXCEPT for the one case that would otherwise leak a false credential-less
    claim: an entry whose own SID structurally requires a REAL authenticated
    logon (Authenticated Users / BUILTIN\\Users / Domain Users — anything the
    ordinary filter would drop). A credential-less token can never present
    those, self_mxac or not, so they are filtered even from the self_mxac
    tier. Everyone (S-1-1-0) stays exempt at self_mxac tier regardless of
    ``reached_via`` — a live, self-observed effective read is proof enough
    that the credential-less bind reaches this share, independent of the
    "Everyone includes anonymous" DC policy the ordinary (inferred) filter is
    conservative about for a plain null session.

    ``sources`` (the PRIMARY tier from :meth:`ShareCredentialProvenanceService.resolve_share_read_set_tiers`
    / :meth:`resolve_share_read_capable_sources`) is tier-homogeneous by
    construction — when the top tier is ``self_mxac`` every entry in it is —
    so a single check on the first entry decides the whole set.
    """
    if not sources:
        return sources
    from adscan_internal.services.collector.share_ntfs_verification import (
        filter_readset_to_token,
    )

    if sources[0].get("verification") != _SELF_MXAC:
        return filter_readset_to_token(sources, reached_via)

    token_usable_sids = {
        str(entry.get("sid") or "").strip().upper()
        for entry in filter_readset_to_token(sources, reached_via)
    }
    return [
        src
        for src in sources
        if str(src.get("sid") or "").strip().upper() in ({_EVERYONE_SID} | token_usable_sids)
    ]

# The collector stamps share-ACL read edges with ``method = "share_acl:<Share>"``
# and records the read-capability proof in ``notes.verification``. The collector
# emits FOUR confidence levels (``share_credential_verification``, the SSOT of
# the tokens and their precedence), which the resolver ranks by proof
# specificity into a strict precedence:
#   1. ``self_mxac``       — observed live against the operator's OWN token (a
#                             verified floor for a broad SID; max certainty).
#   2. ``ntfs_computed``   — effective access computed by intersecting the share
#                             SD with the NTFS folder-root SD for the exact
#                             principal (verified-computed, high value).
#   3. ``folder_acl_only`` — only the root folder's NTFS DACL was readable; the
#                             share permissions were not (a real lead; the
#                             folder is what a file inherits from).
#   4. ``share_acl_only``  — only the share-level ACL was readable; NTFS
#                             unverified (a real lead, lowest confidence).
# The PRIMARY credential-edge source is the highest tier present for the share;
# the lower-tier read-capable principals are kept (never discarded — a lost lead
# is lost value) and ride along in the edge notes.

# Relation names the share collector uses for share-ACL edges that grant READ.
# FullControl/Change/Write relations also grant read, so they count as read-capable
# sources for provenance purposes.
_READ_CAPABLE_RELATIONS = frozenset(
    {
        "readshare",
        "changeshare",
        "writeshare",
        "fullcontrolshare",
    }
)


def read_set_tiers_from_records(
    records: Any,
    smb_shares_entries: Any,
    share_name: str,
    *,
    membership: Any = None,
    is_tier0: Callable[[str], bool] | None = None,
    demote_single_layer: bool = True,
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """``(primary, others)`` read-capable principals of ``share_name``, by tier.

    The pure half of :meth:`ShareCredentialProvenanceService.resolve_share_read_set_tiers`:
    ``records`` are share-ACL relationship records in the
    ``inventory/relationships.json`` shape (``relation``, ``notes.share_name``,
    ``notes.verification``, ``source_object_id``, ``source_name``, ``method``),
    ``smb_shares_entries`` the light probe's measured read-set for this share.
    Strict tier precedence self_mxac > ntfs_computed > folder_acl_only >
    share_acl_only; a SID is attributed to its highest tier only; never an entry without a SID. Shared
    by the shell-bound resolver and the graph build's share pass
    (``graph_build/passes/shares.py``), which feeds it the store's facts.

    When both layers were read the readers are their intersection (an effective
    ``ntfs_computed`` set). When exactly ONE layer was read, its principals are
    only an UPPER BOUND on who can read the file, never the effective access, so
    with ``demote_single_layer`` (the default) ``primary`` is EMPTY and those
    principals are returned as ``others`` (unconfirmed leads, keeping their tier);
    the caller then sources from the account that read the file, exactly as the
    no-read-set case. ``demote_single_layer=False`` keeps the single-layer
    principals as ``primary`` — used only by the proven credential-less
    (guest/null-session) read path, where the file was actually read over that
    token and its own token-presentability filter narrows the set afterwards.
    """
    records = list(records or ())
    smb_shares_entries = list(smb_shares_entries or ())
    if not records and not smb_shares_entries:
        return [], []
    share_key = share_name.lower()
    # One bucket per verification tier, keyed by canonical order.
    buckets: dict[str, dict[str, dict[str, str]]] = {tier: {} for tier in _VERIFICATION_PRECEDENCE}
    seen_sids: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            continue
        relation = str(record.get("relation") or "").strip().lower()
        if relation not in _READ_CAPABLE_RELATIONS:
            continue
        notes = record.get("notes") if isinstance(record.get("notes"), dict) else {}
        if str(notes.get("share_name") or "").strip().lower() != share_key:
            continue
        sid = str(record.get("source_object_id") or "").strip()
        if not sid or sid.upper() in NON_GRANTEE_SIDS:
            # Exposure-Validation: never fabricate a principal without a SID, and
            # an owner/creator abstraction (Creator Owner) is nobody to read as.
            continue
        # ``sd_source`` corrects an older collection's tag for a lead built
        # from the root folder's DACL (see ``normalize_share_verification``).
        verification = normalize_share_verification(
            notes.get("verification"), notes.get("sd_source")
        )
        if verification not in buckets:
            # An unknown / missing verification is the lowest-confidence lead.
            verification = _SHARE_ACL_ONLY
        entry = {
            "sid": sid,
            "label": str(record.get("source_name") or "").strip(),
            "verification": verification,
            "method": str(record.get("method") or "").strip(),
        }
        buckets[verification].setdefault(sid, entry)

    # Merge the light-probe measured read-set into the SAME buckets, so a
    # relationships.json share_acl_only entry never masks a HIGHER-tier
    # (ntfs_computed) measurement the credential-less probe made for the
    # same SID — the standard highest-tier-wins attribution below handles
    # it uniformly regardless of which source produced it.
    folder_denies: list[dict[str, str]] = []
    for entry in smb_shares_entries:
        sid = str(entry.get("sid") or "").strip()
        if not sid or sid.upper() in NON_GRANTEE_SIDS:
            continue
        if entry.get("deny"):
            folder_denies.append(entry)
            continue
        verification = str(entry.get("verification") or "").strip().lower()
        if verification not in buckets:
            verification = _SHARE_ACL_ONLY
        buckets[verification].setdefault(sid, entry)

    # Both layers read (the share's permissions and the folder's NTFS DACL):
    # who reads the file is their intersection, through the one SSOT
    # (``share_effective_readers``), never the share permission alone.
    share_layer = [*buckets[_SELF_MXAC].values(), *buckets[_SHARE_ACL_ONLY].values()]
    folder_layer = list(buckets[_FOLDER_ACL_ONLY].values())
    if share_layer and folder_layer and not buckets[_NTFS_COMPUTED]:
        return _effective_read_set_tiers(
            share_layer,
            [*folder_layer, *folder_denies],
            membership=membership,
            is_tier0=is_tier0,
        )

    # Attribute each SID to its HIGHEST tier only, walking most-certain first.
    tiered: list[list[dict[str, str]]] = []
    for tier in _VERIFICATION_PRECEDENCE:
        tier_entries: list[dict[str, str]] = []
        for sid, entry in buckets[tier].items():
            if sid in seen_sids:
                continue
            seen_sids.add(sid)
            tier_entries.append(entry)
        tiered.append(tier_entries)

    # PRIMARY = the first non-empty tier; OTHER = every remaining tier's entries.
    primary: list[dict[str, str]] = []
    primary_index = -1
    for index, tier_entries in enumerate(tiered):
        if tier_entries:
            primary = tier_entries
            primary_index = index
            break
    if primary_index < 0:
        return [], []
    if demote_single_layer and _VERIFICATION_PRECEDENCE[primary_index] in _SINGLE_LAYER_VERIFICATIONS:
        # Only one permission layer was read (the effective tiers rank higher and
        # are empty, so every bucketed principal is single-layer). One layer alone
        # is an upper bound, not the effective (share ∩ NTFS) access, so it is
        # NEVER the proven source: the principals ride along as unconfirmed leads
        # and the caller falls back to the account that read the file.
        leads = [entry for tier_entries in tiered for entry in tier_entries]
        return [], _without_tier0(leads, is_tier0)
    others: list[dict[str, str]] = [
        entry for tier_entries in tiered[primary_index + 1 :] for entry in tier_entries
    ]
    return _without_tier0(primary, is_tier0), _without_tier0(others, is_tier0)


def _shares_exposing_file(artifact: str | None, share_name: str, domain: str | None) -> list[str]:
    """``share_name`` first, then the other shares that expose the same file."""
    text = str(artifact or "").strip()
    exposing = shares_exposing_file(text, domain=domain) if text.startswith("\\") else []
    if not exposing or share_name.casefold() not in {name.casefold() for name in exposing}:
        return [share_name]
    return [share_name, *(name for name in exposing if name.casefold() != share_name.casefold())]


def _union_read_sets(
    left: tuple[list[dict[str, str]], list[dict[str, str]]],
    right: tuple[list[dict[str, str]], list[dict[str, str]]],
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Readers of one file reached through two shares: the union, by SID."""
    primary = list(left[0])
    seen = {str(e.get("sid") or "") for e in primary}
    for entry in right[0]:
        if str(entry.get("sid") or "") not in seen:
            seen.add(str(entry.get("sid") or ""))
            primary.append(entry)
    others: list[dict[str, str]] = []
    for entry in [*left[1], *right[1]]:
        sid = str(entry.get("sid") or "")
        if sid not in seen:
            seen.add(sid)
            others.append(entry)
    return primary, others


def _without_tier0(
    entries: list[dict[str, str]], is_tier0: Callable[[str], bool] | None
) -> list[dict[str, str]]:
    """Readers minus Tier 0 (the stamped privilege tier SSOT, ``is_tier0``).

    A Domain Admin or an operator reading a file is expected, not an exposure,
    and listing it dilutes the readers that are one (founder decision,
    2026-11-27): Tier 0 is never a source and never a listed reader.
    """
    if is_tier0 is None:
        return entries
    return [entry for entry in entries if not is_tier0(str(entry.get("sid") or ""))]


def _effective_read_set_tiers(
    share_layer: Sequence[Mapping[str, Any]],
    folder_layer: Sequence[Mapping[str, Any]],
    *,
    membership: Any,
    is_tier0: Callable[[str], bool] | None,
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """``(primary, others)`` from both layers through ``effective_share_readers``."""
    from adscan_internal.services.share_effective_readers import (  # noqa: PLC0415
        AclEntry,
        effective_share_readers,
    )

    def _acl(entry: Mapping[str, Any]) -> AclEntry:
        return AclEntry(
            sid=str(entry.get("sid") or ""),
            label=str(entry.get("label") or ""),
            deny=bool(entry.get("deny")),
            verification=str(entry.get("verification") or ""),
            method=str(entry.get("method") or ""),
        )

    result = effective_share_readers(
        [_acl(e) for e in share_layer],
        [_acl(e) for e in folder_layer],
        membership=membership,
        is_tier0=is_tier0,
        label_for=lambda sid: resolve_sid_display_name(sid) or "",
    )
    primary = list(result.sources)
    others = _without_tier0([*result.others, *result.unproven], is_tier0)
    if result.bounded:
        # More accounts read the file than are named one by one: every source
        # carries the count, so the record and the coverage block declare it.
        for entry in primary:
            entry["readers_bounded"] = dict(result.bounded)
    return primary, others


def _record_reader_bound(shell: object | None, domain: str | None, primary: Sequence[Mapping[str, Any]]) -> None:
    """Declare, through the coverage SSOT, a reader set named only in part."""
    bounded = next((e.get("readers_bounded") for e in primary if e.get("readers_bounded")), None)
    if not bounded or shell is None or not domain:
        return
    try:
        from adscan_core.reporting.resource_coverage import (  # noqa: PLC0415
            REASON_LISTING_LIMIT,
            STAGE_SHARE_FILE_READERS,
            build_resource_coverage,
        )
        from adscan_internal.services.resource_coverage_recorder import (  # noqa: PLC0415
            record_stage_coverage,
        )

        record_stage_coverage(
            shell,
            str(domain),
            build_resource_coverage(
                stage=STAGE_SHARE_FILE_READERS,
                unit="accounts",
                examined=bounded.get("kept"),
                total=bounded.get("total"),
                reason=REASON_LISTING_LIMIT,
            ),
        )
    except Exception as exc:  # noqa: BLE001 - declaring a bound never breaks recording
        print_exception(exception=exc)


#: One graph -> (membership, Tier 0 predicate). Single slot, held by identity
#: so a later graph never reads an earlier one's closure; the closure cache
#: lives for as long as the session keeps the same graph object.
_READER_CONTEXT: dict[str, tuple[Any, Any, Callable[[str], bool]]] = {}


def reader_context_from_graph(graph: Mapping[str, Any]) -> tuple[Any, Callable[[str], bool]]:
    """``(SidMembership, is_tier0)`` of one attack graph, for the readers SSOT.

    Membership comes from the graph's nodes and ``MemberOf`` edges (primary
    group included). Tier 0 is read only from the stamped privilege tier
    (``compromise_class.node_is_tier0_by_stamped_label``), the predicate every
    reader surface shares; a SID with no node is not Tier 0.
    """
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        node_is_tier0_by_stamped_label,
    )
    from adscan_internal.services.share_effective_readers import SidMembership  # noqa: PLC0415

    membership = SidMembership(graph.get("nodes"), graph.get("edges"))

    def _is_tier0(sid: str) -> bool:
        return node_is_tier0_by_stamped_label(membership.node(sid))

    return membership, _is_tier0


def share_reader_context(
    shell: object | None, domain: str | None
) -> tuple[Any, Callable[[str], bool] | None]:
    """The session's membership and Tier 0 predicate for ``domain`` (best-effort).

    ``(None, None)`` without a shell or a graph: the readers SSOT then proves
    only what the SIDs prove, and withholds nothing as Tier 0.
    """
    domain_text = str(domain or "").strip()
    if shell is None or not domain_text:
        return None, None
    try:
        from adscan_internal.services.attack_graph_service import load_attack_graph  # noqa: PLC0415

        graph = load_attack_graph(shell, domain_text)
    except Exception as exc:  # noqa: BLE001 - provenance never breaks recording
        print_exception(exception=exc)
        return None, None
    if not isinstance(graph, dict) or not graph.get("nodes"):
        return None, None
    key = domain_text.casefold()
    cached = _READER_CONTEXT.get(key)
    if cached is not None and cached[0] is graph:
        return cached[1], cached[2]
    membership, is_tier0 = reader_context_from_graph(graph)
    _READER_CONTEXT.clear()
    _READER_CONTEXT[key] = (graph, membership, is_tier0)
    return membership, is_tier0


class ShareCredentialProvenanceService(BaseService):
    """Build standardized provenance metadata for share-derived credentials."""

    def resolve_share_read_capable_sources(
        self,
        *,
        artifact: str | None = None,
        host: str | None = None,  # noqa: ARG002  (reserved; share name is the join key today)
        share: str | None = None,
        domain: str | None = None,
        shell: object | None = None,
        relationships_path: str | None = None,
        smb_shares_path: str | None = None,
        demote_single_layer: bool = True,
    ) -> list[dict[str, str]]:
        """Resolve the measured read-capable principals for a share, keyed by SID.

        Reads the share collector's ``inventory/relationships.json`` and returns
        one entry per principal the collector measured as able to READ the share
        the leaked ``artifact`` came from — the real credential-edge source, not a
        synthetic ``Domain Users`` placeholder.

        Args:
            artifact: The leaked file's UNC path (``\\\\host\\<share>\\...``); the
                ``<share>`` segment is the join key when ``share`` is not given.
            host: Reserved; the join is on the share name today, not the host.
            share: Explicit share name (wins over parsing it from ``artifact``).
            domain: Domain whose inventory to read (for the production path derive).
            shell: Session shell exposing ``current_workspace_dir`` / ``domains_dir``
                — the production source of the inventory path. May be ``None``.
            relationships_path: Direct path to ``relationships.json`` — injected by
                unit tests so the resolver runs without a shell. Wins over the
                shell-derived path.
            smb_shares_path: Direct path to ``smb/shares.json`` — injected by unit
                tests. Wins over the shell-derived path. See
                :meth:`resolve_share_read_set_tiers`.

        Returns:
            A list of ``{"sid", "label", "verification", "method"}`` dicts, one per
            read-capable principal of the HIGHEST verification tier present for the
            share (precedence: self_mxac > ntfs_computed > folder_acl_only >
            share_acl_only),
            deduped by SID. Empty when no read-set is available (caller uses the
            fallback ladder). Never returns a record without a SID. The lower-tier
            principals are retrievable via :meth:`resolve_share_read_set_tiers`.
        """
        primary, _others = self.resolve_share_read_set_tiers(
            artifact=artifact,
            host=host,
            share=share,
            domain=domain,
            shell=shell,
            relationships_path=relationships_path,
            smb_shares_path=smb_shares_path,
            demote_single_layer=demote_single_layer,
        )
        return primary

    def resolve_share_read_set_tiers(
        self,
        *,
        artifact: str | None = None,
        host: str | None = None,  # noqa: ARG002  (reserved; share name is the join key today)
        share: str | None = None,
        domain: str | None = None,
        shell: object | None = None,
        relationships_path: str | None = None,
        smb_shares_path: str | None = None,
        demote_single_layer: bool = True,
    ) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
        """Resolve the read-capable principals for a share, split PRIMARY vs OTHER.

        Same input contract as :meth:`resolve_share_read_capable_sources`, but
        returns BOTH the highest-tier ("primary") read-set AND the remaining
        lower-tier read-capable principals ("others"), so a caller can source the
        credential edge from the primary while keeping the other leads in notes.

        The collector emits four verification levels; this applies the strict
        precedence self_mxac > ntfs_computed > folder_acl_only > share_acl_only.
        The PRIMARY set is every principal in the highest tier that has any
        entry; OTHER is every remaining read-capable principal (in the lower
        tiers), each
        tagged with its real ``verification``. A SID present in more than one tier
        is attributed to its highest tier only.

        Two sources feed the SAME tier-precedence buckets:

        * ``inventory/relationships.json`` — the AUTHENTICATED collector's
          share-ACL edges (unchanged, existing behaviour).
        * ``smb/shares.json`` — the light, credential-less live probe
          (``smb_shares_native._resolve_measured_read_set``), consulted for
          any SID this share's relationships.json entry does not already
          cover at as-good-or-better a tier. This is what lets a pure
          unauthenticated guest/null-session sweep (no prior authenticated
          collection, so ``relationships.json`` may not even exist) still
          resolve to the REAL, measured folder reader set (``folder_acl_only``) instead
          of falling through to the honest-but-unverified fallback ladder.

        Returns:
            ``(primary, others)`` — two lists of
            ``{"sid", "label", "verification", "method"}`` dicts. ``([], [])`` when
            no read-set is available from EITHER source. Never returns a record
            without a SID.
        """
        share_name = str(share or "").strip() or self._share_from_artifact(artifact)
        if not share_name:
            return [], []

        records = self._load_relationship_records(
            domain=domain, shell=shell, relationships_path=relationships_path
        )
        membership: Any = None
        is_tier0: Callable[[str], bool] | None = None
        context_loaded = False
        primary: list[dict[str, str]] = []
        others: list[dict[str, str]] = []
        # One physical file, every share that exposes it (``share_file_identity``):
        # whoever reads it through any of them reads the file.
        for name in _shares_exposing_file(artifact, share_name, domain):
            smb_shares_entries = self._load_smb_shares_read_set(
                domain=domain,
                shell=shell,
                smb_shares_path=smb_shares_path,
                share_name=name,
            )
            if not records and not smb_shares_entries:
                continue
            if not context_loaded:
                membership, is_tier0 = share_reader_context(shell, domain)
                context_loaded = True
            share_primary, share_others = read_set_tiers_from_records(
                records,
                smb_shares_entries,
                name,
                membership=membership,
                is_tier0=is_tier0,
                demote_single_layer=demote_single_layer,
            )
            primary, others = _union_read_sets((primary, others), (share_primary, share_others))
        _record_reader_bound(shell, domain, primary)
        return primary, others

    def file_readers(
        self,
        origin: Mapping[str, Any],
        *,
        domain: str | None,
        shell: object | None,
        auth_username: str | None,
        relationships_path: str | None = None,
    ) -> dict[str, Any]:
        """Who can read the file of one origin (:func:`file_readers_record`).

        ``origin`` is a step origin or a finding location (host, share, and the
        UNC path under ``artifact`` or ``unc``). ``{}`` when the file is not on a
        share (no read set applies to it).
        """
        unc = str(origin.get("artifact") or origin.get("unc") or "").strip()
        share = str(origin.get("share") or "").strip() or (
            self._share_from_artifact(unc) if unc.startswith("\\\\") else ""
        )
        if not share:
            return {}
        primary, others = self.resolve_share_read_set_tiers(
            artifact=unc or share,
            share=share,
            domain=domain,
            shell=shell,
            relationships_path=relationships_path,
        )
        return file_readers_record(primary, others, auth_username=auth_username)

    @staticmethod
    def _share_from_artifact(artifact: str | None) -> str:
        """Parse the share name from a ``\\\\host\\<share>\\...`` UNC path."""
        text = str(artifact or "").strip().replace("\\", "/")
        if not text:
            return ""
        # Drop the leading ``//`` of the UNC and split: host / share / rest.
        parts = [segment for segment in PurePosixPath(text).parts if segment not in {"/", "//"}]
        # After normalizing backslashes, an absolute UNC ``//host/share/...`` yields
        # parts like ["//", "host", "share", ...] on POSIX PurePosixPath; guard both.
        cleaned = [segment for segment in text.split("/") if segment]
        if len(cleaned) >= 2:
            return cleaned[1].strip()
        if len(parts) >= 2:
            return parts[1].strip()
        return ""

    def _load_relationship_records(
        self,
        *,
        domain: str | None,
        shell: object | None,
        relationships_path: str | None,
    ) -> list[Any]:
        """Load ``records`` from the inventory ``relationships.json`` (best-effort)."""
        path = str(relationships_path or "").strip()
        if not path and shell is not None:
            path = self._derive_relationships_path(shell, domain)
        if not path or not os.path.isfile(path):
            return []
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
        except Exception as exc:  # noqa: BLE001
            print_exception(exception=exc)
            return []
        if not isinstance(data, dict):
            return []
        records = data.get("records")
        return records if isinstance(records, list) else []

    @staticmethod
    def _derive_relationships_path(shell: object, domain: str | None) -> str:
        """Derive ``domains/<domain>/inventory/relationships.json`` from the shell."""
        domain_text = str(domain or "").strip()
        if not domain_text:
            return ""
        try:
            from adscan_internal.workspaces import domain_subpath

            workspace_cwd = (
                shell._get_workspace_cwd()  # noqa: SLF001
                if hasattr(shell, "_get_workspace_cwd")
                else getattr(shell, "current_workspace_dir", "")
            )
            domains_dir = getattr(shell, "domains_dir", "domains")
            inventory_dir = str(inventory_dir_in(domain_subpath(workspace_cwd, domains_dir, domain_text)))
            return os.path.join(inventory_dir, "relationships.json")
        except Exception as exc:  # noqa: BLE001
            print_exception(exception=exc)
            return ""

    def _load_smb_shares_read_set(
        self,
        *,
        domain: str | None,
        shell: object | None,
        smb_shares_path: str | None,
        share_name: str,
    ) -> list[dict[str, str]]:
        """Load the light-probe measured NTFS read-set for one share (best-effort).

        ``smb_shares_native._resolve_measured_read_set`` reads a share's real
        folder security descriptor whenever the connecting identity's own
        ``maximal_access`` already includes ``READ_CONTROL`` — even OUTSIDE a
        full authenticated collection run (a null/guest-session-only sweep,
        where ``inventory/relationships.json`` may not exist at all). This
        loader is what lets that measured evidence reach the SAME
        tier-precedence system :meth:`resolve_share_read_set_tiers` builds
        from ``relationships.json``, so a credential-less read still resolves
        to the real access-control entries instead of the honest-but-inferred
        ``share_acl_only`` fallback.

        Only entries carrying an effective READ right are returned (mirrors
        the ``relationships.json`` path, which only ever considers
        read-capable relations) — a write-only ACE contributes no reader.

        Returns:
            A list of ``{"sid", "label", "verification", "method"}`` dicts —
            the same shape :meth:`resolve_share_read_set_tiers` merges every
            other source's entries into. Empty when the share is absent from
            ``smb/shares.json``, the file does not exist, or nothing in its
            read-set grants READ.
        """
        path = str(smb_shares_path or "").strip()
        if not path and shell is not None:
            path = self._derive_smb_shares_path(shell, domain)
        if not path or not os.path.isfile(path):
            return []
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
        except Exception as exc:  # noqa: BLE001
            print_exception(exception=exc)
            return []
        if not isinstance(data, dict):
            return []
        views = data.get("views")
        if not isinstance(views, list):
            return []

        share_key = share_name.strip().lower()
        for view in views:
            if not isinstance(view, dict):
                continue
            if str(view.get("name") or "").strip().lower() != share_key:
                continue
            live = view.get("live") if isinstance(view.get("live"), dict) else {}
            read_set = live.get("read_set")
            if not isinstance(read_set, list) or not read_set:
                return []
            verification = str(live.get("read_set_verification") or "").strip().lower()
            return self._filter_smb_shares_read_set_entries(
                read_set, verification=verification
            )
        return []

    @staticmethod
    def _filter_smb_shares_read_set_entries(
        read_set: list[Any], *, verification: str
    ) -> list[dict[str, str]]:
        """Translate raw ``smb/shares.json`` read-set entries to the tier shape.

        Deferred (function-local) import of ``effective_mask_has_read`` avoids
        a module-level import cycle: ``share_ntfs_verification`` lives inside
        the ``collector`` package, whose ``__init__`` imports
        ``persistence``, which imports THIS module for
        :func:`reconcile_share_credential_edge_sources` — the same cycle
        :meth:`build_credential_source_steps` already defers around below.
        """
        try:
            from adscan_internal.services.collector.share_ntfs_verification import (
                effective_mask_has_read,
            )
        except Exception:  # noqa: BLE001
            return []

        # The light probe holds ONE descriptor, the root folder's NTFS DACL (the
        # share's own permissions need SRVSVC level 502, which a guest, null or
        # unprivileged probe never has). Probes before 15.0.1 tagged that read
        # ``ntfs_computed`` (an intersection of the folder DACL with itself), so
        # it is read as the folder-level lead it always was.
        tier = str(verification or "").strip().lower() or _SHARE_ACL_ONLY
        if tier == _NTFS_COMPUTED:
            tier = _FOLDER_ACL_ONLY

        entries: list[dict[str, str]] = []
        for item in read_set:
            if not isinstance(item, dict):
                continue
            sid = str(item.get("sid") or "").strip()
            if not sid or sid.upper() in NON_GRANTEE_SIDS:
                # Exposure-Validation: never fabricate a principal without a SID;
                # an owner/creator abstraction (Creator Owner) reads nothing.
                continue
            try:
                mask = int(item.get("mask") or 0)
            except (TypeError, ValueError):
                mask = 0
            if not effective_mask_has_read(mask):
                continue
            record = {
                "sid": sid,
                "label": reader_label(item),
                "verification": tier,
                "method": "smb_shares_native",
            }
            if item.get("deny"):
                # A Deny ACE of the folder DACL: the readers SSOT removes it.
                record["deny"] = True
            entries.append(record)
        return entries

    @staticmethod
    def _derive_smb_shares_path(shell: object, domain: str | None) -> str:
        """Derive ``domains/<domain>/smb/shares.json`` from the shell."""
        domain_text = str(domain or "").strip()
        if not domain_text:
            return ""
        try:
            from adscan_internal.workspaces import domain_subpath

            workspace_cwd = (
                shell._get_workspace_cwd()  # noqa: SLF001
                if hasattr(shell, "_get_workspace_cwd")
                else getattr(shell, "current_workspace_dir", "")
            )
            domains_dir = getattr(shell, "domains_dir", "domains")
            smb_dir = domain_subpath(workspace_cwd, domains_dir, domain_text, "smb")
            return os.path.join(smb_dir, "shares.json")
        except Exception as exc:  # noqa: BLE001
            print_exception(exception=exc)
            return ""

    def build_source_context(
        self,
        *,
        hosts: Sequence[str] | None = None,
        shares: Sequence[str] | None = None,
        artifact: str | None = None,
        auth_username: str | None = None,
        origin: str = "share_spidering",
        access_vector: str | None = None,
        include_origin_without_fields: bool = True,
        reached_via: str | None = None,
        candidate_origins: Mapping[str, Sequence[Mapping[str, object]]] | None = None,
    ) -> dict[str, object] | None:
        """Build a normalized source_context dictionary for spraying flows.

        Args:
            candidate_origins: For a BATCH of candidates found in several
                places, where each candidate was found: ``{candidate: [origin,
                ...]}``, each origin a ``{"host", "share", "artifact", "path",
                "line"}`` mapping (absent keys omitted). ``hosts`` / ``shares``
                describe the whole batch; a consumer that acts on ONE candidate
                narrows the context with :meth:`candidate_source_context`
                first, so a credential is never attributed to the union of the
                batch's hosts and shares. In memory only: the narrowed context
                is what gets persisted or written to an edge.
            reached_via: When the share read that produced this context was
                PROVEN over a credential-less SMB bind (``"null_session"`` /
                ``"guest_session"`` — the value
                :func:`resolve_ambient_share_read_provenance` returns while
                inside :func:`credential_less_share_read_scope`), pass it here
                so it rides in the returned context. A later
                password-validation sweep that attributes this context's
                credential to specific accounts
                (:meth:`build_password_artifact_source_steps`) reads it back
                and sources the resulting edge from the SAME measured
                read-capable set :meth:`build_credential_source_steps` uses —
                never from the scanner's own probe account. Omitted from the
                context when falsy, so every caller that does not pass it gets
                byte-identical behavior to before.
        """
        host_values = self._normalize_values(hosts)
        share_values = self._normalize_values(shares)
        artifact_text = str(artifact or "").strip()
        auth_text = str(auth_username or "").strip()
        context: dict[str, object] = {}

        if host_values:
            context["hosts"] = host_values
        if share_values:
            context["shares"] = share_values
        if artifact_text:
            context["artifact"] = artifact_text
            artifact_kind = self._infer_artifact_kind(artifact_text)
            if artifact_kind != "unknown":
                context["artifact_kind"] = artifact_kind
        if auth_text:
            context["auth_username"] = auth_text
        access_vector_text = str(access_vector or "").strip()
        if access_vector_text:
            context["access_vector"] = access_vector_text
        reached_via_text = str(reached_via or "").strip()
        if reached_via_text:
            context["reached_via"] = _normalize_reached_via(reached_via_text)
        if origin and (include_origin_without_fields or context):
            context["origin"] = origin
        if context and candidate_origins:
            normalized_origins = {
                str(candidate): cleaned
                for candidate, origins in candidate_origins.items()
                if (cleaned := self._normalize_origins(origins))
            }
            if normalized_origins:
                context[CANDIDATE_ORIGINS_KEY] = normalized_origins
        return context or None

    @staticmethod
    def _normalize_origins(origins: object) -> list[dict[str, object]]:
        """Return de-duplicated origin records, keeping only the known fields."""
        if not isinstance(origins, (list, tuple)):
            return []
        cleaned: list[dict[str, object]] = []
        seen: dict[tuple, dict[str, object]] = {}
        for origin in origins:
            if not isinstance(origin, Mapping):
                continue
            record: dict[str, object] = {}
            for key in ("host", "share", "artifact", "path"):
                text = str(origin.get(key) or "").strip()
                if text:
                    record[key] = text
            aliases = [
                str(alias).strip()
                for alias in (origin.get("aliases") or ())
                if isinstance(origin.get("aliases"), (list, tuple)) and str(alias or "").strip()
            ]
            artifact = str(record.get("artifact") or "")
            identity = share_file_identity(artifact) if artifact.startswith("\\\\") else None
            if identity is not None:
                # One physical file, one origin (``share_file_identity``): the
                # same script read through NETLOGON and SYSVOL is one record.
                if identity.unc != artifact:
                    aliases.append(artifact)
                aliases.extend(identity.aliases)
                record["artifact"] = identity.unc
                record["share"] = identity.share
                record.setdefault("host", identity.host)
            line = origin.get("line")
            if isinstance(line, int) and not isinstance(line, bool):
                record["line"] = line
            if not record:
                continue
            marker = tuple(
                sorted((k, str(v).casefold() if k in {"artifact", "share", "host"} else str(v))
                       for k, v in record.items())
            )
            detector = str(origin.get("detector") or "").strip()
            readers = origin.get("readers")
            known = seen.get(marker)
            if known is not None:
                merged = merge_aliases(known.get("aliases"), aliases, canonical=str(known.get("artifact") or ""))
                if merged:
                    known["aliases"] = merged
                continue
            merged = merge_aliases(aliases, canonical=str(record.get("artifact") or ""))
            if merged:
                record["aliases"] = merged
            if detector:
                record["detector"] = detector
            if isinstance(readers, Mapping):
                record["readers"] = dict(readers)
            seen[marker] = record
            cleaned.append(record)
        return cleaned

    @classmethod
    def candidate_source_context(
        cls,
        source_context: dict[str, object] | None,
        candidate: str | None,
    ) -> dict[str, object] | None:
        """Narrow a batch source context to the places ONE candidate was found.

        The batch context names every host and share the batch touched. For one
        candidate the returned copy carries that candidate's own ``origins``
        (the list, one record per place it appears) and the ``hosts`` /
        ``shares`` of those places only, and never the per-candidate map of
        the whole batch. A context without that map, or a candidate the map
        does not name, is returned unchanged (minus the map).
        """
        if not isinstance(source_context, dict):
            return source_context
        origins_map = source_context.get(CANDIDATE_ORIGINS_KEY)
        if CANDIDATE_ORIGINS_KEY not in source_context:
            return source_context
        narrowed = {k: v for k, v in source_context.items() if k != CANDIDATE_ORIGINS_KEY}
        origins = cls._normalize_origins(
            origins_map.get(str(candidate or "")) if isinstance(origins_map, Mapping) else None
        )
        if not origins:
            return narrowed
        narrowed["origins"] = origins
        hosts = cls._normalize_values([str(o.get("host") or "") for o in origins])
        shares = cls._normalize_values([str(o.get("share") or "") for o in origins])
        if hosts:
            narrowed["hosts"] = hosts
        if shares:
            narrowed["shares"] = shares
        artifacts = cls._normalize_values(
            [str(o.get("artifact") or o.get("path") or "") for o in origins]
        )
        if artifacts:
            narrowed["artifact"] = artifacts[0]
            artifact_kind = cls._infer_artifact_kind(artifacts[0])
            if artifact_kind != "unknown":
                narrowed["artifact_kind"] = artifact_kind
            else:
                narrowed.pop("artifact_kind", None)
        return narrowed

    def _share_origin_groups(
        self,
        source_context: dict[str, object],
        *,
        host_values: list[str],
        share_values: list[str],
        artifact_text: str,
    ) -> list[dict[str, Any]]:
        """The distinct shares a credential came from, each with its own places.

        One group per origin share when the context carries per-candidate
        ``origins``. Without them, a single group only when the share is
        unambiguous (exactly one share named, or a UNC artifact): a context
        that names several shares and no origins is a batch union, and no
        share is picked out of it.
        """
        origins = self._normalize_origins(source_context.get("origins"))
        groups: dict[str, dict[str, Any]] = {}
        for origin in origins:
            share = str(origin.get("share") or "").strip() or self._share_from_artifact(
                str(origin.get("artifact") or "")
            )
            if not share:
                continue
            group = groups.setdefault(
                share.casefold(), {"share": share, "hosts": [], "artifacts": [], "origins": []}
            )
            group["origins"].append(origin)
            host = str(origin.get("host") or "").strip()
            if host and host not in group["hosts"]:
                group["hosts"].append(host)
            artifact = str(origin.get("artifact") or "").strip()
            if artifact and artifact not in group["artifacts"]:
                group["artifacts"].append(artifact)
        if groups:
            return list(groups.values())
        if origins:
            return []
        file_origin = share_file_origin(artifact_text)
        if file_origin is not None:
            return [
                {
                    "share": file_origin["share"],
                    "hosts": [file_origin["host"]],
                    "artifacts": [file_origin["artifact"]],
                    "origins": [],
                }
            ]
        unc_share = self._share_from_artifact(artifact_text) if artifact_text.startswith("\\\\") else ""
        share = share_values[0] if len(share_values) == 1 else unc_share
        if not share:
            return []
        return [
            {
                "share": share,
                "hosts": list(host_values),
                "artifacts": [artifact_text] if artifact_text else [],
                "origins": [],
            }
        ]

    def build_credential_source_steps(
        self,
        *,
        relation: str,
        edge_type: str,
        source: str,
        secret: str | None = None,
        hosts: Sequence[str] | None = None,
        shares: Sequence[str] | None = None,
        artifact: str | None = None,
        auth_username: str | None = None,
        origin: str = "share_spidering",
        share: str | None = None,
        perspective: str | None = None,
        domain: str | None = None,
        shell: object | None = None,
        relationships_path: str | None = None,
        reached_via: str | None = None,
    ) -> list[object]:
        """Build ``CredentialSourceStep``s for a share-derived credential.

        When the share collector measured a read-capable set for the share the
        credential came from, emit ONE step per read-capable principal (keyed by
        its SID in ``notes["source_sid"]`` so the recorder can fuse a well-known
        SID onto its shared node). When no read-set is available, fall back to a
        single step using the honest entry-label ladder (never ``Domain Users``).

        Args:
            reached_via: For a proven-unauthenticated origin, how the read was
                actually obtained — ``"null_session"`` (the default) or
                ``"guest_session"``. The caller passes the bind kind it used
                (ADscan reads GPP/SYSVOL over a null session, but other
                enrichment reads can use a guest session), so the edge records
                the honest mechanism instead of assuming null. ``None``/unknown
                defaults to ``null_session`` — byte-identical to prior behavior.
        """
        relation_text = str(relation or "").strip()
        edge_type_text = str(edge_type or "").strip()
        source_text = str(source or "").strip()
        if not relation_text or not edge_type_text:
            return []

        try:
            from adscan_internal.services.attack_graph_service import (
                CredentialSourceStep,
                resolve_entry_label_for_auth,
            )
        except Exception:  # noqa: BLE001
            return []

        host_values = self._normalize_values(hosts)
        share_values = self._normalize_values(shares)
        artifact_text = str(artifact or "").strip()
        # The file's own origin wins over what the caller's batch touched: a
        # credential is attributed to the share it sits in, and ``hosts`` /
        # ``shares`` of a multi-share review name every share that was read.
        file_origin = share_file_origin(artifact_text)
        if file_origin is not None:
            host_values = [file_origin["host"]]
            share_values = [file_origin["share"]]
            artifact_text = file_origin["artifact"]
            read_set_share: str | None = file_origin["share"]
        else:
            # Without a file origin the share is known only when the caller
            # names it or names exactly one; the first of several is a guess.
            read_set_share = str(share or "").strip() or (
                share_values[0] if len(share_values) == 1 else None
            )
        auth_text = str(auth_username or "").strip()
        secret_text = str(secret or "").strip()
        notes: dict[str, Any] = {}
        if source_text:
            notes["source"] = source_text
        if origin:
            notes["origin"] = origin
        # Stamp the proven-no-credential fact at edge BUILD time. An
        # ``unauth_enrichment`` origin means the artifact was actually read over a
        # pre-credential bind (an SMB null session or an SMB guest session), so the
        # file is reachable with NO domain credential. The edge SOURCE will be
        # upgraded to the measured read-set by
        # ``reconcile_share_credential_edge_sources`` (the honest "who can read"),
        # but this separate FACT must survive whether or not reconciliation runs,
        # so it rides as an edge attribute — not encoded in the source node. The
        # bind kind is DERIVED from the caller's ``reached_via`` (the real bind it
        # used), not hardcoded — a guest-session read must not be mislabeled null.
        if _origin_is_unauthenticated_reachable(origin):
            notes["unauthenticated_reachable"] = True
            notes["reached_via"] = _normalize_reached_via(reached_via)
        if artifact_text:
            notes["artifact"] = artifact_text
            artifact_kind = self._infer_artifact_kind(artifact_text)
            if artifact_kind != "unknown":
                notes["artifact_kind"] = artifact_kind
        if host_values:
            notes["hosts"] = ", ".join(host_values)
            notes["hosts_list"] = host_values
        if share_values:
            notes["shares"] = ", ".join(share_values)
            notes["shares_list"] = share_values
        if auth_text:
            notes["auth_username"] = auth_text
        if secret_text:
            notes["secret"] = secret_text

        if read_set_share:
            sources, other_sources = self.resolve_share_read_set_tiers(
                artifact=artifact_text or read_set_share,
                share=read_set_share,
                domain=domain,
                shell=shell,
                relationships_path=relationships_path,
                # A proven credential-less read keeps the single-layer measured
                # set (it was actually read over that token; the filter below
                # narrows it). An authenticated read demotes a single layer: it
                # is only an upper bound, so the source falls to the account.
                demote_single_layer=not _origin_is_unauthenticated_reachable(origin),
            )
        else:
            sources, other_sources = [], []
        # A proven credential-less read (guest/null session) can only ever be
        # ATTRIBUTED to a principal the credential-less TOKEN can actually
        # present — never to a domain-authenticated grantee the measured ACL
        # happens to also list (e.g. "Authenticated Users"). Filter the
        # measured read-set down to what the proven bind can use BEFORE it
        # becomes the edge source, and record the surviving ACL grantees as
        # ``authorized_by_acl`` so the finding cites the real evidence. See
        # :func:`_filter_primary_readset_for_credential_less_token` for the
        # self_mxac exemption (and its own Authenticated-Users carve-out).
        #
        # ``other_sources`` (the lower-tier "other read-capable principals")
        # is NEVER filtered here — it never becomes the edge source (it only
        # rides along in the notes as auxiliary context, see below), so it
        # carries no claim about what the credential-less TOKEN can present.
        if _origin_is_unauthenticated_reachable(origin):
            sources, authorized_by_acl = _filtered_credential_less_readset(sources, reached_via)
            if authorized_by_acl:
                notes["authorized_by_acl"] = authorized_by_acl
        if sources:
            # The lower-tier read-capable principals ride along in the notes so a
            # real lead is never lost — the PRIMARY edge source is the top tier.
            other_read_sources = other_read_source_records(other_sources)
            step_notes: dict[str, Any] = dict(notes)
            if other_read_sources:
                step_notes["other_read_sources"] = other_read_sources
            return [
                CredentialSourceStep(
                    relation=relation_text,
                    edge_type=edge_type_text,
                    entry_label=src["label"] or src["sid"],
                    entry_kind=src.get("kind") or "group",
                    notes={
                        **step_notes,
                        "source_sid": src["sid"],
                        "verification": src["verification"],
                        "method": src["method"],
                    },
                )
                for src in sources
            ]

        entry_label = resolve_entry_label_for_auth(auth_text, perspective=perspective)
        # One layer read but not the effective access -> the account is the
        # source and the single-layer principals ride along as unconfirmed leads;
        # no layer read -> no leads. ``other_sources`` is non-empty only in the
        # authenticated single-layer case (the credential-less path keeps its
        # single-layer set as ``sources`` above and never reaches this branch).
        fallback_notes = {
            **notes,
            **scan_account_read_tier_notes(entry_label, auth_text, single_layer=bool(other_sources)),
        }
        other_read_sources = other_read_source_records(other_sources)
        if other_read_sources:
            fallback_notes["other_read_sources"] = other_read_sources
        return [
            CredentialSourceStep(
                relation=relation_text,
                edge_type=edge_type_text,
                entry_label=entry_label,
                notes=fallback_notes,
            )
        ]

    def build_share_password_edge_payload(
        self,
        *,
        source_context: dict[str, object] | None,
        spray_type: str | None = None,
        secret: str | None = None,
        verified_via: str = "spraying",
        perspective: str | None = None,
        domain: str | None = None,
        shell: object | None = None,
        relationships_path: str | None = None,
    ) -> tuple[str, dict[str, object]] | None:
        """Build ``(entry_label, notes)`` for ``PasswordInShare`` edge upserts.

        Resolves the edge source from the measured read-capable set when the share
        collector observed one (threading the winning SID into ``notes``), else
        falls back to the honest entry-label ladder. ``Domain Users`` is never a
        fallback.
        """
        if not isinstance(source_context, dict):
            return None
        origin = str(source_context.get("origin") or "").strip().lower()
        if origin != "share_spidering":
            return None

        auth_text = str(source_context.get("auth_username") or "").strip()
        artifact_text = str(source_context.get("artifact") or "").strip()
        share_values = self._normalize_context_values(source_context.get("shares"))
        source_sid = ""
        verification = ""
        method = ""
        sources = self.resolve_share_read_capable_sources(
            artifact=artifact_text or (share_values[0] if share_values else None),
            share=share_values[0] if share_values else None,
            domain=domain,
            shell=shell,
            relationships_path=relationships_path,
        )
        if sources:
            winner = sources[0]
            entry_label = winner["label"] or winner["sid"]
            source_sid = winner["sid"]
            verification = winner["verification"]
            method = winner["method"]
        else:
            try:
                from adscan_internal.services.attack_graph_service import (
                    resolve_entry_label_for_auth,
                )

                entry_label = resolve_entry_label_for_auth(auth_text, perspective=perspective)
            except Exception:  # noqa: BLE001
                # The ladder's own authenticated default, never Domain Users.
                entry_label = "Authenticated Users"

        notes: dict[str, object] = {
            "verified_via": str(verified_via or "spraying"),
            "origin": "share_spidering",
        }
        if source_sid:
            notes["source_sid"] = source_sid
        if verification:
            notes["verification"] = verification
        if method:
            notes["method"] = method
        spray_type_text = str(spray_type or "").strip()
        if spray_type_text:
            notes["spray_type"] = spray_type_text
        artifact_kind = str(source_context.get("artifact_kind") or "").strip().lower()
        if not artifact_kind and artifact_text:
            artifact_kind = self._infer_artifact_kind(artifact_text)
        if artifact_text:
            notes["artifact"] = artifact_text
        if artifact_kind and artifact_kind != "unknown":
            notes["artifact_kind"] = artifact_kind
        secret_text = str(secret or "").strip()
        if secret_text:
            notes["password"] = secret_text

        host_values = self._normalize_context_values(source_context.get("hosts"))
        if host_values:
            notes["hosts"] = ", ".join(host_values)
            notes["hosts_list"] = host_values
        if share_values:
            notes["shares"] = ", ".join(share_values)
            notes["shares_list"] = share_values
        if auth_text:
            notes["auth_username"] = auth_text
        return entry_label, notes

    def build_password_artifact_source_steps(
        self,
        *,
        source_context: dict[str, object] | None,
        spray_type: str | None = None,
        secret: str | None = None,
        verified_via: str = "spraying",
        domain: str | None = None,
        shell: object | None = None,
        relationships_path: str | None = None,
    ) -> list[object]:
        """Build generic artifact/share credential provenance steps from source context.

        This is the LATER-attribution producer: it fires when a credential
        recovered from a share/artifact read is subsequently attributed to
        specific accounts by a password-validation sweep (``cli/spraying.py``),
        as opposed to :meth:`build_credential_source_steps`, which fires when
        the share-file itself names its user directly. When ``source_context``
        carries ``reached_via`` (the proven credential-less SMB bind —
        ``"null_session"`` / ``"guest_session"`` — that :meth:`build_source_context`
        stamps for a read taken inside :func:`credential_less_share_read_scope`),
        this builder now carries the SAME session-origin metadata and measured
        authorized-reader list :meth:`build_credential_source_steps` already
        carries: the edge is sourced from the token-filtered measured
        read-capable set (see :func:`_filtered_credential_less_readset`), never
        from the scanner's own probe account
        (``source_context["auth_username"]`` here is the scanner's OWN
        transport identity, not a real reader).

        Args:
            domain: Domain whose inventory / light-probe read-set to resolve.
                Only consulted when ``source_context["origin"]`` is
                ``"share_spidering"`` AND ``reached_via`` is present.
            shell: Session shell used to derive the inventory paths. May be
                ``None`` (unit tests inject ``relationships_path`` directly).
            relationships_path: Direct path to ``relationships.json`` —
                injected by unit tests so the resolver runs without a shell.
        """
        if not isinstance(source_context, dict):
            return []

        origin = str(source_context.get("origin") or "").strip().lower()
        if origin not in {"share_spidering", "artifact_filesystem"}:
            return []

        relation = "PasswordInShare" if origin == "share_spidering" else "PasswordInFile"
        edge_type = "share_password" if origin == "share_spidering" else "file_password"
        auth_text = str(source_context.get("auth_username") or "").strip()
        host_values = self._normalize_context_values(source_context.get("hosts"))
        share_values = self._normalize_context_values(source_context.get("shares"))
        artifact_text = str(source_context.get("artifact") or "").strip()
        artifact_kind = str(source_context.get("artifact_kind") or "").strip().lower()
        if not artifact_kind and artifact_text:
            artifact_kind = self._infer_artifact_kind(artifact_text)
        secret_text = str(secret or "").strip()
        spray_type_text = str(spray_type or "").strip()
        access_vector_text = str(source_context.get("access_vector") or "").strip()
        reached_via = str(source_context.get("reached_via") or "").strip()

        notes: dict[str, Any] = {
            "origin": origin,
            "verified_via": str(verified_via or "spraying"),
        }
        if access_vector_text:
            notes["access_vector"] = access_vector_text
        if spray_type_text:
            notes["spray_type"] = spray_type_text
        if artifact_text:
            notes["artifact"] = artifact_text
        if artifact_kind and artifact_kind != "unknown":
            notes["artifact_kind"] = artifact_kind
        if secret_text:
            notes["password"] = secret_text
        if auth_text:
            notes["auth_username"] = auth_text
        if host_values:
            notes["hosts"] = ", ".join(host_values)
            notes["hosts_list"] = host_values
        if share_values:
            notes["shares"] = ", ".join(share_values)
            notes["shares_list"] = share_values

        try:
            from adscan_internal.services.attack_graph_service import (
                CredentialSourceStep,
                resolve_entry_label_for_auth,
            )
        except Exception:  # noqa: BLE001
            return []

        # Only a SHARE read carries a measured read-capable set (the
        # collector/light-probe evidence resolved by
        # resolve_share_read_set_tiers); an "artifact_filesystem" read
        # (WinRM/RDP/MSSQL host filesystem) has none and keeps its existing
        # host-node attribution in the fallback block below.
        if origin == "share_spidering" and reached_via:
            sources, other_sources = self.resolve_share_read_set_tiers(
                artifact=artifact_text or (share_values[0] if share_values else None),
                share=share_values[0] if share_values else None,
                domain=domain,
                shell=shell,
                relationships_path=relationships_path,
                # Proven credential-less read: keep the single-layer measured set
                # (read over this token); the token filter below narrows it.
                demote_single_layer=False,
            )
            sources, authorized_by_acl = _filtered_credential_less_readset(sources, reached_via)
            normalized_reached_via = _normalize_reached_via(reached_via)
            provenance_notes: dict[str, Any] = {
                "unauthenticated_reachable": True,
                "reached_via": normalized_reached_via,
            }
            if authorized_by_acl:
                provenance_notes["authorized_by_acl"] = authorized_by_acl

            if sources:
                other_read_sources = other_read_source_records(other_sources)
                step_notes: dict[str, Any] = {**notes, **provenance_notes}
                if other_read_sources:
                    step_notes["other_read_sources"] = other_read_sources
                return [
                    CredentialSourceStep(
                        relation=relation,
                        edge_type=edge_type,
                        entry_label=src["label"] or src["sid"],
                        entry_kind=src.get("kind") or "group",
                        notes={
                            **step_notes,
                            "source_sid": src["sid"],
                            "verification": src["verification"],
                            "method": src["method"],
                        },
                    )
                    for src in sources
                ]

            # No measured read-set at all (or nothing the proven token can
            # present) — the honest well-known fallback for the proven bind
            # kind, NEVER the scanner's own probe account (``auth_username``
            # here is ADscan's own guest/null-session transport identity).
            perspective = (
                "guest" if normalized_reached_via == REACHED_VIA_GUEST_SESSION else "anonymous"
            )
            entry_label = resolve_entry_label_for_auth(auth_text, perspective=perspective)
            return [
                CredentialSourceStep(
                    relation=relation,
                    edge_type=edge_type,
                    entry_label=entry_label,
                    notes={**notes, **provenance_notes},
                )
            ]

        if origin == "share_spidering":
            # An AUTHENTICATED share read. The credential is exposed to whoever
            # can read the share it sits in, so the edge is sourced from that
            # share's measured read-capable set, the same resolver
            # ``build_credential_source_steps`` uses, and never from the account
            # the scan happened to read it with. One step per read-capable
            # principal; a principal that reads several origin shares carries
            # every one of them. A share with no measured read set keeps the
            # fallback below (the account that did read the file).
            measured_steps, unmeasured, unmeasured_leads = self._authenticated_share_read_steps(
                source_context,
                relation=relation,
                edge_type=edge_type,
                notes=notes,
                host_values=host_values,
                share_values=share_values,
                artifact_text=artifact_text,
                domain=domain,
                shell=shell,
                relationships_path=relationships_path,
                auth_username=auth_text,
            )
            steps = list(measured_steps)
            if unmeasured:
                # The origin shares with no proven read set fall back to the
                # account that read the file; a single-layer share's principals
                # ride along as unconfirmed leads (``unmeasured_leads``).
                fallback_label = resolve_entry_label_for_auth(auth_text)
                fallback_notes = {
                    **self._notes_for_origin_groups(notes, unmeasured),
                    **scan_account_read_tier_notes(
                        fallback_label, auth_text, single_layer=bool(unmeasured_leads)
                    ),
                }
                leads_records = other_read_source_records(unmeasured_leads)
                if leads_records:
                    fallback_notes["other_read_sources"] = leads_records
                steps.append(
                    CredentialSourceStep(
                        relation=relation,
                        edge_type=edge_type,
                        entry_label=fallback_label,
                        notes=fallback_notes,
                    )
                )
            if steps:
                return steps

        entry_label = resolve_entry_label_for_auth(auth_text)
        entry_kind = ""
        if origin == "artifact_filesystem" and host_values:
            entry_label = host_values[0]
            entry_kind = "computer"
        origin_records = self._normalize_origins(source_context.get("origins"))
        if origin_records and origin == "share_spidering":
            # No share of this credential has a measured read set (or the
            # measured path returned nothing): each share file says so, with
            # the account that read it, exactly as the finding records it.
            unmeasured_readers = file_readers_record([], [], auth_username=auth_text)
            for record in origin_records:
                if record.get("share") or str(record.get("artifact") or "").startswith("\\\\"):
                    record.setdefault("readers", unmeasured_readers)
        if origin_records:
            notes = {**notes, "origins": origin_records}
        if origin == "share_spidering":
            notes = {**notes, **scan_account_read_tier_notes(entry_label, auth_text)}

        return [
            CredentialSourceStep(
                relation=relation,
                edge_type=edge_type,
                entry_label=entry_label,
                entry_kind=entry_kind,
                notes=notes,
            )
        ]

    @staticmethod
    def _notes_for_origin_groups(
        notes: dict[str, Any], groups: Sequence[dict[str, Any]]
    ) -> dict[str, Any]:
        """``notes`` restricted to the hosts, shares and files of ``groups``."""
        scoped = dict(notes)
        hosts: list[str] = []
        shares: list[str] = []
        artifacts: list[str] = []
        origins: list[dict[str, object]] = []
        for group in groups:
            for host in group["hosts"]:
                if host not in hosts:
                    hosts.append(host)
            if group["share"] not in shares:
                shares.append(group["share"])
            for artifact in group["artifacts"]:
                if artifact not in artifacts:
                    artifacts.append(artifact)
            origins.extend(group["origins"])
        for key in ("hosts", "hosts_list", "shares", "shares_list"):
            scoped.pop(key, None)
        if hosts:
            scoped["hosts"] = ", ".join(hosts)
            scoped["hosts_list"] = hosts
        if shares:
            scoped["shares"] = ", ".join(shares)
            scoped["shares_list"] = shares
        if artifacts:
            scoped["artifact"] = artifacts[0]
            if len(artifacts) > 1:
                scoped["artifacts_list"] = artifacts
        if origins:
            scoped["origins"] = origins
        return scoped

    def _authenticated_share_read_steps(
        self,
        source_context: dict[str, object],
        *,
        relation: str,
        edge_type: str,
        notes: dict[str, Any],
        host_values: list[str],
        share_values: list[str],
        artifact_text: str,
        domain: str | None,
        shell: object | None,
        relationships_path: str | None,
        auth_username: str | None = None,
    ) -> tuple[list[Any], list[dict[str, Any]], list[dict[str, str]]]:
        """Steps sourced from each origin share's measured read-capable set.

        Returns ``(steps, unmeasured_groups, unmeasured_leads)``: one step per
        read-capable principal (the primary verification tier of each share, from
        :meth:`resolve_share_read_set_tiers`), the origin shares for which no
        proven read set was measured, and the deduped single-layer principals of
        those shares (unconfirmed leads, kept for the account-fallback step's
        ``other_read_sources``).
        """
        from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
            CredentialSourceStep,
        )

        groups = self._share_origin_groups(
            source_context,
            host_values=host_values,
            share_values=share_values,
            artifact_text=artifact_text,
        )
        by_principal: dict[str, dict[str, Any]] = {}
        unmeasured: list[dict[str, Any]] = []
        unmeasured_leads: dict[str, dict[str, str]] = {}
        for group in groups:
            sources, other_sources = self.resolve_share_read_set_tiers(
                artifact=(group["artifacts"][0] if group["artifacts"] else None) or group["share"],
                share=group["share"],
                domain=domain,
                shell=shell,
                relationships_path=relationships_path,
            )
            # Each place carries who can read its file, from this same call: the
            # record the finding's ``secret_locations`` persist too.
            readers = file_readers_record(sources, other_sources, auth_username=auth_username)
            for origin in group["origins"]:
                origin["readers"] = readers
            if not sources:
                unmeasured.append(group)
                # A single-layer share returns its principals as ``others``: keep
                # them as unconfirmed leads for the account-fallback step.
                for other in other_sources:
                    sid = str(other.get("sid") or "")
                    if sid:
                        unmeasured_leads.setdefault(sid, other)
                continue
            for src in sources:
                entry = by_principal.setdefault(
                    src["sid"], {"source": src, "groups": [], "others": {}}
                )
                entry["groups"].append(group)
                for other in other_sources:
                    entry["others"].setdefault(other["sid"], other)
        steps: list[Any] = []
        for sid, entry in by_principal.items():
            src = entry["source"]
            step_notes = self._notes_for_origin_groups(notes, entry["groups"])
            others = other_read_source_records(
                [
                    other
                    for other_sid, other in entry["others"].items()
                    if other_sid not in by_principal
                ]
            )
            if others:
                step_notes["other_read_sources"] = others
            steps.append(
                CredentialSourceStep(
                    relation=relation,
                    edge_type=edge_type,
                    entry_label=src["label"] or sid,
                    entry_kind=src.get("kind") or "group",
                    notes={
                        **step_notes,
                        "source_sid": sid,
                        "verification": src["verification"],
                        "method": src["method"],
                    },
                )
            )
        # A lead that is itself a proven reader of another origin share is not an
        # "unconfirmed" lead: drop it from the fallback's leads.
        leads = [other for sid, other in unmeasured_leads.items() if sid not in by_principal]
        return steps, unmeasured, leads

    @staticmethod
    def _normalize_values(values: Sequence[str] | None) -> list[str]:
        """Return de-duplicated, non-empty string values preserving order."""
        if not values:
            return []
        normalized: list[str] = []
        seen: set[str] = set()
        for value in values:
            text = str(value or "").strip()
            if not text:
                continue
            key = text.lower()
            if key in seen:
                continue
            seen.add(key)
            normalized.append(text)
        return normalized

    @classmethod
    def _normalize_context_values(cls, value: object) -> list[str]:
        """Normalize context values that may be a single str or a sequence."""
        if value is None:
            return []
        if isinstance(value, str):
            return cls._normalize_values([value])
        if isinstance(value, Sequence):
            return cls._normalize_values([str(item) for item in value])
        return cls._normalize_values([str(value)])

    @staticmethod
    def _infer_artifact_kind(artifact: str) -> str:
        """Infer a coarse artifact kind from a path-like artifact string."""
        artifact_text = str(artifact or "").strip().replace("\\", "/")
        if not artifact_text:
            return "unknown"

        path = PurePosixPath(artifact_text)
        filename = path.name.lower()
        suffixes = [suffix.lower() for suffix in path.suffixes]
        suffix_key = "".join(suffixes[-2:]) if len(suffixes) >= 2 else (suffixes[-1] if suffixes else "")

        archive_suffixes = {
            ".zip",
            ".7z",
            ".rar",
            ".tar",
            ".tgz",
            ".gz",
            ".bz2",
            ".xz",
            ".cab",
            ".iso",
            ".tar.gz",
            ".tar.bz2",
            ".tar.xz",
        }
        config_suffixes = {
            ".cfg",
            ".cnf",
            ".conf",
            ".config",
            ".env",
            ".ini",
            ".json",
            ".properties",
            ".toml",
            ".xml",
            ".yaml",
            ".yml",
        }
        document_suffixes = {
            ".csv",
            ".doc",
            ".docx",
            ".odt",
            ".ods",
            ".pdf",
            ".ppt",
            ".pptx",
            ".rtf",
            ".xls",
            ".xlsx",
        }
        text_suffixes = {
            ".log",
            ".md",
            ".ps1",
            ".reg",
            ".sh",
            ".sql",
            ".txt",
        }
        binary_suffixes = {
            ".accdb",
            ".bin",
            ".dat",
            ".db",
            ".dll",
            ".exe",
            ".kdbx",
            ".mdb",
            ".p12",
            ".pfx",
            ".sqlite",
        }

        if suffix_key in archive_suffixes or (filename.endswith(".bak") and "config" not in filename):
            return "archive"
        if suffix_key in config_suffixes:
            return "config"
        if suffix_key in document_suffixes:
            return "document"
        if suffix_key in text_suffixes:
            return "text"
        if suffix_key in binary_suffixes:
            return "binary"
        if any(keyword in filename for keyword in {"config", "settings"}):
            return "config"
        if any(keyword in filename for keyword in {"backup", "archive"}):
            return "archive"
        return "unknown"


# Relations whose source is a share-file credential read-set (the only edges this
# reconciliation pass touches). Lower-cased for case-insensitive comparison.
_SHARE_FILE_EDGE_RELATIONS: frozenset[str] = frozenset(
    {"gpppassword", "gppautologon", "passwordinshare", "passwordinfile"}
)

# Origins stamped by the share-credential provenance builder. An edge must carry
# one of these in ``notes.origin`` to be a reconciliation candidate.
_SHARE_FILE_EDGE_ORIGINS: frozenset[str] = frozenset(
    {"unauth_enrichment", "share_spidering", "artifact_filesystem"}
)

# Node ids the provisional (read-set-absent) fallback ladder produces before
# collection has measured the share read-set. A share-file edge still sourced
# from one of these is what the reconciliation pass rewrites. Guests (S-1-5-32-546)
# and Authenticated Users (S-1-5-11) are Group-kind → keyed by SID; Anonymous
# Logon (S-1-5-7) is User-kind → keyed by name; Domain Users is matched
# structurally below (its id is domain-scoped and localized).
_PROVISIONAL_FALLBACK_NODE_IDS: frozenset[str] = frozenset(
    {
        "name:s-1-5-7",
        "name:anonymous logon",
        "name:s-1-5-32-546",
        "name:guests",
        "name:s-1-5-11",
        "name:authenticated users",
        "name:domain users",
    }
)


# The one origin marker that proves the artifact was read over a pre-credential
# (null-session / anonymous) bind — i.e. unauthenticated-reachable. Authenticated
# share-hunt edges (``share_spidering`` / ``artifact_filesystem``) must NOT carry
# the attribute: they were read WITH a credential, so they were not proven anonymous.
_UNAUTHENTICATED_REACHABLE_ORIGIN: str = "unauth_enrichment"


def _origin_is_unauthenticated_reachable(origin: str | None) -> bool:
    """Return True when an edge origin proves a pre-credential (null-session) read."""
    return str(origin or "").strip().lower() == _UNAUTHENTICATED_REACHABLE_ORIGIN


def _filtered_credential_less_readset(
    sources: list[dict[str, str]], reached_via: str
) -> tuple[list[dict[str, str]], list[str]]:
    """Token-filter a measured read-set for a proven credential-less bind.

    Shared by :meth:`ShareCredentialProvenanceService.build_credential_source_steps`,
    :meth:`ShareCredentialProvenanceService.build_password_artifact_source_steps`,
    and :func:`reconcile_share_credential_edge_sources` so all three producers of
    a share-secret credential edge can NEVER diverge on how a proven guest/null
    -session read is attributed. A credential-less (guest/null) proven read can
    only ever be attributed to a principal the credential-less TOKEN can
    actually present — never to a domain-authenticated grantee the measured ACL
    happens to also list (e.g. ``Authenticated Users``). See
    :func:`_filter_primary_readset_for_credential_less_token` for the exact
    filtering rules (including the ``self_mxac`` exemption).

    Args:
        sources: The PRIMARY read-set tier (see
            :meth:`ShareCredentialProvenanceService.resolve_share_read_set_tiers`).
        reached_via: The proven bind kind (``"null_session"`` /
            ``"guest_session"``); normalized internally.

    Returns:
        ``(filtered_sources, authorized_by_acl)`` — the token-usable subset of
        ``sources`` and the surviving ACL grantee labels (``[]`` when the
        filtered set is empty, never a fabricated entry).
    """
    normalized_reached_via = _normalize_reached_via(reached_via)
    filtered = _filter_primary_readset_for_credential_less_token(sources, normalized_reached_via)
    authorized_by_acl = [
        str(src.get("label") or src.get("sid") or "").strip()
        for src in filtered
        if src.get("label") or src.get("sid")
    ]
    return filtered, authorized_by_acl


def _is_provisional_fallback_source(from_id: str) -> bool:
    """Return True when an edge's ``from`` is a read-set-absent fallback node.

    A reconciliation candidate's source is one of the honest fallbacks the
    provenance builder uses when no read-set was available (Anonymous Logon /
    Guests / Authenticated Users / Everyone placeholder / a Domain Users node).
    A Domain Users node id is domain-scoped and may be localized, so it is matched
    structurally by its RID-513 suffix as well as by the canonical label.
    """
    normalized = str(from_id or "").strip().lower()
    if normalized in _PROVISIONAL_FALLBACK_NODE_IDS:
        return True
    # Domain Users is keyed by RID 513 (e.g. ``name:S-1-5-21-...-513``) or by the
    # canonical ``name:domain users@<domain>`` membership label.
    return normalized.endswith("-513") or normalized.startswith("name:domain users@")


def reconcile_share_credential_edge_sources(
    shell: object,
    domain: str,
    graph: dict[str, Any],
) -> int:
    """Re-point share-file credential edges to the measured read-capable source.

    The unauth GPP / share-spidering credential edge is built in Phase 2.5,
    BEFORE the native share collector writes ``inventory/relationships.json`` in
    Phase 2. At edge-build time the read-set does not exist, so the edge source
    falls to the honest anonymous/authenticated fallback. This pass — run AFTER
    collection persisted both ``relationships.json`` and the attack graph —
    rewrites any share-file edge still on that provisional fallback to the
    measured read-capable SID node(s) for the edge's artifact share.

    Contract (Exposure-Validation discipline):
        - Only edges whose ``relation`` is a share-file credential relation AND
          whose ``notes.origin`` is a share-file origin AND whose current ``from``
          is a provisional-fallback node are candidates.
        - An edge already sourced from a measured read-set principal is NEVER
          rewritten.
        - When the share has no measured read-set, the honest fallback is LEFT in
          place — never fabricated into a read-set principal.
        - Idempotent: re-running makes no further change (the rewritten source is
          no longer a provisional fallback).

    The source node is resolved through the SAME well-known-SID fusion the
    credential-recording path uses (``_resolve_wellknown_source_entry`` →
    ``ensure_entry_node_for_domain``), and the edge ``from`` is rewritten through
    the graph edge-mutation SSOT (``upsert_edge``) — the stale edge is removed and
    a new one upserted so status and notes are preserved.

    The rule itself is :func:`graph_build.passes.shares.reconcile_share_credential_edges`
    (shell-free); this binds it to the workspace's ``relationships.json`` /
    ``smb/shares.json`` read-set and the shell's principal resolution. The
    graph build calls the same rule over the store's share facts
    (``passes.shares.reconcile_share_credential_sources``).

    Args:
        shell: Session shell exposing the workspace context.
        domain: Domain whose inventory / attack graph to reconcile.
        graph: The loaded attack graph dict (mutated in place).

    Returns:
        The number of edges reconciled (0 when none qualified or no read-set).
    """
    from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
        _resolve_wellknown_source_entry,
        ensure_entry_node_for_domain,
    )
    from adscan_internal.services.graph_build.passes.shares import (  # noqa: PLC0415
        reconcile_share_credential_edges,
    )

    service = ShareCredentialProvenanceService()

    def _read_set(artifact: str | None, share: str | None, demote: bool) -> list[dict[str, str]]:
        return service.resolve_share_read_capable_sources(
            artifact=artifact,
            share=share,
            domain=domain,
            shell=shell,
            relationships_path=None,
            demote_single_layer=demote,
        )

    node_by_sid: dict[str, str] = {}
    for node_id, node in (graph.get("nodes") or {}).items():
        if isinstance(node, dict):
            props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
            node_sid = str(node.get("objectId") or props.get("objectid") or "").strip().upper()
            if node_sid:
                node_by_sid.setdefault(node_sid, str(node_id))

    def _resolve_entry(label: str, notes: dict[str, Any], sid: str) -> str | None:
        entry_id = _resolve_wellknown_source_entry(graph, label, notes)
        if entry_id is None:
            # A measured reader is a directory object: its node, by SID.
            entry_id = node_by_sid.get(str(sid or "").strip().upper())
        if entry_id is None:
            entry_id = ensure_entry_node_for_domain(
                shell, domain, graph, label=label, entry_kind="group"
            )
        return entry_id or None

    return reconcile_share_credential_edges(
        graph, read_set=_read_set, resolve_entry=_resolve_entry
    )


#: The service class as defined here. The module-level seam below uses it, so a
#: caller's test double for the class never changes how a context is narrowed.
_PROVENANCE_SERVICE = ShareCredentialProvenanceService


def candidate_source_context(
    source_context: dict[str, object] | None, candidate: str | None
) -> dict[str, object] | None:
    """Narrow a batch source context to the places ONE candidate was found.

    Module-level form of
    :meth:`ShareCredentialProvenanceService.candidate_source_context`, for the
    seams that pair a context with one candidate.
    """
    return _PROVENANCE_SERVICE.candidate_source_context(source_context, candidate)
