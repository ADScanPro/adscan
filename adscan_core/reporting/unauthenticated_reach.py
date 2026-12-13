"""Unauthenticated-reachable path signal: the client copy.

When an attack path's ENTRY edge was proven executable with NO credential — a
share/file read obtained over an SMB null session OR an SMB guest session during
the pre-credential unauthenticated phase — that is the single most severe and
most sellable fact about the path: any actor with network access, holding no
account, can begin it. The collector records this as an ATTRIBUTE on the edge
notes (``notes.unauthenticated_reachable == True`` with ``notes.reached_via`` set
to ``"null_session"`` or ``"guest_session"`` — whichever bind actually performed
the read), stamped by the share-credential provenance service ONLY when the read
was genuinely proven over the unauthenticated phase — never inferred from a broad
source SID such as Everyone.

This module is the single definition of the client-facing copy for that signal
and the predicates that decide when it applies. The writeup, the LITE report, the
PRO report and the paid web platform all read from here, so the signal is worded
identically wherever a client meets it.

Honesty is the whole point of the copy (it is why the signal is valuable and not
just alarming). Two facts the prose must keep straight, both established by the
investigation behind this signal:

* The file is readable by a null session, **NOT** because the Anonymous Logon
  identity holds a permission on the share. Its ACL grants read to broad groups
  such as Everyone and Users, and the anonymous token does not carry those.
  The read works because the server permits null-session access to this
  particular non-standard share (the null-session-share allow-list / restrict
  setting). The copy states this plainly so an auditor who looks for an
  "Anonymous" entry in the ACL and does not find one still trusts the finding.
* ADscan proved the reach by reading the file with no credential. The copy states
  what was proven, not a specific registry value it did not read.

Pure logic: no IO, no console, no network, no ``adscan_internal`` import. Safe to
import from ``adscan_core``, the LITE runtime, the PRO report renderer and the web
backend alike.
"""

from __future__ import annotations

from typing import Any, Mapping
from adscan_core.reporting.unauthenticated_entry import (  # noqa: F401 - re-exported
    REACHED_VIA_NULL_SESSION,
    REACHED_VIA_GUEST_SESSION,
    REACHED_VIA_BROADCAST_POISONING,
    REACHED_VIA_NETWORK_ACCESS,
    UNAUTHENTICATED_ENTRY_KIND,
    UNAUTHENTICATED_ENTRY_LABELS,
    UNAUTHENTICATED_ENTRY_LABEL_DEFAULT,
    _ENTRY_LABEL_TO_REACHED_VIA,
    entry_label_for_reached_via,
    is_unauthenticated_entry_label,
    reached_via_from_entry_label,
)
from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE
from adscan_core.reporting.i18n.runtime import (
    active_report_language,
    gettext,
    gettext_noop,
    report_language_scope,
    trn,
)

#: The note keys the share-credential provenance service stamps on an edge whose
#: read was proven over the unauthenticated (null-session) phase. Restated here
#: as stable protocol tokens so this copy layer stays free of any
#: ``adscan_internal`` import and the web backend can consume it directly.
UNAUTHENTICATED_REACHABLE_NOTE_KEY = "unauthenticated_reachable"
REACHED_VIA_NOTE_KEY = "reached_via"
#: The ``reached_via`` tokens whose entry is a share READ over a pre-authentication
#: session. Only these carry the read-set (who the share's ACL allows) and only these
#: are re-executed by re-performing the read over the same bind.
SHARE_READ_REACHED_VIA: frozenset[str] = frozenset(
    {REACHED_VIA_NULL_SESSION, REACHED_VIA_GUEST_SESSION}
)


def reached_via_is_share_read(reached_via: Any) -> bool:
    """Return whether ``reached_via`` names a share read over a null or guest session.

    The read-set (``authorized_by_acl``) and the re-executable bind belong to these
    entries only. A capture-derived origin (broadcast poisoning) is a position on the
    network, proven by the capture the run already made, and is never re-run.
    """
    return str(reached_via or "").strip() in SHARE_READ_REACHED_VIA

#: The finding/vulnerability key(s) whose weakness IS the unauthenticated entry
#: vector a path begins from, keyed by ``reached_via``. A path that starts over a
#: guest or null session carries that entry-vector finding as its step 0 — but the
#: engine records the entry as the synthetic SOURCE NODE (``Unauthenticated (guest
#: session)``), not as an edge relation, so a finding↔path join keyed only on edge
#: relations misses it. This is the single decoder a join consults to credit the
#: entry-vector finding from the path's source. One producer of the entry
#: semantics (the labels above), one consumer list here.
ENTRY_VECTOR_FINDING_KEYS: dict[str, tuple[str, ...]] = {
    REACHED_VIA_GUEST_SESSION: ("smb_guest_shares",),
    REACHED_VIA_NULL_SESSION: ("smb_null_domain",),
    REACHED_VIA_BROADCAST_POISONING: ("llmnr_nbtns_poisoning",),
    # No entry-vector finding: the entry IS the AS-REP roasting step, an edge
    # whose own ``vuln_key`` already credits the finding.
}


def entry_vector_finding_keys_for_path(path: Any) -> set[str]:
    """Return the finding keys whose weakness IS this path's unauthenticated entry.

    When a path's source is the synthetic ``Unauthenticated`` entry node, the
    finding that represents that entry vector (guest-session share access / SMB
    null session) is genuinely step 0 of the path even though it is carried as the
    source NODE rather than an edge relation. This returns those keys so a
    finding↔path membership join can credit them. A path with no synthetic entry
    source returns an empty set. Best-effort; never raises.

    Args:
        path: An attack-path summary dict (``source`` / ``nodes`` / per-node
            ``reached_via`` note).

    Returns:
        The entry-vector finding keys (e.g. ``{"smb_guest_shares"}``), or an empty
        set when the path does not begin from a synthetic unauthenticated entry.
    """
    if not isinstance(path, Mapping):
        return set()
    # The source label (or the first node) is the synthetic entry when present.
    source_label = path.get("source")
    if not is_unauthenticated_entry_label(source_label):
        nodes = path.get("nodes")
        source_label = nodes[0] if isinstance(nodes, list) and nodes else None
    if not is_unauthenticated_entry_label(source_label):
        return set()
    reached_via = reached_via_from_entry_label(source_label)
    return set(ENTRY_VECTOR_FINDING_KEYS.get(reached_via, ()))


#: The short badge a client surface shows on the proven-no-credential entry edge
#: (report finding row, LITE/PRO step, web edge-detail chip). Says the certainty,
#: not the mechanism — the mechanism is the HOW sentence below.
UNAUTHENTICATED_REACH_BADGE = gettext_noop("Executable without credentials: confirmed")

#: The stable ``affected_users_source`` token stamped on the synthetic
#: ``Unauthenticated`` entry path. It is NOT a broad-group expansion token (it is
#: deliberately absent from the exposure aggregator's broad-group allow-list), so
#: it never makes a path read as "all enabled domain users". It marks a path whose
#: affected scope is every possible actor and whose affected principal COUNT is
#: the domain's maximum-exposure ceiling, carried on the count rather than a named
#: principal list (a no-credential foothold has no owning account to enumerate).
UNAUTHENTICATED_ENTRY_AFFECTED_SOURCE = "unauthenticated_entry"

#: The honest human-readable affected-scope phrase for the synthetic
#: ``Unauthenticated`` entry. Rendered wherever a client meets the path's affected
#: scope (CLI "Affected Scope" line, report, web), so the phrase is worded
#: identically everywhere. It states the truth — anyone on the network, holding no
#: account — and never invents a named principal the path does not have.
UNAUTHENTICATED_ENTRY_AFFECTED_SCOPE_PHRASE = gettext_noop("any unauthenticated actor")

#: The domain-level KPI key the exposure aggregator stamps when a PROVEN path to
#: FULL domain compromise began from an unauthenticated foothold (a null/guest
#: read during the pre-credential phase). A shared contract token so the report
#: renderers and the web backend read the SAME block without importing the engine
#: across the tier boundary. The block shape is
#: ``{"present": bool, "reached_via": <a REACHED_VIA_* token>}``.
UNAUTHENTICATED_DOMAIN_BREAKER_KEY = "unauthenticated_domain_breaker"


def unauthenticated_domain_breaker_present(exposure_kpis: Any) -> bool:
    """Return whether a domain's exposure KPIs record a no-credential domain breaker.

    Reads the engine-stamped ``unauthenticated_domain_breaker`` block and returns
    ``True`` only when it marks a proven path to full domain compromise that began
    from an unauthenticated foothold. A missing or odd-shaped block yields
    ``False`` (the conservative default — never fabricate the zero-credential
    lead).

    Args:
        exposure_kpis: A domain's ``exposure_kpis`` mapping (or any mapping that
            carries the block under :data:`UNAUTHENTICATED_DOMAIN_BREAKER_KEY`).

    Returns:
        ``True`` when the block is present and ``present`` is truthy.
    """

    if not isinstance(exposure_kpis, Mapping):
        return False
    block = exposure_kpis.get(UNAUTHENTICATED_DOMAIN_BREAKER_KEY)
    return bool(isinstance(block, Mapping) and block.get("present"))


def unauthenticated_domain_breaker_reached_via(exposure_kpis: Any) -> str:
    """Return the bind token (null/guest) of a no-credential domain breaker.

    Reads ``unauthenticated_domain_breaker.reached_via`` and normalizes it to a
    known token, defaulting to :data:`REACHED_VIA_NULL_SESSION` (the conservative,
    long-standing default) when the block is absent or the value unrecognized.
    """

    if not isinstance(exposure_kpis, Mapping):
        return REACHED_VIA_NULL_SESSION
    block = exposure_kpis.get(UNAUTHENTICATED_DOMAIN_BREAKER_KEY)
    if not isinstance(block, Mapping):
        return REACHED_VIA_NULL_SESSION
    token = str(block.get(REACHED_VIA_NOTE_KEY) or "").strip()
    return token if token in _REACHED_VIA_HOW else REACHED_VIA_NULL_SESSION


def unauthenticated_headline(validated_routes: int = 1) -> str:
    """Return the zero-credential executive lead, worded identically on every tier.

    The single most severe and most sellable fact a deliverable can carry: a
    path to full domain compromise that an attacker walked holding no account at
    all. It LEADS the executive summary on both the PRO report and the LITE
    verdict, and the web CTEM mirrors it, so a client meets the same sentence
    wherever they look. States what ADscan PROVED (routes whose entry was
    executed with no credential), never a potential.

    Args:
        validated_routes: How many routes ADscan confirmed executable with no
            credential. Clamped to at least 1, since the caller only renders this
            lead once such a route exists.

    Returns:
        The two-sentence lead. Plain text: the caller adds its own emphasis.
    """

    routes = max(1, int(validated_routes or 0))
    return trn(
        "A path to full domain compromise starts here with no credentials at all. "
        "ADscan confirmed {n} route that begins with no account and no "
        "foothold to obtain first.",
        "A path to full domain compromise starts here with no credentials at all. "
        "ADscan confirmed {n} routes that begin with no account and no "
        "foothold to obtain first.",
        routes,
    )

#: SO-WHAT (severity / the buyer's fact): this path needs no foothold at all.
UNAUTHENTICATED_REACH_SO_WHAT = gettext_noop(
    "This path to domain compromise starts with no credential. Any actor with "
    "network access to this server, holding no account, can begin it, with no "
    "foothold to obtain first. ADscan confirmed this by reaching the entry "
    "point with no credential, so it is a proven exposure, not a potential one."
)

#: SO-WHAT for an entry reached from a position on the network segment.
UNAUTHENTICATED_REACH_SO_WHAT_SEGMENT = gettext_noop(
    "This path to domain compromise starts with no credential. Any device on the "
    "same network segment as the victim, holding no account, can begin it by "
    "answering a name-resolution request. ADscan confirmed this by capturing the "
    "account's authentication and recovering its password, so it is a proven "
    "exposure, not a potential one."
)

#: SO-WHAT for an entry reached with nothing but network access to a domain
#: controller (AS-REP roasting): the account's own setting is the exposure.
UNAUTHENTICATED_REACH_SO_WHAT_NETWORK_ACCESS = gettext_noop(
    "This path to domain compromise starts with no credential. Anyone who can "
    "reach a domain controller on the network and knows this account's name can "
    "begin it, holding no account of their own. ADscan read the setting that "
    "allows it from the directory, and with that setting the domain controller "
    "answers the request for anyone."
)

#: HOW (the honest mechanism — the differentiator). States that the Anonymous
#: identity does NOT hold the share permission, and that the read works through
#: the server's null-session access, so the client is not confused by seeing an
#: "anonymous" read where no Anonymous entry exists in the share's permissions.
UNAUTHENTICATED_REACH_HOW = gettext_noop(
    "The share was readable over an SMB null session: an unauthenticated "
    "connection with no username and no password. This is not because the "
    "Anonymous Logon identity holds a permission on the share: the share's "
    "permissions grant read to broad groups such as Everyone and Users, and the "
    "anonymous token does not carry those. The read works because the server "
    "permits null-session access to this particular non-standard share, while "
    "the default system shares are not reachable this way. ADscan proved it by "
    "reading the file with no credential."
)

#: HOW for a read obtained over an SMB GUEST session. Same honesty discipline as
#: the null-session sentence: the Guests group does NOT hold a permission on the
#: share — the share grants read to broad groups such as Everyone and Users, and
#: the read works because the server accepts the built-in guest logon to this
#: resource. Stated plainly so an auditor who looks for a "Guests" entry in the
#: ACL and does not find one still trusts the finding.
UNAUTHENTICATED_REACH_HOW_GUEST = gettext_noop(
    "The share was readable over an SMB guest session: a logon that required no "
    "real domain credential, because the server accepts the built-in guest "
    "account with a blank or trivial secret. This is not because the Guests "
    "group holds a permission on the share: the share's permissions grant read "
    "to broad groups such as Everyone and Users, and the guest logon lands the "
    "session in one of those. The read works because the server permits guest "
    "logon to this resource. ADscan proved it by reading the file with no domain "
    "credential."
)

#: HOW for an entry reached by answering a broadcast name-resolution request. No
#: session and no permission are involved: the victim host asked its local network
#: for a name, the scanner answered, and the host authenticated to it.
UNAUTHENTICATED_REACH_HOW_SEGMENT = gettext_noop(
    "A host on this network segment asked the local network to resolve a name "
    "through LLMNR, NBT-NS or mDNS, which answer any device that replies. ADscan "
    "replied from the same segment, the host authenticated to it, and the captured "
    "NetNTLM response was cracked offline into the account's password. No account "
    "and no permission were needed: only a position on the segment where the "
    "request was broadcast."
)

#: HOW for an entry reached with network access alone: the KDC answers an AS-REQ
#: for an account that does not require pre-authentication with no credential.
UNAUTHENTICATED_REACH_HOW_NETWORK_ACCESS = gettext_noop(
    "This account does not require Kerberos pre-authentication, so a domain "
    "controller answers a logon request for it from anyone who can reach its "
    "Kerberos service, with no account and no password. Part of that answer is "
    "encrypted with the account's password and can be cracked offline. Only the "
    "account's name is needed, and account names can often be listed or guessed "
    "without signing in."
)

#: The HOW sentence keyed by the ``reached_via`` token. Any unknown token falls
#: back to the null-session sentence (the conservative, long-standing default).
_REACHED_VIA_HOW: dict[str, str] = {
    REACHED_VIA_NULL_SESSION: UNAUTHENTICATED_REACH_HOW,
    REACHED_VIA_GUEST_SESSION: UNAUTHENTICATED_REACH_HOW_GUEST,
    REACHED_VIA_BROADCAST_POISONING: UNAUTHENTICATED_REACH_HOW_SEGMENT,
    REACHED_VIA_NETWORK_ACCESS: UNAUTHENTICATED_REACH_HOW_NETWORK_ACCESS,
}

#: The SO-WHAT sentence keyed by ``reached_via``; the share-read sentence is the
#: default for both pre-authentication sessions.
_REACHED_VIA_SO_WHAT: dict[str, str] = {
    REACHED_VIA_BROADCAST_POISONING: UNAUTHENTICATED_REACH_SO_WHAT_SEGMENT,
    REACHED_VIA_NETWORK_ACCESS: UNAUTHENTICATED_REACH_SO_WHAT_NETWORK_ACCESS,
}

#: The affected-asset display for the access VECTOR, keyed by ``reached_via``.
#: A credential-in-file finding reached over a pre-authentication session lists
#: the vector as an affected asset so the client sees, AT THE VULNERABILITY
#: LEVEL, that the file needs no credential to read. It names the POSITION (a
#: null/guest session), never a directory principal with a permission.
_REACHED_VIA_VECTOR_DISPLAY: dict[str, str] = {
    REACHED_VIA_NULL_SESSION: gettext_noop("Reachable over an unauthenticated SMB null session"),
    REACHED_VIA_GUEST_SESSION: gettext_noop("Reachable over an unauthenticated SMB guest session"),
    REACHED_VIA_BROADCAST_POISONING: gettext_noop(
        "Reachable from a position on the local network segment, with no account"
    ),
    REACHED_VIA_NETWORK_ACCESS: gettext_noop(
        "Reachable from any host that can reach a domain controller, with no account"
    ),
}


def unauthenticated_vector_display(reached_via: str = REACHED_VIA_NULL_SESSION) -> str:
    """Return the affected-asset display for a proven no-credential access vector.

    One SSOT for the vector label so the PDF report and the web CTEM word it
    identically. The caller surfaces it only when the finding carries the proven
    ``unauthenticated_reachable`` + ``reached_via`` attributes — this function is
    the copy, not the decision. An unknown token falls back to the null-session
    wording (the conservative default).
    """
    token = str(reached_via or "").strip() or REACHED_VIA_NULL_SESSION
    return gettext(
        _REACHED_VIA_VECTOR_DISPLAY.get(token, _REACHED_VIA_VECTOR_DISPLAY[REACHED_VIA_NULL_SESSION])
    )


def is_unauthenticated_vector_display(text: str) -> bool:
    """Whether ``text`` is one of the access-vector labels above, in any language.

    A renderer that has only the flat display string has to recognise the
    vector to type it, and recognising it by its English opening words breaks
    the moment the label is translated: the Spanish report would file the
    vector as a user account. This asks the SSOT instead, in the language the
    document is being written in and in the source language, which is what a
    stored artifact carries.
    """
    candidate = str(text or "").strip().casefold()
    if not candidate:
        return False
    labels = {gettext(message).casefold() for message in _REACHED_VIA_VECTOR_DISPLAY.values()}
    if active_report_language() != SOURCE_LANGUAGE:
        with report_language_scope(SOURCE_LANGUAGE):
            labels |= {gettext(message).casefold() for message in _REACHED_VIA_VECTOR_DISPLAY.values()}
    return candidate in labels

#: Remediation checklist (native, client-runnable, impact-ordered). Close the
#: null-session avenue, tighten the broad share permission, remove the exposed
#: secret and rotate the account it exposed. Native PowerShell / registry /
#: Group Policy only — no offensive tooling, no competitor product.
UNAUTHENTICATED_REACH_REMEDIATION: tuple[str, ...] = (
    gettext_noop(
        "Remove this share from null-session access: on the server, confirm the "
        "share is not listed under the registry value "
        "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\"
        "NullSessionShares, and ensure RestrictNullSessAccess is set to 1 (the "
        "hardened default). List and audit the shares with Get-SmbShare, and tighten "
        "the share's permissions with Set-SmbShare / Grant-SmbShareAccess / "
        "Revoke-SmbShareAccess."
    ),
    gettext_noop(
        "Remove the broad read grant (Everyone / Users) from the share's permissions "
        "so that only the accounts that need the content can read it, and apply the "
        "matching restriction through Group Policy where the share is managed "
        "centrally."
    ),
    gettext_noop(
        "Remove the exposed secret at its source: delete the file that stored the "
        "credential in a recoverable form, and rotate the account it exposed, "
        "confirming no other object still carries the old secret."
    ),
)


#: Remediation checklist for an entry reached by broadcast name-resolution
#: poisoning: remove what can be poisoned, then make a captured response worthless.
UNAUTHENTICATED_REACH_REMEDIATION_SEGMENT: tuple[str, ...] = (
    gettext_noop(
        "Turn off LLMNR through Group Policy: Computer Configuration > Administrative "
        "Templates > Network > DNS Client > Turn off multicast name resolution = "
        "Enabled, linked to every OU that holds computers."
    ),
    gettext_noop(
        "Disable NetBIOS over TCP/IP on every interface (DHCP scope option 001 "
        "value 0x2, or the adapter's NetbiosOptions registry value set to 2), and "
        "turn off mDNS by setting EnableMDNS to 0 under "
        "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters."
    ),
    gettext_noop(
        "Rotate the password of every account whose authentication was captured, "
        "and require passphrases long enough that a captured NetNTLM response "
        "cannot be cracked offline."
    ),
)

#: Remediation checklist for an entry reached with network access alone (an
#: account that does not require Kerberos pre-authentication).
UNAUTHENTICATED_REACH_REMEDIATION_NETWORK_ACCESS: tuple[str, ...] = (
    gettext_noop(
        "Require Kerberos pre-authentication on the account (Set-ADAccountControl "
        "with -DoesNotRequirePreAuth $false), then list any account that still lacks "
        "it with Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'."
    ),
    gettext_noop(
        "Where an application needs pre-authentication left off, give the account a "
        "long random password (25 characters or more) so the answer cannot be "
        "cracked offline, and watch event 4768 with pre-authentication type 0 on the "
        "domain controllers."
    ),
)

_REACHED_VIA_REMEDIATION: dict[str, tuple[str, ...]] = {
    REACHED_VIA_BROADCAST_POISONING: UNAUTHENTICATED_REACH_REMEDIATION_SEGMENT,
    REACHED_VIA_NETWORK_ACCESS: UNAUTHENTICATED_REACH_REMEDIATION_NETWORK_ACCESS,
}


def _notes_from_mapping(value: Any) -> Mapping[str, Any]:
    """Return a notes mapping from ``value``, or an empty mapping.

    Accepts either a notes mapping directly, or a step/details mapping that may
    carry the notes spread in (``value["unauthenticated_reachable"]``) or nested
    under ``value["notes"]`` — the same two shapes the share-credential
    verification copy layer already tolerates across the render surfaces.
    """

    if not isinstance(value, Mapping):
        return {}
    if UNAUTHENTICATED_REACHABLE_NOTE_KEY in value:
        return value
    nested = value.get("notes")
    if isinstance(nested, Mapping):
        return nested
    return {}


def notes_are_unauthenticated_reachable(notes: Any) -> bool:
    """Return whether an edge's notes record a PROVEN no-credential reach.

    Args:
        notes: The edge ``notes`` mapping (or any mapping that spreads the note
            in, or nests it under ``notes``).

    Returns:
        ``True`` only when ``notes.unauthenticated_reachable`` is truthy — the
        flag the provenance service stamps ONLY for a read genuinely proven over
        the null-session phase. A missing or odd-shaped notes mapping yields
        ``False`` (the conservative default — never fabricate the signal).
    """

    resolved = _notes_from_mapping(notes)
    return bool(resolved.get(UNAUTHENTICATED_REACHABLE_NOTE_KEY))


def reached_via_from_notes(notes: Any) -> str:
    """Return the ``reached_via`` bind token recorded on an edge's notes.

    The share-credential provenance service stamps ``reached_via`` alongside
    ``unauthenticated_reachable`` to record WHICH bind performed the proven read —
    a null session or a guest session. This is the single place every render
    surface (the writeup, the PRO narrative, the web edge-detail) reads that token
    from, so they all select the same honest HOW sentence instead of each reaching
    into the notes (or defaulting to null) on their own.

    Accepts the same shapes as the predicates above — a notes mapping directly, a
    step/details mapping that spreads the note in, or one that nests it under
    ``notes``. An absent / unknown value normalizes to ``REACHED_VIA_NULL_SESSION``
    (the conservative, long-standing default), which is exactly the token
    ``unauthenticated_reach_view`` expects.

    Args:
        notes: The edge ``notes`` mapping (or a mapping that spreads the note in,
            or nests it under ``notes``).

    Returns:
        ``REACHED_VIA_NULL_SESSION`` or ``REACHED_VIA_GUEST_SESSION`` — a known
        token. Any missing / unrecognized value falls back to the null-session
        token so the caller can pass the result straight into
        ``unauthenticated_reach_view(reached_via=...)``.
    """

    resolved = _notes_from_mapping(notes)
    token = str(resolved.get(REACHED_VIA_NOTE_KEY) or "").strip()
    return token if token in _REACHED_VIA_HOW else REACHED_VIA_NULL_SESSION


def unauthenticated_entry_notes(reached_via: str) -> dict[str, Any]:
    """Return the edge notes that mark a step as reached with no credential.

    The ONE builder of the pair every reader keys on
    (:func:`notes_are_unauthenticated_reachable`, :func:`reached_via_from_notes`),
    for the writers that store an edge sourced at an ``Unauthenticated`` entry
    node (the AS-REP derivation pass and its runtime recorder). The caller only
    stamps it on an edge whose no-credential reach is a certainty.
    """

    return {
        UNAUTHENTICATED_REACHABLE_NOTE_KEY: True,
        REACHED_VIA_NOTE_KEY: str(reached_via or "").strip(),
    }


def step_reached_via(step: Any) -> str:
    """Return the ``reached_via`` bind token for one attack-path step.

    Reads the step's ``details`` (where the attack-path SSOT spreads the edge
    notes, directly or nested under ``details["notes"]``) and returns the recorded
    bind token via :func:`reached_via_from_notes`. Used by the render surfaces to
    thread the real bind into the HOW sentence, so a guest-session entry is never
    mislabeled as a null session.

    Args:
        step: A raw attack-path step dict with an optional ``details`` dict.

    Returns:
        A known ``reached_via`` token (null-session fallback when absent/unknown).
    """

    if not isinstance(step, Mapping):
        return REACHED_VIA_NULL_SESSION
    return reached_via_from_notes(step.get("details"))


def step_is_unauthenticated_reachable(step: Any) -> bool:
    """Return whether one attack-path step's entry read was proven no-credential.

    Reads the step's ``details`` (where the attack-path SSOT spreads the edge
    notes, directly or nested under ``details["notes"]``). Returns ``True`` only
    when the ``unauthenticated_reachable`` attribute is present and truthy.

    Args:
        step: A raw attack-path step dict with an optional ``details`` dict.

    Returns:
        ``True`` when the step carries the proven-no-credential attribute.
    """

    if not isinstance(step, Mapping):
        return False
    return notes_are_unauthenticated_reachable(step.get("details"))


def _iter_entry_steps(record: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Return the candidate ENTRY steps of a path record (the first real hop).

    The signal is a PATH property that belongs to the FOOTHOLD — the first hop,
    not any later one. But a path's first listed step can be a context / virtual
    hop, so the entry candidates are the leading steps up to and including the
    first one that carries the attribute; checking only ``steps[0]`` would miss a
    path whose real entry read is the second listed step. A non-list ``steps``
    yields no candidates.
    """

    steps = record.get("steps")
    if not isinstance(steps, list):
        return []
    return [step for step in steps if isinstance(step, Mapping)]


def path_is_unauthenticated_reachable(record: Any) -> bool:
    """Return whether a path's ENTRY edge was proven executable with no credential.

    A path is unauthenticated-reachable when its foothold (the entry edge) carries
    the proven ``unauthenticated_reachable`` attribute. Reads the record's
    ``steps`` and returns ``True`` when the entry step carries it.

    The check scans the leading steps rather than only ``steps[0]`` so a path
    whose first listed hop is a context/virtual step still resolves from the real
    entry read. This stays honest: the attribute is only ever stamped on a read
    genuinely proven over the null-session phase, so a later non-entry hop cannot
    carry it spuriously.

    Args:
        record: A single attack-path summary dict (carries ``steps``).

    Returns:
        ``True`` when the path's entry read was proven no-credential.
    """

    if not isinstance(record, Mapping):
        return False
    for step in _iter_entry_steps(record):
        if step_is_unauthenticated_reachable(step):
            return True
    return False


def unauthenticated_reach_view(reached_via: str = REACHED_VIA_NULL_SESSION) -> dict[str, Any]:
    """Return the render view for the unauthenticated-reachable signal.

    One shape the PDF report and the web CTEM both read, so the two surfaces
    cannot word the same signal differently. The caller renders it only when the
    edge/path carries the proven attribute (the predicates above); this function
    does not gate — it is the copy, not the decision.

    Args:
        reached_via: How the no-credential read was obtained —
            ``REACHED_VIA_NULL_SESSION`` (the default, and today's behavior) or
            ``REACHED_VIA_GUEST_SESSION``. It selects the honest ``how`` sentence;
            an unknown token falls back to the null-session copy.

    Returns:
        A dict, in the active report language, with ``badge`` (the short chip), ``so_what`` (the severity
        sentence), ``how`` (the honest mechanism for ``reached_via``),
        ``reached_via`` (the stable token, normalized to a known value), and
        ``remediation`` (the ordered checklist tuple).
    """

    token = str(reached_via or "").strip() or REACHED_VIA_NULL_SESSION
    how = _REACHED_VIA_HOW.get(token)
    if how is None:
        token, how = REACHED_VIA_NULL_SESSION, UNAUTHENTICATED_REACH_HOW
    so_what = _REACHED_VIA_SO_WHAT.get(token, UNAUTHENTICATED_REACH_SO_WHAT)
    remediation = _REACHED_VIA_REMEDIATION.get(token, UNAUTHENTICATED_REACH_REMEDIATION)
    return {
        "badge": gettext(UNAUTHENTICATED_REACH_BADGE),
        "so_what": gettext(so_what),
        "how": gettext(how),
        "reached_via": token,
        "remediation": tuple(gettext(item) for item in remediation),
    }


__all__ = [
    "REACHED_VIA_BROADCAST_POISONING",
    "REACHED_VIA_GUEST_SESSION",
    "REACHED_VIA_NETWORK_ACCESS",
    "UNAUTHENTICATED_REACH_HOW_NETWORK_ACCESS",
    "UNAUTHENTICATED_REACH_REMEDIATION_NETWORK_ACCESS",
    "UNAUTHENTICATED_REACH_SO_WHAT_NETWORK_ACCESS",
    "SHARE_READ_REACHED_VIA",
    "UNAUTHENTICATED_REACH_HOW_SEGMENT",
    "UNAUTHENTICATED_REACH_REMEDIATION_SEGMENT",
    "UNAUTHENTICATED_REACH_SO_WHAT_SEGMENT",
    "reached_via_is_share_read",
    "REACHED_VIA_NOTE_KEY",
    "REACHED_VIA_NULL_SESSION",
    "UNAUTHENTICATED_DOMAIN_BREAKER_KEY",
    "UNAUTHENTICATED_ENTRY_AFFECTED_SCOPE_PHRASE",
    "UNAUTHENTICATED_ENTRY_AFFECTED_SOURCE",
    "UNAUTHENTICATED_ENTRY_KIND",
    "UNAUTHENTICATED_ENTRY_LABELS",
    "UNAUTHENTICATED_ENTRY_LABEL_DEFAULT",
    "UNAUTHENTICATED_REACHABLE_NOTE_KEY",
    "entry_label_for_reached_via",
    "is_unauthenticated_entry_label",
    "is_unauthenticated_vector_display",
    "reached_via_from_entry_label",
    "ENTRY_VECTOR_FINDING_KEYS",
    "entry_vector_finding_keys_for_path",
    "UNAUTHENTICATED_REACH_BADGE",
    "UNAUTHENTICATED_REACH_HOW",
    "UNAUTHENTICATED_REACH_HOW_GUEST",
    "UNAUTHENTICATED_REACH_REMEDIATION",
    "UNAUTHENTICATED_REACH_SO_WHAT",
    "notes_are_unauthenticated_reachable",
    "unauthenticated_entry_notes",
    "path_is_unauthenticated_reachable",
    "unauthenticated_domain_breaker_present",
    "unauthenticated_domain_breaker_reached_via",
    "unauthenticated_headline",
    "reached_via_from_notes",
    "step_is_unauthenticated_reachable",
    "step_reached_via",
    "unauthenticated_reach_view",
    "unauthenticated_vector_display",
]
