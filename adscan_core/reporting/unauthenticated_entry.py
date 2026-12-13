"""The synthetic ``Unauthenticated`` entry node: its tokens and labels, nothing else.

A no-credential attack path starts at a node the engine mints, labelled by how
the entry was reached (``Unauthenticated (null session)``, ``(guest session)``,
``(network segment)``). This leaf holds that contract with no client copy and no
import, so any reader (the affected-assets derivation, the web backend, the
engine) can recognise the node without pulling in the translated copy of
:mod:`adscan_core.reporting.unauthenticated_reach`, which re-exports every name
here unchanged.
"""

from __future__ import annotations

from typing import Any

REACHED_VIA_NULL_SESSION = "null_session"
#: The read was obtained over an SMB guest session (the server accepted the
#: built-in guest account with no real domain credential). A different honest
#: mechanism from the null session, so the copy gives it its own HOW sentence.
REACHED_VIA_GUEST_SESSION = "guest_session"
#: The entry was reached from a POSITION on the victim's local network segment, not
#: over a session: a rogue name-resolution responder (LLMNR, NBT-NS, mDNS) answered a
#: lookup a host broadcast, the host authenticated to it, and the captured NetNTLM
#: response was cracked offline into the account's password. No account and no ACL
#: are involved, so this origin never carries an ``authorized_by_acl`` read-set.
REACHED_VIA_BROADCAST_POISONING = "broadcast_poisoning"
#: The entry is reached with nothing but network access to a domain controller's
#: Kerberos service: a technique whose request the KDC answers with no credential
#: at all. AS-REP roasting is the case: an AS-REQ for an account that does not
#: require Kerberos pre-authentication returns material encrypted with the
#: account's password to anyone who names the account. Not a session and not a
#: capture, so it carries no read-set and no bind; the step runs its own technique.
REACHED_VIA_NETWORK_ACCESS = "network_access"


#: The node ``kind`` token of the synthetic ``Unauthenticated`` entry node that the
#: attack-path engine prepends as step 0 of a proven no-credential path. A shared
#: contract: the engine stamps it, the exposure aggregator keys the maximum-exposure
#: affected-count on it, and the web CTEM renders the step-0 node with it. Defined
#: here (not only in the engine) so the web backend can recognize the synthetic
#: entry node WITHOUT importing the engine across the tier boundary.
UNAUTHENTICATED_ENTRY_KIND = "Unauthenticated"

#: The synthetic entry node's display label, keyed by ``reached_via``. This is the
#: exact client-facing string the engine MINTS for the step-0 node, so it is owned
#: here (the client-copy SSOT) and the engine imports it — one producer, one
#: decoder. The web recognizes the step-0 node by this label when the synthetic
#: node is absent from its persisted graph snapshot.
UNAUTHENTICATED_ENTRY_LABELS: dict[str, str] = {
    REACHED_VIA_NULL_SESSION: "Unauthenticated (null session)",
    REACHED_VIA_GUEST_SESSION: "Unauthenticated (guest session)",
    REACHED_VIA_BROADCAST_POISONING: "Unauthenticated (network segment)",
    REACHED_VIA_NETWORK_ACCESS: "Unauthenticated (network access)",
}
#: Default entry label (the conservative null-session wording) for an unknown token.
UNAUTHENTICATED_ENTRY_LABEL_DEFAULT = UNAUTHENTICATED_ENTRY_LABELS[REACHED_VIA_NULL_SESSION]

#: Reverse map: a minted entry label (lower-cased) → its ``reached_via`` token, so
#: the ONE producer of the label is also the ONE decoder. Built once at import.
_ENTRY_LABEL_TO_REACHED_VIA: dict[str, str] = {
    label.strip().lower(): via for via, label in UNAUTHENTICATED_ENTRY_LABELS.items()
}


def entry_label_for_reached_via(reached_via: str = REACHED_VIA_NULL_SESSION) -> str:
    """Return the synthetic ``Unauthenticated`` entry label for a bind token.

    The single producer of the step-0 node's display label. An unknown token falls
    back to the null-session wording (the conservative default).
    """
    token = str(reached_via or "").strip() or REACHED_VIA_NULL_SESSION
    return UNAUTHENTICATED_ENTRY_LABELS.get(token, UNAUTHENTICATED_ENTRY_LABEL_DEFAULT)


def is_unauthenticated_entry_label(label: Any) -> bool:
    """Return whether ``label`` is a synthetic ``Unauthenticated`` entry label.

    Matches ONLY the exact labels the engine MINTS for the step-0 node
    (``Unauthenticated (null session)`` / ``(guest session)`` /
    ``(network segment)`` / ``(network access)``) — never a real
    directory principal — so the "never treat a real principal as the synthetic
    entry" honesty invariant holds on every surface that recognizes it.
    """
    return str(label or "").strip().lower() in _ENTRY_LABEL_TO_REACHED_VIA


def reached_via_from_entry_label(label: Any) -> str:
    """Return the ``reached_via`` token (null/guest) encoded by an entry ``label``.

    Decodes a synthetic entry label back to its bind kind. A FALLBACK only — the
    authoritative source is the edge/node ``reached_via`` note. Defaults to
    ``REACHED_VIA_NULL_SESSION`` for any label that is not a recognized entry label.
    """
    return _ENTRY_LABEL_TO_REACHED_VIA.get(
        str(label or "").strip().lower(), REACHED_VIA_NULL_SESSION
    )
