"""A producer-proven step inside a route: verify the stored secret, or say why not.

Some relations are proven by a DISCOVERY phase, not by a technique a route
runs: a credential found in a share file, in Group Policy Preferences, in a
directory attribute (``producer_proven`` in the attack-step catalog). When a
route reaches such a step that is not proven yet, there is no file to read
again and no technique to perform. What "executing" it means is verifying the
secret the step recorded, and that is decided here, in this order:

1. The step recorded a secret and a credential is stored for the account: the
   two are compared in memory (the cleartext, or its NT hash). A match proves
   the step; a mismatch means the recorded secret is not the account's current
   one, and it is NOT sent. Nothing is sent either way.
2. The step recorded a secret and nothing is stored for the account: the secret
   is verified with ONE sign-in, through the shell's credential verification,
   which every sign-in seam and the account-lockout guard sit behind.
3. Nothing recorded to verify: the step says the phase proved it, not the
   route.

A step that is already proven never reaches here: the route reuses it. A step
that is not proven is never settled just because a credential for the account
is stored from elsewhere: holding material is not validating the step. No
executor chooses an attempt budget or reads a lockout counter: rule 2 is a
single call to the existing verification seam.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from adscan_core import telemetry
from adscan_core.rich_output import print_exception

#: How the step was settled.
OUTCOME_VERIFIED_OFFLINE = "verified_offline"
OUTCOME_VERIFIED_SIGN_IN = "verified_sign_in"
OUTCOME_NOT_VERIFIED = "not_verified"
OUTCOME_NO_MATERIAL = "no_stored_material"

_PROVEN_OUTCOMES = frozenset({OUTCOME_VERIFIED_OFFLINE, OUTCOME_VERIFIED_SIGN_IN})


@dataclass(frozen=True, slots=True)
class ProducerProvenOutcome:
    """The result of settling one producer-proven step.

    Attributes:
        outcome: One of the ``OUTCOME_*`` values.
        credential: The credential to carry to the next step (empty when the
            step did not settle).
        credential_type: ``"password"`` or ``"nt_hash"``.
        sign_ins: Sign-ins sent to settle it (0 or 1).
        reason: Operator sentence for a step that did not settle.
    """

    outcome: str
    credential: str = ""
    credential_type: str = "password"
    sign_ins: int = 0
    reason: str = ""

    @property
    def proven(self) -> bool:
        return self.outcome in _PROVEN_OUTCOMES


def recorded_step_secret(details: object) -> str:
    """The cleartext a step recorded for its account, or ``""``.

    Only a value stored on the step itself, or the stored secret the step
    refers to: the file the secret came from is never read again.
    """
    if not isinstance(details, dict):
        return ""
    from adscan_core.graph_secret_refs import resolve_note_secret  # noqa: PLC0415

    holders = [details]
    if isinstance(details.get("notes"), dict):
        holders.append(details["notes"])
    for holder in holders:
        resolved = resolve_note_secret(holder, "password", "secret")
        if isinstance(resolved, str) and resolved.strip():
            return resolved
    return ""


def _looks_like_nt_hash(shell: Any, value: str) -> bool:
    is_hash = getattr(shell, "is_hash", None)
    if callable(is_hash):
        try:
            return bool(is_hash(value))
        except Exception as exc:  # noqa: BLE001 - fall back to the shape check
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    text = str(value or "").strip()
    return len(text) == 32 and all(c in "0123456789abcdefABCDEF" for c in text)


def settle_producer_proven_step(
    shell: Any,
    *,
    domain: str,
    username: str,
    details: object,
    producer: str,
    stored_credential: Callable[[], str | None],
    verify_sign_in: Callable[[str], bool] | None = None,
) -> ProducerProvenOutcome:
    """Settle a producer-proven step for ``username``. Never raises.

    Args:
        shell: The session shell (used only to tell a hash from a password).
        domain: The account's domain (for the reason text only).
        username: The account the step yields a credential for.
        details: The step's details (its recorded notes).
        producer: The discovery phase that proves the relation, in client prose.
        stored_credential: Returns the credential the store keeps for the
            account, or ``None``.
        verify_sign_in: Verifies ``secret`` for the account with ONE sign-in
            through the standard verification seam and returns whether it
            worked. ``None`` when no sign-in may be sent.
    """
    try:
        secret = recorded_step_secret(details)
        if not secret:
            return ProducerProvenOutcome(
                OUTCOME_NO_MATERIAL,
                reason=(
                    f"This step is proven by {producer}, not from the route, and no "
                    f"credential it recorded for {username} is stored to verify again."
                ),
            )
        stored = str(stored_credential() or "").strip()
        if stored:
            if _looks_like_nt_hash(shell, stored):
                from adscan_internal.services.credential_routing import (  # noqa: PLC0415
                    nt_hash_of_password,
                )

                matches = nt_hash_of_password(secret).lower() == stored.lower()
            else:
                matches = secret == stored
            if matches:
                return ProducerProvenOutcome(
                    OUTCOME_VERIFIED_OFFLINE,
                    credential=secret,
                    credential_type="password",
                )
            return ProducerProvenOutcome(
                OUTCOME_NOT_VERIFIED,
                reason=(
                    f"The credential {producer} recorded for {username} is not the one "
                    "stored for the account now, so it was not sent."
                ),
            )
        if verify_sign_in is None:
            return ProducerProvenOutcome(
                OUTCOME_NOT_VERIFIED,
                reason=(
                    f"This step is proven by {producer}, not from the route, and the "
                    f"credential it recorded for {username} could not be verified here."
                ),
            )
        if verify_sign_in(secret):
            return ProducerProvenOutcome(
                OUTCOME_VERIFIED_SIGN_IN,
                credential=secret,
                credential_type="password",
                sign_ins=1,
            )
        return ProducerProvenOutcome(
            OUTCOME_NOT_VERIFIED,
            sign_ins=1,
            reason=(
                f"The credential {producer} recorded for {username} in {domain} did not "
                "sign in: it may have been changed since."
            ),
        )
    except Exception as exc:  # noqa: BLE001 - a step that cannot settle stops honestly
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ProducerProvenOutcome(
            OUTCOME_NOT_VERIFIED,
            reason=f"The step proven by {producer} could not be verified for {username}.",
        )
