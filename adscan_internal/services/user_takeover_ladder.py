"""The ordered techniques an account-takeover step tries, and what each one did.

A control right over a user (GenericAll, GenericWrite, ownership turned into
full control) can take the account over through more than one technique. The
step tries them in ONE order, the least disruptive first, and stops at the
first that yields the account's credential:

1. Shadow Credentials (AddKeyCredentialLink): write a key credential, sign in
   with PKINIT, read the NT hash, remove the key.
2. Targeted Kerberoast (WriteSPN): write a temporary servicePrincipalName,
   request a service ticket, remove the SPN, crack the ticket offline.
3. ForceChangePassword: reset the password. Last, because it changes the
   password a person or a service uses; it is revertible only when the old
   password is held, and the scan policy decides whether it may run at all.

A COMPUTER account is taken over through the same rule with its own order
(``COMPUTER_LADDER_ORDER``): Shadow Credentials, then resource-based
constrained delegation (RBCD), which provisions or reuses a machine account and
writes msDS-AllowedToActOnBehalfOfOtherIdentity, both reverted at route end.

Each technique runs only when the right grants it and the scan policy allows
it. This module holds the pure parts: which relation grants which technique,
and the record of every technique the step tried or skipped with its own cause,
so a step that ends ``attempted`` says why each technique did not complete.
The execution lives in ``cli/exploits.py`` (``run_exploit_generic_all_user``
for users, ``run_exploit_control_computer_object`` for computers).
"""

from __future__ import annotations

from dataclasses import dataclass, field

TECHNIQUE_SHADOW_CREDENTIALS = "addkeycredentiallink"
TECHNIQUE_TARGETED_KERBEROAST = "writespn"
TECHNIQUE_PASSWORD_RESET = "forcechangepassword"
TECHNIQUE_RBCD = "rbcd"

#: The user ladder, in the order the techniques are tried.
LADDER_ORDER: tuple[str, ...] = (
    TECHNIQUE_SHADOW_CREDENTIALS,
    TECHNIQUE_TARGETED_KERBEROAST,
    TECHNIQUE_PASSWORD_RESET,
)

#: The computer ladder, in the order the techniques are tried.
COMPUTER_LADDER_ORDER: tuple[str, ...] = (
    TECHNIQUE_SHADOW_CREDENTIALS,
    TECHNIQUE_RBCD,
)

TECHNIQUE_LABELS: dict[str, str] = {
    TECHNIQUE_SHADOW_CREDENTIALS: "Shadow Credentials",
    TECHNIQUE_TARGETED_KERBEROAST: "Targeted Kerberoast (WriteSPN)",
    TECHNIQUE_PASSWORD_RESET: "ForceChangePassword",
    TECHNIQUE_RBCD: "RBCD",
}

#: Relations whose holder may write msDS-KeyCredentialLink on a user.
_KEY_CREDENTIAL_WRITE_RELATIONS: frozenset[str] = frozenset(
    {"genericall", "genericwrite", "owns", "addkeycredentiallink"}
)
#: Relations whose holder may write servicePrincipalName on a user.
_SPN_WRITE_RELATIONS: frozenset[str] = frozenset(
    {"genericall", "genericwrite", "owns", "writespn"}
)

OUTCOME_SUCCEEDED = "succeeded"
OUTCOME_FAILED = "failed"
OUTCOME_SKIPPED = "skipped"


def relation_grants_key_credential_write(relation: str | None) -> bool:
    """Whether an ACL relation lets its holder write a user's key credentials."""
    return str(relation or "").strip().lower() in _KEY_CREDENTIAL_WRITE_RELATIONS


def relation_grants_spn_write(relation: str | None) -> bool:
    """Whether an ACL relation lets its holder write a user's servicePrincipalName."""
    return str(relation or "").strip().lower() in _SPN_WRITE_RELATIONS


def check_id_for(technique: str) -> str:
    """The scan-policy check id of one ladder technique."""
    return f"step:{technique}"


@dataclass(frozen=True)
class TechniqueAttempt:
    """One technique of the ladder and what happened to it."""

    technique: str
    outcome: str
    cause: str = ""

    @property
    def label(self) -> str:
        """Client-safe technique name."""
        return TECHNIQUE_LABELS.get(self.technique, self.technique)


@dataclass
class TakeoverLadderRecord:
    """Every technique an account-takeover step tried or skipped, in order."""

    attempts: list[TechniqueAttempt] = field(default_factory=list)

    def failed(self, technique: str, cause: str) -> None:
        """Record a technique that ran and did not yield the credential."""
        self.attempts.append(TechniqueAttempt(technique, OUTCOME_FAILED, cause))

    def skipped(self, technique: str, cause: str) -> None:
        """Record a technique that was not run, with the reason."""
        self.attempts.append(TechniqueAttempt(technique, OUTCOME_SKIPPED, cause))

    def succeeded(self, technique: str) -> None:
        """Record the technique that yielded the credential."""
        self.attempts.append(TechniqueAttempt(technique, OUTCOME_SUCCEEDED))

    @property
    def any_ran(self) -> bool:
        """True when at least one technique actually ran."""
        return any(a.outcome != OUTCOME_SKIPPED for a in self.attempts)

    def summary(self) -> str:
        """One line naming each technique and its cause, in ladder order.

        Bracket-free (it reaches Rich-rendered sinks) and without an em-dash.
        """
        parts: list[str] = []
        for attempt in self.attempts:
            if attempt.outcome == OUTCOME_SUCCEEDED:
                parts.append(f"{attempt.label}: succeeded")
            elif attempt.outcome == OUTCOME_SKIPPED:
                parts.append(f"{attempt.label}: not run, {attempt.cause}")
            else:
                parts.append(f"{attempt.label}: {attempt.cause}")
        return "; ".join(parts)
