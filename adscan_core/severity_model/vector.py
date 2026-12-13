"""The ADscan severity vector: a short code naming every factor of one instance.

Format (lower case, dot separated, deliberately unlike any other scoring
system's vector)::

    ads2.<technique>.<jump>.<control>.<reach>.<evidence>[.k-<flags>]

``ads2`` is the vector major (``tables.VECTOR_PREFIX``); ``control`` is the technique's own strength and is
checked, not chosen, on decode; ``k-`` carries the account facts: ``c`` cracked,
``a`` AES-only, ``o`` password a year old or more, ``w`` wordlist failed, ``m``
managed password, ``v`` verified found credential; the group is omitted when no flag is set. Example::

    ads2.kerberoasting.t2t0d.na.all.att.k-w

The engine stamps it on every graded instance, client surfaces print it, and the
public calculator reads and writes the same string, so a pentester can paste it
in a report and anyone can recompute the grade.
"""

from __future__ import annotations

from adscan_core.severity_model.facts import AccountFacts, InstanceFacts, technique_facts
from adscan_core.severity_model.tables import VECTOR_PREFIX, Evidence, Jump, Reach, TechniqueClass

_FLAGS = (
    ("c", "cracked"),
    ("a", "aes_only"),
    ("o", "old_password"),
    ("w", "wordlist_failed"),
    ("m", "managed_password"),
    ("v", "verified"),
)


class VectorError(ValueError):
    """A string that is not a valid ADscan severity vector."""


class ArchivedVectorError(VectorError):
    """A vector of an earlier major: its tables are archived, its rules are not current."""

    def __init__(self, prefix: str, vector: str) -> None:
        super().__init__(
            f"{vector!r} was graded under {prefix}; its tables are in "
            "adscan_core.severity_model.archive_tables and the current rules do not grade it"
        )
        self.prefix = prefix


def canonical_evidence(facts: InstanceFacts) -> Evidence:
    """The evidence token that agrees with the account flags.

    A cracked or verified credential is the proof of the step, so its evidence is
    ``proven`` whatever the step's own execution status: the vector, the card's
    evidence line and the grade must not disagree (auditor review 2, S4).
    """
    account = facts.account
    if account is not None and (account.cracked or account.verified):
        return Evidence.PROVEN
    return facts.evidence


def encode(facts: InstanceFacts) -> str:
    """The vector of one instance (evidence canonicalised, see :func:`canonical_evidence`)."""
    technique = technique_facts(facts.technique)
    parts = [
        VECTOR_PREFIX,
        technique.key,
        facts.jump.value,
        technique.control.value,
        facts.reach.value,
        canonical_evidence(facts).value,
    ]
    if facts.account is not None:
        flags = "".join(letter for letter, field in _FLAGS if getattr(facts.account, field))
        # No flag set grades exactly like no account facts: the group is omitted
        # rather than printed as an empty ``k-`` (pentester review 3, NP7).
        if flags:
            parts.append(f"k-{flags}")
    return ".".join(parts)


def decode(vector: str) -> InstanceFacts:
    """Parse a vector back into facts.

    Raises:
        VectorError: unknown prefix, token or flag, or a control token that does
            not match the technique's own strength.
    """
    parts = str(vector or "").strip().lower().split(".")
    if parts and parts[0] != VECTOR_PREFIX:
        from adscan_core.severity_model.archive_tables import archived_tables  # noqa: PLC0415

        if archived_tables(parts[0]) is not None:
            raise ArchivedVectorError(parts[0], str(vector))
    if len(parts) not in (6, 7) or parts[0] != VECTOR_PREFIX:
        raise VectorError(f"not an {VECTOR_PREFIX} vector: {vector!r}")
    _, technique, jump, control, reach, evidence = parts[:6]
    try:
        facts_jump = Jump(jump)
        facts_reach = Reach(reach)
        facts_evidence = Evidence(evidence)
    except ValueError as exc:
        raise VectorError(str(exc)) from exc
    tfacts = technique_facts(technique)
    if tfacts.control.value != control:
        raise VectorError(f"control {control!r} does not match technique {technique!r}")
    graded_disclosure = tfacts.technique_class is TechniqueClass.DISCLOSURE and tfacts.model_graded
    if graded_disclosure != (facts_jump is Jump.DISCLOSURE):
        raise VectorError(
            f"jump {jump!r} does not match technique {technique!r}: a disclosure takes 'disc' and nothing else does"
        )
    account = None
    if len(parts) == 7:
        token = parts[6]
        if not token.startswith("k-"):
            raise VectorError(f"unknown suffix {token!r}")
        letters = token[2:]
        known = {letter for letter, _ in _FLAGS}
        if set(letters) - known:
            raise VectorError(f"unknown account flag in {token!r}")
        account = AccountFacts(**{field: letter in letters for letter, field in _FLAGS})
    return InstanceFacts(
        technique=technique,
        jump=facts_jump,
        reach=facts_reach,
        evidence=facts_evidence,
        account=account,
    )
