"""AD CS relay step: transport selection and when the topology closes the step.

ONE decision shared by the graph pass that may close an AD CS relay step
(``graph_build/passes/adcs.py``) and the executor that runs it
(``cli/attack_path_execution.py``), so the map and the run never disagree.

Background the close rests on: a step where the coerced domain controller is
also the host of the certification authority (``dc_topology.self_relay_only``).

* NTLM: a host does not accept its own NTLM authentication back, so an
  NTLM-only relay (ESC11, over MS-ICPR/RPC, has no Kerberos variant) cannot work
  in this topology. That is certain, so it is ``closed_by_configuration``.
* Kerberos (ESC8, HTTP web enrollment): the Kerberos relay path for this
  same-host case depends on the host's Windows update level (the behaviour was
  changed by the June 2025 update, CVE-2025-33073), which cannot be observed
  remotely. So it is NOT certainly impossible: the step stays open with a caveat
  naming the Kerberos path, never closed. References: J. Forshaw, Project Zero,
  "Using Kerberos for Authentication Relay Attacks" (2021); Synacktiv krbrelayx.

The scan policy (``ESC8_KERBEROS_RELAY``) and the operator transport override
are ADscan's own choices, not the client's configuration: they decide whether
ADscan runs the Kerberos variant, never whether the avenue exists. A policy that
refuses it leaves the step open in the map and makes the executor decline it
with the policy reason (Exposure Validation: a close is a statement about the
client's environment, made only from what was observed).

Dependency-light (stdlib only): the graph pass imports it.
"""

from __future__ import annotations

from dataclasses import dataclass

#: AD CS relay relations with a Kerberos variant. ESC11 (MS-ICPR/RPC) has none.
KERBEROS_RELAY_CAPABLE_RELATIONS: frozenset[str] = frozenset({"ADCSESC8"})

#: Edge-note key for the conditional-open caveat (same key the NTLMv1 relay
#: builder uses for its partial close).
CAVEAT_NOTE_KEY = "caveat"

#: Edge-note key recording that the step's topology is self-relay only (the
#: coerced DC also hosts the CA), kept alongside the caveat on an open ESC8 step.
SELF_RELAY_NOTE_KEY = "self_relay_only"

#: Client sentence for an ESC8 step whose only domain controller hosts the CA.
#: States what is certain (NTLM path ruled out) and what stays open (Kerberos),
#: and makes no claim about the host's patch level.
ESC8_SELF_RELAY_KERBEROS_CAVEAT = (
    "The domain's only domain controller also hosts the certificate authority, so "
    "this relay cannot work over NTLM. It remains possible over Kerberos, depending "
    "on the host's Windows update level, which cannot be observed remotely."
)

#: Executor reason when the topology rules the NTLM path out and the policy
#: refuses the Kerberos variant.
ESC8_SELF_RELAY_POLICY_REFUSED_REASON = (
    "The domain's only domain controller also hosts the certificate authority, so "
    "only the Kerberos relay variant can work here, and the scan policy refuses it "
    "(it writes a DNS record). This step was not run."
)

#: Executor reason when posture says NTLM is disabled and the policy refuses the
#: Kerberos variant.
ESC8_NTLM_DISABLED_POLICY_REFUSED_REASON = (
    "NTLM is disabled on the target and the scan policy refuses the ESC8 Kerberos "
    "relay variant (it writes a DNS record), so this step was not run."
)


def relay_has_kerberos_variant(relation: str) -> bool:
    """Whether the AD CS relay ``relation`` has a Kerberos variant."""
    return str(relation or "").strip().upper() in KERBEROS_RELAY_CAPABLE_RELATIONS


def self_relay_close_is_certain(relation: str, *, self_relay_only: bool | None) -> bool:
    """Whether a self-relay topology certainly closes the relay step.

    Only when the coerced DC is certainly the CA host (``self_relay_only is
    True``) AND the relation has no Kerberos variant. An indeterminate topology
    (``None``) or a Kerberos-capable relation keeps the step open.
    """
    return self_relay_only is True and not relay_has_kerberos_variant(relation)


@dataclass(frozen=True)
class Esc8RelayTransport:
    """The ESC8 relay transport the executor uses, or why it does not run."""

    use_kerberos: bool
    allow_kerberos_fallback: bool
    refused_reason: str = ""

    @property
    def refused(self) -> bool:
        return bool(self.refused_reason)


def decide_esc8_relay_transport(
    *,
    posture_wants_kerberos: bool,
    kerberos_allowed: bool,
    self_relay_only: bool | None,
) -> Esc8RelayTransport:
    """The ESC8 relay transport, from posture, policy and the DC/CA topology.

    ``posture_wants_kerberos`` is ``resolve_esc8_relay_use_kerberos`` (posture or
    the operator override), ``kerberos_allowed`` is ``esc8_kerberos_relay_allowed``
    (the scan policy), ``self_relay_only`` the shared topology answer.

    * Self-relay topology: the NTLM path is ruled out here (and returns an error
      that is not an "NTLM disabled" marker, so the reactive fallback never
      fires), so the relay goes straight to Kerberos, or is refused when the
      policy refuses Kerberos.
    * Otherwise: Kerberos when posture says NTLM is disabled and the policy
      allows it (refused when it does not); NTLM first with the reactive Kerberos
      fallback the policy allows.
    """
    if self_relay_only is True:
        if not kerberos_allowed:
            return Esc8RelayTransport(
                use_kerberos=False,
                allow_kerberos_fallback=False,
                refused_reason=ESC8_SELF_RELAY_POLICY_REFUSED_REASON,
            )
        return Esc8RelayTransport(use_kerberos=True, allow_kerberos_fallback=True)
    if posture_wants_kerberos and not kerberos_allowed:
        return Esc8RelayTransport(
            use_kerberos=False,
            allow_kerberos_fallback=False,
            refused_reason=ESC8_NTLM_DISABLED_POLICY_REFUSED_REASON,
        )
    return Esc8RelayTransport(
        use_kerberos=bool(posture_wants_kerberos and kerberos_allowed),
        allow_kerberos_fallback=bool(kerberos_allowed),
    )


__all__ = [
    "CAVEAT_NOTE_KEY",
    "ESC8_NTLM_DISABLED_POLICY_REFUSED_REASON",
    "ESC8_SELF_RELAY_KERBEROS_CAVEAT",
    "ESC8_SELF_RELAY_POLICY_REFUSED_REASON",
    "Esc8RelayTransport",
    "KERBEROS_RELAY_CAPABLE_RELATIONS",
    "SELF_RELAY_NOTE_KEY",
    "decide_esc8_relay_transport",
    "relay_has_kerberos_variant",
    "self_relay_close_is_certain",
]
