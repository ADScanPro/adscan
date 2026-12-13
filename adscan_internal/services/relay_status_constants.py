"""SSOT for relay-avenue status / blocked-reason strings.

Extracted from ``ntlmv1_relay_graph_builder`` so client-facing report code
(``attack_path_narratives``) can reference these constants WITHOUT importing the
heavy relay-graph engine. ``ntlmv1_relay_graph_builder`` transitively pulls the
posture / ``relay`` / ``models`` closure (and ``services/relay/__init__.py``
imports the native relay engine), none of which may be bundled into the
appliance backend — importing it from the report renderer was the taproot that
dragged 11 engine modules into the appliance import closure.

Keep this a pure **leaf**: stdlib only, NO ``adscan_internal`` imports.
``ntlmv1_relay_graph_builder`` re-exports these names for backward-compat, so
every existing ``ntlmv1_relay_graph_builder.<NAME>`` reference (internal uses +
tests) keeps resolving.
"""

from __future__ import annotations

# The exact reflection blocked-reason string (refinement 1). Shared with the
# report renderer and the L1 tests — keep it as the single source of truth.
REFLECTION_BLOCKED_REASON = "single DC, self-relay reflection-mitigated"

# Emitted when an eligible relay target exists topologically but has no usable
# LDAP endpoint (missing/empty FQDN on the selected DC node). This is an ADscan
# DATA-GAP (we could not resolve a relay target), NOT a client control — it must
# surface as ``unsupported`` (data-gap), never as ``closed_by_configuration``
# (which would credit the client with a defense that does not exist).
NO_RELAY_TARGET_REASON = "no DC LDAP relay target available"

# Status for a relay avenue ADscan observed to be CLOSED with certainty by the
# environment's configuration/topology — the LDAP signing + channel binding
# composite, no ADCS/NTAuth PKI, or single-DC self-relay reflection mitigation.
# (MAQ==0 is deliberately NOT here: it is a PARTIAL close — RBCD via an already
# owned computer account still works — so it routes to theoretical, see below.)
# This is a POSITIVE, in-category Exposure-Validation fact
# ("attack surface reduced"), NOT a risk finding and NOT a Security-Validation
# claim about a defensive tool (EDR/AV/MDI). ADscan is an exposure-validation
# product: it never attributes a non-execution to a defensive control it cannot
# observe. See CLAUDE.md § Status vocabularies.
CONFIGURATION_CLOSE_STATUS = "closed_by_configuration"

# --------------------------------------------------------------------------- #
# Topology closes: an avenue the domain's layout makes impossible
# --------------------------------------------------------------------------- #

#: Edge-note key carrying WHY a step is ``closed_by_configuration`` as a stable
#: code (the ``blocked_reason`` next to it is the human sentence).
CLOSE_REASON_CODE_KEY = "close_reason_code"

#: Edge-note key carrying the client-facing sentence for a closed step. The web
#: step panel reads it verbatim (``step-outcome.ts``, ``client_safe_reason``).
CLIENT_SAFE_REASON_KEY = "client_safe_reason"

#: An AD CS relay step (ESC8 web enrollment, ESC11 RPC enrollment) whose domain
#: has ONE domain controller and that controller also hosts the certification
#: authority the step relays to. A host's authentication cannot be relayed back
#: to itself, so the avenue can never work in this topology. Decided by the
#: shared self-relay decision (``adscan_core.dc_topology.self_relay_only``).
ADCS_SELF_RELAY_REASON_CODE = "adcs_relay_sole_dc_hosts_ca"

#: The client sentence for :data:`ADCS_SELF_RELAY_REASON_CODE`. Topology, never a
#: claim that the client hardened something. Translated where it is rendered.
ADCS_SELF_RELAY_CLIENT_SENTENCE = (
    "Not exploitable in this topology: the domain's only domain controller also "
    "hosts the certificate authority, and a host's authentication cannot be "
    "relayed back to itself."
)

#: Close reasons that come from the domain's topology rather than a setting.
#: A step carrying one stays closed even when an earlier run recorded an attempt
#: on it (the attempt could only fail); a successful execution still wins.
TOPOLOGY_CLOSE_REASON_CODES = frozenset({ADCS_SELF_RELAY_REASON_CODE})

_CLOSE_REASON_SENTENCES = {ADCS_SELF_RELAY_REASON_CODE: ADCS_SELF_RELAY_CLIENT_SENTENCE}


def configuration_close_sentence(notes: object) -> str:
    """The English client sentence for a closed step's coded reason, or ``""``.

    ``notes`` is an edge's ``notes`` or a step's ``details`` (the engine spreads
    one into the other). Only coded reasons answer; a legacy free-text
    ``blocked_reason`` is left to the renderer that already words it.
    """
    if not isinstance(notes, dict):
        return ""
    code = str(notes.get(CLOSE_REASON_CODE_KEY) or "").strip()
    return _CLOSE_REASON_SENTENCES.get(code, "")
