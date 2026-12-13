"""Which variant of classic constrained delegation a finding or a step carries.

Classic constrained delegation ships in two shapes and they are ONE weakness,
so ADscan reports ONE finding (``constrained_delegation``). The shape is a
property of the delegating account, not a second weakness. Since 15.1.0 the
two shapes EXECUTE differently: the graph keeps ONE ``AllowedToDelegate``
relation and ONE catalogue step (``allowedtodelegate``), and the per-edge
``protocol_transition`` note decides which chain the step runs. With protocol
transition it is the plain S4U2Self + S4U2Proxy chain under the step's own
check (``step:allowedtodelegate``). Kerberos only runs the RBCD-to-self chain
under its own check (``module:kerberos_only_constrained_delegation``), because
that chain writes the directory and the read-only shape does not. A split into
two catalogue steps behind one resolver is planned for 15.2.0
(``backlog/items/2026-11-20-split-constrained-delegation-into-two-catalogue-steps.md``).

The client sees which shape each route step and the finding carry:
:func:`step_variant_view` and :func:`finding_variant_view` return the label
every surface prints (the PDF report, the Playbook, the LITE report and the
Enterprise CTEM through its backend), derived here and nowhere else. The two
shapes:

* **Protocol transition.** The account carries
  ``TRUSTED_TO_AUTH_FOR_DELEGATION`` (``userAccountControl`` bit ``0x01000000``,
  "Use any authentication protocol"), so S4U2Self plus S4U2Proxy impersonates a
  victim who never authenticated to the delegating service.
* **Kerberos only.** No such flag. Only S4U2Proxy, so the delegating service
  needs a ticket the victim actually presented to it.

The remediation ladder is nearly the same for both, with one exception that
matters: a client whose delegation is Kerberos only has no flag to clear, and
``Set-ADAccountControl -TrustedToAuthForDelegation $false`` against that account
does not fail, it does nothing. A paid report that asks for it spends the
client's trust on an instruction that was never theirs to follow. So the step
and its command are conditioned here, once, on the variant the scan observed.

**Three states, and the third is never silent.** The collector stamps
``protocol_transition`` on every ``AllowedToDelegate`` edge from the source
principal's ``userAccountControl``, so the variant is normally known. A
workspace written before that stamp existed, or a finding whose edges carry no
notes, is ``indeterminate``, and an indeterminate finding renders the FULL
ladder. Hiding a step for lack of data would be the worse failure: the client
would never learn the flag exists.

**What a move to Kerberos only actually buys.** It raises the bar, it does not
close the avenue. The attacker still reaches S4U2Proxy from any account they
control that owns a service principal name, and a domain whose
``ms-DS-MachineAccountQuota`` lets a standard user create a computer account
hands them one. So the rung is worded from the environment the scan measured
(:data:`EFFECT_EFFECTIVE_TODAY` / :data:`EFFECT_RAISES_THE_BAR`), on the same
two facts the NTLMv1 relay path reads for its MAQ configuration close
(``relay_feasibility.MAQ_CLOSED_BY_CONFIGURATION_REASON``): the quota the
collector observed this run, and whether a computer account ADscan did not
provision is under the assessment's control. Neither fact available is
:data:`EFFECT_UNKNOWN`, which renders the unconditioned wording rather than a
claim about a domain nobody measured. Never worded as the delegation ceasing to
be exploitable.

**How a catalog entry declares a condition.** A ``commands`` item is a dict, so
it carries :data:`CONDITION_KEY` inline. A ``steps`` item is a bare string whose
list the translation overlays mirror positionally
(``i18n.catalog_overlay.TRANSLATABLE_VULN_FIELDS``), so its conditions travel in
a parallel verbatim list, :data:`STEP_CONDITIONS_KEY`, one token per step.
:func:`filter_variant_scoped_options` resolves both and strips the markers, so
nothing downstream of the catalog seam ever sees them.

Standard library only: the Enterprise web backend consumes this module too.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop

__all__ = [
    "CONSTRAINED_DELEGATION_RELATION",
    "CONSTRAINED_DELEGATION_VULN_KEY",
    "DELEGATION_VARIANT_VIEW_KEY",
    "CONDITION_KEY",
    "EFFECT_EFFECTIVE_TODAY",
    "EFFECT_RAISES_THE_BAR",
    "EFFECT_UNKNOWN",
    "KERBEROS_ONLY_EFFECT_DETAIL_KEY",
    "STEP_CONDITIONS_KEY",
    "VARIANT_DETAIL_KEY",
    "VARIANT_INDETERMINATE",
    "VARIANT_KERBEROS_ONLY",
    "VARIANT_PROTOCOL_TRANSITION",
    "WHEN_KERBEROS_ONLY_EFFECTIVE_TODAY",
    "WHEN_KERBEROS_ONLY_EFFECT_UNKNOWN",
    "WHEN_KERBEROS_ONLY_RAISES_THE_BAR",
    "WHEN_PROTOCOL_TRANSITION",
    "condition_holds",
    "details_carry_variant",
    "filter_options_for_step_details",
    "filter_variant_scoped_options",
    "finding_kerberos_only_effect",
    "finding_variant",
    "finding_variant_view",
    "kerberos_only_effect_from_environment",
    "step_variant",
    "step_variant_view",
    "variant_from_edge_notes",
    "variant_view",
]

#: The delegating account carries ``TRUSTED_TO_AUTH_FOR_DELEGATION``.
VARIANT_PROTOCOL_TRANSITION = "protocol_transition"
#: The delegating account does not: S4U2Proxy only.
VARIANT_KERBEROS_ONLY = "kerberos_only"
#: Nothing the finding carries says which. Renders the full ladder.
VARIANT_INDETERMINATE = "indeterminate"

_VARIANTS = frozenset(
    {VARIANT_PROTOCOL_TRANSITION, VARIANT_KERBEROS_ONLY, VARIANT_INDETERMINATE}
)

#: The graph relation (normalised) whose steps carry a variant.
CONSTRAINED_DELEGATION_RELATION = "allowedtodelegate"
#: The finding key whose catalogue entry carries the variant view.
CONSTRAINED_DELEGATION_VULN_KEY = "constrained_delegation"
#: Where the resolved catalogue entry (the finding) and a projected step carry
#: the render-ready :func:`variant_view`.
DELEGATION_VARIANT_VIEW_KEY = "delegation_variant"

#: The client-facing label of each variant, worded once here and translated at
#: render. The indeterminate one says what is missing rather than guessing.
_VARIANT_LABELS: dict[str, str] = {
    VARIANT_PROTOCOL_TRANSITION: gettext_noop("With protocol transition"),
    VARIANT_KERBEROS_ONLY: gettext_noop("Kerberos only, no protocol transition"),
    VARIANT_INDETERMINATE: gettext_noop("Protocol transition not recorded"),
}
#: The heading the label is printed under.
_VARIANT_HEADING = gettext_noop("Delegation variant")

#: Where the scan stamps the variant on the finding's ``details``.
VARIANT_DETAIL_KEY = "constrained_delegation_variant"
#: Where the scan stamps what a move to Kerberos only buys in THIS domain.
KERBEROS_ONLY_EFFECT_DETAIL_KEY = "constrained_delegation_kerberos_only_effect"

#: The quota is 0 and no computer account outside ADscan's own is controlled.
EFFECT_EFFECTIVE_TODAY = "effective_today"
#: A standard user can still obtain an account with a service principal name.
EFFECT_RAISES_THE_BAR = "raises_the_bar"
#: The quota or the controlled-account state was not established this run.
EFFECT_UNKNOWN = "unknown"

_EFFECTS = frozenset({EFFECT_EFFECTIVE_TODAY, EFFECT_RAISES_THE_BAR, EFFECT_UNKNOWN})

#: Key a ``commands`` item carries to name the one condition it applies under.
CONDITION_KEY = "applies_when"
#: Key a ``remediation_options`` entry carries: one token per ``steps`` item.
STEP_CONDITIONS_KEY = "step_conditions"

#: Applies unless the variant is known to be Kerberos only.
WHEN_PROTOCOL_TRANSITION = "protocol_transition"
#: The Kerberos-only rung, worded for a domain where the quota holds today.
WHEN_KERBEROS_ONLY_EFFECTIVE_TODAY = "kerberos_only_effective_today"
#: The Kerberos-only rung, worded for a domain that can still supply an account.
WHEN_KERBEROS_ONLY_RAISES_THE_BAR = "kerberos_only_raises_the_bar"
#: The Kerberos-only rung, unconditioned, when the environment is unmeasured.
WHEN_KERBEROS_ONLY_EFFECT_UNKNOWN = "kerberos_only_effect_unknown"

_KERBEROS_ONLY_RUNG_EFFECT = {
    WHEN_KERBEROS_ONLY_EFFECTIVE_TODAY: EFFECT_EFFECTIVE_TODAY,
    WHEN_KERBEROS_ONLY_RAISES_THE_BAR: EFFECT_RAISES_THE_BAR,
    WHEN_KERBEROS_ONLY_EFFECT_UNKNOWN: EFFECT_UNKNOWN,
}

#: The option fields whose items can be conditioned.
_COMMAND_FIELDS = ("commands", "validation_commands")


def variant_from_edge_notes(raw_edges: Sequence[Any] | None) -> str:
    """The variant the finding's ``AllowedToDelegate`` edges establish.

    Any edge whose notes say ``protocol_transition`` is true makes the whole
    finding the protocol-transition variant: the finding covers every surviving
    delegation, and one flagged account is enough for the step to apply. Every
    edge saying false is :data:`VARIANT_KERBEROS_ONLY`. No edge carrying the key
    at all is :data:`VARIANT_INDETERMINATE` (a pre-stamp workspace), never a
    guess at either answer.
    """
    stamped = False
    for edge in raw_edges or ():
        if not isinstance(edge, Mapping):
            continue
        notes = edge.get("notes")
        if not isinstance(notes, Mapping) or VARIANT_PROTOCOL_TRANSITION not in notes:
            continue
        stamped = True
        if bool(notes.get(VARIANT_PROTOCOL_TRANSITION)):
            return VARIANT_PROTOCOL_TRANSITION
    return VARIANT_KERBEROS_ONLY if stamped else VARIANT_INDETERMINATE


def kerberos_only_effect_from_environment(
    *,
    machine_account_quota: int | None,
    controlled_computer_available: bool | None,
) -> str:
    """What a move to Kerberos only buys, from the two facts the scan measured.

    Mirrors the MAQ configuration close of the relay path exactly: a quota
    observed as 0 with no non-ADscan computer account under the assessment's
    control is the only case where the measure holds on its own today. A quota
    above 0, a controlled computer account, or either fact unknown is not.

    Args:
        machine_account_quota: The domain ``ms-DS-MachineAccountQuota`` the
            collector observed this run; ``None`` means unread, never 0.
        controlled_computer_available: Whether a computer account ADscan did
            not provision is under the assessment's control; ``None`` means the
            state was not established.

    Returns:
        One of :data:`EFFECT_EFFECTIVE_TODAY`, :data:`EFFECT_RAISES_THE_BAR`,
        :data:`EFFECT_UNKNOWN`.
    """
    if machine_account_quota is None or controlled_computer_available is None:
        return EFFECT_UNKNOWN
    try:
        quota = int(machine_account_quota)
    except (TypeError, ValueError):
        return EFFECT_UNKNOWN
    if quota == 0 and controlled_computer_available is False:
        return EFFECT_EFFECTIVE_TODAY
    return EFFECT_RAISES_THE_BAR


def finding_variant(details: Any) -> str:
    """The variant stamped on a finding's ``details``, defaulting to indeterminate."""
    if isinstance(details, Mapping):
        value = str(details.get(VARIANT_DETAIL_KEY) or "").strip()
        if value in _VARIANTS:
            return value
    return VARIANT_INDETERMINATE


def finding_kerberos_only_effect(details: Any) -> str:
    """The Kerberos-only effect stamped on a finding's ``details``, else unknown."""
    if isinstance(details, Mapping):
        value = str(details.get(KERBEROS_ONLY_EFFECT_DETAIL_KEY) or "").strip()
        if value in _EFFECTS:
            return value
    return EFFECT_UNKNOWN


def condition_holds(token: Any, *, variant: str, effect: str) -> bool:
    """Whether a catalog item's condition token holds for this finding.

    An empty or unrecognised token is unconditioned and always holds: a typo in
    the catalog must not silently drop a remediation step.
    """
    name = str(token or "").strip()
    if not name:
        return True
    not_kerberos_only = variant != VARIANT_KERBEROS_ONLY
    if name == WHEN_PROTOCOL_TRANSITION:
        return not_kerberos_only
    required = _KERBEROS_ONLY_RUNG_EFFECT.get(name)
    if required is not None:
        return not_kerberos_only and effect == required
    return True


def _filter_option(option: Mapping[str, Any], *, variant: str, effect: str) -> dict[str, Any]:
    """One runbook option with its non-applying items dropped and markers stripped."""
    out = dict(option)
    steps = out.get("steps")
    conditions = out.pop(STEP_CONDITIONS_KEY, None)
    if isinstance(steps, (list, tuple)) and isinstance(conditions, (list, tuple)):
        out["steps"] = [
            step
            for index, step in enumerate(steps)
            if condition_holds(
                conditions[index] if index < len(conditions) else "",
                variant=variant,
                effect=effect,
            )
        ]
    for field in _COMMAND_FIELDS:
        items = out.get(field)
        if not isinstance(items, (list, tuple)):
            continue
        kept: list[Any] = []
        for item in items:
            if not isinstance(item, Mapping):
                kept.append(item)
                continue
            if not condition_holds(item.get(CONDITION_KEY), variant=variant, effect=effect):
                continue
            stripped = dict(item)
            stripped.pop(CONDITION_KEY, None)
            kept.append(stripped)
        out[field] = kept
    return out


def filter_variant_scoped_options(
    options: Any,
    *,
    variant: str = VARIANT_INDETERMINATE,
    effect: str = EFFECT_UNKNOWN,
    target_kinds: Iterable[str] | None = None,
) -> Any:
    """Return ``options`` with every item whose condition does not hold removed.

    The markers are stripped whether or not anything was dropped, so a renderer
    reading the catalog through any seam sees the same shape it always has.
    Returns the value unchanged when it is not a list of options.

    Every seam that resolves a runbook already passes through here, so the
    whole-option target-kind scope (:mod:`remediation_option_scope`) is resolved
    here too: ``target_kinds`` names the kinds of object the finding or step
    controls; ``None`` (unknown) drops every kind-scoped option.
    """
    if not isinstance(options, (list, tuple)):
        return options
    from adscan_core.reporting.remediation_option_scope import (  # noqa: PLC0415
        filter_target_kind_scoped_options,
    )

    options = filter_target_kind_scoped_options(options, target_kinds)
    filtered = [
        _filter_option(option, variant=variant, effect=effect)
        if isinstance(option, Mapping)
        else option
        for option in options
    ]
    return tuple(filtered) if isinstance(options, tuple) else filtered


def step_variant(details: Any) -> str:
    """The variant ONE attack step or edge carries.

    Its details are either a finding-style stamp (:data:`VARIANT_DETAIL_KEY`) or
    the edge's own notes: one edge is one delegating account, so its
    ``protocol_transition`` note IS the variant. Nothing to go on is
    :data:`VARIANT_INDETERMINATE`, never a guess.
    """
    variant = finding_variant(details)
    if variant == VARIANT_INDETERMINATE and isinstance(details, Mapping):
        variant = variant_from_edge_notes([{"notes": details}])
    return variant


def variant_view(variant: Any) -> dict[str, str]:
    """The render-ready view of a variant: ``{"variant", "heading", "label"}``.

    Translated at call time, so a renderer calls it inside its language scope
    and nothing stores the English. An unknown token is the indeterminate view.
    """
    token = str(variant or "").strip()
    if token not in _VARIANTS:
        token = VARIANT_INDETERMINATE
    return {
        "variant": token,
        "heading": gettext(_VARIANT_HEADING),
        "label": gettext(_VARIANT_LABELS[token]),
    }


def step_variant_view(relation: Any, details: Any) -> dict[str, str] | None:
    """The variant view for one attack-path step, ``None`` for any other relation.

    The ONE derivation the PDF report, the Playbook, the LITE report and the web
    edge detail call for a step, from the step's own details.
    """
    if str(relation or "").strip().lower() != CONSTRAINED_DELEGATION_RELATION:
        return None
    return variant_view(step_variant(details))


def finding_variant_view(details: Any) -> dict[str, str]:
    """The variant view for the ``constrained_delegation`` finding."""
    return variant_view(finding_variant(details))


def details_carry_variant(details: Any) -> bool:
    """Whether a step's or an edge's details say which variant it is.

    True for a finding stamp (:data:`VARIANT_DETAIL_KEY`) or for the
    collector's per-edge ``protocol_transition`` note.
    """
    if not isinstance(details, Mapping):
        return False
    return VARIANT_DETAIL_KEY in details or VARIANT_PROTOCOL_TRANSITION in details


def filter_options_for_step_details(options: Any, details: Any) -> Any:
    """:func:`filter_variant_scoped_options` for ONE attack step or edge.

    The attack-step knowledge (the edge card, the path-step card, the
    integrator export) reads the same ``remediation_options`` the finding does,
    and must resolve them the same way. Its details are either a finding-style
    stamp or an edge's own notes: one edge is one delegating account, so its
    ``protocol_transition`` note IS the variant. Nothing to go on is
    :data:`VARIANT_INDETERMINATE` (the full ladder); the Kerberos-only effect is
    a domain measurement only a finding carries, so an edge renders the
    unconditioned rung (:data:`EFFECT_UNKNOWN`). Either way the markers are
    stripped.
    """
    from adscan_core.reporting.remediation_option_scope import (  # noqa: PLC0415
        step_target_kinds,
    )

    return filter_variant_scoped_options(
        options,
        variant=step_variant(details),
        effect=finding_kerberos_only_effect(details),
        target_kinds=step_target_kinds(details),
    )
