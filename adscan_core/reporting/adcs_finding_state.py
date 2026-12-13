"""ADCS finding state — the three honest states, derived once for every surface.

Real enterprises run several CAs: some live, some decommissioned-but-still-
registered, some resolvable-but-unreachable. So an ADCS finding is not simply
"vulnerable / not". Under the Exposure-Validation doctrine it renders as exactly
one of three states, worded identically on the CLI, the PDF report and the paid
web CTEM:

* **Validated** — the vulnerable CA / template was reachable and the technique
  executed. The headline finding; the "validated, not estimated" wedge.
* **Not validated — data gap** — the vulnerability exists (the collector detected
  it) but no reachable CA (or publishing CA, for template ESCs) was found: the CA
  host is NXDOMAIN / offline / the enrollment port is closed. Rendered WITH a next
  step addressed to the CLIENT (confirm whether the CA is still in service; retire
  its stale directory object if not; open the path to the assessor if it is).
  NEVER a confirmed CRITICAL, NEVER ``closed_by_configuration`` (a dead host is a
  data gap, not observed hardening), and NEVER the misleading "check the template
  DACL / Web Enrollment" message.

  The next step is a CONSTANT, and deliberately so. It once interpolated the CA
  host into an ADscan environment-variable name and told the reader to re-run the
  scan, which addressed the consultant inside the client's own report, bypassed
  the principal-label humanisation SSOT by shouting the value, and was fed a
  principal-shaped label rather than a hostname by its caller. The operator hint
  that information belongs in now lives on the operator's terminal, at the seam
  that fails to resolve the CA (``resolve_esc_execution_ca``).
* **Hygiene** — an orphaned / decommissioned CA object still registered in AD (a
  ``pKIEnrollmentService`` object whose host is NXDOMAIN and which has no computer
  object). Actionable value the client did not have: clean up the stale CA object.
  This is a hygiene finding, never an exploitable ESC finding.

This module is the SSOT for both halves (mirroring
:mod:`adscan_core.reporting.cracking_coverage`):

* :func:`build_adcs_finding_state` turns the observed inputs into the block
  persisted alongside the finding; and
* :func:`adcs_finding_state_view` turns that persisted block back into the small
  render-ready shape the PDF report and the web CTEM both consume, so the two
  surfaces cannot word the same state differently.

Pure logic: no IO, no console, no network. Safe to import from ``adscan_core``,
the LITE runtime, the PRO report renderer and the web backend alike.
"""

from __future__ import annotations

from adscan_core.reporting.step_evidence import PROVEN_STATUSES
from typing import Any, Mapping

from adscan_core.adcs_relations import ADCS_RELATIONS, is_adcs_relation
from adscan_core.reporting.i18n import gettext, gettext_noop, pgettext, pgettext_noop, tr

#: Key an ADCS finding's state block is stamped under, in the persisted finding
#: and in the renderer's data. One name so the writer, the PDF and the web
#: platform cannot drift apart on where the record lives.
ADCS_FINDING_STATE_KEY = "adcs_finding_state"

#: The three honest states.
STATE_VALIDATED = "validated"
STATE_DATA_GAP = "data_gap"
STATE_HYGIENE = "hygiene"
#: The weakness was detected from the directory and the authority's own
#: configuration, the authority answered, and this escalation was not exercised
#: in the assessment (an escalation detected and reported without being carried
#: out, or a request left pending a certificate manager's approval). Distinct
#: from :data:`STATE_DATA_GAP`, which means the authority did not answer: wording
#: an unexercised escalation as "the authority did not answer" told a client their
#: answering CA might be decommissioned (release gate 15.1.0, Certighost).
STATE_NOT_EXERCISED = "not_exercised"

_STATE_LABELS: dict[str, str] = {
    STATE_VALIDATED: pgettext_noop("adcs finding state", "Validated"),
    STATE_DATA_GAP: pgettext_noop("adcs finding state", "Not validated (data gap)"),
    STATE_HYGIENE: pgettext_noop("adcs finding state", "Hygiene: stale CA object"),
    STATE_NOT_EXERCISED: pgettext_noop("adcs finding state", "Detected, not exercised"),
}

_VALID_STATES = frozenset(_STATE_LABELS)

#: Key the template escalations carry their publishing authorities under, on
#: the collector edge, on the derived graph edge and in the state block. Each
#: entry is ``{"name", "dns_hostname", "reach"}``.
PUBLISHING_CAS_KEY = "publishing_cas"

#: What the recorded authorities are to the escalation: the authorities that
#: publish its template (the default), or the vulnerable authority itself (a CA
#: escalation reached over RPC). Decides how the view words them and whether the
#: RPC enrollment note applies.
AUTHORITY_ROLE_KEY = "authority_role"
AUTHORITY_ROLE_PUBLISHES_TEMPLATE = "publishes_template"
AUTHORITY_ROLE_VULNERABLE_CA = "vulnerable_ca"

#: Per-authority reach, recorded by the collector for every CA that publishes a
#: template. ``reachable`` / ``unreachable`` / ``not_contacted`` are what the
#: shared enrollment probe answered (``ca_host_access.probe_ca_enrollment_reach``);
#: ``orphaned`` is the observed-certain decommissioned CA (host name no longer
#: resolves and no computer object owns it).
CA_REACH_REACHABLE = "reachable"
CA_REACH_UNREACHABLE = "unreachable"
CA_REACH_ORPHANED = "orphaned"
CA_REACH_NOT_CONTACTED = "not_contacted"

_CA_REACH_LABELS: dict[str, str] = {
    CA_REACH_REACHABLE: pgettext_noop("adcs authority reach", "answered from the assessment vantage"),
    CA_REACH_UNREACHABLE: pgettext_noop(
        "adcs authority reach", "did not answer from the assessment vantage"
    ),
    CA_REACH_ORPHANED: pgettext_noop(
        "adcs authority reach", "decommissioned, its host name no longer resolves"
    ),
    CA_REACH_NOT_CONTACTED: pgettext_noop(
        "adcs authority reach", "not contacted from this domain's collection"
    ),
}

#: Why a data gap was declared. ``no_response``: no authority that publishes the
#: template (or the vulnerable authority itself) answered. ``not_contacted``:
#: the authorities belong to another domain and are read with that domain's
#: collection, never from this one.
GAP_REASON_NO_RESPONSE = "no_response"
GAP_REASON_NOT_CONTACTED = "not_contacted"

#: Relation names that are AD CS escalations. Re-exported from the one
#: definition in :mod:`adscan_core.adcs_relations` so the report SSOT, the
#: engine and the web CTEM gate identically on "is this an AD CS finding".
#: Before the consolidation this was a local 16-entry copy that was missing
#: every lettered variant (``ADCSESC6a``/``6b``/``9a``/``9b``/``10a``/``10b``)
#: plus ``ADCSESC16`` and ``ADCSESC17``, so those escalations never rendered
#: under the three honest states below.
ADCS_ESC_RELATIONS = ADCS_RELATIONS


def is_adcs_esc_relation(relation: Any) -> bool:
    """Return whether ``relation`` is an AD CS escalation (case-insensitive)."""

    return is_adcs_relation(relation)


#: Attack-path / step statuses that mean the technique actually executed against a
#: reachable CA. Spans the three status vocabularies' proven tokens.
_PROVEN_STATUSES = PROVEN_STATUSES

#: Attack-path / step statuses meaning ADscan could not reach the CA to validate
#: (Part A's honest data-gap abort marks the edge ``unavailable``).
_DATA_GAP_STATUSES = frozenset({"unavailable"})

#: Statuses of an escalation that was detected and not exercised: ``unsupported``
#: is a relation the assessment detects and reports without carrying it out
#: (``attack_step_support_registry``), or a confirmation left indeterminate (an
#: ESC15 request pending approval). It says nothing about the authority's reach,
#: so it is never worded as "the authority did not answer".
_NOT_EXERCISED_STATUSES = frozenset({"unsupported"})

#: The statements and next steps below are persisted in English with the
#: finding (scan artifacts carry no language) and translated where they are
#: read, by :func:`adcs_finding_state_view`.
_VALIDATED_STATEMENT = gettext_noop(
    "The vulnerable certificate authority was reachable and the escalation itself "
    "ran to completion. This exposure is proven, not estimated."
)

_HYGIENE_STATEMENT = gettext_noop(
    "A certificate-authority object is still registered in Active Directory but "
    "its host no longer resolves and has no computer object: a decommissioned CA "
    "left in the directory. This is not an exploitable finding; it is directory "
    "hygiene."
)

_NOT_EXERCISED_STATEMENT = gettext_noop(
    "The flaw was found in the directory and the certificate authority settings. "
    "The CA answered, but the escalation was not exercised in this assessment. The "
    "finding is therefore neither confirmed exploitable nor shown to be safe."
)

_NOT_EXERCISED_NEXT_STEP = gettext_noop(
    "Confirm this finding with the verification commands shown for it. Close it "
    "with the remediation provided for this finding."
)

_HYGIENE_NEXT_STEP = gettext_noop(
    "Remove the stale CA object from Active Directory if the CA is decommissioned, "
    "so it no longer advertises enrollment services that no longer exist."
)


#: Next step for a data-gap ADCS finding, worded for the reader who can act on
#: it: the client. Both branches are theirs to decide and theirs to do, and
#: neither asks them to operate the assessment. Never an apology, and never a
#: claim in either direction about whether the weakness is exploitable.
_DATA_GAP_NEXT_STEP = gettext_noop(
    "Confirm whether this certificate authority is still in service. If it has "
    "been decommissioned, remove its object from Active Directory so it stops "
    "advertising enrollment services that no longer exist. If it is in service, "
    "the exposure can be validated once the authority is reachable from the "
    "assessment network: check that the host is running, that its name resolves, "
    "and that the firewall allows the enrollment service through."
)


_NOT_CONTACTED_STATEMENT = gettext_noop(
    "The vulnerability was detected by directory analysis, but the certificate "
    "authority it depends on belongs to another domain and was not "
    "contacted from this domain's collection, so the escalation was not executed "
    "here. It is neither confirmed exploitable nor shown to be safe here, only left "
    "unvalidated."
)

_NOT_CONTACTED_NEXT_STEP = gettext_noop(
    "This certificate authority is assessed with the domain that hosts it. If that "
    "domain is outside the assessment scope, confirm whether the authority is still "
    "in service."
)

#: Shown on every template escalation that names its publishing authorities, so
#: nobody reads a closed web enrollment site as the escalation being closed.
_ENROLLMENT_TRANSPORT_NOTE = gettext_noop(
    "Certificates for this template are requested over the certificate "
    "authority's RPC enrollment interface (TCP 135 and 445), not through the web "
    "enrollment pages (certsrv). Disabling or firewalling web enrollment does not "
    "close this escalation."
)


def _data_gap_statement() -> str:
    """Client statement for a data-gap ADCS finding."""

    return gettext_noop(
        "Not verified. The certificate authority did not answer from the assessment "
        "vantage. The vulnerability was detected by directory analysis, but the "
        "escalation could not be validated against the authority, so it is neither "
        "confirmed exploitable nor shown to be safe here."
    )


def build_adcs_finding_state(
    *,
    state: Any = "",
    ca_host: str = "",
    reason: str = "",
    publishing_cas: Any = None,
    authority_role: str = "",
) -> dict[str, Any]:
    """Build the ``adcs_finding_state`` block for one ADCS finding.

    Args:
        state: One of :data:`STATE_VALIDATED` / :data:`STATE_DATA_GAP` /
            :data:`STATE_HYGIENE`. An unrecognised value yields an empty block
            (``state=""``) so a caller that could not classify the finding does
            not fabricate a state.
        ca_host: The CA host the finding concerns, persisted on a data-gap
            block as evidence of WHICH authority was unreachable. It is NOT
            interpolated into any client-facing sentence, so a caller that can
            only offer a non-hostname label degrades to an empty field rather
            than leaking it into the report. Must be a hostname when supplied.
        reason: For a data gap, :data:`GAP_REASON_NOT_CONTACTED` when the
            publishing authorities belong to another domain and were never
            contacted from this collection; anything else is the default
            "did not answer" gap.
        publishing_cas: The template's publishing authorities with their reach
            (:data:`PUBLISHING_CAS_KEY` entries). Carried on the block so the
            report and the web name the authority without a second lookup.
        authority_role: :data:`AUTHORITY_ROLE_VULNERABLE_CA` when the record is
            the vulnerable authority of a CA escalation; anything else means
            the authorities that publish a template.

    Returns:
        The block to persist alongside the finding. Carries ``state``,
        ``statement`` and (for data-gap / hygiene) ``next_step``.
    """

    name = str(state or "").strip().lower()
    if name not in _VALID_STATES:
        return {"state": "", "statement": "", "next_step": ""}
    authorities = normalize_publishing_cas(publishing_cas)
    if name == STATE_VALIDATED:
        block: dict[str, Any] = {
            "state": name,
            "statement": _VALIDATED_STATEMENT,
            "next_step": "",
        }
    elif name == STATE_HYGIENE:
        block = {
            "state": name,
            "statement": _HYGIENE_STATEMENT,
            "next_step": _HYGIENE_NEXT_STEP,
        }
    elif name == STATE_NOT_EXERCISED:
        block = {
            "state": name,
            "statement": _NOT_EXERCISED_STATEMENT,
            "next_step": _NOT_EXERCISED_NEXT_STEP,
            "ca_host": str(ca_host or "").strip(),
        }
    elif str(reason or "").strip().lower() == GAP_REASON_NOT_CONTACTED:
        block = {
            "state": STATE_DATA_GAP,
            "statement": _NOT_CONTACTED_STATEMENT,
            "next_step": _NOT_CONTACTED_NEXT_STEP,
            "reason": GAP_REASON_NOT_CONTACTED,
            "ca_host": str(ca_host or "").strip(),
        }
    else:
        block = {
            "state": STATE_DATA_GAP,
            "statement": _data_gap_statement(),
            "next_step": _DATA_GAP_NEXT_STEP,
            "reason": GAP_REASON_NO_RESPONSE,
            "ca_host": str(ca_host or "").strip(),
        }
    if authorities:
        block[PUBLISHING_CAS_KEY] = authorities
        block[AUTHORITY_ROLE_KEY] = _authority_role(authority_role)
    return block


def _authority_role(value: Any) -> str:
    role = str(value or "").strip().lower()
    return (
        AUTHORITY_ROLE_VULNERABLE_CA
        if role == AUTHORITY_ROLE_VULNERABLE_CA
        else AUTHORITY_ROLE_PUBLISHES_TEMPLATE
    )


def publishing_ca_entry(*, name: Any, dns_hostname: Any, reach: Any) -> dict[str, str]:
    """One publishing-authority record, in the shape every surface reads."""

    reach_name = str(reach or "").strip().lower()
    if reach_name not in _CA_REACH_LABELS:
        reach_name = CA_REACH_NOT_CONTACTED
    return {
        "name": str(name or "").split("@", 1)[0].strip(),
        "dns_hostname": str(dns_hostname or "").strip().rstrip(".").lower(),
        "reach": reach_name,
    }


def normalize_publishing_cas(value: Any) -> list[dict[str, str]]:
    """Return the publishing-authority records in ``value``, deduplicated.

    Accepts the persisted list (or ``None`` / garbage, which reads as no
    record). Deduplicated on (name, host), first record wins, order kept.
    """

    if not isinstance(value, (list, tuple)):
        return []
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in value:
        if not isinstance(item, Mapping):
            continue
        entry = publishing_ca_entry(
            name=item.get("name"),
            dns_hostname=item.get("dns_hostname"),
            reach=item.get("reach"),
        )
        key = (entry["name"].casefold(), entry["dns_hostname"])
        if not any(key) or key in seen:
            continue
        seen.add(key)
        out.append(entry)
    return out


def merge_publishing_cas(*values: Any) -> list[dict[str, str]]:
    """Merge several publishing-authority lists into one (dedup, order kept)."""

    merged: list[Any] = []
    for value in values:
        merged.extend(normalize_publishing_cas(value))
    return normalize_publishing_cas(merged)


def published_by_live_ca(publishing_cas: Any) -> bool:
    """Whether at least one authority that publishes the template is not orphaned.

    The publication gate of the issuance escalations: a template listed only by
    decommissioned authorities cannot be requested from anyone, so it is not
    published for that purpose.
    """

    return any(
        entry["reach"] != CA_REACH_ORPHANED
        for entry in normalize_publishing_cas(publishing_cas)
    )


def template_publication_state(publishing_cas: Any) -> str:
    """The state a template escalation takes from its publishing authorities.

    The one rule, read at collection and again at render:

    * no record (a collection that predates the field): ``""``, no claim;
    * at least one authority answered: ``""``, the finding stands in full;
    * every authority is decommissioned: :data:`STATE_HYGIENE`;
    * otherwise (none answered, or none was contacted): :data:`STATE_DATA_GAP`.
    """

    entries = normalize_publishing_cas(publishing_cas)
    if not entries:
        return ""
    if any(entry["reach"] == CA_REACH_REACHABLE for entry in entries):
        return ""
    if all(entry["reach"] == CA_REACH_ORPHANED for entry in entries):
        return STATE_HYGIENE
    return STATE_DATA_GAP


def publication_gap_reason(publishing_cas: Any) -> str:
    """Why a template's data gap was declared: an authority that did not answer
    outranks one that was never contacted, because only the first was tried."""

    entries = [
        entry
        for entry in normalize_publishing_cas(publishing_cas)
        if entry["reach"] != CA_REACH_ORPHANED
    ]
    if entries and all(entry["reach"] == CA_REACH_NOT_CONTACTED for entry in entries):
        return GAP_REASON_NOT_CONTACTED
    return GAP_REASON_NO_RESPONSE


def authorities_never_contacted(notes: Any) -> bool:
    """Whether every authority a certificate step depends on was never contacted.

    True when the step's publishing authorities (``publishing_cas``, or the
    stamped state block's) are recorded and none answered, none was tried, and
    at least one is not decommissioned: the authorities belong to another
    domain and are read with that domain's collection. Then the data gap is the
    step's reason for not running, and no reversal capability was ever asked.
    """

    if not isinstance(notes, Mapping):
        return False
    publishing = notes.get(PUBLISHING_CAS_KEY)
    if not normalize_publishing_cas(publishing):
        block = notes.get(ADCS_FINDING_STATE_KEY)
        if isinstance(block, Mapping):
            publishing = block.get(PUBLISHING_CAS_KEY)
    if not normalize_publishing_cas(publishing):
        return False
    return (
        template_publication_state(publishing) == STATE_DATA_GAP
        and publication_gap_reason(publishing) == GAP_REASON_NOT_CONTACTED
    )


def first_live_ca_host(publishing_cas: Any) -> str:
    """The host of the authority a reader should look at first: a reachable one,
    else the first that is not decommissioned, else the first recorded."""

    entries = normalize_publishing_cas(publishing_cas)
    for wanted in (CA_REACH_REACHABLE, CA_REACH_UNREACHABLE, CA_REACH_NOT_CONTACTED):
        for entry in entries:
            if entry["reach"] == wanted and entry["dns_hostname"]:
                return entry["dns_hostname"]
    for entry in entries:
        if entry["dns_hostname"]:
            return entry["dns_hostname"]
    return ""


def classify_adcs_edge_state(
    *,
    status: Any = "",
    is_orphaned_ca: Any = False,
) -> str:
    """Classify one ADCS edge/finding into a three-state name.

    Args:
        status: The persisted attack-path / step status for the ADCS edge.
        is_orphaned_ca: Whether the finding is about a CA object whose host is
            NXDOMAIN and which has no computer object (the hygiene case).

    Returns:
        One of :data:`STATE_VALIDATED` / :data:`STATE_DATA_GAP` /
        :data:`STATE_HYGIENE`, or ``""`` when the status does not map to any state
        (e.g. a plain ``theoretical`` edge that was never executed and is not a
        data gap — it keeps its ordinary theoretical rendering).
    """

    if is_orphaned_ca:
        return STATE_HYGIENE
    name = str(status or "").strip().lower()
    if name in _PROVEN_STATUSES:
        return STATE_VALIDATED
    if name in _DATA_GAP_STATUSES:
        return STATE_DATA_GAP
    if name in _NOT_EXERCISED_STATUSES:
        return STATE_NOT_EXERCISED
    return ""


def derive_adcs_edge_state_block(
    *,
    relation: Any,
    status: Any,
    notes: Any,
) -> dict[str, Any] | None:
    """Derive the state block of one AD CS edge, with the step's instances.

    The block of :func:`_derive_adcs_edge_state_block` plus ``instances``: every
    template and authority the step rests on with its own state, read through
    the one reader (``adcs_step_instances.derive_step_instances``), so the
    report and the web name which template on which authority the step was
    proven with, and what each other instance is.
    """
    block = _derive_adcs_edge_state_block(relation=relation, status=status, notes=notes)
    from adscan_core.reporting.adcs_step_instances import (  # noqa: PLC0415
        INSTANCES_KEY,
        derive_step_instances,
    )

    instances = derive_step_instances(status=status, notes=notes) if is_adcs_esc_relation(relation) else []
    if block is None or len(instances) < 1:
        return block
    block = dict(block)
    block[INSTANCES_KEY] = instances
    return block


def _derive_adcs_edge_state_block(
    *,
    relation: Any,
    status: Any,
    notes: Any,
) -> dict[str, Any] | None:
    """Derive the state block of one AD CS edge from its status and notes.

    The single derivation the PDF report (``stamp_adcs_finding_views``) and the
    web CTEM (``edge_detail_service.build_adcs_edge_views``) both call, so an
    edge reads the same state on both. Precedence:

    1. an orphaned authority (``is_orphaned_ca``) or a template published only
       by decommissioned authorities: hygiene;
    2. a proven status: validated, because the escalation ran against an
       authority that answered;
    3. a block a stage already stamped (the collection's publication gap);
    4. an execution that could not reach the authority: data gap;
    5. the publishing authorities' reach (a gap the collection observed but
       did not stamp, e.g. an older graph rebuilt from newer notes);
    6. an escalation detected and not exercised (``unsupported``): not
       exercised, never a data gap, because nothing says the authority was
       silent.

    Returns ``None`` for a non-AD CS relation or when nothing applies (a plain
    theoretical edge with no reach record keeps its ordinary rendering).
    """

    if not is_adcs_esc_relation(relation):
        return None
    notes_map: Mapping[str, Any] = notes if isinstance(notes, Mapping) else {}
    authorities = normalize_publishing_cas(notes_map.get(PUBLISHING_CAS_KEY))
    ca_host = str(
        notes_map.get("ca_host")
        or first_live_ca_host(authorities)
        or notes_map.get("target_dnshostname")
        or ""
    )
    status_name = str(status or "").strip().lower()
    role = _authority_role(notes_map.get(AUTHORITY_ROLE_KEY))
    publication = template_publication_state(authorities)
    if bool(notes_map.get("is_orphaned_ca")) or publication == STATE_HYGIENE:
        return build_adcs_finding_state(
            state=STATE_HYGIENE,
            ca_host=ca_host,
            publishing_cas=authorities,
            authority_role=role,
        )
    if status_name in _PROVEN_STATUSES:
        return build_adcs_finding_state(
            state=STATE_VALIDATED,
            ca_host=ca_host,
            publishing_cas=authorities,
            authority_role=role,
        )
    stamped = notes_map.get(ADCS_FINDING_STATE_KEY)
    if isinstance(stamped, Mapping) and str(stamped.get("state") or "") in _VALID_STATES:
        block = dict(stamped)
        if authorities and not block.get(PUBLISHING_CAS_KEY):
            block[PUBLISHING_CAS_KEY] = authorities
            block[AUTHORITY_ROLE_KEY] = role
        return block
    if status_name in _DATA_GAP_STATUSES:
        return build_adcs_finding_state(
            state=STATE_DATA_GAP,
            ca_host=ca_host,
            publishing_cas=authorities,
            authority_role=role,
        )
    if publication == STATE_DATA_GAP:
        return build_adcs_finding_state(
            state=STATE_DATA_GAP,
            ca_host=ca_host,
            reason=publication_gap_reason(authorities),
            publishing_cas=authorities,
            authority_role=role,
        )
    if status_name in _NOT_EXERCISED_STATUSES:
        return build_adcs_finding_state(
            state=STATE_NOT_EXERCISED,
            ca_host=ca_host,
            publishing_cas=authorities,
            authority_role=role,
        )
    return None


def _authority_views(block: Mapping[str, Any]) -> list[dict[str, str]]:
    """The publishing authorities of a block, with their reach worded."""

    return [
        {
            "name": entry["name"],
            "host": entry["dns_hostname"],
            "reach": entry["reach"],
            "reach_label": pgettext("adcs authority reach", _CA_REACH_LABELS[entry["reach"]]),
        }
        for entry in normalize_publishing_cas(block.get(PUBLISHING_CAS_KEY))
    ]


def _authorities_line(authorities: list[dict[str, str]], role: str) -> str:
    """One sentence naming each recorded authority and how it answered."""

    parts: list[str] = []
    for authority in authorities:
        name = authority["name"] or authority["host"]
        if not name:
            continue
        if authority["host"] and authority["host"] != name.lower():
            parts.append(
                tr(
                    "{name} on {host} ({answer})",
                    name=name,
                    host=authority["host"],
                    answer=authority["reach_label"],
                )
            )
        else:
            parts.append(tr("{name} ({answer})", name=name, answer=authority["reach_label"]))
    if not parts:
        return ""
    if role == AUTHORITY_ROLE_VULNERABLE_CA:
        return tr("Affected certificate authority {authorities}.", authorities=", ".join(parts))
    return tr("Published by {authorities}.", authorities=", ".join(parts))


def _stored_copy(value: Any) -> str:
    """A persisted English sentence in the active report language.

    The block stores the module's own English (its message key), so a lookup
    renders it in the report language; a sentence this module did not write
    stays as stored and is recorded as a translation gap.
    """
    text = str(value or "").strip()
    return gettext(text) if text else ""


def adcs_finding_state_view(block: Any) -> dict[str, Any]:
    """Return the render-ready view of a persisted ``adcs_finding_state`` block.

    The one shape the PDF report and the web CTEM both read, so a state is worded
    identically wherever a client meets it.

    Returns a mapping with:
      * ``has_state`` — whether to surface a state banner at all;
      * ``state`` — the machine token (``validated`` / ``data_gap`` / ``hygiene``);
      * ``state_label`` — the client-facing state name;
      * ``statement`` — the client-facing sentence;
      * ``next_step`` — the actionable next step (empty for validated);
      * ``is_confirmed_critical`` — ``True`` only for ``validated`` (a data-gap or
        hygiene finding must NEVER render as a confirmed CRITICAL);
      * ``authorities`` / ``authorities_line`` — the template's publishing
        authorities and how each answered, so the reader knows WHICH authority;
      * ``enrollment_note`` — for a template escalation, that the certificate is
        requested over RPC (TCP 135 and 445), not through web enrollment;
      * ``instances`` / ``proven_with_line`` — every template and authority the
        step rests on with its own state, and the one it was proven through.

    An absent / unreadable block yields ``has_state=False`` so a scan predating
    this record renders exactly as it did before.
    """

    if not isinstance(block, Mapping):
        return {
            "has_state": False,
            "state": "",
            "state_label": "",
            "statement": "",
            "next_step": "",
            "is_confirmed_critical": False,
            "authorities": [],
            "authorities_line": "",
            "enrollment_note": "",
            "instances": [],
            "proven_with_line": "",
        }
    name = str(block.get("state") or "").strip().lower()
    if name not in _VALID_STATES:
        return {
            "has_state": False,
            "state": "",
            "state_label": "",
            "statement": "",
            "next_step": "",
            "is_confirmed_critical": False,
            "authorities": [],
            "authorities_line": "",
            "enrollment_note": "",
            "instances": [],
            "proven_with_line": "",
        }
    authorities = _authority_views(block)
    role = _authority_role(block.get(AUTHORITY_ROLE_KEY))
    from adscan_core.reporting.adcs_step_instances import (  # noqa: PLC0415
        INSTANCES_KEY,
        proven_with_line,
        step_instance_views,
    )

    raw_instances = block.get(INSTANCES_KEY)
    instances = [i for i in raw_instances if isinstance(i, Mapping)] if isinstance(raw_instances, list) else []
    return {
        "has_state": True,
        "state": name,
        "state_label": pgettext("adcs finding state", _STATE_LABELS[name]),
        "statement": _stored_copy(block.get("statement")),
        "next_step": _stored_copy(block.get("next_step")),
        "is_confirmed_critical": name == STATE_VALIDATED,
        "authorities": authorities,
        "authorities_line": _authorities_line(authorities, role),
        "enrollment_note": (
            gettext(_ENROLLMENT_TRANSPORT_NOTE)
            if authorities and role == AUTHORITY_ROLE_PUBLISHES_TEMPLATE
            else ""
        ),
        # Every template and authority of the step, each with its own state, and
        # the one it was proven through (``adcs_step_instances``).
        "instances": step_instance_views(instances),
        "proven_with_line": proven_with_line(instances),
    }


__all__ = [
    "ADCS_FINDING_STATE_KEY",
    "AUTHORITY_ROLE_KEY",
    "AUTHORITY_ROLE_PUBLISHES_TEMPLATE",
    "AUTHORITY_ROLE_VULNERABLE_CA",
    "CA_REACH_NOT_CONTACTED",
    "CA_REACH_ORPHANED",
    "CA_REACH_REACHABLE",
    "CA_REACH_UNREACHABLE",
    "GAP_REASON_NOT_CONTACTED",
    "GAP_REASON_NO_RESPONSE",
    "PUBLISHING_CAS_KEY",
    "derive_adcs_edge_state_block",
    "first_live_ca_host",
    "merge_publishing_cas",
    "normalize_publishing_cas",
    "publication_gap_reason",
    "published_by_live_ca",
    "publishing_ca_entry",
    "template_publication_state",
    "ADCS_ESC_RELATIONS",
    "STATE_VALIDATED",
    "STATE_DATA_GAP",
    "STATE_HYGIENE",
    "STATE_NOT_EXERCISED",
    "build_adcs_finding_state",
    "classify_adcs_edge_state",
    "adcs_finding_state_view",
    "is_adcs_esc_relation",
]
