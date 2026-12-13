"""Structured, correlation-ready affected-asset entities.

The flat ``extract_affected_assets`` list in :mod:`affected_assets` answers
"what display strings does this finding affect". This module answers the
stronger question the platform needs: "what TYPED, IDENTIFIABLE entities does
this finding affect, with stable join keys", so the web can JOIN affected assets
to its asset tables (``UserAsset`` / ``ComputerAsset`` / ``Host``) and graph
nodes (``AttackGraphNode`` / ``AttackGraphEdge.finding_id``) instead of matching
strings.

The contract (one entity per affected asset)::

    {
      "type":       "user" | "computer" | "group" | "domain" | "template"
                    | "ca" | "share" | "artifact" | "credential",
      "identifier": <stable join key>,   # sAMAccountName / FQDN / template name…
      "display":    <human label>,       # "meereen.essos.local (192.168.180.12)"
      "role":       "source" | "target" | "affected",
      "sid":        <SID if known>,
      "ip":         <IP if a host and known>,
      "fqdn":       <FQDN if a host and known>,
      "upn":        <UPN if a user and known>,
      "node_id":    <attack-graph node id if resolvable>,
    }

Host entities ALWAYS carry both IP and FQDN when the inventory resolves them,
rendered in canonical lower case for the client deliverable (a DNS host name is
case-insensitive; the CLI keeps the technical casing): ``meereen.essos.local
(192.168.180.12)``.

The resolution from a bare sAMAccountName / SID to IP+FQDN+SID is done against an
:class:`AssetIndex` built once from the workspace attack graph. The composition
itself is pure: it takes the finding details, its rule, and an (optional) index,
and never performs I/O. Callers that have a workspace build the index once and
reuse it across every finding; callers without one still get correct entities,
just without the IP/FQDN enrichment a bare account name cannot supply on its own.

Tier-shared, like the flat resolution it builds on: the free exposure report and
the paid kit both stamp and read these entities, so the two artifacts can never
name different objects for the same finding.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from adscan_core.cvss.roasting import CRACK_STATUS_CRACKED as _CORE_CRACK_STATUS_CRACKED
from adscan_core.cvss.roasting import CRACKED_STEP_STATUSES
from adscan_core.graph_secret_refs import note_has_recovered_secret
from adscan_core.reporting.adcs_finding_locations import certificate_authorities
from adscan_core.reporting.affected_asset_roles import broad_scope_note
from adscan_core.reporting.gpo_reach_presentation import reach_view_from_details
from adscan_core.reporting.poisoning_coverage import (
    BROADCASTING_HOSTS_DETAIL_KEY,
    POISONING_COVERAGE_KEY,
    POISONING_FINDING_KEY,
    broadcasting_host_addresses,
)
from adscan_core.reporting.i18n import (
    active_report_language,
    format_int,
    format_iso_date,
    gettext,
    gettext_noop,
    trn,
)
from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE
from adscan_core.reporting.i18n.stored import localized_stored_text
from adscan_core.reporting.affected_assets_contract import (
    AFFECTED_ASSETS_DISPLAY_ONLY_KEY,
)
from adscan_core.reporting.tier_basis import describe_tier_basis, tier_control_of
from adscan_core.reporting.unauthenticated_entry import is_unauthenticated_entry_label

from adscan_internal.services.affected_asset_rules import (
    AssetRule,
    Extra,
    Representation,
    Scope,
    TargetMode,
    extract_adcs_ca_names,
    is_ca_setting_finding,
    rule_for,
)
from adscan_internal.services.attack_relation_labels import business_relation_phrase
from adscan_internal.services.compromise_class import (
    PrivilegeTier,
    node_stamped_privilege_tier,
    privilege_tier_label,
)
from adscan_internal.services.affected_assets import (
    PLACEHOLDER_ASSET_TOKENS,
    SERIALIZED_ENTITIES_KEY,
    _adcs_template_names,
    _details_view,
    _drop_direct_domain_breaker_assets,
    _extract_strings,
    _is_direct_domain_breaker_asset,
    _is_non_empty_string,
    extract_share_locations,
    format_account_display,
    is_precise_share_locator,
    iter_account_records,
)
from adscan_internal.services.well_known_principals import (
    deshout_display_label,
    humanize_principal_for_prose,
)

# Entity type constants — the typed axis the platform correlates on.
TYPE_USER = "user"
TYPE_COMPUTER = "computer"
TYPE_GROUP = "group"
TYPE_DOMAIN = "domain"
TYPE_TEMPLATE = "template"
TYPE_CA = "ca"
TYPE_SHARE = "share"
TYPE_ARTIFACT = "artifact"
# A Group Policy object. It is a directory object a right can be held over, and
# it is not an account: filed as its own type so it never reaches the client's
# user inventory.
TYPE_GPO = "gpo"
# An organizational unit and a directory container (``CN=Users``, the AdminSDHolder
# object, a Group Policy object's ``User``/``Machine`` subcontainers): objects a
# right can be held over that are neither accounts nor policies. Typed from the
# graph node kind so a right on one is never filed under the client's accounts.
TYPE_OU = "ou"
TYPE_CONTAINER = "container"
TYPE_CREDENTIAL = "credential"
# A pre-authentication ACCESS VECTOR (e.g. a null/guest session that reached the
# affected file with no credential). Not a directory principal — it is how the
# exposure was reached, surfaced as an affected asset so the client remediates
# the null-session gate, not a non-existent Anonymous ACE.
TYPE_ACCESS_VECTOR = "access_vector"

ROLE_SOURCE = "source"
ROLE_TARGET = "target"
ROLE_AFFECTED = "affected"

# --------------------------------------------------------------------------- #
# Per-account crack status (roasting findings)                                 #
# --------------------------------------------------------------------------- #

# The three HONEST per-account outcomes of a roasting finding (Exposure
# Validation): a roastable account ADscan actually CRACKED, one it ATTEMPTED but
# did not recover, and one merely EXPOSED (roastable, never attempted). Derived
# from the account's attack-graph edge STEP status, never guessed.
# The cracked token and the proving step statuses are shared with the grade
# (``adscan_core.cvss.roasting``), which reads this status back per account.
CRACK_STATUS_CRACKED = _CORE_CRACK_STATUS_CRACKED
CRACK_STATUS_ATTEMPTED = "attempted"
CRACK_STATUS_EXPOSED = "exposed"

# STEP-status tokens that prove the account's secret was recovered / was tried.
# Mirrors the step-status vocabulary (success/succeeded == proven; failed/error
# == attempted) — never a bare literal at a call site.
_CRACKED_STEP_STATUSES = CRACKED_STEP_STATUSES
_ATTEMPTED_STEP_STATUSES = frozenset({"attempted", "failed", "error"})

# CRACKED leads, then attempted, then merely exposed — the proven recovery first.
_CRACK_STATUS_SORT_RANK: dict[str, int] = {
    CRACK_STATUS_CRACKED: 0,
    CRACK_STATUS_ATTEMPTED: 1,
    CRACK_STATUS_EXPOSED: 2,
}

# The roasting finding family. A roasting finding surfaces its roastable
# accounts (the CRACKED one included — it is the most valuable result, never
# dropped as a domain breaker) each with a per-account ``crack_status`` badge.
ROASTING_FINDING_KEYS = frozenset(
    {"kerberoast", "asreproast", "timeroast", "llmnr_nbtns_poisoning"}
)

# Reserved key under a finding's ``details`` that carries the serialized
# structured entities into ``technical_report.json``. The web ingestion reads
# this key directly off ``finding.details`` (see ingestion_service) — it is the
# single contract between the engine and the platform for affected assets.
SERIALIZED_KEY = SERIALIZED_ENTITIES_KEY


# --------------------------------------------------------------------------- #
# Structured entity                                                            #
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class AffectedAssetEntity:
    """One typed, identifiable affected asset of a finding.

    ``identifier`` is the stable join key for the entity's type:

    * user → sAMAccountName
    * computer → FQDN (falls back to the short host / sAMAccountName)
    * group → sAMAccountName
    * domain → the domain name
    * template → the certificate-template name
    * ca → the Enterprise CA name
    * share / artifact / credential → the path / marker
    """

    type: str
    identifier: str
    display: str
    role: str = ROLE_AFFECTED
    sid: str | None = None
    ip: str | None = None
    fqdn: str | None = None
    upn: str | None = None
    node_id: str | None = None
    # Axis 1 — the privilege TIER this object is GRANTED, read from the STAMPED
    # ``privilege_tier`` on its graph node (membership + ACL aware), never raw
    # ``isTierZero``. ``tier`` is the machine value (``tier0_direct`` …);
    # ``tier_label`` is the client-facing legend label. Both ``None`` when the
    # object carries no stamp (an older graph) or does not resolve to a node.
    tier: str | None = None
    tier_label: str | None = None
    # Axis-1 CONFIDENCE for the tier verdict and its client-safe reason, translated
    # once at the authoring boundary (``adscan_core.reporting.tier_basis``) from the
    # stamped machine ``privilege_tier_basis``. ``tier_confidence`` is
    # ``deterministic`` (read from the directory) or ``inferred`` (a server-role /
    # admin heuristic the client can correct); ``tier_basis`` is the ready-to-render
    # qualified phrase (``inferred: member server by operating-system role``). Both
    # ``None`` when the verdict carries no meaningful basis (a plain Tier 2). No
    # internal signal name ever reaches a client here.
    tier_confidence: str | None = None
    tier_basis: str | None = None
    # The finding-specific CLIENT role LABEL for this asset (``holder``,
    # ``roastable-target``, ``session-host``, ``delegating-account``, …), from
    # the finding's :class:`AssetRule.role_labels`. ``None`` when the generic
    # ``role`` axis is label enough.
    role_label: str | None = None
    # For a PAIRING finding (HasSession, ForceChangePassword, shadow-creds, LAPS,
    # gMSA, RBCD, NTLMv1-relay): the stable id of the per-edge pair this asset
    # belongs to, so the renderer can show who-can-do-what-to-whom
    # (``user @ host``) instead of two unrelated flat lists. ``None`` for a
    # non-paired asset.
    pairing_id: str | None = None
    # For a PAIRING finding whose edges carry DIFFERENT relations (the grouped
    # "Excessive Rights Across a Tier Boundary" finding), the client-safe business
    # phrase of THIS pair's right (``Full Control of the Target Object``,
    # ``Reset the Account Password``, …), so the renderer can show
    # ``holder -> <right> -> object`` instead of a bare arrow. ``None`` for a
    # single-relation PAIRING finding and every non-paired asset.
    pair_relation: str | None = None
    # The CONCRETE measured value for this asset in a staleness / age / obsolete
    # family finding, so the client sees the real figure (not a vague "older than
    # N days"): the ``pwdLastSet`` / ``lastLogonTimestamp`` date + age for the
    # staleness findings (``Last rotated 2017-05-23 (~3,409 days ago)``), or the
    # concrete operating-system string for an obsolete-OS finding (``Windows
    # Server 2003``). Derived from the asset's STAMPED graph-node property at
    # resolution time (``pwdlastset`` / ``lastlogon`` / ``os``); ``None`` for a
    # non-staleness finding or when the node carries no such property.
    metric: str | None = None
    # For a ROASTING finding (kerberoast / asreproast / timeroast): the honest
    # per-account outcome — ``cracked`` (the account's hash was recovered),
    # ``attempted`` (tried, not recovered) or ``exposed`` (roastable, never
    # attempted) — derived from the account's attack-graph edge STEP status.
    # ``None`` for every non-roasting asset.
    crack_status: str | None = None
    # For a DIRECTORY-ATTRIBUTE SECRET finding whose rows do NOT all share one
    # state: whether the leaked value AUTHENTICATED as this object
    # (:data:`SECRET_STATUS_AUTHENTICATED`) or did not
    # (:data:`SECRET_STATUS_UNPROVEN`), read from the per-record ``verified``
    # flag both producers write. ``None`` when every row shares one state,
    # where the finding's own key and severity already carry the distinction
    # and a per-row badge would be noise.
    secret_status: str | None = None
    # For a BROAD built-in identity (``Authenticated Users``, ``Domain Users``,
    # ``Everyone``, ``Anonymous Logon``): one plain client sentence saying how
    # many accounts it covers (``Any account that can sign in to the domain``),
    # so the identity renders as ONE object with its reach explained instead of
    # a list of its members. From ``adscan_core.reporting.affected_asset_roles``.
    # ``None`` for every other object.
    scope_note: str | None = None
    # For a GROUP that can exploit an attack step: one known member, from the
    # membership SSOT (transitive, primary group included), preferring an
    # account the assessment controls, so a command that must run as "someone
    # in that group" names a real account. ``member_controlled`` says whether
    # the assessment holds that account's credential. ``None`` when no member
    # is known (the command then keeps an explicit fill-in) and for a broad
    # built-in identity (the scan's own account already qualifies).
    member_example: str | None = None
    member_controlled: bool | None = None
    # The object's distinguished name and its first service principal name,
    # from the graph node, so a command names the real object (``Get-Acl
    # "AD:<dn>"``, ``klist get <spn>``). ``None`` when the node carries none.
    dn: str | None = None
    spn: str | None = None
    # For a USER or COMPUTER that can exploit an attack step: whether the
    # assessment holds its credential (it is then the account a reproduced
    # command runs as first). ``None`` when not stamped.
    controlled: bool | None = None
    # For a controlled GROUP POLICY OBJECT (the target of a cross-tier control
    # right): the language-neutral reach view (``total_computers``, the split by
    # kind, ``linked_soms``) from the GPO node's reach summary. Rendered as a
    # sentence at read time in the report's language; never a computer list.
    gpo_reach: dict[str, Any] | None = None
    # For a FILE (an artifact found on a share): where it lives, as the UNC of
    # the share that holds it (``\\host\share``). The file is the object to
    # correct; the share and its host are its location. For a CERTIFICATE
    # TEMPLATE: the certification authority it is an instance on (one entity per
    # template on each authority). For a SQL Server login: the instance.
    # ``None`` otherwise.
    location: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to the JSON contract (omitting empty optional fields)."""
        payload: dict[str, Any] = {
            "type": self.type,
            "identifier": self.identifier,
            "display": self.display,
            "role": self.role,
        }
        if self.sid:
            payload["sid"] = self.sid
        if self.ip:
            payload["ip"] = self.ip
        if self.fqdn:
            payload["fqdn"] = self.fqdn
        if self.upn:
            payload["upn"] = self.upn
        if self.node_id:
            payload["node_id"] = self.node_id
        if self.tier:
            payload["tier"] = self.tier
        if self.tier_label:
            payload["tier_label"] = self.tier_label
        if self.tier_confidence:
            payload["tier_confidence"] = self.tier_confidence
        if self.tier_basis:
            payload["tier_basis"] = self.tier_basis
        if self.role_label:
            payload["role_label"] = self.role_label
        if self.pairing_id:
            payload["pairing_id"] = self.pairing_id
        if self.pair_relation:
            payload["pair_relation"] = self.pair_relation
        if self.metric:
            payload["metric"] = self.metric
        if self.crack_status:
            payload["crack_status"] = self.crack_status
        if self.secret_status:
            payload["secret_status"] = self.secret_status
        if self.scope_note:
            payload["scope_note"] = self.scope_note
        if self.gpo_reach:
            payload["gpo_reach"] = dict(self.gpo_reach)
        if self.member_example:
            payload["member_example"] = self.member_example
            payload["member_controlled"] = bool(self.member_controlled)
        if self.controlled:
            payload["controlled"] = True
        if self.dn:
            payload["dn"] = self.dn
        if self.spn:
            payload["spn"] = self.spn
        if self.location:
            payload["location"] = self.location
        return payload


# --------------------------------------------------------------------------- #
# Asset index — resolves bare account names / SIDs to full host/user records   #
# --------------------------------------------------------------------------- #


def _norm_key(value: Any) -> str:
    """Lowercase, trimmed token for index lookups."""
    return str(value or "").strip().lower()


def _strip_realm(value: str) -> str:
    """Return the bare principal, without an ``@REALM`` or ``DOMAIN\\`` wrapper.

    Detectors record a principal in whichever form the protocol handed them:
    ``MEEREEN$@ESSOS.LOCAL`` from an LDAP read, ``NORTH\\WINTERFELL$`` from an
    NTLM capture. Reducing both to ``MEEREEN$`` / ``WINTERFELL$`` is what lets
    the asset index resolve either to the same host record.
    """
    text = str(value or "").strip()
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1].strip()
    if "@" in text:
        return text.split("@", 1)[0].strip()
    return text


@dataclass
class _ResolvedNode:
    """A directory object resolved from the attack graph."""

    kind: str
    samaccountname: str = ""
    name: str = ""
    fqdn: str = ""
    ip: str = ""
    sid: str = ""
    upn: str = ""
    node_id: str = ""
    # The STAMPED ``privilege_tier`` value (``tier0_direct`` …) read off the node
    # at index-build time, never raw ``isTierZero``. Empty when the node carries
    # no stamp.
    tier: str = ""
    # The STAMPED ``privilege_tier_basis`` value (``app_spn`` / ``tier0_group`` …)
    # recording WHICH signal produced the tier verdict (axis-1 confidence). Empty
    # when the node carries no basis (an older graph, or a deterministic Tier-0
    # from the DC fast-path). Translated to a client-safe phrase at entity build.
    tier_basis: str = ""
    # Measured staleness/age/OS source properties, read off the node at
    # index-build time for the per-asset ``metric`` of a staleness-family finding.
    # ``pwdlastset`` / ``lastlogon`` are Windows FILETIME integers (``None`` when
    # absent); ``os`` is the operating-system string (empty when absent).
    pwdlastset: int | None = None
    lastlogon: int | None = None
    os: str = ""
    # The object's distinguished name and (for an account) its SPNs, read off
    # the node so a command can name the real object (its DN, its OU, the SPN
    # a ticket request targets) instead of a fill-in.
    dn: str = ""
    spns: tuple[str, ...] = ()
    # For a principal Tier 0 BY CONTROL (basis ``admin_grant`` /
    # ``admin_grant_group``): the host whose administration confers it and, for
    # the group basis, the group holding the grant, in display form, so the
    # basis phrase names them (read off ``tier_admin_floor.via``).
    tier_control_host: str = ""
    tier_control_group: str = ""


@dataclass
class _ResolvedTemplate:
    """A certificate template resolved from a ``CertTemplate`` graph node.

    A template has TWO names that both reach a finding: the localized
    ``displayName`` (the node ``label`` / ``properties.name`` — what the admin
    sees, e.g. Italian ``CONTROLLER DI DOMINIO``) and the English ``cn`` (a real
    directory attribute used inside a remediation DN, e.g. ``DomainController``).
    Resolving either to the SAME node is what lets the builder collapse the
    "same template under two names" duplicate and always display the localized
    name (per the original-language rule), while keeping the CN for commands.
    """

    object_id: str = ""
    label: str = ""  # localized displayName, realm stripped (raw case)
    cn: str = ""


@dataclass
class _ResolvedAuthority:
    """A certification authority resolved from an ``EnterpriseCA`` graph node."""

    object_id: str = ""
    name: str = ""  # the CA's common name, realm stripped, as the directory spells it
    host: str = ""  # DNS name of the host its service runs on
    dn: str = ""


@dataclass
class AssetIndex:
    """Lookup from any principal token to a resolved directory object.

    Built once from the workspace attack graph (``attack_graph.json``) and reused
    across every finding so the bare ``samaccountname`` / ``object_id`` a posture
    finding persists can be enriched to IP + FQDN + SID. All lookups are
    alias-aware: a record is indexed under its sAMAccountName, SID, FQDN, short
    hostname, and ``HOST$`` form so any of those resolves it.
    """

    _by_token: dict[str, _ResolvedNode] = field(default_factory=dict)
    domain: str = ""
    dc_nodes: list[_ResolvedNode] = field(default_factory=list)
    _templates_by_token: dict[str, _ResolvedTemplate] = field(default_factory=dict)
    #: Lower-cased DNS names of the domain objects the graph holds. A finding
    #: that names a DOMAIN (the forest root a child escalates into) resolves to
    #: a domain entity from this directory data, never to an account by default.
    domain_names: set[str] = field(default_factory=set)
    #: Certification authorities by object id and common name, so a CA a finding
    #: names is filed as a CA (with its host) and never as a certificate template.
    _authorities_by_token: dict[str, _ResolvedAuthority] = field(default_factory=dict)
    #: Directory objects that are not principals (Group Policy objects,
    #: organizational units, containers) by every name that reaches a step: the
    #: label, the directory name, the distinguished name, the object id and the
    #: node id. Kept apart from the principal index and consulted after it, so an
    #: object never shadows an account or a group that shares its name (the
    #: ``Users`` container and the ``Users`` group).
    _objects_by_token: dict[str, _ResolvedNode] = field(default_factory=dict)

    def _register_object(self, node: _ResolvedNode, *aliases: Any) -> None:
        for raw in (node.name, node.dn, node.node_id, *aliases):
            token = _norm_key(raw)
            if token:
                self._objects_by_token.setdefault(token, node)
                self._objects_by_token.setdefault(_strip_realm(token), node)

    def lookup_object(self, *candidates: Any, kinds: Iterable[str] = ()) -> _ResolvedNode | None:
        """Return the non-principal directory object a name resolves to.

        ``kinds`` restricts the answer to those entity types (``gpo``, ``ou``,
        ``container``); empty accepts any of them.
        """
        wanted = {str(kind) for kind in kinds}
        for candidate in candidates:
            token = _norm_key(candidate)
            if not token:
                continue
            node = self._objects_by_token.get(token) or self._objects_by_token.get(
                _strip_realm(token)
            )
            if node is not None and (not wanted or node.kind in wanted):
                return node
        return None

    def _register_authority(self, authority: _ResolvedAuthority) -> None:
        for raw in (authority.object_id, authority.name):
            token = _norm_key(raw)
            if token:
                self._authorities_by_token.setdefault(token, authority)
                self._authorities_by_token.setdefault(_strip_realm(token), authority)

    def lookup_authority(self, *candidates: Any) -> _ResolvedAuthority | None:
        """Return the certification authority a name or object id resolves to."""
        for candidate in candidates:
            token = _norm_key(candidate)
            if not token:
                continue
            authority = self._authorities_by_token.get(
                token
            ) or self._authorities_by_token.get(_strip_realm(token))
            if authority is not None:
                return authority
        return None

    def is_domain_name(self, value: Any) -> bool:
        """True when ``value`` names a domain object of this graph."""
        text = str(value or "").strip().rstrip(".").lower()
        return bool(text) and (text in self.domain_names or text == self.domain.lower())

    def _register_template(self, template: _ResolvedTemplate) -> None:
        """Index a certificate template under every spelling that names it."""
        tokens: set[str] = set()
        for raw in (template.object_id, template.label, template.cn):
            token = _norm_key(raw)
            if token:
                tokens.add(token)
                tokens.add(_strip_realm(token))
        for token in tokens:
            self._templates_by_token.setdefault(token, template)

    def lookup_template(self, *candidates: Any) -> _ResolvedTemplate | None:
        """Return the template a name/objectId/CN/displayName resolves to."""
        for candidate in candidates:
            token = _norm_key(candidate)
            if not token:
                continue
            template = self._templates_by_token.get(
                token
            ) or self._templates_by_token.get(_strip_realm(token))
            if template is not None:
                return template
        return None

    def _register(self, node: _ResolvedNode, *, is_dc: bool = False) -> None:
        tokens: set[str] = set()
        for raw in (
            node.samaccountname,
            node.sid,
            node.fqdn,
            node.name,
            node.upn,
            node.node_id,
            # The IP too: a coercion / relay-surface finding records the hosts
            # that answered as bare addresses, and without this the entry could
            # never be resolved to its FQDN.
            node.ip,
        ):
            token = _norm_key(raw)
            if token:
                tokens.add(token)
                tokens.add(_strip_realm(token))
        # Short hostname for a computer (braavos.essos.local -> braavos and
        # braavos$), so a finding carrying any host form resolves.
        if node.fqdn:
            short = _norm_key(node.fqdn).split(".", 1)[0]
            if short:
                tokens.add(short)
                tokens.add(f"{short}$")
        if node.samaccountname:
            sam = _norm_key(node.samaccountname)
            tokens.add(sam)
            tokens.add(sam.rstrip("$"))
        for token in tokens:
            if token and token not in self._by_token:
                self._by_token[token] = node
        if is_dc:
            self.dc_nodes.append(node)

    def lookup(self, *candidates: Any) -> _ResolvedNode | None:
        """Return the resolved node for the first matching candidate token."""
        for candidate in candidates:
            token = _norm_key(candidate)
            if not token:
                continue
            node = self._by_token.get(token) or self._by_token.get(_strip_realm(token))
            if node is not None:
                return node
        return None


def _coerce_filetime(value: Any) -> int | None:
    """Return a Windows FILETIME integer from a node property, else ``None``.

    The collector stamps ``pwdlastset`` / ``lastlogon`` as integers, but an older
    graph (or a JSON round-trip) can carry a numeric string. Anything that is not
    a positive integer-like value resolves to ``None`` so the metric degrades
    cleanly to absent rather than raising.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            parsed = int(text)
            return parsed if parsed > 0 else None
    return None


def _node_props(node: Mapping[str, Any]) -> dict[str, Any]:
    props = node.get("properties")
    return props if isinstance(props, dict) else {}


def _is_dc_node(node: Mapping[str, Any], props: Mapping[str, Any]) -> bool:
    """Best-effort domain-controller classification for a computer node."""
    tags = node.get("system_tags") or []
    if isinstance(tags, list) and any(
        "domain_controller" in str(tag).lower() or str(tag).lower() == "dc"
        for tag in tags
    ):
        return True
    for value in (props.get("isdc"), props.get("is_dc"), node.get("is_dc")):
        if value is True:
            return True
    spns = props.get("serviceprincipalnames") or []
    if isinstance(spns, list) and any(
        str(spn).upper().startswith(("GC/", "LDAP/")) for spn in spns
    ):
        return True
    return False


def _node_dn(props: Mapping[str, Any]) -> str:
    """The node's distinguished name, or ``""``."""
    return str(
        props.get("distinguishedname") or props.get("distinguished_name") or ""
    ).strip()


def _node_spns(props: Mapping[str, Any]) -> tuple[str, ...]:
    """The node's service principal names, in collector order."""
    raw = props.get("serviceprincipalnames")
    if not isinstance(raw, (list, tuple)):
        return ()
    return tuple(str(spn).strip() for spn in raw if str(spn or "").strip())


#: Graph node kinds that are directory containers, and the entity type each is
#: filed as. Lower-cased graph ``kind`` values.
_CONTAINER_GRAPH_KINDS: dict[str, str] = {
    "ou": TYPE_OU,
    "organizationalunit": TYPE_OU,
    "container": TYPE_CONTAINER,
    "ntauthstore": TYPE_CONTAINER,
}

#: The entity type a step endpoint is, from its graph node kind (the stamped
#: ``source_kind`` / ``target_kind`` of a step). Only kinds that are NOT
#: principals are listed: a user, group or computer is resolved through the
#: principal index, never typed from a hint alone.
_TYPE_BY_GRAPH_KIND: dict[str, str] = {
    **_CONTAINER_GRAPH_KINDS,
    "gpo": TYPE_GPO,
    "grouppolicyobject": TYPE_GPO,
    "domain": TYPE_DOMAIN,
    "enterpriseca": TYPE_CA,
    "rootca": TYPE_CA,
    "aiaca": TYPE_CA,
    "certtemplate": TYPE_TEMPLATE,
    "cert_template": TYPE_TEMPLATE,
}


def entity_type_for_graph_kind(kind: Any) -> str:
    """The entity type of a non-principal graph node kind, or ``""``."""
    return _TYPE_BY_GRAPH_KIND.get(str(kind or "").strip().lower().replace(" ", ""), "")


_OBJECT_ID_RE = re.compile(
    r"^(?:name:)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)


def _looks_like_object_id(value: str) -> bool:
    """True for a directory object GUID (or a graph node id built from one)."""
    return bool(_OBJECT_ID_RE.match(str(value or "").strip()))


def _rdn_value(dn: str) -> str:
    """The value of a distinguished name's first component, as the directory spells it."""
    first = str(dn or "").split(",", 1)[0].strip()
    _, sep, value = first.partition("=")
    return value.strip() if sep else ""


def build_asset_index_from_graph(graph: Mapping[str, Any]) -> AssetIndex:
    """Build an :class:`AssetIndex` from a parsed ``attack_graph.json`` graph.

    Indexes every Computer, User and Group node so a finding's bare
    sAMAccountName / SID resolves to its FQDN + IP (+ SID / UPN). Never raises
    on a malformed graph — a missing field simply leaves that enrichment empty.

    Groups are indexed for the same reason hosts are: a name on its own does
    not say what kind of object it is. ``ACCOUNT OPERATORS`` and
    ``DOMAIN USERS`` are groups, and the only thing distinguishing them from an
    account with a space in its name is the directory itself. Without them in
    the index every ADCS enrolling group reached the client's asset inventory
    filed as a user.
    """
    index = AssetIndex(domain=str(graph.get("domain") or ""))
    nodes = graph.get("nodes")
    if isinstance(nodes, dict):
        node_iter: Iterable[Any] = nodes.values()
    elif isinstance(nodes, list):
        node_iter = nodes
    else:
        return index

    for node in node_iter:
        if not isinstance(node, dict):
            continue
        kind = str(node.get("kind") or "").strip().lower()
        # Certificate templates are indexed on a SEPARATE axis so an ADCS finding
        # that names a template by its localized displayName (edge target) and by
        # its English CN (flat extractor) resolves both to one template — the
        # dedup key for the "same template under two names" bug.
        if kind in ("certtemplate", "cert_template"):
            props = _node_props(node)
            index._register_template(
                _ResolvedTemplate(
                    object_id=str(node.get("objectId") or node.get("id") or "").strip(),
                    label=_strip_realm(
                        str(
                            node.get("label")
                            or props.get("name")
                            or props.get("displayname")
                            or ""
                        ).strip()
                    ),
                    cn=str(props.get("cn") or "").strip(),
                )
            )
            continue
        if kind == "domain":
            for raw in (node.get("label"), _node_props(node).get("name")):
                text = str(raw or "").strip().rstrip(".").lower()
                if text and "@" not in text:
                    index.domain_names.add(text)
            continue
        if kind == "enterpriseca":
            props = _node_props(node)
            index._register_authority(
                _ResolvedAuthority(
                    object_id=str(node.get("objectId") or node.get("id") or "").strip(),
                    name=_strip_realm(str(node.get("label") or props.get("name") or "").strip()),
                    host=str(props.get("dns_hostname") or props.get("dnshostname") or "").strip(),
                    dn=_node_dn(props),
                )
            )
            continue
        if kind == "gpo":
            # A Group Policy object is indexed under its display name and node
            # id, so a right held over it resolves to a GPO and not, by default,
            # to an account named after it. Its other names (the bare display
            # name a step may carry, the DN, the GUID, the object id) resolve it
            # too, from the object index consulted after the principals.
            props = _node_props(node)
            gpo = _ResolvedNode(
                kind=TYPE_GPO,
                name=str(node.get("label") or props.get("name") or "").strip(),
                node_id=str(node.get("id") or "").strip(),
                dn=_node_dn(props),
            )
            index._register(gpo)
            index._register_object(
                gpo,
                props.get("displayname"),
                props.get("gpo_guid"),
                props.get("objectid") or node.get("objectId"),
            )
            continue
        if kind in _CONTAINER_GRAPH_KINDS:
            props = _node_props(node)
            dn = _node_dn(props)
            index._register_object(
                _ResolvedNode(
                    kind=_CONTAINER_GRAPH_KINDS[kind],
                    name=_rdn_value(dn) or str(props.get("name") or node.get("label") or "").strip(),
                    node_id=str(node.get("id") or "").strip(),
                    sid=str(props.get("objectid") or node.get("objectId") or "").strip(),
                    dn=dn,
                ),
                node.get("label"),
                props.get("name"),
                props.get("objectid") or node.get("objectId"),
            )
            continue
        if kind not in ("computer", "user", "group"):
            continue
        props = _node_props(node)
        sam = str(props.get("samaccountname") or "").strip()
        sid = str(
            props.get("objectid")
            or props.get("object_id")
            or node.get("objectId")
            or ""
        ).strip()
        node_id = str(node.get("id") or "").strip()
        # The STAMPED, membership + ACL aware privilege tier — the SSOT reader,
        # never raw ``isTierZero`` (which diverges: it is the pre-graph collector
        # flag and reads False on a stamp-graded Tier-0). ``None`` -> "".
        stamped = node_stamped_privilege_tier(node)
        tier = stamped.value if stamped is not None else ""
        tier_basis = str(props.get("privilege_tier_basis") or "").strip()
        pwdlastset = _coerce_filetime(props.get("pwdlastset"))
        lastlogon = _coerce_filetime(props.get("lastlogon"))
        if kind == "computer":
            resolved = _ResolvedNode(
                kind=TYPE_COMPUTER,
                samaccountname=sam,
                name=str(props.get("name") or node.get("label") or "").strip(),
                fqdn=str(props.get("dnshostname") or "").strip(),
                ip=str(props.get("ip_address") or "").strip(),
                sid=sid,
                node_id=node_id,
                tier=tier,
                tier_basis=tier_basis,
                pwdlastset=pwdlastset,
                lastlogon=lastlogon,
                dn=_node_dn(props),
                spns=_node_spns(props),
                # The operating-system string lives under ``os`` on the graph node
                # (the collector stamps ``operatingSystem`` there); accept the raw
                # ``operatingsystem`` alias too for an older graph.
                os=str(props.get("os") or props.get("operatingsystem") or "").strip(),
            )
            index._register(resolved, is_dc=_is_dc_node(node, props))
        else:
            control_host, control_group = tier_control_of(props)
            resolved = _ResolvedNode(
                tier_control_host=control_host,
                tier_control_group=control_group,
                kind=TYPE_GROUP if kind == "group" else TYPE_USER,
                samaccountname=sam,
                name=str(props.get("name") or node.get("label") or "").strip(),
                sid=sid,
                upn=str(
                    props.get("upn") or props.get("userprincipalname") or ""
                ).strip(),
                node_id=node_id,
                tier=tier,
                tier_basis=tier_basis,
                pwdlastset=pwdlastset,
                lastlogon=lastlogon,
                dn=_node_dn(props),
                spns=_node_spns(props),
            )
            index._register(resolved)
    return index


def load_asset_index(workspace_dir: str | Path, domain: str) -> AssetIndex:
    """Load and build an :class:`AssetIndex` from a workspace domain graph.

    Best-effort: returns an empty index when the graph is missing/unreadable so
    the structured composition degrades gracefully (entities without IP/FQDN
    enrichment rather than an exception).
    """
    try:
        from adscan_core.graph_file_reader import read_domain_graph

        graph = read_domain_graph(workspace_dir, str(domain))
        if not isinstance(graph, dict):
            return AssetIndex(domain=str(domain))
        index = build_asset_index_from_graph(graph)
        if not index.domain:
            index.domain = str(domain)
        return index
    except Exception:  # noqa: BLE001 - best-effort enrichment, never fatal
        return AssetIndex(domain=str(domain))


# --------------------------------------------------------------------------- #
# Display formatting                                                           #
# --------------------------------------------------------------------------- #


def format_host_display(*, fqdn: str = "", ip: str = "", fallback: str = "") -> str:
    """Return the canonical host label carrying BOTH FQDN and IP when known.

    Format: ``meereen.essos.local (192.168.180.12)``. AD / DNS host names are
    case-INSENSITIVE, so a host renders in the canonical LOWER case — the same
    casing the attack-path diagram, the domain block and the rest of the report
    use — instead of the graph's SHOUTING label. This closes the cross-surface
    inconsistency where the findings / appendix shouted ``DC.ACTIVE.HTB`` while
    every other surface read ``dc.active.htb`` (reverses the earlier uppercase
    rule; client-facing display only, the CLI is untouched). Falls back gracefully
    when only one identifier is available, and to ``fallback`` (the bare account
    name) when neither resolves.
    """
    # Lower-case the FQDN only (a case-insensitive DNS name); a bare fallback
    # machine-account name (``CASTELBLACK$``) is a principal, not a domain/FQDN,
    # so its casing is out of scope here and left as stored.
    name = (fqdn or "").strip().lower() or (fallback or "").strip()
    ip = (ip or "").strip()
    if name and ip:
        return f"{name} ({ip})"
    if name:
        return name
    if ip:
        return ip
    return str(fallback or "").strip()


# --------------------------------------------------------------------------- #
# Per-principal / host resolution into typed entities                         #
# --------------------------------------------------------------------------- #

# A token that should never become an affected-asset entity on its own — these
# are container/realm placeholders, not concrete principals. Aliased to the flat
# extractor's set so the two sides cannot drift apart.
_PLACEHOLDER_TOKENS = PLACEHOLDER_ASSET_TOKENS


def _looks_like_ip(value: str) -> bool:
    """Return True when the token is a bare IP address.

    Deliberately narrow. A dotted token is NOT enough to call something a host —
    plenty of sAMAccountNames carry a dot (``david.orelious``) and typing those
    as computers would corrupt the platform's asset join.
    """
    text = str(value or "").strip()
    if not text:
        return False
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _looks_like_computer(
    value: str, node: _ResolvedNode | None, *, domain_hint: str = ""
) -> bool:
    """Classify a token as a computer without guessing from a dot.

    Three signals, in order of confidence: the asset index resolved it to a
    computer node; it is a bare IP; it carries the ``$`` machine-account suffix.
    Then, only when the finding's domain is known, a token that is an FQDN
    *inside that domain* (``srv01.corp.local`` under ``corp.local``). That last
    test is why the domain must be threaded in rather than inferred: plenty of
    sAMAccountNames contain a dot (``david.orelious``), and treating every
    dotted token as a host would file real users under the platform's computer
    assets.
    """
    if node is not None:
        return node.kind == TYPE_COMPUTER
    text = str(value or "").strip()
    if _looks_like_ip(text):
        return True
    if text.endswith("$") or _strip_realm(text).endswith("$"):
        return True
    domain = _norm_key(domain_hint)
    return bool(domain) and _norm_key(text).endswith(f".{domain}")


def _tier_fields(tier_value: str) -> tuple[str | None, str | None]:
    """Return ``(tier, tier_label)`` for a stamped privilege-tier value.

    ``tier_value`` is the machine value stored on the resolved node
    (``tier0_direct`` …). Returns ``(None, None)`` for an empty / unrecognised
    value so an unstamped asset carries no tier badge rather than a wrong one.
    """
    value = str(tier_value or "").strip().lower()
    if not value:
        return None, None
    try:
        tier = PrivilegeTier(value)
    except ValueError:
        return None, None
    return tier.value, privilege_tier_label(tier)


def _tier_basis_fields(node: _ResolvedNode | None) -> tuple[str | None, str | None]:
    """Return ``(tier_confidence, tier_basis_phrase)`` for a resolved node.

    Translates the node's stamped ``privilege_tier_basis`` into the client-facing
    confidence (``deterministic`` / ``inferred``) and the ready-to-render qualified
    phrase (``inferred: member server by operating-system role``) via the one
    SSOT. ``(None, None)`` for an unstamped / plain-Tier-2 node so it carries no
    basis badge rather than a wrong one.
    """
    if node is None:
        return None, None
    display = describe_tier_basis(
        node.tier_basis or None,
        node.tier or None,
        control_host=node.tier_control_host or None,
        control_group=node.tier_control_group or None,
    )
    return display.confidence if display.qualified else None, display.qualified


# --------------------------------------------------------------------------- #
# Per-asset measured value (metric) for the staleness / age / obsolete family  #
# --------------------------------------------------------------------------- #

# Metric SOURCE kinds — which stamped node property the metric is derived from.
_METRIC_PWD_DATE = "pwd_date"  # pwdlastset FILETIME -> date + age
_METRIC_LOGON_DATE = "logon_date"  # lastlogon FILETIME -> date + age
_METRIC_OS = "os"  # the concrete operating-system string

# Finding key -> (metric source kind, client-facing lead label). Covers the
# staleness / age / obsolete-OS family; every other finding resolves to no metric
# so its assets render exactly as before. Both the canonical report keys and the
# detector/category aliases are listed so the map hits whichever spelling the
# finding carries.
_STALENESS_METRIC: dict[str, tuple[str, str]] = {
    # krbtgt rotation — the single most consequential staleness value.
    "krbtgt_password_age": (_METRIC_PWD_DATE, gettext_noop("Last rotated")),
    "krbtgt_age": (_METRIC_PWD_DATE, gettext_noop("Last rotated")),
    # Per-account password age.
    "stale_passwords": (_METRIC_PWD_DATE, gettext_noop("Password set")),
    "pwd_predates_policy": (_METRIC_PWD_DATE, gettext_noop("Password set")),
    # Machine-account password rotation — the machine's own pwdLastSet.
    "machine_password_rotation_disabled": (_METRIC_PWD_DATE, gettext_noop("Machine password set")),
    "machine_password_rotation_relaxed": (_METRIC_PWD_DATE, gettext_noop("Machine password set")),
    # Stale accounts / computers — keyed off real authentication activity.
    "stale_enabled_users": (_METRIC_LOGON_DATE, gettext_noop("Last logon")),
    "stale_user": (_METRIC_LOGON_DATE, gettext_noop("Last logon")),
    "stale_enabled_computers": (_METRIC_LOGON_DATE, gettext_noop("Last logon")),
    "stale_computer": (_METRIC_LOGON_DATE, gettext_noop("Last logon")),
    # Obsolete operating system — the concrete OS string per host.
    "obsolete_computers": (_METRIC_OS, ""),
    "obsolete_os": (_METRIC_OS, ""),
}


def metric_kind_for_finding(finding_key: str) -> tuple[str, str]:
    """Return ``(metric_source_kind, lead_label)`` for a staleness-family key.

    ``("", "")`` for any finding that carries no per-asset measured value, so a
    non-staleness finding's assets never gain a metric.
    """
    return _STALENESS_METRIC.get(str(finding_key or "").strip().lower(), ("", ""))


# Windows FILETIME -> Unix epoch conversion (the same constants the collector
# duplicates in ``audit_analyzer`` / ``graph_queries.filters``). Inlined here so
# this reporting module keeps a minimal import closure (it is bundled into the
# appliance backend, which must NOT reach the collector / engine stack).
_FILETIME_EPOCH_OFFSET = 116_444_736_000_000_000
_100NS_PER_SECOND = 10_000_000
# The Windows "never set" / "never expires" sentinels seen on pwdLastSet /
# lastLogon so a sentinel never renders as a bogus date.
_FILETIME_NEVER_SENTINEL = 0x7FFFFFFFFFFFFFFF


def _filetime_to_datetime(filetime: int) -> "Any":
    """Return a UTC ``datetime`` for a Windows FILETIME, or ``None`` on a sentinel."""
    from datetime import datetime, timezone  # noqa: PLC0415

    if filetime <= 0 or filetime == _FILETIME_NEVER_SENTINEL:
        return None
    unix_seconds = (filetime - _FILETIME_EPOCH_OFFSET) / _100NS_PER_SECOND
    if unix_seconds <= 0:
        return None
    return datetime.fromtimestamp(unix_seconds, tz=timezone.utc)


def _format_age_metric(filetime: int | None, label: str) -> str | None:
    """Return ``"<label> YYYY-MM-DD (~N,NNN days ago)"`` for a FILETIME, or ``None``.

    The rendered date is an ABSOLUTE calendar value derived from the FILETIME, so
    ``datetime`` is the correct clock here (not ``monotonic``). Returns ``None``
    for a missing / sentinel FILETIME so the asset simply carries no metric.
    """
    if not filetime:
        return None
    try:
        from datetime import datetime, timezone  # noqa: PLC0415

        moment = _filetime_to_datetime(int(filetime))
        if moment is None:
            return None
        age_days = (datetime.now(tz=timezone.utc) - moment).days
        if age_days < 0:
            age_days = 0
        date_str = format_iso_date(moment)
        lead = gettext(str(label or "").strip()) if str(label or "").strip() else ""
        age_phrase = trn(
            "~{days} day ago", "~{days} days ago", age_days, days=format_int(age_days)
        )
        return f"{lead} {date_str} ({age_phrase})" if lead else f"{date_str} ({age_phrase})"
    except Exception:  # noqa: BLE001 - metric is best-effort, never fatal
        return None


#: The source-language form :func:`_format_age_metric` writes, so a STORED metric
#: can be recognised and rebuilt in another language. Anchored to that exact
#: shape: a metric this does not match (one composed in another language, an OS
#: string) is never reworded.
_STORED_AGE_METRIC = re.compile(
    r"^(?:(?P<lead>.+?) )?(?P<date>\d{4}-\d{2}-\d{2}) "
    r"\(~(?P<days>\d{1,3}(?:,\d{3})*) days? ago\)$"
)


def localized_age_metric(text: Any) -> str:
    """A stored staleness metric in the active report language.

    The metric is stamped onto the affected-asset entity when the scan writes
    its findings, in the source language, and a reader that prints the stored
    entity (rather than re-deriving it in the render) would print English in a
    translated document. Rebuilt here from its own parts, through the
    stored-text SSOT, so it only changes when the rebuild reproduces the stored
    text exactly. The day count is the one the scan measured.
    """
    stored = str(text or "").strip()
    if not stored or active_report_language() == SOURCE_LANGUAGE:
        return stored
    match = _STORED_AGE_METRIC.match(stored)
    if match is None:
        return stored

    def rebuild() -> str:
        days = int(match["days"].replace(",", ""))
        phrase = trn("~{days} day ago", "~{days} days ago", days, days=format_int(days))
        lead = gettext(match["lead"]) if match["lead"] else ""
        return f"{lead} {match['date']} ({phrase})" if lead else f"{match['date']} ({phrase})"

    return localized_stored_text(stored, rebuild)


def _metric_for_node(
    node: _ResolvedNode | None, metric_kind: str, metric_label: str
) -> str | None:
    """Return the per-asset measured value for a resolved node, or ``None``.

    The ONE place the staleness metric is derived from a node property, so every
    surface shows the same figure. ``None`` when the node is unresolved or carries
    no value for the requested kind (honest absence, never a fabricated date/OS).
    """
    if node is None or not metric_kind:
        return None
    if metric_kind == _METRIC_OS:
        text = str(node.os or "").strip()
        return deshout_display_label(text) if text else None
    if metric_kind == _METRIC_PWD_DATE:
        return _format_age_metric(node.pwdlastset, metric_label)
    if metric_kind == _METRIC_LOGON_DATE:
        return _format_age_metric(node.lastlogon, metric_label)
    return None


def _entity_for_principal(
    raw: str,
    *,
    role: str,
    index: AssetIndex | None,
    sid_hint: str = "",
    forced_type: str = "",
    qualifier: str = "",
    domain_hint: str = "",
    role_label: str = "",
    pairing_id: str = "",
    pair_relation: str = "",
    metric_kind: str = "",
    metric_label: str = "",
    kind_hint: str = "",
) -> AffectedAssetEntity | None:
    """Resolve one principal token into a typed :class:`AffectedAssetEntity`.

    ``kind_hint`` is the graph node kind of the object when the caller knows it
    (a step's stamped ``target_kind``): a Group Policy object, an organizational
    unit, a container, a certification authority, a certificate template or a
    domain is then typed as such even when its name does not resolve in the
    index. A principal kind (user, group, computer) is never taken from the hint
    alone; it still comes from the directory.

    ``forced_type`` overrides the principal resolution for records that are not
    principals at all (a trust's partner domain). ``qualifier`` names the part of
    the record that is affected and is appended to the display. ``domain_hint``
    lets an unresolved FQDN be recognised as a host of that domain. ``role_label``
    carries the finding-specific client role label; ``pairing_id`` links the
    asset to its per-edge pair for a PAIRING finding. The asset's privilege
    ``tier`` is read from the resolved node's STAMPED tier (never ``isTierZero``).
    """
    text = str(raw or "").strip()
    if not text or _norm_key(text) in _PLACEHOLDER_TOKENS:
        return None
    # The synthetic step-0 node of a no-credential route ("Unauthenticated
    # (network segment)") names how the route started, not an account or a host
    # of the client: it is never an affected asset on any surface.
    if is_unauthenticated_entry_label(text):
        return None

    role_label = role_label or None
    pairing_id = pairing_id or None
    pair_relation = pair_relation or None

    if forced_type == TYPE_DOMAIN:
        return _qualified_entity(
            _domain_entity(text, role_label=role_label, pairing_id=pairing_id),
            qualifier,
        )

    hinted = entity_type_for_graph_kind(kind_hint)
    if hinted:
        typed = _typed_object_entity(
            text, hinted, role=role, index=index, role_label=role_label,
            pairing_id=pairing_id, pair_relation=pair_relation,
        )
        if typed is not None:
            return _qualified_entity(typed, qualifier)

    node = index.lookup(text, sid_hint) if index is not None else None
    if node is None and index is not None:
        # Not an account, group or computer: a directory object the graph holds
        # is filed as that object, never as an account named after it. Without
        # the graph's kind, only a name that cannot be an account's resolves
        # here: a Group Policy object under another of its names, any object by
        # its distinguished name or object id, a certification authority. A bare
        # container name (``Users``, ``System``) is also a built-in group's or
        # an account's, so it needs the kind the step records.
        obj = index.lookup_object(text, sid_hint, kinds=(TYPE_GPO,))
        if obj is None and ("=" in text or _looks_like_object_id(text)):
            obj = index.lookup_object(text, sid_hint)
        if obj is not None:
            node = obj
        elif index.lookup_authority(text) is not None:
            typed = _typed_object_entity(
                text, TYPE_CA, role=role, index=index, role_label=role_label,
                pairing_id=pairing_id, pair_relation=pair_relation,
            )
            if typed is not None:
                return _qualified_entity(typed, qualifier)
    if node is None and index is not None and index.is_domain_name(text):
        # The directory says this is a domain object (a forest root, a trusted
        # domain), so it is filed as a domain, not as an account named after it.
        entity = _domain_entity(text.lower(), role_label=role_label, pairing_id=pairing_id)
        return _qualified_entity(
            replace(entity, role=role, pair_relation=pair_relation), qualifier
        )
    if node is not None and node.kind in _DIRECTORY_OBJECT_TYPES:
        # The directory says this is a Group Policy object, an OU or a
        # container: named as the directory names it, never humanised as an
        # account.
        return _qualified_entity(
            _directory_object_entity(
                node, text, role=role, role_label=role_label,
                pairing_id=pairing_id, pair_relation=pair_relation,
            ),
            qualifier,
        )
    tier, tier_label = _tier_fields(node.tier if node else "")
    tier_confidence, tier_basis = _tier_basis_fields(node)
    # The per-asset measured value for a staleness/age/obsolete-OS finding, read
    # from the resolved node's stamped property (``pwdlastset`` / ``lastlogon`` /
    # ``os``). ``None`` for every other finding, so non-staleness assets are
    # byte-identical to before.
    metric = _metric_for_node(node, metric_kind, metric_label)

    if _looks_like_computer(text, node, domain_hint=domain_hint):
        # A bare IP is not a name — leaving it out of ``fallback`` keeps the
        # display as ``10.0.0.5`` rather than ``10.0.0.5 (10.0.0.5)``.
        sam = (node.samaccountname if node else "") or (
            "" if _looks_like_ip(text) else _strip_realm(text)
        )
        # An unresolved FQDN IS the host name; carry it so the display and the
        # join key are the FQDN rather than a bare label. A principal form
        # (``HOST$@REALM``, ``DOMAIN\HOST$``) is NOT an FQDN even though it
        # contains a dot — treating it as one printed the realm as the hostname.
        fqdn = (node.fqdn if node else "") or (
            text
            if "." in text
            and not _looks_like_ip(text)
            and not any(ch in text for ch in "@\\$")
            else ""
        )
        ip = (node.ip if node else "") or (text if _looks_like_ip(text) else "")
        sid = (node.sid if node else "") or sid_hint
        identifier = fqdn or sam or _strip_realm(text)
        return _qualified_entity(
            AffectedAssetEntity(
                type=TYPE_COMPUTER,
                identifier=identifier,
                display=format_host_display(fqdn=fqdn, ip=ip, fallback=sam),
                role=role,
                sid=sid or None,
                ip=ip or None,
                fqdn=fqdn or None,
                node_id=(node.node_id if node else None) or None,
                tier=tier,
                tier_label=tier_label,
                tier_confidence=tier_confidence,
                tier_basis=tier_basis,
                role_label=role_label,
                pairing_id=pairing_id,
                pair_relation=pair_relation,
                metric=metric,
                dn=(node.dn if node else "") or None,
                spn=(node.spns[0] if node and node.spns else None),
            ),
            qualifier,
        )

    # Account or group principal. Which of the two it is comes from the
    # directory (the asset index), never from the shape of the name: a group
    # called ``SPYS`` and an account called ``sql_svc`` are indistinguishable as
    # strings, and guessing puts groups in the client's user inventory.
    sam = (node.samaccountname if node else "") or _strip_realm(text)
    sid = (node.sid if node else "") or sid_hint
    upn = node.upn if node else ""
    # A broad built-in identity (Authenticated Users, Domain Users, Everyone,
    # Anonymous Logon) is ONE object that stands for every account it covers.
    # The graph often carries it as a synthetic ``@WELLKNOWN`` label with no
    # node, so it is recognised from its SID or exact built-in name and typed
    # as a group, never filed under the client's accounts.
    scope_note = broad_scope_note(sid=sid, label=text) or None
    is_group = (node is not None and node.kind == TYPE_GROUP) or (
        scope_note is not None and (node is None or node.kind != TYPE_USER)
    )
    # The DISPLAY is client-facing (web CTEM + the flat report), so name the
    # principal the way the prose humanizer SSOT does — an all-caps user sam
    # de-shouts (``SVC_TGS`` -> ``svc_tgs``), a well-known identity renders
    # canonical (``Everyone`` / ``Users``). The IDENTIFIER stays the raw sam so
    # correlation/joins are unchanged.
    display = (
        humanize_principal_for_prose(
            label=sam, samaccountname=sam, kind=TYPE_GROUP if is_group else TYPE_USER
        )
        or sam
    )
    if upn:
        display = f"{display} ({upn})"
    return _qualified_entity(
        AffectedAssetEntity(
            type=TYPE_GROUP if is_group else TYPE_USER,
            identifier=sam,
            display=display,
            role=role,
            sid=sid or None,
            upn=upn or None,
            node_id=(node.node_id if node else None) or None,
            tier=tier,
            tier_label=tier_label,
            tier_confidence=tier_confidence,
            tier_basis=tier_basis,
            role_label=role_label,
            pairing_id=pairing_id,
            pair_relation=pair_relation,
            metric=metric,
            scope_note=scope_note,
            dn=(node.dn if node else "") or None,
            spn=(node.spns[0] if node and node.spns else None),
        ),
        qualifier,
    )


#: Entity types of directory objects that are not principals and are named as
#: the directory names them (never humanised as an account).
_DIRECTORY_OBJECT_TYPES: frozenset[str] = frozenset({TYPE_GPO, TYPE_OU, TYPE_CONTAINER})


def _directory_object_entity(
    node: _ResolvedNode,
    text: str,
    *,
    role: str,
    role_label: str | None,
    pairing_id: str | None,
    pair_relation: str | None,
) -> AffectedAssetEntity:
    """A Group Policy object, OU or container as one entity.

    A Group Policy object keeps its display name as identifier (the existing
    join key). An OU or a container is identified by its distinguished name,
    the one name that is unique (``CN=User`` exists under every policy), and
    displayed by its own relative name.
    """
    name = node.name or _strip_realm(text)
    identifier = name if node.kind == TYPE_GPO else (node.dn or name)
    return AffectedAssetEntity(
        type=node.kind,
        identifier=identifier,
        display=name,
        role=role,
        node_id=node.node_id or None,
        role_label=role_label,
        pairing_id=pairing_id,
        pair_relation=pair_relation,
        dn=node.dn or None,
    )


def _typed_object_entity(
    text: str,
    entity_type: str,
    *,
    role: str,
    index: AssetIndex | None,
    role_label: str | None,
    pairing_id: str | None,
    pair_relation: str | None,
) -> AffectedAssetEntity | None:
    """The entity of a non-principal object whose type the graph already states.

    The index resolves it when it can (to carry the node id, DN and host); an
    unresolved name keeps the stated type with the name as given.
    """
    bare = _strip_realm(text).strip()
    if entity_type in _DIRECTORY_OBJECT_TYPES:
        node = index.lookup_object(text, kinds=(entity_type,)) if index is not None else None
        if node is None and index is not None:
            candidate = index.lookup(text)
            node = candidate if candidate is not None and candidate.kind == entity_type else None
        if node is None:
            node = _ResolvedNode(kind=entity_type, name=deshout_display_label(bare) or bare)
        return _directory_object_entity(
            node, text, role=role, role_label=role_label,
            pairing_id=pairing_id, pair_relation=pair_relation,
        )
    if entity_type == TYPE_CA:
        authority = index.lookup_authority(text, bare) if index is not None else None
        entity = _authority_entity(
            authority.name if authority else bare,
            authority.object_id if authority else "",
            index=index,
            role_label=role_label,
        )
        return replace(entity, role=role, pairing_id=pairing_id, pair_relation=pair_relation)
    if entity_type == TYPE_TEMPLATE:
        identifier, display, node_id = _resolve_template_fields(text, index)
        return AffectedAssetEntity(
            type=TYPE_TEMPLATE,
            identifier=identifier,
            display=display,
            role=role,
            node_id=node_id or None,
            role_label=role_label,
            pairing_id=pairing_id,
            pair_relation=pair_relation,
        )
    if entity_type == TYPE_DOMAIN:
        entity = _domain_entity(text.rstrip(".").lower(), role_label=role_label, pairing_id=pairing_id)
        return replace(entity, role=role, pair_relation=pair_relation)
    return None


def _domain_entity(
    domain: str, *, role_label: str | None = None, pairing_id: str | None = None
) -> AffectedAssetEntity:
    name = str(domain or "").strip()
    return AffectedAssetEntity(
        type=TYPE_DOMAIN,
        identifier=name,
        display=name,
        role=ROLE_AFFECTED,
        role_label=role_label or None,
        pairing_id=pairing_id or None,
    )


def _qualified_entity(
    entity: AffectedAssetEntity, qualifier: str
) -> AffectedAssetEntity:
    """Return *entity* with the affected part of the principal in its display.

    The identifier stays the bare join key (sAMAccountName / FQDN) so the
    platform can still correlate the entity to its asset row, while the display
    names what actually has to be fixed — ``jdoe · description``.
    """
    detail = str(qualifier or "").strip()
    if not detail:
        return entity
    return replace(entity, display=format_account_display(entity.display, detail))


def _source_principals(details: Mapping[str, Any]) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for key in (
        "from",
        "source",
        "source_user",
        "source_username",
        "user",
        "username",
        "credential_username",
    ):
        for value in _extract_strings(details.get(key)):
            token = _norm_key(value)
            if token and token not in seen:
                seen.add(token)
                names.append(value)
    return names


def _target_principals(details: Mapping[str, Any], *, drop_breaker: bool) -> list[str]:
    raw: list[str] = []
    for key in ("to", "target", "target_user", "target_username", "target_host"):
        raw.extend(_extract_strings(details.get(key)))
    if drop_breaker:
        raw = _drop_direct_domain_breaker_assets(raw)
    out: list[str] = []
    seen: set[str] = set()
    for value in raw:
        token = _norm_key(value)
        if token and token not in seen:
            seen.add(token)
            out.append(value)
    return out


def _edge_principals(
    details: Mapping[str, Any],
    relation_aliases: set[str],
) -> tuple[list[str], list[str]]:
    """Return ``(sources, targets)`` from matching attack-graph edges.

    Targets that are direct domain breakers (Domain Admins / krbtgt / a DC) are
    dropped — they are where the escalation lands, not what the finding affects.
    """
    edges = details.get("attack_graph_edges")
    if not isinstance(edges, list):
        return [], []
    sources: list[str] = []
    targets: list[str] = []
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        relation = _norm_key(edge.get("relation")).replace(" ", "")
        if relation_aliases and relation and relation not in relation_aliases:
            continue
        for value in _extract_strings(edge.get("source")) + _extract_strings(
            edge.get("from")
        ):
            sources.append(value)
        for value in _extract_strings(edge.get("target")) + _extract_strings(
            edge.get("to")
        ):
            if not _is_direct_domain_breaker_asset(value):
                targets.append(value)
    return sources, targets


def _edge_endpoint_kinds(details: Mapping[str, Any]) -> dict[str, str]:
    """The graph node kind of each edge endpoint a finding's edges record.

    A finding's ``attack_graph_edges`` (and a step's notes) carry the kind of
    the node at each end (``source_kind`` / ``target_kind``: ``GPO``, ``OU``,
    ``Container``, ``User`` ...), stamped from the graph. Keyed by the endpoint
    label, as written and without its realm, so the resolver types an object
    from the directory's own answer even when the index cannot resolve its name.
    """
    out: dict[str, str] = {}
    edges = details.get("attack_graph_edges")
    if not isinstance(edges, list):
        return out
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
        for end, label_keys in (("source", ("source", "from")), ("target", ("target", "to"))):
            kind = str(edge.get(f"{end}_kind") or notes.get(f"{end}_kind") or "").strip()
            if not kind:
                continue
            for key in label_keys:
                for label in _extract_strings(edge.get(key)):
                    for token in (_norm_key(label), _norm_key(_strip_realm(label))):
                        if token:
                            out.setdefault(token, kind)
    return out


def _endpoint_kind(kinds: Mapping[str, str], name: str) -> str:
    """The recorded graph kind of one endpoint label, or ``""``."""
    return kinds.get(_norm_key(name)) or kinds.get(_norm_key(_strip_realm(name))) or ""


def _edge_pairs(
    details: Mapping[str, Any],
    relation_aliases: set[str],
) -> list[tuple[list[str], list[str], str, dict[str, Any] | None]]:
    """Return per-edge ``(sources, targets, relation)`` tuples from matching edges.

    PAIRING findings (HasSession, ForceChangePassword, shadow-creds, LAPS, gMSA,
    RBCD, NTLMv1-relay) must preserve WHO can do WHAT to WHOM — so the builder
    keeps each edge's source(s) and target(s) together (one pair per edge) rather
    than flattening them into two unrelated lists. Breaker targets are dropped on
    the same rule as :func:`_edge_principals`, so the two stay consistent.

    The RAW edge relation travels with each pair so a grouped multi-relation
    finding (``excessive_cross_tier_rights``) can surface the specific right per
    pair; single-relation PAIRING findings ignore it.

    The fourth element is the full reach view of a controlled Group Policy
    object (``gpo_reach`` on the edge entry, stamped by the finding sync from
    the GPO node's reach summary), or ``None`` for any other target.
    """
    edges = details.get("attack_graph_edges")
    if not isinstance(edges, list):
        return []
    pairs: list[tuple[list[str], list[str], str, dict[str, Any] | None]] = []
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        relation = _norm_key(edge.get("relation")).replace(" ", "")
        if relation_aliases and relation and relation not in relation_aliases:
            continue
        srcs = _extract_strings(edge.get("source")) + _extract_strings(edge.get("from"))
        tgts = [
            value
            for value in (
                _extract_strings(edge.get("target")) + _extract_strings(edge.get("to"))
            )
            if not _is_direct_domain_breaker_asset(value)
        ]
        if srcs or tgts:
            pairs.append(
                (
                    srcs,
                    tgts,
                    str(edge.get("relation") or ""),
                    reach_view_from_details(edge),
                )
            )
    return pairs


#: Edge-source labels that name the SCANNER, not a client principal. A CVE or
#: posture edge whose source is the assessment itself has nobody to list under
#: "who can exploit it".
_SCANNER_SOURCE_TOKENS: frozenset[str] = frozenset({"adscan"})


def _edge_source_entities(
    view: Mapping[str, Any],
    *,
    aliases: set[str],
    rule: Any,
    index: AssetIndex | None,
    domain_hint: str,
    role_label: str | None,
) -> list[AffectedAssetEntity]:
    """Return the SOURCE principals of a finding's attack-graph edges.

    Only for a rule that declares client principals as its source
    (``SourceMode.PRINCIPALS``); a scanner-sourced edge contributes nothing.
    """
    from adscan_internal.services.affected_asset_rules import (  # noqa: PLC0415
        SourceMode,
    )

    if getattr(rule, "source", None) is not SourceMode.PRINCIPALS:
        return []
    sources, _targets = _edge_principals(view, aliases)
    endpoint_kinds = _edge_endpoint_kinds(view)
    out: list[AffectedAssetEntity] = []
    vectors: list[AffectedAssetEntity] = []
    for name in sources:
        if _norm_key(_strip_realm(name)) in _SCANNER_SOURCE_TOKENS:
            continue
        if is_unauthenticated_entry_label(name):
            # The step starts from the synthetic ``Unauthenticated`` entry (AS-REP
            # roasting, with network access alone): who can exploit it is anyone
            # holding no account, stated as the access vector, never as an account.
            vectors.append(_unauthenticated_entry_vector_entity(name))
            continue
        entity = _entity_for_principal(
            name,
            role=ROLE_SOURCE,
            index=index,
            domain_hint=domain_hint,
            role_label=role_label or "",
            kind_hint=_endpoint_kind(endpoint_kinds, name),
        )
        if entity is not None:
            out.append(entity)
    if vectors:
        # No account at all subsumes "any account that can sign in": a broad
        # built-in identity (the ones that carry a ``scope_note``) is dropped so
        # the finding names its widest exposure once.
        out = [entity for entity in out if not entity.scope_note]
        return _dedupe(vectors) + out
    return out


def _unauthenticated_entry_vector_entity(label: str) -> AffectedAssetEntity:
    """The access-vector entity for a step sourced at a synthetic entry node."""
    from adscan_core.reporting.unauthenticated_reach import (  # noqa: PLC0415
        reached_via_from_entry_label,
        unauthenticated_vector_display,
    )

    reached_via = reached_via_from_entry_label(label)
    return AffectedAssetEntity(
        type=TYPE_ACCESS_VECTOR,
        identifier=f"unauthenticated-{reached_via}",
        display=unauthenticated_vector_display(reached_via),
        role=ROLE_SOURCE,
    )


#: ``vulnerable_resources`` kinds that name a principal rather than an ADCS object.
_ADCS_PRINCIPAL_RESOURCE_KINDS: frozenset[str] = frozenset({"user", "computer", "group"})


def _adcs_edge_target_split(
    view: Mapping[str, Any],
    aliases: set[str],
    index: AssetIndex | None,
) -> tuple[list[str], list[str]]:
    """Split ADCS edge targets into ``(principals, objects)``.

    A target is a PRINCIPAL when the edge's own ``vulnerable_resources`` lists it
    with a principal ``kind`` (``User`` / ``Computer`` / ``Group``, the puppet of
    ESC9/ESC10/ESC14), or when the directory resolves it to a principal and not
    to a certificate template. Everything else is the abused OBJECT (a template
    or a CA). Direct domain breakers are dropped on the shared rule of
    :func:`_edge_principals`.
    """
    edges = view.get("attack_graph_edges")
    if not isinstance(edges, list):
        return [], []
    principals: list[str] = []
    objects: list[str] = []
    seen: set[str] = set()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        relation = _norm_key(edge.get("relation")).replace(" ", "")
        if aliases and relation and relation not in aliases:
            continue
        notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
        principal_names: set[str] = set()
        resources = notes.get("vulnerable_resources") if notes else None
        if isinstance(resources, list):
            for entry in resources:
                if not isinstance(entry, dict):
                    continue
                kind = str(entry.get("kind") or "").strip().lower()
                if kind in _ADCS_PRINCIPAL_RESOURCE_KINDS:
                    principal_names.add(_norm_key(_strip_realm(str(entry.get("name") or ""))))
        for value in _extract_strings(edge.get("target")) + _extract_strings(
            edge.get("to")
        ):
            if _is_direct_domain_breaker_asset(value):
                continue
            token = _norm_key(_strip_realm(value))
            if not token or token in seen:
                continue
            seen.add(token)
            is_principal = token in principal_names
            if not is_principal and index is not None:
                is_principal = (
                    index.lookup(value) is not None
                    and index.lookup_template(value) is None
                )
            (principals if is_principal else objects).append(value)
    return principals, objects


def _prefer_precise_share_entities(
    entities: Iterable[AffectedAssetEntity],
) -> list[AffectedAssetEntity]:
    """Drop bare-share entities once the exact secret-bearing files are known.

    Mirrors :func:`affected_assets.prefer_precise_share_locators` on the typed
    side, so the platform and the PDF list the same shares.
    """
    values = list(entities)
    # A file found on a share is an artifact carrying its ``location``.
    if not any(entity.type == TYPE_ARTIFACT and entity.location for entity in values):
        return values
    return [entity for entity in values if entity.type != TYPE_SHARE]


def _dedupe(entities: Iterable[AffectedAssetEntity]) -> list[AffectedAssetEntity]:
    out: list[AffectedAssetEntity] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    for entity in entities:
        # ``pairing_id`` is part of the key so a host that holds TWO sessions
        # (one edge pair each) keeps a copy per pair — collapsing them would lose
        # the per-pair "user @ host" linkage. A non-paired asset has pairing_id
        # ``None`` and dedupes exactly as before.
        # ``location`` too: the same certificate template on two authorities is
        # two instances (``template on CA``), each with its own state.
        key = (
            entity.type,
            _norm_key(entity.identifier),
            entity.role,
            entity.pairing_id or "",
            _norm_key(entity.location),
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(entity)
    return out


def _resolve_template_fields(
    name: str, index: AssetIndex | None
) -> tuple[str, str, str]:
    """Return ``(identifier, display, node_id)`` for a certificate template name.

    A template reaches a finding under either of two names: its localized
    ``displayName`` (the edge target / template node label) or its English ``cn``
    (what the flat extractor resolves from the path). Both are looked up against
    the template index so either resolves to the SAME template, which is what
    lets the two be collapsed into one entity. The DISPLAY is always the LOCALIZED
    displayName (de-shouted, never anglicized); the IDENTIFIER is the CN when
    known (the real attribute a remediation DN references), so two genuinely
    distinct templates keep distinct identifiers and never collapse.
    """
    bare = _strip_realm(str(name or "").strip())
    template = index.lookup_template(name, bare) if index is not None else None
    if template is not None:
        localized = template.label or bare
        return (
            template.cn or localized,
            _template_display_name(localized, template.cn),
            template.object_id,
        )
    return bare or str(name or "").strip(), deshout_display_label(bare), ""


def _template_display_name(label: str, cn: str) -> str:
    """A certificate template's name in the directory's own casing.

    The graph stores the template's display name upper-cased. A multi-word name
    is restored by :func:`deshout_display_label`. A single-word name it leaves
    alone, so ``USER`` and ``COMPUTER`` printed shouting beside ``Web Server``:

    * when the display name is the common name in another case (``USER`` and
      ``User``, ``ESC1`` and ``ESC1``), the common name is the directory's own
      spelling and is used as it is;
    * otherwise a single all-capitals word of letters is cased like every word
      of a multi-word name (``COMPUTER`` reads ``Computer``). A name carrying a
      digit or a symbol is an identifier and stays as stored.

    Never a translation: only the case changes.
    """
    text = str(label or "").strip()
    common = str(cn or "").strip()
    if common and common.casefold() == text.casefold():
        return common
    restored = deshout_display_label(text)
    if restored == text and text.isupper() and text.isalpha() and len(text) > 1:
        return text[:1] + text[1:].lower()
    return restored


# --------------------------------------------------------------------------- #
# Roasting crack-status                                                         #
# --------------------------------------------------------------------------- #


def crack_status_from_step_status(status: Any) -> str:
    """Map an attack-graph edge STEP status to a per-account crack status.

    Exposure-Validation honest, three states: a proven recovery
    (``success``/``succeeded``) → :data:`CRACK_STATUS_CRACKED`; a tried-but-failed
    pass (``attempted``/``failed``/``error``) → :data:`CRACK_STATUS_ATTEMPTED`;
    anything else (``discovered``/``theoretical``/empty) → :data:`CRACK_STATUS_EXPOSED`
    — roastable, never attempted. Never a bare literal: keyed on the step-status
    token SSOTs above.
    """
    token = str(status or "").strip().lower()
    if token in _CRACKED_STEP_STATUSES:
        return CRACK_STATUS_CRACKED
    if token in _ATTEMPTED_STEP_STATUSES:
        return CRACK_STATUS_ATTEMPTED
    return CRACK_STATUS_EXPOSED


def _max_crack_status(current: str, candidate: str) -> str:
    """Return the more-advanced of two crack statuses (CRACKED > attempted > exposed).

    One account can arrive on several edges (a ``discovered`` roastable edge AND a
    later ``success`` crack edge); the account's badge is the strongest proof seen.
    """
    rank_current = _CRACK_STATUS_SORT_RANK.get(current, 99)
    rank_candidate = _CRACK_STATUS_SORT_RANK.get(candidate, 99)
    return current if rank_current <= rank_candidate else candidate


def _roasting_affected_entities(
    view: Mapping[str, Any],
    *,
    aliases: set[str],
    index: AssetIndex | None,
    domain_hint: str,
    target_label: str | None,
    rule: Any,
) -> list[AffectedAssetEntity]:
    """Return the roastable-account entities of a roasting finding, CRACKED first.

    Unlike the generic target overlay, a roasting finding KEEPS a direct
    domain-breaker target (``administrator``, RID 500): the account whose ticket
    was CRACKED is the single most valuable result and must be surfaced, not
    dropped as "where the escalation lands". Each account carries a per-account
    :attr:`AffectedAssetEntity.crack_status` derived from its edge STEP status,
    and the accounts are ordered CRACKED → attempted → exposed so the proven
    recovery leads.

    Accounts are read from the finding's attack-graph edges (the per-account STEP
    status lives on the edge), then the flat ``to``/``target`` detail keys and any
    per-principal account records as EXPOSED fallbacks. The same account on two
    edges collapses to one entity carrying its strongest crack status.
    """
    best_status: dict[str, str] = {}
    first_name: dict[str, str] = {}
    order: list[str] = []

    def _consider(name: Any, status_token: Any) -> None:
        text = str(name or "").strip()
        if not text or _norm_key(text) in _PLACEHOLDER_TOKENS:
            return
        crack = crack_status_from_step_status(status_token)
        key = _norm_key(_strip_realm(text))
        if not key:
            return
        if key not in best_status:
            best_status[key] = crack
            first_name[key] = text
            order.append(key)
        else:
            best_status[key] = _max_crack_status(best_status[key], crack)

    edges = view.get("attack_graph_edges")
    if isinstance(edges, list):
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            relation = _norm_key(edge.get("relation")).replace(" ", "")
            if aliases and relation and relation not in aliases:
                continue
            status_token = edge.get("status")
            for value in _extract_strings(edge.get("target")) + _extract_strings(
                edge.get("to")
            ):
                _consider(value, status_token)

    # Flat detail keys + per-principal account records — roastable accounts a
    # detector recorded without an edge carry no per-account status, so they
    # default to EXPOSED unless an edge already proved a stronger outcome.
    for value in _target_principals(view, drop_breaker=False):
        _consider(value, "")
    for name, _sid, _qualifier in iter_account_records(view, rule=rule):
        _consider(name, "")

    entities: list[AffectedAssetEntity] = []
    for key in order:
        entity = _entity_for_principal(
            first_name[key],
            role=ROLE_TARGET,
            index=index,
            domain_hint=domain_hint,
            role_label=target_label,
        )
        if entity is not None:
            entities.append(replace(entity, crack_status=best_status[key]))
    entities.sort(
        key=lambda item: _CRACK_STATUS_SORT_RANK.get(item.crack_status or "", 99)
    )
    return entities


# --------------------------------------------------------------------------- #
# Directory-attribute secret: did the leaked value authenticate as this object? #
# --------------------------------------------------------------------------- #

#: The leaked value AUTHENTICATED as this object.
SECRET_STATUS_AUTHENTICATED = "authenticated"
#: The leaked value did NOT authenticate as this object. Honest and
#: deliberately not "stale": the run proved a refusal, not a reason for it.
SECRET_STATUS_UNPROVEN = "unproven"

#: The description-secret alias family: one weakness, three producers. Every
#: one of them writes a per-record ``verified`` boolean, which is the flag this
#: rendering reads.
_ATTRIBUTE_SECRET_FINDING_KEYS: frozenset[str] = frozenset(
    {
        "credential_in_ldap_attribute",
        "ldap_user_description_password_leak",
        "user_description_credential_leak",
    }
)

#: Record containers those producers write their per-account rows under.
_ATTRIBUTE_SECRET_CONTAINERS: tuple[str, ...] = ("findings", "samples")

#: Proven first: an account the value opens is what the client acts on.
_SECRET_STATUS_SORT_RANK: dict[str, int] = {
    SECRET_STATUS_AUTHENTICATED: 0,
    SECRET_STATUS_UNPROVEN: 1,
}


def _attribute_secret_status_by_principal(view: Mapping[str, Any]) -> dict[str, str]:
    """Map each named principal to whether the leaked value opened it.

    Returns ``{}`` unless the finding carries BOTH states, which is the case
    the per-row flag exists for. While every row shares one state the finding's
    own key and severity carry the distinction and nothing is misrepresented;
    the moment a promoted proof and an unproven observation sit in one record
    (which the cross-attribution promotion makes happen by construction) a
    single high finding would otherwise list proven and unproven accounts
    indistinguishably.
    """
    status: dict[str, str] = {}
    for container in _ATTRIBUTE_SECRET_CONTAINERS:
        rows = view.get(container)
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            name = ""
            for key in ("samaccountname", "username", "name"):
                value = row.get(key)
                if _is_non_empty_string(value):
                    name = _norm_key(_strip_realm(str(value)))
                    break
            if not name:
                continue
            verified = row.get("verified")
            if not isinstance(verified, bool):
                # A row that never recorded the flag says nothing either way,
                # and inventing a state for it would be the whole defect.
                continue
            token = (
                SECRET_STATUS_AUTHENTICATED if verified else SECRET_STATUS_UNPROVEN
            )
            current = status.get(name)
            if current is None or _SECRET_STATUS_SORT_RANK.get(
                token, 9
            ) < _SECRET_STATUS_SORT_RANK.get(current, 9):
                status[name] = token
    if len(set(status.values())) < 2:
        return {}
    return status


#: The row-level ``verification`` value a producer writes when the scan policy
#: forbade the sign-in that would test the harvested value
#: (``scan_policy_enforcement.HARVESTED_SECRET_NOT_VERIFIED_BY_POLICY``; a unit
#: test locks the two together).
_VERIFICATION_NOT_TRIED_BY_POLICY = "not_verified_scan_policy"
#: What the affected account says when its value was never tried. Rendered as
#: the entity's ``scope_note`` on every surface (both reports and the web).
POLICY_UNTRIED_SECRET_NOTE = gettext_noop(
    "value never tried, because the scan policy excludes signing in with harvested values"
)


def _policy_untried_principals(view: Mapping[str, Any]) -> set[str]:
    """Principals whose leaked value the scan policy kept ADscan from trying."""
    names: set[str] = set()
    for container in _ATTRIBUTE_SECRET_CONTAINERS:
        rows = view.get(container)
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            if str(row.get("verification") or "") != _VERIFICATION_NOT_TRIED_BY_POLICY:
                continue
            for key in ("samaccountname", "username", "name"):
                value = row.get(key)
                if _is_non_empty_string(value):
                    names.add(_norm_key(_strip_realm(str(value))))
                    break
    return names


def _stamp_attribute_secret_status(
    entities: list[AffectedAssetEntity], view: Mapping[str, Any]
) -> list[AffectedAssetEntity]:
    """Stamp the per-row authentication state, proven rows first.

    A row whose value the scan policy kept from being tried says so on the
    account (:data:`POLICY_UNTRIED_SECRET_NOTE`), so the finding never reads as
    if the value had been tested.
    """
    untried = _policy_untried_principals(view)
    if untried:
        entities = [
            replace(entity, scope_note=entity.scope_note or gettext(POLICY_UNTRIED_SECRET_NOTE))
            if (
                _norm_key(_strip_realm(entity.identifier)) in untried
                or _norm_key(_strip_realm(entity.display)) in untried
            )
            else entity
            for entity in entities
        ]
    status = _attribute_secret_status_by_principal(view)
    if not status:
        return entities
    stamped: list[AffectedAssetEntity] = []
    for entity in entities:
        token = status.get(_norm_key(_strip_realm(entity.identifier))) or status.get(
            _norm_key(_strip_realm(entity.display))
        )
        stamped.append(replace(entity, secret_status=token) if token else entity)
    stamped.sort(
        key=lambda item: _SECRET_STATUS_SORT_RANK.get(item.secret_status or "", 9)
    )
    return stamped


# --------------------------------------------------------------------------- #
# Public composition                                                           #
# --------------------------------------------------------------------------- #


def _authority_entity(
    name: str,
    object_id: str,
    *,
    index: AssetIndex | None,
    host_hint: str = "",
    role_label: str | None = None,
) -> AffectedAssetEntity:
    """The certification-authority entity: its name, its object and its host.

    The CA's common name is the directory's own (``ESSOS-CA``), never de-shouted
    or anglicised. Its object id is its graph node's object id, so the web joins
    the entity to the node. ``fqdn`` is the host its service runs on, which is
    where a CA setting is changed; it comes from the CA object, or from the
    step's own record of the publishing authority when the CA was not collected.
    """
    authority = index.lookup_authority(object_id, name) if index is not None else None
    resolved_name = str(name or "").strip() or (authority.name if authority else "")
    resolved_id = str(object_id or "").strip() or (authority.object_id if authority else "")
    host = (authority.host if authority else "") or str(host_hint or "").strip()
    return AffectedAssetEntity(
        type=TYPE_CA,
        identifier=resolved_name or resolved_id,
        display=resolved_name or resolved_id,
        role=ROLE_AFFECTED,
        role_label=role_label or None,
        node_id=resolved_id or None,
        fqdn=host.lower() or None,
        dn=(authority.dn if authority else "") or None,
    )


def _finding_adcs_instances(view: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The AD CS step instances of a finding (template on authority), or ``[]``."""
    try:
        from adscan_core.reporting.adcs_step_instances import (  # noqa: PLC0415
            finding_step_instances,
        )

        return finding_step_instances(view)
    except Exception as exc:  # noqa: BLE001 - an instance never breaks the assets
        from adscan_core import telemetry  # noqa: PLC0415
        from adscan_core.rich_output import print_exception  # noqa: PLC0415

        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return []


def _templates_per_authority(
    entities: list[AffectedAssetEntity], details: Any
) -> list[AffectedAssetEntity]:
    """Name each certificate template WITH the authority that issues from it.

    One entity per template on each authority the finding's AD CS step
    instances record (``adcs_step_instances``), the authority as the
    template's ``location``, so "template on CA" is one unit wherever several
    authorities publish it, or two authorities publish templates of one name.
    A template no instance places on an authority is kept as it is. Every
    template entity reaches this seam (the builder's and the ones lifted from
    the flat extractor), so the pairing is made once.
    """
    if not any(entity.type == TYPE_TEMPLATE and not entity.location for entity in entities):
        return entities
    instances = _finding_adcs_instances(details if isinstance(details, Mapping) else {})
    if not instances:
        return entities
    from adscan_core.reporting.adcs_step_instances import (  # noqa: PLC0415
        template_authorities,
    )

    out: list[AffectedAssetEntity] = []
    for entity in entities:
        if entity.type != TYPE_TEMPLATE or entity.location:
            out.append(entity)
            continue
        authorities = template_authorities(
            instances, entity.identifier, entity.display, entity.node_id
        )
        if not authorities:
            out.append(entity)
            continue
        # The authority's name only: its host belongs to the CA entity, never
        # to the template (a host field would join the template to a computer).
        out.extend(replace(entity, location=authority["ca"]) for authority in authorities)
    return _dedupe(out)


def _share_location_entity(location: str) -> AffectedAssetEntity:
    """One share-borne location as the object it names.

    A locator that names a FILE (a UNC path below a share) is the file: an
    artifact, with the share that holds it as its ``location`` and the host as
    ``fqdn``. A bare share stays a share. Filing a file path as a share told the
    reader to act on a share named after a file.
    """
    text = str(location or "").strip()
    if not is_precise_share_locator(text):
        return AffectedAssetEntity(
            type=TYPE_SHARE, identifier=text, display=text, role=ROLE_AFFECTED
        )
    host, share = _unc_host_and_share(text)
    return AffectedAssetEntity(
        type=TYPE_ARTIFACT,
        identifier=text,
        display=text,
        role=ROLE_AFFECTED,
        fqdn=(host.lower() or None) if not _looks_like_ip(host) else None,
        ip=host if _looks_like_ip(host) else None,
        location=f"\\\\{host}\\{share}" if host and share else None,
    )


def _unc_host_and_share(path: str) -> tuple[str, str]:
    """``(host, share)`` of a UNC path; ``("", "")`` when it is not one."""
    text = str(path or "").strip().replace("/", "\\")
    if not text.startswith("\\\\"):
        return "", ""
    parts = [part for part in text[2:].split("\\") if part]
    if len(parts) < 3:
        # ``\\host\share`` with no file below it is the share itself.
        return "", ""
    return parts[0], parts[1]


def build_affected_asset_entities(
    finding_key: str,
    details: Any,
    *,
    domain_name: str | None = None,
    index: AssetIndex | None = None,
    relation_aliases: set[str] | None = None,
) -> list[AffectedAssetEntity]:
    """Return the typed, correlation-ready affected-asset entities for a finding.

    Driven by the finding-key :class:`AssetRule` (scope / source / target /
    extras). Pure: takes the finding details and an optional :class:`AssetIndex`
    (built once per workspace from the attack graph) and performs no I/O.

    The two finding types the owner distinguishes both flow through here:

    * ATTACK-STEP findings (ADCS, roasting, ACL, delegation, DCSync) → the FROM
      principal(s) as ``role="source"``, the TO principal(s)/resource(s) as
      ``role="target"``, plus the abused TEMPLATE(s) + CA for ADCS.
    * ISOLATED posture findings → the concrete affected hosts (IP + FQDN),
      affected accounts (sAMAccountName), or the domain object — by scope.
    """
    view = _details_view(details)
    rule = rule_for(finding_key)
    rep = rule.representation
    aliases = relation_aliases or set()
    entities: list[AffectedAssetEntity] = []
    domain_hint = str(domain_name or (index.domain if index is not None else "") or "")

    # Finding-specific client role labels (``holder`` / ``roastable-target`` …).
    affected_label = rule.role_label_for(ROLE_AFFECTED)
    source_label = rule.role_label_for(ROLE_SOURCE)
    target_label = rule.role_label_for(ROLE_TARGET)

    # ---- Roasting: roastable accounts, breakers KEPT, per-account crack status
    # A roasting finding (kerberoast / asreproast / timeroast) owns its own entity
    # list: it must INCLUDE the cracked account (``administrator``, a direct domain
    # breaker the generic target overlay would drop) and stamp a per-account
    # ``crack_status`` from each account's edge STEP status. CRACKED first.
    if finding_key in ROASTING_FINDING_KEYS:
        # Who can request the ticket (Authenticated Users for Kerberoasting,
        # Anonymous Logon for an AS-REP or Timeroast reachable without a
        # credential) is the edge SOURCE: one object, its reach in
        # ``scope_note``. It follows the roastable accounts so they lead.
        return _dedupe(
            _roasting_affected_entities(
                view,
                aliases=aliases,
                index=index,
                domain_hint=domain_hint,
                target_label=target_label,
                rule=rule,
            )
            + _edge_source_entities(
                view,
                aliases=aliases,
                rule=rule,
                index=index,
                domain_hint=domain_hint,
                role_label=source_label,
            )
            + _broadcasting_host_entities(
                view, rule=rule, index=index, domain_hint=domain_hint, role_label=affected_label
            )
        )

    # Per-asset measured value (staleness/age/obsolete-OS family). Resolved once
    # from the finding key; ``("", "")`` for every other finding, so its assets
    # carry no metric. Only the AFFECTED record loops below (the staleness
    # findings are record-based / HOST_SCOPED or PER_PRINCIPAL) pass it through.
    metric_kind, metric_label = metric_kind_for_finding(finding_key)

    # ---- Scope-driven isolated-vulnerability entities -----------------------
    if rule.scope is Scope.DOMAIN_WIDE:
        if domain_name:
            entities.append(_domain_entity(domain_name, role_label=affected_label))
    elif rule.scope is Scope.DC_SCOPED:
        # The DC answered for the control. Resolve the domain's DC host(s) to
        # IP + FQDN; fall back to the domain object when no DC resolves.
        dc_nodes = list(index.dc_nodes) if index is not None else []
        for node in dc_nodes:
            tier, tier_label = _tier_fields(node.tier)
            tier_confidence, tier_basis = _tier_basis_fields(node)
            entities.append(
                AffectedAssetEntity(
                    type=TYPE_COMPUTER,
                    identifier=node.fqdn or node.samaccountname,
                    display=format_host_display(
                        fqdn=node.fqdn, ip=node.ip, fallback=node.samaccountname
                    ),
                    role=ROLE_AFFECTED,
                    sid=node.sid or None,
                    ip=node.ip or None,
                    fqdn=node.fqdn or None,
                    node_id=node.node_id or None,
                    tier=tier,
                    tier_label=tier_label,
                    tier_confidence=tier_confidence,
                    tier_basis=tier_basis,
                    role_label=affected_label or None,
                )
            )
        if not entities and domain_name:
            entities.append(_domain_entity(domain_name, role_label=affected_label))
    elif rule.scope is Scope.HOST_SCOPED:
        for sam, sid, qualifier in iter_account_records(view, rule=rule):
            entity = _entity_for_principal(
                sam,
                role=ROLE_AFFECTED,
                index=index,
                sid_hint=sid,
                forced_type=rule.record_entity_type,
                qualifier=qualifier,
                domain_hint=domain_hint,
                role_label=affected_label,
                metric_kind=metric_kind,
                metric_label=metric_label,
            )
            if entity is not None:
                entities.append(entity)
        if not entities and domain_name:
            # A host-scoped finding that persisted no concrete host still names
            # the domain so the platform shows something, never "no assets".
            entities.append(_domain_entity(domain_name, role_label=affected_label))

    # ---- Per-principal record list (coercion host lists, etc.) --------------
    # A per-principal finding may carry its own record list — the coercion probes
    # record the hosts that answered while the same finding can arrive from an
    # attack-graph edge. The flat extractor reads those records whatever the
    # scope, so reading them here too keeps the PDF and the platform aligned.
    if rule.scope is Scope.PER_PRINCIPAL:
        for name, sid, qualifier in iter_account_records(view, rule=rule):
            entity = _entity_for_principal(
                name,
                role=ROLE_AFFECTED,
                index=index,
                sid_hint=sid,
                forced_type=rule.record_entity_type,
                qualifier=qualifier,
                domain_hint=domain_hint,
                role_label=affected_label,
                metric_kind=metric_kind,
                metric_label=metric_label,
            )
            if entity is not None:
                entities.append(entity)

    # ---- Representation-driven SOURCE / TARGET principals -------------------
    # The declarative :class:`Representation` decides whether this finding
    # surfaces its source principal(s), its target object(s), or both, and
    # whether per-edge pairs are preserved — decoupled from the legacy read-modes
    # (which still drive the flat extractor). For ADCS the edge/detail TARGET is
    # the abused template, surfaced as a typed TEMPLATE entity, so target-
    # principal extraction is suppressed to avoid a template leaking in as a user.
    # An AD CS finding: its edge target is a PKI object or the principal the
    # escalation lands on, never a plain account to list from the target keys.
    is_adcs = Extra.TEMPLATES in rule.extras or Extra.CA in rule.extras
    # A finding whose weakness is a setting of the certification authority
    # itself (ESC6, ESC8, ESC11) has no template to correct.
    ca_setting = is_ca_setting_finding(finding_key)
    # Targets are represented by the scope base for an isolated finding (the
    # domain for DCSync, the host list for a posture finding), so the target
    # overlay reads to/target keys only for PER_PRINCIPAL findings.
    wants_target_overlay = (
        rep.wants_target and rule.scope is Scope.PER_PRINCIPAL and not is_adcs
    )
    drop_breaker = rule.target is TargetMode.DROP_BREAKER

    # The graph kind of each edge endpoint (a GPO, an OU, a container ...), so an
    # object whose name the index does not resolve is still typed as what it is.
    endpoint_kinds = _edge_endpoint_kinds(view)

    pairs_emitted = False
    if rep is Representation.PAIRING:
        # Preserve who-can-do-what-to-whom: each edge becomes one pair sharing a
        # ``pairing_id``, so the renderer can show ``user @ host`` instead of two
        # flat lists. The edges ARE the representation here, so the flat detail-key
        # reads below only fire as a fallback when no edge pair was found.
        for pair_index, (pair_sources, pair_targets, pair_rel, pair_reach) in enumerate(
            _edge_pairs(view, aliases)
        ):
            pairing_id = f"pair-{pair_index}"
            # For a grouped multi-relation finding, carry the specific right of
            # THIS pair (its client-safe business phrase) so the renderer shows
            # ``holder -> <right> -> object``. Single-relation PAIRING findings
            # leave it blank and keep the plain arrow.
            pair_relation = (
                business_relation_phrase(pair_rel)
                if rule.show_relation_in_pairing and pair_rel
                else ""
            )
            for name in pair_sources:
                entity = _entity_for_principal(
                    name,
                    role=ROLE_SOURCE,
                    index=index,
                    domain_hint=domain_hint,
                    role_label=source_label,
                    pairing_id=pairing_id,
                    pair_relation=pair_relation,
                    kind_hint=_endpoint_kind(endpoint_kinds, name),
                )
                if entity is not None:
                    entities.append(entity)
                    pairs_emitted = True
            if not is_adcs:
                for name in pair_targets:
                    entity = _entity_for_principal(
                        name,
                        role=ROLE_TARGET,
                        index=index,
                        domain_hint=domain_hint,
                        role_label=target_label,
                        pairing_id=pairing_id,
                        pair_relation=pair_relation,
                        kind_hint=_endpoint_kind(endpoint_kinds, name),
                    )
                    if entity is not None and pair_reach is not None:
                        # A controlled Group Policy object: carry its full reach
                        # (counts and link sites, never a computer list) so every
                        # surface states how many computers the right reaches.
                        entity = replace(entity, gpo_reach=pair_reach)
                    if entity is not None:
                        entities.append(entity)
                        pairs_emitted = True

    # Flat (unpaired) source/target reads — for BOTH / SOURCE_ONLY / TARGET_ONLY,
    # and the detail-key fallback for a PAIRING finding that carried no edges. For
    # PAIRING the attack-graph edges are consumed as pairs above, so they are NOT
    # re-read flat here (that would duplicate the paired entity without its pair).
    if rep is not Representation.PAIRING or not pairs_emitted:
        include_edges = rep is not Representation.PAIRING
        sources: list[str] = []
        targets: list[str] = []
        if rep.wants_source:
            sources.extend(_source_principals(view))
            if include_edges:
                edge_sources, _ = _edge_principals(view, aliases)
                sources.extend(edge_sources)
        if wants_target_overlay:
            targets.extend(_target_principals(view, drop_breaker=drop_breaker))
            if include_edges:
                _, edge_targets = _edge_principals(view, aliases)
                targets.extend(edge_targets)

        for name in sources:
            entity = _entity_for_principal(
                name,
                role=ROLE_SOURCE,
                index=index,
                domain_hint=domain_hint,
                role_label=source_label,
                kind_hint=_endpoint_kind(endpoint_kinds, name),
            )
            if entity is not None:
                entities.append(entity)
        for name in targets:
            entity = _entity_for_principal(
                name,
                role=ROLE_TARGET,
                index=index,
                domain_hint=domain_hint,
                role_label=target_label,
                kind_hint=_endpoint_kind(endpoint_kinds, name),
            )
            if entity is not None:
                entities.append(entity)

    # ---- ADCS: the principal an ESC exposes ---------------------------------
    # An ADCS edge TARGET is either the abused OBJECT (a template, a CA) or the
    # PRINCIPAL the escalation lands on: the ESC14 account whose weak
    # ``altSecurityIdentities`` mapping is written, the ESC9/ESC10 account
    # whose identity is borrowed. The principal is what the finding exposes, so
    # it is a TARGET entity, never a template. The edge's own
    # ``vulnerable_resources[].kind`` and the directory decide which is which.
    adcs_principal_targets: set[str] = set()
    if is_adcs:
        principal_targets, _object_targets = _adcs_edge_target_split(
            view, aliases, index
        )
        for name in principal_targets:
            entity = _entity_for_principal(
                name,
                role=ROLE_TARGET,
                index=index,
                domain_hint=domain_hint,
                role_label=target_label,
            )
            if entity is not None:
                entities.append(entity)
                adcs_principal_targets.add(_norm_key(_strip_realm(name)))

    # ---- Who can exploit it, for an object-centric attack step ---------------
    # A TARGET_ONLY finding backed by attack-graph edges (the CA-flag ESCs,
    # unconstrained delegation) still has someone who can carry the step out:
    # the edge SOURCE. It is surfaced as the ONE principal the edge names; a
    # broad built-in source (Authenticated Users) stays one object with its
    # reach in ``scope_note``, never a list of members.
    if (
        rep is Representation.TARGET_ONLY
        and rule.scope is Scope.PER_PRINCIPAL
        and not any(entity.role == ROLE_SOURCE for entity in entities)
    ):
        entities.extend(
            _edge_source_entities(
                view,
                aliases=aliases,
                rule=rule,
                index=index,
                domain_hint=domain_hint,
                role_label=source_label,
            )
        )

    # ---- Typed extras (ADCS templates + CA, shares, artifacts) --------------
    # The certificate authority a finding lives in is recorded in the linked
    # edges' notes (an EnterpriseCA vulnerable_resource carrying its object id, or
    # a bare ``ca_name``), NOT at the finding's top level, so a top-level
    # ``extract_adcs_ca_names`` reading alone shows the CA nowhere for the
    # enrollment / ACL ESCs. Resolve it once from those notes
    # (``adcs_finding_locations.certificate_authorities``) and merge the legacy
    # top-level name. Every known CA name (lower) also fences the template
    # fallback below so a CA target is never mislabelled as a template.
    adcs_ca_entries: list[dict[str, str]] = certificate_authorities(
        view.get("attack_graph_edges") or ()
    )
    adcs_ca_lower: set[str] = {
        str(entry.get("name") or "").strip().lower()
        for entry in adcs_ca_entries
        if str(entry.get("name") or "").strip()
    }
    for name in extract_adcs_ca_names(view):
        if name.strip() and name.strip().lower() not in adcs_ca_lower:
            adcs_ca_entries.append({"name": name.strip()})
            adcs_ca_lower.add(name.strip().lower())
    # An edge TARGET the directory resolves to a certification authority is the
    # CA the finding lives in (the CA-level steps point straight at it).
    if Extra.CA in rule.extras:
        _, ca_object_targets = _adcs_edge_target_split(view, aliases, index)
        for target in ca_object_targets:
            authority = index.lookup_authority(target) if index is not None else None
            name = authority.name if authority is not None else ""
            if not name and Extra.TEMPLATES not in rule.extras:
                # The rule asks for the CA alone: its object target is the CA.
                name = _strip_realm(target).strip()
            if name and name.lower() not in adcs_ca_lower:
                adcs_ca_entries.append(
                    {"name": name, "object_id": authority.object_id if authority else ""}
                )
                adcs_ca_lower.add(name.lower())
    if Extra.TEMPLATES in rule.extras and not ca_setting:
        template_names = list(_adcs_template_names(view))
        if not template_names:
            # The ADCS edge TARGET is the abused template object (e.g.
            # ``ESC13@ESSOS.LOCAL``); when the details carry no explicit template
            # field, recover it from the edge target so the template still
            # surfaces. CA targets are handled by the CA extra below, and a
            # PRINCIPAL target (the ESC14 mapped account) is never a template.
            _, object_targets = _adcs_edge_target_split(view, aliases, index)
            ca_lower = adcs_ca_lower
            for target in object_targets:
                name = _strip_realm(target).strip()
                if (
                    name
                    and name.lower() not in ca_lower
                    and _norm_key(name) not in adcs_principal_targets
                ):
                    template_names.append(name)
        template_label = rule.role_label_for("template") or None
        for template in template_names:
            # Resolve the template to ONE identity (objectId + CN + localized
            # displayName), so the same template referenced here by its localized
            # label and by the flat extractor's English CN collapses to one entity.
            # Display is the localized name (de-shouted, never anglicized); the
            # identifier is the CN for remediation commands.
            identifier, display, node_id = _resolve_template_fields(template, index)
            entities.append(
                AffectedAssetEntity(
                    type=TYPE_TEMPLATE,
                    identifier=identifier,
                    display=display,
                    role=ROLE_AFFECTED,
                    role_label=template_label,
                    node_id=node_id or None,
                )
            )
    if Extra.CA in rule.extras:
        ca_label = rule.role_label_for("ca") or None
        for entry in adcs_ca_entries:
            name = str(entry.get("name") or "").strip()
            object_id = str(entry.get("object_id") or "").strip()
            identifier = name or object_id
            if not identifier:
                continue
            entities.append(
                _authority_entity(
                    name, object_id, index=index, host_hint=str(entry.get("host") or ""),
                    role_label=ca_label,
                )
            )
    if Extra.SHARE_PATH in rule.extras:
        for location in extract_share_locations(view):
            entities.append(_share_location_entity(location))
    if Extra.ARTIFACT in rule.extras:
        for key in ("artifact", "source_xml", "unc_path"):
            for value in _extract_strings(view.get(key)):
                entities.append(
                    AffectedAssetEntity(
                        type=TYPE_ARTIFACT,
                        identifier=value,
                        display=value,
                        role=ROLE_AFFECTED,
                    )
                )
    if Extra.PASSWORD_REDACTED in rule.extras:
        for key in ("password", "secret", "plaintext", "cleartext"):
            if _is_non_empty_string(view.get(key)) or note_has_recovered_secret(view, key):
                entities.append(
                    AffectedAssetEntity(
                        type=TYPE_CREDENTIAL,
                        identifier="recovered-credential",
                        display=gettext("Recovered credential (redacted)"),
                        role=ROLE_AFFECTED,
                    )
                )
                break
    if Extra.READ_SET in rule.extras:
        # The measured objects with effective READ access to the affected file —
        # WHO the client must remove from the share/NTFS ACL. Sourced ONLY from
        # the finding's measured ``details.read_set`` (the mxac/read-set SSOT);
        # never guessed. Each entry is ``{"sid", "label"}``; resolve the principal
        # through the asset index so a well-known SID still reads honestly.
        for entry in _read_set_records(view):
            sid = str(entry.get("sid") or "").strip()
            label = str(entry.get("label") or "").strip() or sid
            if not sid and not label:
                continue
            entity = _entity_for_principal(
                label or sid,
                role=ROLE_AFFECTED,
                index=index,
                sid_hint=sid or None,
                domain_hint=domain_hint,
            )
            if entity is not None:
                entities.append(entity)
    if Extra.NULL_SESSION_VECTOR in rule.extras:
        # The null/guest-session access VECTOR — surfaced ONLY when the finding
        # carries a PROVEN no-credential read (``unauthenticated_reachable`` + a
        # known ``reached_via``), never from a broad SID alone. It states the
        # exposure needs NO credential at the vulnerability level, so the client
        # remediates the null-session gate. An authenticated-only finding (no
        # ``unauthenticated_reachable``) never reaches here.
        if _view_is_unauthenticated_reachable(view):
            from adscan_core.reporting.unauthenticated_reach import (  # noqa: PLC0415
                unauthenticated_vector_display,
            )

            reached_via = str(view.get("reached_via") or "").strip()
            entities.append(
                AffectedAssetEntity(
                    type=TYPE_ACCESS_VECTOR,
                    identifier="unauthenticated-session",
                    display=unauthenticated_vector_display(reached_via),
                    role=ROLE_AFFECTED,
                )
            )

    entities.extend(
        _broadcasting_host_entities(
            view, rule=rule, index=index, domain_hint=domain_hint, role_label=affected_label
        )
    )

    if finding_key in _ATTRIBUTE_SECRET_FINDING_KEYS:
        return _stamp_attribute_secret_status(_dedupe(entities), view)
    return _dedupe(entities)


def _broadcasting_host_entities(
    view: Mapping[str, Any],
    *,
    rule: AssetRule,
    index: AssetIndex | None,
    domain_hint: str,
    role_label: str,
) -> list[AffectedAssetEntity]:
    """The hosts that broadcast the lookups broadcast poisoning answered.

    Read from :data:`BROADCASTING_HOSTS_DETAIL_KEY`, which the stamp fills from
    the domain's ``poisoning_coverage`` block, and resolved through the asset
    index (alias-aware, stamped tier). An address the inventory does not hold
    stays an address, never a guessed name. ``[]`` unless the rule asks for them.
    """
    if Extra.BROADCASTING_HOSTS not in rule.extras:
        return []
    out: list[AffectedAssetEntity] = []
    for address in _extract_strings(view.get(BROADCASTING_HOSTS_DETAIL_KEY)):
        entity = _entity_for_principal(
            address,
            role=ROLE_AFFECTED,
            index=index,
            domain_hint=domain_hint,
            role_label=role_label,
        )
        if entity is not None:
            out.append(entity)
    return out


def build_display_only_exposures(
    finding_key: str,
    details: Any,
    *,
    domain_name: str | None = None,
    index: AssetIndex | None = None,
    relation_aliases: set[str] | None = None,
) -> list[AffectedAssetEntity]:
    """Return the escalation landing points an attack step exposes, DISPLAY ONLY.

    The affected-asset entities drop an edge target that is a direct domain
    breaker (Domain Admins, Enterprise Admins, a domain controller): it is where
    the escalation lands, not the object the finding is about, and the severity
    overlay, the counts and the command resolvers must not see it. A reader still
    needs it under "What it exposes" (ESC1 exposes Domain Admins), so it is
    returned here and stamped under ``AFFECTED_ASSETS_DISPLAY_ONLY_KEY``, a key
    nothing that scores reads.

    Only for a finding whose rule declares client principals as its source (an
    attack step), and never for roasting (whose entities already keep a breaker
    account, as the roasted subject). Pure; no I/O.
    """
    from adscan_internal.services.affected_asset_rules import (  # noqa: PLC0415
        SourceMode,
    )

    if finding_key in ROASTING_FINDING_KEYS:
        return []
    rule = rule_for(finding_key)
    if rule.source is not SourceMode.PRINCIPALS:
        return []
    view = _details_view(details)
    edges = view.get("attack_graph_edges")
    if not isinstance(edges, list):
        return []
    aliases = relation_aliases or set()
    domain_hint = str(domain_name or (index.domain if index is not None else "") or "")
    out: list[AffectedAssetEntity] = []
    seen: set[str] = set()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        relation = _norm_key(edge.get("relation")).replace(" ", "")
        if aliases and relation and relation not in aliases:
            continue
        for value in _extract_strings(edge.get("target")) + _extract_strings(
            edge.get("to")
        ):
            if not _is_direct_domain_breaker_asset(value):
                continue
            token = _norm_key(_strip_realm(value))
            if not token or token in seen:
                continue
            seen.add(token)
            entity = _entity_for_principal(
                value, role=ROLE_TARGET, index=index, domain_hint=domain_hint
            )
            if entity is not None:
                out.append(entity)
    return out


def _read_set_records(details: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Return the measured read-set records on a finding's details.

    The measured objects with effective READ access to the affected file, from
    the mxac/read-set SSOT (``ShareCredentialProvenanceService``), carried as
    ``details.read_set`` — a list of ``{"sid", "label"}``. Never fabricated.
    """
    raw = details.get("read_set")
    if not isinstance(raw, list):
        return []
    return [entry for entry in raw if isinstance(entry, Mapping)]


def _view_is_unauthenticated_reachable(details: Mapping[str, Any]) -> bool:
    """Return whether a finding's details carry a PROVEN no-credential read.

    Honesty gate for the null/guest access-vector asset: the finding must carry
    ``unauthenticated_reachable == True`` AND a known ``reached_via`` token. A
    broad SID (Everyone/Users) in the read-set alone is NOT proof of an
    anonymous read (the Everyone != Anonymous guard), so it does not qualify.
    """
    from adscan_core.reporting.unauthenticated_reach import (  # noqa: PLC0415
        REACHED_VIA_GUEST_SESSION,
        REACHED_VIA_NULL_SESSION,
    )

    if details.get("unauthenticated_reachable") is not True:
        return False
    token = str(details.get("reached_via") or "").strip().lower()
    return token in {REACHED_VIA_NULL_SESSION, REACHED_VIA_GUEST_SESSION}


def _typed_entities_from_flat_strings(
    flat_assets: Iterable[str],
    index: AssetIndex | None = None,
    *,
    finding_key: str = "",
) -> list[AffectedAssetEntity]:
    """Lift the flat extractor's typed ``Template:`` / ``CA:`` / ``Share:`` /
    ``Artifact:`` strings into structured entities.

    The flat :func:`extract_affected_assets` resolves the abused certificate
    template(s) + CA from the correlated attack paths (a richer resolution than
    the summarized finding edges, which often carry no template notes). Rather
    than duplicate that ADCS resolution, the serialization pass reuses it: the
    already-typed flat strings are mapped back to typed entities here so the
    structured contract carries the templates the report shows.

    ``index`` lets a template named here by its English CN resolve to the SAME
    template the builder already surfaced by its localized displayName, so the
    two collapse into one entity (localized display, CN identifier) instead of
    appearing as two templates.
    """
    out: list[AffectedAssetEntity] = []
    for raw in flat_assets:
        text = str(raw or "").strip()
        lower = text.lower()
        if lower.startswith("template: "):
            name = text[len("template: ") :].strip()
            if name and index is not None and index.lookup_template(name) is None:
                authority = index.lookup_authority(name)
                if authority is not None:
                    # The directory says this name is a certification authority.
                    out.append(_authority_entity(authority.name, authority.object_id, index=index))
                    continue
            if name and is_ca_setting_finding(finding_key):
                # The weakness is a CA setting: no template is the object to fix.
                continue
            if name:
                # Resolve to ONE template identity so a localized-name entry from
                # the builder and this CN entry from the flat extractor collapse.
                # Display is the localized name (de-shouted, never anglicized);
                # the identifier is the CN for remediation commands.
                identifier, display, node_id = _resolve_template_fields(name, index)
                out.append(
                    AffectedAssetEntity(
                        type=TYPE_TEMPLATE,
                        identifier=identifier,
                        display=display,
                        node_id=node_id or None,
                    )
                )
        elif lower.startswith("ca: "):
            name = text[len("ca: ") :].strip()
            if name:
                out.append(_authority_entity(name, "", index=index))
        elif lower.startswith("share: "):
            name = text[len("share: ") :].strip()
            if name:
                out.append(_share_location_entity(name))
        elif lower.startswith("artifact: "):
            name = text[len("artifact: ") :].strip()
            if name:
                out.append(
                    AffectedAssetEntity(
                        type=TYPE_ARTIFACT, identifier=name, display=name
                    )
                )
    return out


def serialize_affected_asset_entities(
    finding_key: str,
    details: Any,
    *,
    domain_name: str | None = None,
    index: AssetIndex | None = None,
    relation_aliases: set[str] | None = None,
    flat_assets: Iterable[str] | None = None,
    member_example_for: "GroupMemberExampleResolver | None" = None,
) -> list[dict[str, Any]]:
    """Return the JSON-serializable structured entities for a finding.

    The list written under ``details[SERIALIZED_KEY]`` in ``technical_report.json``
    and ingested verbatim by the web. Returns ``[]`` when the finding has no
    surfaceable entity (the caller then omits the key).

    ``flat_assets`` (optional) is the output of the flat
    :func:`affected_assets.extract_affected_assets` computed WITH the correlated
    attack paths in scope. When supplied, its typed ``Template:`` / ``CA:`` /
    ``Share:`` / ``Artifact:`` strings are lifted into structured entities so the
    ADCS templates the report resolves from the paths reach the structured
    contract too — reusing the single resolution path, never re-implementing it.
    """
    entities = build_affected_asset_entities(
        finding_key,
        details,
        domain_name=domain_name,
        index=index,
        relation_aliases=relation_aliases,
    )
    if flat_assets is not None:
        entities = _dedupe(
            [
                *entities,
                *_typed_entities_from_flat_strings(flat_assets, index, finding_key=finding_key),
            ]
        )
    entities = _templates_per_authority(entities, details)
    entities = _prefer_precise_share_entities(entities)
    if member_example_for is not None:
        entities = [
            _with_member_example(entity, member_example_for) for entity in entities
        ]
    return [entity.to_dict() for entity in entities]


@dataclass(frozen=True)
class GroupMemberExampleResolver:
    """What the workspace proves about who can act as a source principal.

    ``member_for(identifier, sid)`` names one known member of a group (a
    controlled one first) as ``(sAMAccountName, controlled)``; ``controlled``
    holds the lower-cased accounts whose credential the workspace holds.
    """

    member_for: Callable[[str, str], "tuple[str, bool] | None"]
    controlled: frozenset[str] = frozenset()


def _with_member_example(
    entity: AffectedAssetEntity, resolver: GroupMemberExampleResolver
) -> AffectedAssetEntity:
    """Stamp who can act for a SOURCE entity: a group's member, a user's control."""
    if entity.role != ROLE_SOURCE or entity.scope_note:
        return entity
    if entity.type in (TYPE_USER, TYPE_COMPUTER):
        name = _strip_realm(entity.identifier).strip().lower()
        short = name.split(".", 1)[0]
        if name in resolver.controlled or f"{short}$" in resolver.controlled:
            return replace(entity, controlled=True)
        return entity
    if entity.type != TYPE_GROUP:
        return entity
    try:
        found = resolver.member_for(entity.identifier, entity.sid or "")
    except Exception:  # noqa: BLE001 - enrichment never breaks the stamp
        found = None
    if not found:
        return entity
    member, controlled = found
    return replace(entity, member_example=member, member_controlled=controlled)


def build_group_member_example_resolver(
    workspace_dir: str | Path, domain_name: str
) -> GroupMemberExampleResolver | None:
    """Return a resolver naming one known member of a group, or ``None``.

    Members come from the membership SSOT (``load_membership_snapshot`` +
    ``group_member_index.build_group_member_index``: transitive, primary group
    included). An account whose credential the workspace holds is preferred, so
    a command a client reproduces runs as an account the assessment proved it
    controls; otherwise the first member in a stable order. ``None`` when the
    workspace carries no snapshot.
    """
    from adscan_internal.services.group_member_index import (  # noqa: PLC0415
        build_group_member_index,
    )

    # Read the snapshot file directly, at the same path the attack graph is read
    # from above. This module is bundled into the appliance backend image, and
    # ``membership_snapshot`` pulls the scan engine in (its cache, the attack-graph
    # service, the CLI output layer), which that image must never carry.
    snapshot_path = Path(workspace_dir) / "domains" / str(domain_name) / "memberships.json"
    try:
        snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(snapshot, dict) or not snapshot:
        return None
    from adscan_internal.services.group_member_index import (  # noqa: PLC0415
        prepared_membership_snapshot,
    )

    snapshot = prepared_membership_snapshot(snapshot, domain_name) or snapshot
    user_members, computer_members, has_principals = build_group_member_index(
        snapshot, domain_name
    )
    if not has_principals:
        return None
    sid_to_label = snapshot.get("sid_to_label")
    sid_to_label = sid_to_label if isinstance(sid_to_label, dict) else {}
    controlled = _controlled_account_names(workspace_dir, domain_name)
    realm = str(domain_name or "").strip().upper()
    # One answer per (identifier, SID): the stamp asks for the same group once
    # per finding and per entity, and a broad group's answer sorts every member
    # (tens of thousands on a large directory) each time it is asked.
    answers: dict[tuple[str, str], tuple[str, bool] | None] = {}

    def _resolve(identifier: str, sid: str) -> tuple[str, bool] | None:
        cache_key = (str(identifier or ""), str(sid or ""))
        if cache_key in answers:
            return answers[cache_key]
        answer = _resolve_uncached(identifier, sid)
        answers[cache_key] = answer
        return answer

    def _resolve_uncached(identifier: str, sid: str) -> tuple[str, bool] | None:
        keys = []
        label = sid_to_label.get(str(sid or "").strip().upper()) or sid_to_label.get(
            str(sid or "").strip()
        )
        if label:
            keys.append(str(label).upper())
        name = _strip_realm(str(identifier or "")).strip().upper()
        if name:
            keys.append(f"{name}@{realm}")
        for key in keys:
            # User members first; a group whose members are machines (Domain
            # Controllers) acts through a computer account.
            members = user_members.get(key) or computer_members.get(key)
            if not members:
                continue
            names = sorted({_strip_realm(str(m)).strip().lower() for m in members if m})
            names = [n for n in names if n]
            if not names:
                continue
            owned = [n for n in names if n in controlled]
            return (owned[0], True) if owned else (names[0], False)
        return None

    return GroupMemberExampleResolver(member_for=_resolve, controlled=frozenset(controlled))


def stamp_step_source_member(
    details: dict[str, Any], resolver: GroupMemberExampleResolver | None
) -> dict[str, Any]:
    """Record a known member of an attack-path step's GROUP source on the step.

    The attack-path twin of :func:`_with_member_example`. A step whose source is
    a group (``source_kind`` stamped by ``attack_graph_core._stamp_step_identity``)
    gets ``source_member_example`` / ``source_member_controlled``, so the step's
    by-hand command runs as a real member instead of a fill-in. A broad built-in
    group gets nothing (the scan's own account already qualifies), nor does a
    step that already names its executor (``details["user"]``). Returns the same
    dict; never raises.
    """
    if resolver is None or not isinstance(details, dict):
        return details
    if str(details.get("source_kind") or "").strip().lower() != "group":
        return details
    if str(details.get("user") or "").strip() or details.get("source_member_example"):
        return details
    sam = str(details.get("source_samaccountname") or "").strip()
    sid = str(details.get("source_sid") or "").strip()
    if broad_scope_note(sid=sid, label=sam or str(details.get("from") or "")):
        return details
    try:
        found = resolver.member_for(sam or _strip_realm(str(details.get("from") or "")), sid)
    except Exception:  # noqa: BLE001 - enrichment never breaks a render
        found = None
    if found:
        details["source_member_example"] = found[0]
        details["source_member_controlled"] = bool(found[1])
    return details


def _controlled_account_names(workspace_dir: str | Path, domain_name: str) -> set[str]:
    """Lower-cased accounts whose credential the workspace holds for ``domain_name``.

    Reads only the KEYS of ``domains_data[domain]["credentials"]`` from the
    workspace's persisted variables; no secret is read into this module.
    """
    path = Path(workspace_dir) / "variables.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    domains = data.get("domains_data") if isinstance(data, dict) else None
    entry = domains.get(domain_name) if isinstance(domains, dict) else None
    creds = entry.get("credentials") if isinstance(entry, dict) else None
    if not isinstance(creds, dict):
        return set()
    return {_strip_realm(str(name)).strip().lower() for name in creds if name}


# --------------------------------------------------------------------------- #
# Reading the serialized entities back                                         #
# --------------------------------------------------------------------------- #


def load_serialized_entities(details: Any) -> list[dict[str, Any]]:
    """Return the typed entities a finding carries under :data:`SERIALIZED_KEY`.

    The finalization pass writes these into ``technical_report.json``, so any
    renderer downstream of it can read the RESOLVED type and display of an
    asset instead of re-deriving them from a name. Returns ``[]`` for a finding
    that was never stamped, so callers keep their existing behaviour.
    """
    view = _details_view(details)
    raw = view.get(SERIALIZED_KEY)
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict)]


def _entity_alias_tokens(entity: Mapping[str, Any]) -> set[str]:
    """Return every token that should resolve to *entity*.

    A finding names the same object in whichever spelling its detector had: the
    bare sAMAccountName, ``HOST$@REALM`` from an LDAP read, an IP from a
    coercion probe, the FQDN from DNS. All of them have to reach the one
    resolved entity, or the lookup silently misses and the caller falls back to
    the raw string it was trying to improve on.
    """
    tokens: set[str] = set()
    for raw in (
        entity.get("identifier"),
        entity.get("display"),
        entity.get("fqdn"),
        entity.get("ip"),
        entity.get("sid"),
        entity.get("upn"),
        entity.get("node_id"),
    ):
        token = _norm_key(raw)
        if not token:
            continue
        tokens.add(token)
        tokens.add(_strip_realm(token))
    fqdn = _norm_key(entity.get("fqdn"))
    if fqdn:
        short = fqdn.split(".", 1)[0]
        if short:
            tokens.add(short)
            tokens.add(f"{short}$")
    identifier = _norm_key(entity.get("identifier"))
    if identifier:
        tokens.add(identifier.rstrip("$"))
    return {token for token in tokens if token}


def build_serialized_entity_index(details: Any) -> dict[str, dict[str, Any]]:
    """Return an alias-aware lookup over a finding's serialized entities.

    Maps every spelling of an object (sAMAccountName, ``HOST$``, short name,
    FQDN, IP, SID, node id) to the typed entity the engine resolved for it.
    Empty when the finding carries no entities.
    """
    index: dict[str, dict[str, Any]] = {}
    for entity in load_serialized_entities(details):
        for token in _entity_alias_tokens(entity):
            index.setdefault(token, entity)
    return index


def resolve_serialized_entity(
    index: Mapping[str, dict[str, Any]], token: Any
) -> dict[str, Any] | None:
    """Return the typed entity a raw principal token names, or ``None``."""
    text = _norm_key(token)
    if not text:
        return None
    return index.get(text) or index.get(_strip_realm(text))


#: Affected-asset entity fields an AD CS template or authority carries: its
#: state as an instance of the finding's steps (``adcs_step_instances``).
ADCS_STATE_FIELD = "adcs_state"
ADCS_STATE_LABEL_FIELD = "adcs_state_label"


def annotate_adcs_instance_states(
    entities: list[dict[str, Any]] | None, details: Mapping[str, Any] | None
) -> None:
    """Stamp each template and authority entity with its state as a step instance.

    Read through the ONE reader of AD CS step instances
    (``adcs_step_instances.finding_step_instances``) over the finding's own
    steps, so the finding page, the reports and the remediation screen say
    which template on which authority the step was proven with, and what each
    other one is. Entities of a finding with no AD CS step are left alone. In
    place; never raises.
    """
    if not entities or not isinstance(details, Mapping):
        return
    try:
        from adscan_core.reporting.adcs_step_instances import (  # noqa: PLC0415
            INSTANCE_STATES,
            finding_step_instances,
            instance_state_label,
            object_instance_state,
        )

        instances = finding_step_instances(details)
        if not instances:
            return
        for entity in entities:
            if not isinstance(entity, dict):
                continue
            kind = str(entity.get("type") or "")
            if kind not in (TYPE_TEMPLATE, "ca"):
                continue
            names = [entity.get("identifier"), entity.get("display")]
            # A template named with its authority is that one instance.
            template_ca = str(entity.get("location") or "") if kind == TYPE_TEMPLATE else ""
            state = ""
            for name in names:
                state = object_instance_state(
                    instances,
                    template=name if kind == TYPE_TEMPLATE else "",
                    ca=template_ca if kind == TYPE_TEMPLATE else name,
                )
                if state:
                    break
            if state in INSTANCE_STATES:
                entity[ADCS_STATE_FIELD] = state
                entity[ADCS_STATE_LABEL_FIELD] = instance_state_label(state)
    except Exception as exc:  # noqa: BLE001 - a state never breaks the affected assets
        from adscan_core import telemetry  # noqa: PLC0415
        from adscan_core.rich_output import print_exception  # noqa: PLC0415

        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def stamp_structured_affected_assets(
    findings: list[dict[str, Any]],
    *,
    domain_name: str,
    index: AssetIndex | None,
    attack_paths: list[dict[str, Any]] | None = None,
    member_example_for: GroupMemberExampleResolver | None = None,
    workspace_dir: str | Path | None = None,
    poisoning_coverage: Mapping[str, Any] | None = None,
) -> bool:
    """Stamp every finding's ``details[SERIALIZED_KEY]`` with structured entities.

    ``poisoning_coverage`` is the domain's broadcast-poisoning block; the
    poisoning finding names the hosts it lists. Read from
    ``technical_report.json`` under ``workspace_dir`` when not passed.

    ``workspace_dir`` (or an explicit ``member_example_for``) lets the stamp
    record who can act for each source principal: a known member of a group,
    whether the assessment controls a user. Every caller that has the
    workspace passes it, so the on-disk artifact, the report's in-memory copy
    and the web's live view stamp the same thing.

    The single serialization seam between the engine and the platform. Iterates
    the on-disk technical-report findings, computes the typed, correlation-ready
    affected-asset entities for each, and writes them into the finding's
    ``details`` so they ride into ``technical_report.json`` and the web ingests
    them verbatim (the web does NOT import the engine).

    The flat :func:`affected_assets.extract_affected_assets` is invoked WITH the
    correlated ``attack_paths`` so the ADCS templates / CA it resolves from the
    paths are lifted into the structured entities — one resolution path, no
    re-implementation.

    Returns ``True`` when any finding's serialized block changed (so the caller
    knows to persist). Never raises — a single bad finding is skipped.
    """
    from adscan_internal.services.affected_assets import (  # noqa: PLC0415
        _relation_aliases_for_vulnerability,
        extract_affected_assets,
    )

    if member_example_for is None and workspace_dir:
        member_example_for = _safe_member_example_resolver(workspace_dir, domain_name)
    broadcasting_hosts = _broadcasting_hosts_for(
        findings, domain_name, poisoning_coverage, workspace_dir
    )
    changed = False
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        key = str(finding.get("key") or "").strip()
        if not key:
            continue
        details = finding.get("details")
        if not isinstance(details, dict):
            details = {}
            finding["details"] = details
        try:
            aliases = _relation_aliases_for_vulnerability(key)
            # Recompute from the finding's OWN data, never from a previously
            # stamped block: the flat extractor prefers the serialized entities
            # when they are present, so feeding them back would make a stale (or
            # wrong) entity self-perpetuating across every re-render.
            source_details = {
                key_name: value
                for key_name, value in details.items()
                if key_name not in (SERIALIZED_KEY, AFFECTED_ASSETS_DISPLAY_ONLY_KEY)
            }
            if key == POISONING_FINDING_KEY and broadcasting_hosts:
                source_details[BROADCASTING_HOSTS_DETAIL_KEY] = list(broadcasting_hosts)
            flat = extract_affected_assets(
                key,
                source_details,
                domain_name=domain_name,
                attack_paths=attack_paths,
            )
            serialized = serialize_affected_asset_entities(
                key,
                source_details,
                domain_name=domain_name,
                index=index,
                relation_aliases=aliases,
                flat_assets=flat,
                member_example_for=member_example_for,
            )
            display_only = [
                entity.to_dict()
                for entity in build_display_only_exposures(
                    key,
                    source_details,
                    domain_name=domain_name,
                    index=index,
                    relation_aliases=aliases,
                )
            ]
        except Exception:  # noqa: BLE001 - one bad finding never breaks the pass
            continue
        annotate_adcs_instance_states(serialized, source_details)
        if (details.get(AFFECTED_ASSETS_DISPLAY_ONLY_KEY) or []) != display_only:
            if display_only:
                details[AFFECTED_ASSETS_DISPLAY_ONLY_KEY] = display_only
            else:
                details.pop(AFFECTED_ASSETS_DISPLAY_ONLY_KEY, None)
            changed = True
        if details.get(SERIALIZED_KEY) != serialized:
            if serialized:
                details[SERIALIZED_KEY] = serialized
            elif SERIALIZED_KEY in details:
                del details[SERIALIZED_KEY]
            changed = True
    return changed


def _broadcasting_hosts_for(
    findings: list[dict[str, Any]],
    domain_name: str,
    block: Mapping[str, Any] | None,
    workspace_dir: str | Path | None,
) -> list[str]:
    """The broadcasting-host addresses the poisoning finding names, or ``[]``.

    Only read when the poisoning finding is among ``findings``. The block is
    the one ``technical_report.json`` carries for the domain; it is read from
    disk only when the caller did not pass it. Never raises.
    """
    if not any(
        isinstance(f, dict) and str(f.get("key") or "").strip() == POISONING_FINDING_KEY
        for f in findings
    ):
        return []
    if block is None and workspace_dir:
        try:
            from types import SimpleNamespace  # noqa: PLC0415

            from adscan_core.reporting.technical_report import (  # noqa: PLC0415
                _load_technical_report,
            )

            report = _load_technical_report(SimpleNamespace(current_workspace_dir=str(workspace_dir)))
            entry = (report.get("domains") or {}).get(domain_name) if isinstance(report, dict) else None
            block = entry.get(POISONING_COVERAGE_KEY) if isinstance(entry, dict) else None
        except Exception:  # noqa: BLE001 - no report means no hosts to name
            block = None
    return broadcasting_host_addresses(block if isinstance(block, Mapping) else None)


def stamp_report_vulnerabilities(
    vulnerabilities: Any,
    *,
    domain_name: str,
    index: AssetIndex | None,
    attack_paths: list[dict[str, Any]] | None = None,
    workspace_dir: str | Path | None = None,
) -> bool:
    """Stamp the typed entities onto an in-memory report's vulnerability map.

    :func:`stamp_workspace_affected_assets` writes the on-disk contract the
    platform ingests. This is its in-memory twin, for the render that is
    happening right now: the report builder loads ``technical_report.json``
    into ``{vuln_key: flattened_details}`` BEFORE the stamp runs, so without
    this the document being written would keep whatever entities the previous
    run left behind — a full render out of date by exactly one report. That is
    how a rebuilt kit could name a certificate template's enrolling groups
    correctly in the machine-readable appendix and by their previous, wrong
    resolution in the PDF prose beside it.

    Returns ``True`` when anything changed. Best-effort; never raises.
    """
    if not isinstance(vulnerabilities, dict) or not vulnerabilities:
        return False
    # The report's flattened detail dict IS the finding's details here, so the
    # adapter holds references and the stamp mutates the render's own data.
    findings = [
        {"key": key, "details": details}
        for key, details in vulnerabilities.items()
        if isinstance(details, dict)
    ]
    if not findings:
        return False
    for finding in findings:
        # The builder caches the FLAT asset list on the entry, and the flat
        # extractor returns that cache ahead of everything else. Its input has
        # just been recomputed, so the cache is stale by definition — leaving it
        # is what let the PDF's asset list and the appendix's disagree about the
        # same finding in the same kit.
        finding["details"].pop("_affected_assets", None)
    return stamp_structured_affected_assets(
        findings,
        domain_name=domain_name,
        index=index,
        attack_paths=attack_paths,
        workspace_dir=workspace_dir,
    )


def safe_member_example_resolver(
    workspace_dir: str | Path, domain_name: str
) -> GroupMemberExampleResolver | None:
    """Public, never-raising :func:`build_group_member_example_resolver`."""
    return _safe_member_example_resolver(workspace_dir, domain_name)


def _safe_member_example_resolver(
    workspace_dir: str | Path, domain_name: str
) -> GroupMemberExampleResolver | None:
    """:func:`build_group_member_example_resolver`, never raising."""
    try:
        return build_group_member_example_resolver(workspace_dir, domain_name)
    except Exception:  # noqa: BLE001 - enrichment never breaks the stamp
        return None


def stamp_workspace_affected_assets(
    workspace_dir: str | Path,
    domain_name: str,
    *,
    attack_paths: list[dict[str, Any]] | None = None,
    index: AssetIndex | None = None,
) -> bool:
    """Resolve and persist one domain's affected assets in ``technical_report.json``.

    The single workspace-level seam both report tiers call, so the free exposure
    report and the paid deliverable kit name the same objects for the same
    finding. It resolves the workspace's asset index once, stamps every finding
    of ``domain_name`` in place, and writes the report back only when something
    changed.

    Persisting rather than resolving per render is deliberate: the structured
    entities are the engine-to-platform contract the web ingests verbatim, so a
    scan whose report was rendered by either tier carries them on disk.

    Args:
        workspace_dir: Workspace root (container path).
        domain_name: The domain whose findings are stamped.
        attack_paths: That domain's computed attack paths, so ADCS templates and
            CAs resolved from a path reach the entities too. ``None`` when the
            caller has not computed them.
        index: A pre-built asset index, when the caller already has one (a
            report render stamps the file and its own in-memory copy from the
            same index rather than parsing the graph twice).

    Returns:
        ``True`` when the report was rewritten, which is when a finding's
        entities changed or its ADscan rating did. A caller holding its own copy
        of the file re-reads it on ``True``. Best-effort: never raises.
    """
    try:
        from types import SimpleNamespace  # noqa: PLC0415

        from adscan_core.reporting.technical_report import (  # noqa: PLC0415
            _load_technical_report,
            _save_technical_report,
            stamp_adscan_severity_report,
        )

        shell = SimpleNamespace(current_workspace_dir=str(workspace_dir))
        report = _load_technical_report(shell)
        domains = report.get("domains") if isinstance(report, dict) else {}
        entry = domains.get(domain_name) if isinstance(domains, dict) else None
        if not isinstance(entry, dict):
            return False
        findings = entry.get("findings")
        if not isinstance(findings, list) or not findings:
            return False
        changed = stamp_structured_affected_assets(
            findings,
            domain_name=domain_name,
            index=index
            if index is not None
            else load_asset_index(workspace_dir, domain_name),
            attack_paths=attack_paths,
            workspace_dir=workspace_dir,
            poisoning_coverage=entry.get(POISONING_COVERAGE_KEY)
            if isinstance(entry.get(POISONING_COVERAGE_KEY), Mapping)
            else {},
        )
        # The ADscan rating is derived from the entities above, so the two have
        # to be settled together. A workspace whose entities did NOT move can
        # still carry no rating at all, because it was scanned by a build that
        # predates the rating being persisted; without this the report would
        # never be rewritten, the rating would stay absent, and both tiers would
        # keep counting the baseline band underneath it. The save seam re-derives
        # the rating itself, so this only decides whether a write is owed.
        changed = stamp_adscan_severity_report(report) or changed
        if changed:
            _save_technical_report(shell, report)
            return True
        return False
    except Exception:  # noqa: BLE001 - a report must never break on enrichment
        return False


# --------------------------------------------------------------------------- #
# The same derivation for ONE attack step                                      #
# --------------------------------------------------------------------------- #

#: Share-access steps: the share is where the grant is stored.
#: The steps that are a SQL Server login of their source on the target's instance.
_SQL_LOGIN_STEP_RELATIONS: frozenset[str] = frozenset({"sqladmin", "sqlaccess"})
#: Where such a login lives: the host, then the product name (never translated).
_SQL_INSTANCE_LOCATION = "{} (SQL Server)"
_SHARE_STEP_RELATIONS: frozenset[str] = frozenset({"readshare", "writeshare", "fullcontrolshare"})

#: Steps that read a credential stored in a file, a share or a policy.
_STORED_CREDENTIAL_STEP_RELATIONS: frozenset[str] = frozenset(
    {"passwordinshare", "passwordinfile", "gpppassword"}
)

#: Steps that read a credential stored in an attribute of the account itself,
#: and the finding whose derivation names that account and attribute: the
#: account is where the weakness lives, as the attribute (``jdoe · description``).
_ATTRIBUTE_CREDENTIAL_STEP_FINDINGS: dict[str, str] = {
    "userdescription": "credential_in_ldap_attribute",
}
#: The attribute a description-credential step read when its record predates
#: the ``field`` note: the step is the description review.
_DEFAULT_CREDENTIAL_ATTRIBUTE = "description"

#: Note keys that name the computer a step runs on when it is not an endpoint.
_STEP_HOST_NOTE_KEYS: tuple[str, ...] = ("target_host_node_id", "target_host")


def _step_finding_key(relation: str) -> str:
    """The finding an attack-step relation belongs to, or ``""`` when it has none."""
    try:
        from adscan_internal.services.attack_step_catalog import (  # noqa: PLC0415
            get_attack_step_entry,
        )

        entry = get_attack_step_entry(relation)
    except Exception:  # noqa: BLE001 - an unknown relation simply has no finding
        return ""
    return str(getattr(entry, "vuln_key", "") or "").strip()


#: A step that is one HALF of a finding's step and carries no finding key of its
#: own: read through that finding, as the relation the finding is keyed on.
_STEP_FINDING_ALIASES: dict[str, tuple[str, str]] = {
    "getchanges": ("dcsync", "DCSync"),
    "getchangesall": ("dcsync", "DCSync"),
}


def build_step_asset_entities(
    relation: str,
    source: str,
    target: str,
    notes: Mapping[str, Any] | None = None,
    *,
    status: str = "",
    domain_name: str | None = None,
    index: AssetIndex | None = None,
) -> list[dict[str, Any]]:
    """The affected-asset entities of ONE attack step, in the finding's own shape.

    The role derivation of a finding (who can exploit it, what it exposes, where
    the weakness lives) run on a single edge: ``source`` and ``target`` are the
    edge's endpoint labels, ``notes`` its notes. A caller that needs the objects
    of one step instance (the remediation screen: the object a method changes,
    the principal whose grant it removes) reads them here instead of resolving
    them from the notes a second time.

    * A step that belongs to a finding goes through that finding's own stamp
      (:func:`stamp_structured_affected_assets`) with the one edge, so the
      entities, roles, labels and types are exactly the finding's. Because the
      input is one edge, the result IS the pair the finding may list flat: the
      holder and the object of one grant, the delegating account and the host,
      and for a captured sign-in the hosts THIS account's lookups came from.
    * A step with no finding of its own (a group membership, a host-access
      grant, a SQL Server login, a share grant, a memory read) gets the same
      roles from the edge: the source can exploit it, the target is what it
      exposes, and the object the grant is stored on that is not an endpoint
      (the share, the file, the host the step runs on) is where the weakness
      lives.

    Returns the serialized entities (``AffectedAssetEntity.to_dict``), readable
    through ``adscan_core.reporting.affected_asset_roles``. Pure: no I/O.
    """
    rel = str(relation or "").strip()
    rel_key = rel.lower()
    step_notes: Mapping[str, Any] = notes if isinstance(notes, Mapping) else {}
    domain = str(domain_name or (index.domain if index is not None else "") or "")
    finding_key = _step_finding_key(rel)
    finding_relation = rel
    if not finding_key and rel_key in _STEP_FINDING_ALIASES:
        finding_key, finding_relation = _STEP_FINDING_ALIASES[rel_key]
    if finding_key:
        details: dict[str, Any] = {
            "attack_graph_edges": [
                {
                    "relation": finding_relation,
                    "source": str(source or ""),
                    "target": str(target or ""),
                    "status": str(status or "discovered"),
                    "notes": dict(step_notes),
                    # The graph kind of each end, so an object the index does not
                    # resolve is still typed from the directory's own answer.
                    "source_kind": str(step_notes.get("source_kind") or ""),
                    "target_kind": str(step_notes.get("target_kind") or ""),
                }
            ]
        }
        dependent_hosts = _extract_strings(step_notes.get("dependent_host_ids"))
        if finding_key == POISONING_FINDING_KEY and dependent_hosts:
            # The hosts THIS account was captured from, not every broadcasting
            # host of the domain.
            details[BROADCASTING_HOSTS_DETAIL_KEY] = dependent_hosts
        finding = {"key": finding_key, "details": details}
        stamp_structured_affected_assets([finding], domain_name=domain, index=index)
        entities = [
            dict(entity)
            for entity in details.get(SERIALIZED_KEY) or []
            if isinstance(entity, dict)
        ]
        if rel_key in _SQL_LOGIN_STEP_RELATIONS:
            # A SQL Server login belongs to the principal it maps into the
            # instance; the instance is where it lives (same rule as below, for
            # the steps that are findings since the cross-tier access findings).
            host_entity = next((e for e in entities if e.get("role") == ROLE_TARGET), None)
            if host_entity is not None:
                host = host_entity.get("display") or host_entity.get("identifier")
                for entity in entities:
                    if entity.get("role") == ROLE_SOURCE and host:
                        entity["location"] = _SQL_INSTANCE_LOCATION.format(host)
        delegated_spn = str(step_notes.get("delegated_spn") or "").strip()
        if delegated_spn:
            # The service the delegation is allowed for on the target host: the
            # entry of the delegating account's list a fix removes.
            for entity in entities:
                if entity.get("role") == ROLE_TARGET:
                    entity["spn"] = delegated_spn
        if any(entity.get("type") != TYPE_DOMAIN for entity in entities):
            return entities
        # The finding reads its assets from its own records, not from an edge
        # (a host-scoped posture finding): the step's objects come from the edge.

    built: list[AffectedAssetEntity] = []
    same_object = _norm_key(_strip_realm(str(source or ""))) == _norm_key(
        _strip_realm(str(target or ""))
    )
    if not same_object and _norm_key(_strip_realm(str(source or ""))) not in _SCANNER_SOURCE_TOKENS:
        entity = _entity_for_principal(
            str(source or ""),
            role=ROLE_SOURCE,
            index=index,
            domain_hint=domain,
            kind_hint=str(step_notes.get("source_kind") or ""),
        )
        if entity is not None:
            built.append(entity)
    target_entity = _entity_for_principal(
        str(target or ""),
        role=ROLE_TARGET,
        index=index,
        domain_hint=domain,
        kind_hint=str(step_notes.get("target_kind") or ""),
    )
    if target_entity is not None:
        built.append(target_entity)

    if rel_key in _SQL_LOGIN_STEP_RELATIONS and built and built[0].role == ROLE_SOURCE and target_entity is not None:
        # A SQL Server login belongs to the PRINCIPAL it maps into the instance:
        # that login is what a client changes (drop it, or take its role), and
        # the instance is where it lives. The location is the host and the
        # product name, no sentence: it reads the same in every report language,
        # and a broad group keeps its own scope note beside it.
        host = target_entity.display or target_entity.identifier
        built[0] = replace(built[0], location=_SQL_INSTANCE_LOCATION.format(host))
    if rel_key in _SHARE_STEP_RELATIONS:
        share = str(step_notes.get("share_name") or step_notes.get("share") or "").strip()
        host = (target_entity.fqdn or target_entity.identifier) if target_entity else ""
        if share and host:
            built.append(
                AffectedAssetEntity(
                    type=TYPE_SHARE,
                    identifier=f"\\\\{host}\\{share}",
                    display=f"\\\\{host}\\{share}",
                    role=ROLE_AFFECTED,
                    fqdn=(target_entity.fqdn if target_entity else None),
                    ip=(target_entity.ip if target_entity else None),
                )
            )
    if rel_key in _STORED_CREDENTIAL_STEP_RELATIONS:
        for key in ("artifact", "source_xml", "unc_path"):
            for value in _extract_strings(step_notes.get(key)):
                file_entity = _share_location_entity(value)
                if file_entity.type == TYPE_SHARE:
                    file_entity = replace(file_entity, type=TYPE_ARTIFACT)
                built.append(file_entity)
                if file_entity.location:
                    built.append(
                        AffectedAssetEntity(
                            type=TYPE_SHARE,
                            identifier=file_entity.location,
                            display=file_entity.location,
                            role=ROLE_AFFECTED,
                            fqdn=file_entity.fqdn,
                            ip=file_entity.ip,
                        )
                    )
    weakness_entities: list[dict[str, Any]] = []
    attribute_finding = _ATTRIBUTE_CREDENTIAL_STEP_FINDINGS.get(rel_key)
    if attribute_finding and target_entity is not None:
        # The account whose own attribute holds the credential is where the
        # weakness lives, named with that attribute, through the finding's own
        # derivation (the same entity the finding page lists).
        record_details: dict[str, Any] = {
            "findings": [
                {
                    "samaccountname": target_entity.identifier,
                    "field": str(step_notes.get("field") or _DEFAULT_CREDENTIAL_ATTRIBUTE),
                }
            ]
        }
        stamp_structured_affected_assets(
            [{"key": attribute_finding, "details": record_details}],
            domain_name=domain,
            index=index,
        )
        for raw in record_details.get(SERIALIZED_KEY) or []:
            if isinstance(raw, dict) and raw.get("type") != TYPE_DOMAIN:
                weakness_entities.append(dict(raw, role=ROLE_AFFECTED))
    if same_object or rel_key not in _SHARE_STEP_RELATIONS | _STORED_CREDENTIAL_STEP_RELATIONS:
        # A step that runs ON a computer that is not its endpoint (a memory read
        # of a signed-in account) names that computer in its notes.
        for key in _STEP_HOST_NOTE_KEYS:
            host_value = str(step_notes.get(key) or "").strip()
            if not host_value:
                continue
            host_entity = _entity_for_principal(
                host_value, role=ROLE_AFFECTED, index=index, domain_hint=domain
            )
            if host_entity is not None and host_entity.type == TYPE_COMPUTER:
                built.append(host_entity)
                break
    return [entity.to_dict() for entity in _dedupe(built)] + weakness_entities
