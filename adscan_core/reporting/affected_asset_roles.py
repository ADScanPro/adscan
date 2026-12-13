"""The ROLE model of a finding's affected assets: who can exploit it, what it exposes.

A finding that IS an attack step (an ADCS ESC, Kerberoasting, an ACL abuse, a
delegation, DCSync) has assets on two different sides, and a reader must never
have to work out which side an object is on:

* **Who can exploit it**: the principals that can carry out the step today. The
  attack-graph edge SOURCE. A broad built-in identity (``Authenticated Users``,
  ``Domain Users``) is ONE object, never its thousand members, and carries a
  ``scope_note`` saying how broad it is.
* **What it exposes**: what the attacker controls or impersonates once the step
  succeeds. The edge TARGET (the ESC14 mapped account, the roastable service
  account, the object an ACE controls).
* **Where the weakness lives**: the misconfigured object the fix is applied to
  (the certificate template, the CA, the domain root ACL). Typed resources the
  engine stamps with role ``affected`` on an attack-step finding.

A finding that is NOT an attack step (SMB signing not required, a weak password
policy, stale accounts) has one side only and keeps a single "Affected assets"
block.

WHERE THE ROLES COME FROM
-------------------------
The engine (``adscan_internal.services.affected_assets_struct``) derives every
entity's ``role`` from the finding's attack-graph edges and stamps it into the
finding under :data:`AFFECTED_ASSETS_STRUCT_KEY`. This module never re-derives a
role from names or from the finding key: it groups what the engine stamped. That
is what keeps the PDF report, the Playbook, the LITE report, the web CTEM and the
command personaliser (``<TEMPLATE>`` / ``<ACCOUNT>`` / ``<TRUSTEE>``) on one
answer.

It lives in ``adscan_core`` because every one of those readers can import it,
including the web backend, which cannot import the engine.

The one repair it does make is for a finding stamped before the ADCS role fix: an
ESC edge whose impersonated principal (``vulnerable_resources[].kind == "User"``)
was mistaken for a certificate TEMPLATE. Such an entity is moved back to the
exposed side, using the edge's own ``kind`` as the evidence, so an older
persisted scan never fills ``<TEMPLATE>`` with an account name.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from adscan_core.reporting.i18n import gettext, gettext_noop, pgettext, pgettext_noop

from adscan_core.reporting.unauthenticated_entry import is_unauthenticated_entry_label
from adscan_core.reporting.affected_assets_contract import (
    AFFECTED_ASSETS_DISPLAY_ONLY_KEY,
    AFFECTED_ASSETS_STRUCT_KEY,
)

# --------------------------------------------------------------------------- #
# Vocabulary                                                                   #
# --------------------------------------------------------------------------- #

#: The entity roles the engine stamps (``affected_assets_struct.ROLE_*``).
ROLE_SOURCE = "source"
ROLE_TARGET = "target"
ROLE_AFFECTED = "affected"

#: The client-facing role GROUPS a finding's assets are presented in.
GROUP_EXPLOIT = "exploit"
GROUP_EXPOSED = "exposed"
GROUP_WEAK_POINT = "weak_point"
GROUP_AFFECTED = "affected"

#: Display order: who can do it, what it costs, where to fix it.
GROUP_ORDER: tuple[str, ...] = (GROUP_EXPLOIT, GROUP_EXPOSED, GROUP_WEAK_POINT)

#: Client-facing group headings. Client copy, gated by the writing rules.
GROUP_LABELS: dict[str, str] = {
    GROUP_EXPLOIT: gettext_noop("Who can exploit it"),
    GROUP_EXPOSED: gettext_noop("What it exposes"),
    GROUP_WEAK_POINT: gettext_noop("Where the weakness lives"),
    GROUP_AFFECTED: gettext_noop("Affected assets"),
}

#: One plain sentence under each heading, for surfaces with room for it.
GROUP_HINTS: dict[str, str] = {
    GROUP_EXPLOIT: gettext_noop("Accounts and groups that can carry out this attack step today."),
    GROUP_EXPOSED: gettext_noop("What an attacker controls or impersonates once the step succeeds."),
    GROUP_WEAK_POINT: gettext_noop("The misconfigured object the fix is applied to."),
    GROUP_AFFECTED: "",
}

_GROUP_BY_ROLE: dict[str, str] = {
    ROLE_SOURCE: GROUP_EXPLOIT,
    ROLE_TARGET: GROUP_EXPOSED,
    ROLE_AFFECTED: GROUP_WEAK_POINT,
}

#: The finding-specific role an asset plays, as a reader sees it. The engine
#: stamps a role TOKEN on each entity (``affected_asset_rules``: ``holder``,
#: ``roastable-target``, ``vulnerable-host``); a token is a key, never copy, and
#: every surface that draws the role chip (the SAR, the Playbook, the free report,
#: the web CTEM) prints the label from here through :func:`role_label_display`.
#: A token missing here draws no chip rather than itself: locked by
#: ``tests/unit/core/test_affected_asset_role_labels.py``, which fails when a rule
#: stamps a token this table does not name.
ROLE_LABEL_DISPLAY: dict[str, str] = {
    "asrep-roastable-target": pgettext_noop("asset role", "AS-REP roastable account"),
    "access-location": pgettext_noop("asset role", "Host or instance reached"),
    "at-risk": pgettext_noop("asset role", "At risk"),
    "broadcasting-host": pgettext_noop("asset role", "Broadcasting host"),
    "ca-host": pgettext_noop("asset role", "CA host"),
    "captured-account": pgettext_noop("asset role", "Authentication captured"),
    "certificate-authority": pgettext_noop("asset role", "Certification authority"),
    "child-domain": pgettext_noop("asset role", "Child domain"),
    "coercible-host": pgettext_noop("asset role", "Coercible host"),
    "controlled-object": pgettext_noop("asset role", "Controlled object"),
    "cracked-machine-account": pgettext_noop("asset role", "Cracked machine account"),
    "decommissioned-ca": pgettext_noop("asset role", "Decommissioned CA"),
    "delegating-account": pgettext_noop("asset role", "Delegating account"),
    "delegating-host": pgettext_noop("asset role", "Delegating host"),
    "enrollee": pgettext_noop("asset role", "Can enroll"),
    "forest-root-domain": pgettext_noop("asset role", "Forest root domain"),
    "grantee": pgettext_noop("asset role", "Allowed to impersonate"),
    "holder": pgettext_noop("asset role", "Holds the right"),
    "logged-on-user": pgettext_noop("asset role", "Signed-in account"),
    "relay-target": pgettext_noop("asset role", "Relay target"),
    "roastable-target": pgettext_noop("asset role", "Roastable account"),
    "scope": pgettext_noop("asset role", "Affected domain"),
    "session-host": pgettext_noop("asset role", "Session host"),
    "target-service": pgettext_noop("asset role", "Target service"),
    "vulnerable-host": pgettext_noop("asset role", "Vulnerable host"),
    "vulnerable-template": pgettext_noop("asset role", "Vulnerable template"),
}


def role_label_display(token: str | None) -> str:
    """The client label of a stamped role token, in the active report language.

    ``""`` for an empty or unknown token: a surface draws no chip rather than a
    raw key.
    """
    label = ROLE_LABEL_DISPLAY.get(str(token or "").strip().lower())
    return pgettext("asset role", label) if label else ""


#: The per-account outcome badge beside an affected asset, as a reader sees it.
#: The engine stamps ``crack_status`` (a roasted account: ``cracked`` /
#: ``attempted`` / ``exposed``) and ``secret_status`` (a directory-attribute
#: secret: ``authenticated`` / ``unproven``) as TOKENS; the token stays the CSS
#: hook and the sort key, the badge text comes from here through
#: :func:`asset_status_display`. Same contract as the role chip: an unknown token
#: draws no badge rather than itself.
ASSET_STATUS_DISPLAY: dict[str, str] = {
    "attempted": pgettext_noop("affected account status", "attempted"),
    "authenticated": pgettext_noop("affected account status", "authenticated"),
    "cracked": pgettext_noop("affected account status", "cracked"),
    "exposed": pgettext_noop("affected account status", "exposed"),
    # Refined by credential testing (``credential_testing.credential_crack_status``):
    # the hash held against every pass that ran, or a pass was cut short by
    # its time budget. Neither is a statement that the password is strong.
    "held": pgettext_noop("affected account status", "not cracked"),
    # This kind of hash was never attacked because the password was already
    # recovered from another route (a different hash, a guess, the environment).
    "recovered_elsewhere": pgettext_noop("affected account status", "recovered another way"),
    "time_capped": pgettext_noop("affected account status", "tested in part"),
    "unproven": pgettext_noop("affected account status", "unproven"),
}


def asset_status_display(token: str | None) -> str:
    """The badge text of a stamped ``crack_status`` / ``secret_status`` token.

    ``""`` for an empty or unknown token, so no surface prints the key itself.
    """
    label = ASSET_STATUS_DISPLAY.get(str(token or "").strip().lower())
    return pgettext("affected account status", label) if label else ""


#: Entity types that name a principal or a host (the "who" and the "what"),
#: as opposed to a typed resource (template, CA, share, artifact, credential).
PRINCIPAL_TYPES: frozenset[str] = frozenset({"user", "group", "computer"})

# --------------------------------------------------------------------------- #
# Broad built-in identities                                                    #
# --------------------------------------------------------------------------- #

_SID_AUTHENTICATED_USERS = "S-1-5-11"
_SID_EVERYONE = "S-1-1-0"
_SID_ANONYMOUS = "S-1-5-7"
_SID_BUILTIN_USERS = "S-1-5-32-545"
_RID_DOMAIN_USERS = "513"
_RID_DOMAIN_COMPUTERS = "515"

#: Client copy explaining how broad a built-in identity is. Keyed by a stable
#: identity key; resolved by :func:`broad_scope_note`.
BROAD_SCOPE_NOTES: dict[str, str] = {
    "authenticated_users": gettext_noop("Any account that can sign in to the domain"),
    "everyone": gettext_noop("Every identity the domain recognises"),
    "anonymous_logon": gettext_noop("No credential needed"),
    "builtin_users": gettext_noop("Every account in the domain"),
    "domain_users": gettext_noop("Every user account in the domain"),
    "domain_computers": gettext_noop("Every computer account in the domain"),
    "other": gettext_noop("A built-in identity that covers many accounts"),
}

_BROAD_NAME_KEYS: dict[str, str] = {
    "authenticated users": "authenticated_users",
    "everyone": "everyone",
    "anonymous logon": "anonymous_logon",
    "anonymous": "anonymous_logon",
    "users": "builtin_users",
    "domain users": "domain_users",
    "domain computers": "domain_computers",
}


def _name_stem(label: str) -> str:
    raw = str(label or "").strip()
    if "\\" in raw:
        raw = raw.rsplit("\\", 1)[-1]
    return raw.split("@", 1)[0].strip().lower()


def broad_identity_key(*, sid: str = "", label: str = "") -> str:
    """Return the broad-identity key of a built-in principal, or ``""``.

    Prefers the invariant SID; falls back to the name for a graph that stamped
    none. A real group whose name merely contains one of these words is not a
    match: only the exact built-in name is.
    """
    sid_upper = str(sid or "").strip().upper()
    if sid_upper == _SID_AUTHENTICATED_USERS:
        return "authenticated_users"
    if sid_upper == _SID_EVERYONE:
        return "everyone"
    if sid_upper == _SID_ANONYMOUS:
        return "anonymous_logon"
    if sid_upper == _SID_BUILTIN_USERS:
        return "builtin_users"
    if sid_upper.startswith("S-1-5-21-"):
        rid = sid_upper.rsplit("-", 1)[-1]
        if rid == _RID_DOMAIN_USERS:
            return "domain_users"
        if rid == _RID_DOMAIN_COMPUTERS:
            return "domain_computers"
        return ""
    return _BROAD_NAME_KEYS.get(_name_stem(label), "")


def _translated(text: str) -> str:
    """A label of the tables above in the active report language (they keep their English)."""
    return gettext(text) if text else ""


def broad_scope_note(*, sid: str = "", label: str = "") -> str:
    """Return the client note for a broad built-in identity, or ``""``."""
    key = broad_identity_key(sid=sid, label=label)
    return _translated(BROAD_SCOPE_NOTES.get(key, "")) if key else ""


# --------------------------------------------------------------------------- #
# Reading the stamped entities                                                 #
# --------------------------------------------------------------------------- #


def _details_scopes(details: Any) -> list[Mapping[str, Any]]:
    """The mapping(s) a finding's entities may sit in (bare details or a record)."""
    if not isinstance(details, Mapping):
        return []
    inner = details.get("details")
    return [details, inner] if isinstance(inner, Mapping) else [details]


def is_synthetic_entry_entity(entity: Mapping[str, Any]) -> bool:
    """Whether a stamped entity is the synthetic step-0 node of a no-credential route.

    ``Unauthenticated (network segment)`` names how a route started, not an
    account or a host of the client. A scan before the fix stamped it as an
    affected user; every reader drops it, so no surface lists it as an asset.
    """
    for key in ("identifier", "display"):
        if is_unauthenticated_entry_label(str(entity.get(key) or "").strip()):
            return True
    return False


def stamped_entities(
    details: Any, *, include_display_only: bool = False
) -> list[dict[str, Any]]:
    """Return the engine-stamped entities of a finding, role-repaired.

    Accepts the bare ``details`` mapping or a finding record wrapping it.

    ``include_display_only`` appends the escalation's landing point (the
    :data:`AFFECTED_ASSETS_DISPLAY_ONLY_KEY` entities, each marked
    ``display_only``) for a DISPLAY surface. Leave it off anywhere a figure,
    a score or a command is derived: those objects must never move one.
    """
    entities: list[dict[str, Any]] = []
    for scope in _details_scopes(details):
        raw = scope.get(AFFECTED_ASSETS_STRUCT_KEY)
        if isinstance(raw, list):
            entities = repair_legacy_adcs_principal_templates(
                [
                    dict(item)
                    for item in raw
                    if isinstance(item, Mapping) and not is_synthetic_entry_entity(item)
                ],
                scope,
            )
            break
    if include_display_only:
        entities = entities + display_only_entities(details)
    return entities


def display_only_entities(details: Any) -> list[dict[str, Any]]:
    """The display-only exposed objects of a finding, each marked ``display_only``."""
    for scope in _details_scopes(details):
        raw = scope.get(AFFECTED_ASSETS_DISPLAY_ONLY_KEY)
        if isinstance(raw, list):
            return [
                {**dict(item), "role": ROLE_TARGET, "display_only": True}
                for item in raw
                if isinstance(item, Mapping)
            ]
    return []


def _principal_resource_kinds(details: Mapping[str, Any]) -> dict[str, str]:
    """Map edge ``vulnerable_resources`` principal names to their entity type.

    An ADCS ESC edge lists the impersonated principals of ESC9/ESC10/ESC14 in
    ``notes.vulnerable_resources`` with ``kind`` ``User`` / ``Computer`` /
    ``Group``. Keyed by the lower-cased name, realm stripped.
    """
    kinds: dict[str, str] = {}
    edges = details.get("attack_graph_edges")
    if not isinstance(edges, list):
        return kinds
    for edge in edges:
        if not isinstance(edge, Mapping):
            continue
        notes = edge.get("notes")
        if not isinstance(notes, Mapping):
            continue
        resources = notes.get("vulnerable_resources")
        if not isinstance(resources, list):
            continue
        for entry in resources:
            if not isinstance(entry, Mapping):
                continue
            kind = str(entry.get("kind") or "").strip().lower()
            if kind not in PRINCIPAL_TYPES:
                continue
            name = _name_stem(str(entry.get("name") or ""))
            if name:
                kinds[name] = kind
    return kinds


def repair_legacy_adcs_principal_templates(
    entities: list[dict[str, Any]], details: Mapping[str, Any]
) -> list[dict[str, Any]]:
    """Re-type a principal an older stamp mistook for a certificate template.

    Only an entity typed ``template`` whose name the finding's own edges declare
    as a principal (``vulnerable_resources[].kind``) is touched. It becomes a
    TARGET principal of that kind, lower-cased the way the humanizer names an
    account, unless the same principal is already stamped as a target.
    """
    if not any(str(e.get("type") or "").lower() == "template" for e in entities):
        return entities
    principal_kinds = _principal_resource_kinds(details)
    if not principal_kinds:
        return entities
    existing_targets = {
        (_name_stem(str(e.get("identifier") or "")))
        for e in entities
        if str(e.get("role") or "").lower() == ROLE_TARGET
    }
    repaired: list[dict[str, Any]] = []
    for entity in entities:
        etype = str(entity.get("type") or "").lower()
        stem = _name_stem(str(entity.get("identifier") or entity.get("display") or ""))
        kind = principal_kinds.get(stem) if etype == "template" else None
        if not kind:
            repaired.append(entity)
            continue
        if stem in existing_targets:
            continue
        existing_targets.add(stem)
        name = stem if kind != "group" else str(entity.get("display") or stem)
        repaired.append(
            {
                "type": kind,
                "identifier": stem,
                "display": name,
                "role": ROLE_TARGET,
            }
        )
    return repaired


# --------------------------------------------------------------------------- #
# The role view                                                                #
# --------------------------------------------------------------------------- #


def entity_role(entity: Mapping[str, Any]) -> str:
    """Return an entity's role, defaulting to ``affected``."""
    role = str(entity.get("role") or ROLE_AFFECTED).strip().lower()
    return role if role in (ROLE_SOURCE, ROLE_TARGET, ROLE_AFFECTED) else ROLE_AFFECTED


def is_attack_step(entities: Iterable[Mapping[str, Any]]) -> bool:
    """Return whether the entities describe an attack step (a source or a target)."""
    return any(entity_role(e) in (ROLE_SOURCE, ROLE_TARGET) for e in entities)


def _entity_key(entity: Mapping[str, Any]) -> tuple[str, str]:
    ident = str(entity.get("identifier") or entity.get("display") or "")
    return (str(entity.get("type") or "").lower(), ident.strip().casefold())


@dataclass(frozen=True)
class RoleGroup:
    """One client-facing group of a finding's assets."""

    key: str
    label: str
    hint: str
    entities: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize for an API / template context."""
        return {
            "key": self.key,
            "label": self.label,
            "hint": self.hint,
            "entities": [dict(e) for e in self.entities],
        }


def group_entities_by_role(
    entities: Iterable[Mapping[str, Any]],
) -> list[RoleGroup]:
    """Group entities into the client-facing role groups, in display order.

    An attack-step finding yields up to three groups (who can exploit it, what it
    exposes, where the weakness lives); empty groups are omitted. Any other
    finding yields one ``affected`` group. Within a group an object appears once.
    """
    items = [dict(e) for e in entities if isinstance(e, Mapping)]
    if not items:
        return []
    if not is_attack_step(items):
        return [
            RoleGroup(
                key=GROUP_AFFECTED,
                label=_translated(GROUP_LABELS[GROUP_AFFECTED]),
                hint=_translated(GROUP_HINTS[GROUP_AFFECTED]),
                entities=tuple(_dedupe(items)),
            )
        ]
    buckets: dict[str, list[dict[str, Any]]] = {key: [] for key in GROUP_ORDER}
    for entity in items:
        buckets[_GROUP_BY_ROLE[entity_role(entity)]].append(entity)
    return [
        RoleGroup(
            key=key,
            label=_translated(GROUP_LABELS[key]),
            hint=_translated(GROUP_HINTS[key]),
            entities=tuple(_dedupe(buckets[key])),
        )
        for key in GROUP_ORDER
        if buckets[key]
    ]


def annotate_role_groups(
    entities: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Return copies of the entities, each stamped with its ``role_group``.

    Adds ``role_group`` (``exploit`` / ``exposed`` / ``weak_point``, or
    ``affected`` when the finding is not an attack step) and its heading
    ``role_group_label``, decided over the WHOLE set so a typed resource of an
    attack-step finding lands under "Where the weakness lives". Order is kept;
    duplicates are kept too (a renderer that pairs entities needs every one).
    """
    items = [dict(e) for e in entities if isinstance(e, Mapping)]
    attack_step = is_attack_step(items)
    for entity in items:
        key = _GROUP_BY_ROLE[entity_role(entity)] if attack_step else GROUP_AFFECTED
        entity["role_group"] = key
        entity["role_group_label"] = _translated(GROUP_LABELS[key])
    return items


def role_group_headings(entities: Iterable[Mapping[str, Any]]) -> list[dict[str, str]]:
    """The headings of the groups present, in display order (``key`` / ``label`` / ``hint``)."""
    return [
        {"key": group.key, "label": group.label, "hint": group.hint}
        for group in group_entities_by_role(entities)
    ]


def _instance_key(entity: Mapping[str, Any]) -> tuple[str, str, str]:
    """An entity's key as a listed instance: the object and where it is.

    A certificate template on two authorities is ONE object but two instances
    (``template on CA``), each with its own state, so a list keeps both while
    a count (:func:`unique_objects`) counts the template once.
    """
    location = str(entity.get("location") or "").strip().casefold()
    return (*_entity_key(entity), location)


def _dedupe(
    entities: Iterable[dict[str, Any]], *, per_instance: bool = True
) -> list[dict[str, Any]]:
    seen: set[tuple[str, ...]] = set()
    out: list[dict[str, Any]] = []
    for entity in entities:
        key = _instance_key(entity) if per_instance else _entity_key(entity)
        if key in seen:
            continue
        seen.add(key)
        out.append(entity)
    return out


def unique_objects(entities: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The distinct objects of a finding, one per object whatever its roles.

    The same account can be on both sides (it can exploit the step against one
    account and be exposed through another). It is still one object. Two
    kinds of object are shown but never counted: a ``display_only`` landing
    point, and a broad built-in identity on the exploit side (Authenticated
    Users stands for every account, it is not an affected asset).
    """
    return _dedupe(
        (dict(e) for e in entities if isinstance(e, Mapping) and is_counted_object(e)),
        per_instance=False,
    )


def is_counted_object(entity: Mapping[str, Any]) -> bool:
    """Whether an entity counts as an affected object (the one counting rule).

    A ``display_only`` landing point and a broad built-in identity on the
    exploit side (it carries a ``scope_note``) are shown, never counted. Every
    figure derived from a finding's objects (``unique_objects``, the per-asset
    exposure in ``asset_finding_exposure``) applies this predicate.
    """
    return not entity.get("display_only") and not (
        entity_role(entity) == ROLE_SOURCE and entity.get("scope_note")
    )


def summary_highlights(
    entities: Iterable[Mapping[str, Any]], *, limit: int = 8
) -> list[str]:
    """The headline object names of a finding, one per object, most telling first.

    Exposed objects lead (what is at stake), then where the weakness lives,
    then who can exploit it. Case-insensitive de-duplication on the display.
    """
    items = [dict(e) for e in entities if isinstance(e, Mapping)]
    order = {GROUP_EXPOSED: 0, GROUP_WEAK_POINT: 1, GROUP_EXPLOIT: 2}
    if is_attack_step(items):
        items.sort(key=lambda e: order[_GROUP_BY_ROLE[entity_role(e)]])
    seen: set[str] = set()
    out: list[str] = []
    for entity in items:
        display = str(entity.get("display") or entity.get("identifier") or "").strip()
        if not display or display.casefold() in seen:
            continue
        seen.add(display.casefold())
        out.append(display)
        if len(out) >= limit:
            break
    return out


# --------------------------------------------------------------------------- #
# Resolved lists for command personalisation                                   #
# --------------------------------------------------------------------------- #


def command_principal_name(entity: Mapping[str, Any]) -> str:
    """The name an account command matches for one affected principal.

    ``Get-ADObject -LDAPFilter '(sAMAccountName=...)'``, ``Set-ADAccountControl
    -Identity`` and ``dsacls /R DOMAIN\\...`` match a sAMAccountName. A user or
    group entity's identifier already is one. A COMPUTER entity is identified by
    its FQDN (right for ``Invoke-Command -ComputerName``), and an FQDN in a
    sAMAccountName filter matches nothing: the delegation fix filtered
    ``sAMAccountName=castelblack.north.sevenkingdoms.local``, read nothing, and
    the ``Set-ADObject`` pipeline changed nothing without an error. So a computer
    is named by its sAMAccountName, in order:

    1. an explicit ``samaccountname`` on the entity;
    2. the graph node id the entity carries (``name:castelblack$``), which is the
       collected sAMAccountName;
    3. the first label of the identifier plus ``$``, the form Windows gives a
       computer account.

    Returns ``""`` for an entity with no usable name.
    """
    identifier = str(entity.get("identifier") or entity.get("display") or "").strip()
    if str(entity.get("type") or "").strip().lower() != "computer":
        return identifier
    explicit = str(entity.get("samaccountname") or "").strip()
    if explicit:
        return explicit
    node_id = str(entity.get("node_id") or "").strip()
    if node_id.lower().startswith("name:") and node_id.endswith("$"):
        return node_id[len("name:") :]
    host = identifier.split("\\")[-1].split("@")[0].split(".")[0].split(" ")[0].strip()
    host = host.rstrip("$")
    return f"{host}$" if host else ""


def _names(entities: Iterable[Mapping[str, Any]], *types: str) -> tuple[str, ...]:
    wanted = {t.lower() for t in types}
    out: list[str] = []
    seen: set[str] = set()
    for entity in entities:
        if str(entity.get("type") or "").lower() not in wanted:
            continue
        name = str(entity.get("identifier") or entity.get("display") or "").strip()
        if name and name.casefold() not in seen:
            seen.add(name.casefold())
            out.append(name)
    return tuple(out)


#: The stamped Tier 2 token. Equal to ``privilege_tier_labels.TIER_TOKEN_TIER2``
#: (a test locks it); not imported, because that module carries client copy and
#: importing it would put its messages in every document that reads asset roles.
_TIER2_TOKEN = "tier2"


def _is_standard_tier(entity: Mapping[str, Any]) -> bool:
    """True for an entity graded Tier 2 (the stamped ``tier`` token)."""
    return str(entity.get("tier") or "").strip().lower() == _TIER2_TOKEN


@dataclass(frozen=True)
class FindingAssetRoles:
    """A finding's affected objects resolved by role, for commands and runbooks.

    Every list holds identifiers (sAMAccountName, FQDN, template CN, CA name),
    the values a command names, in the engine's priority order.

    Attributes:
        attack_step: Whether the finding is an attack step (has a source or a
            target side).
        exploiters: The entities that can exploit it (edge sources).
        exposed: The entities it exposes (edge targets).
        weak_points: The misconfigured objects (role ``affected`` on an attack
            step; every asset of a non-attack-step finding).
    """

    attack_step: bool
    exploiters: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    exposed: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    weak_points: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    @property
    def templates(self) -> tuple[str, ...]:
        """Certificate-template CNs, from every side (a template is never a principal)."""
        return _names(self.exposed + self.weak_points + self.exploiters, "template")

    @property
    def certificate_authorities(self) -> tuple[str, ...]:
        """Certificate-authority names."""
        return _names(self.exposed + self.weak_points + self.exploiters, "ca")

    @property
    def trustees(self) -> tuple[str, ...]:
        """Principals holding the abused right (who can exploit it).

        Account commands consume these (``sAMAccountName=`` filters,
        ``-Identity``, ``dsacls /R``), so a computer is listed by its
        sAMAccountName, never its FQDN (:func:`command_principal_name`).
        """
        out: list[str] = []
        seen: set[str] = set()
        for entity in self.exploiters:
            if str(entity.get("type") or "").lower() not in {"user", "group", "computer"}:
                continue
            name = command_principal_name(entity)
            if name and name.casefold() not in seen:
                seen.add(name.casefold())
                out.append(name)
        return tuple(out)

    @property
    def exploiter_accounts(self) -> tuple[str, ...]:
        """User accounts that can exploit the step."""
        return _names(self.exploiters, "user")

    @property
    def exposed_accounts(self) -> tuple[str, ...]:
        """User accounts the step exposes."""
        return _names(self.exposed, "user")

    @property
    def exposed_hosts(self) -> tuple[str, ...]:
        """Computers the step exposes."""
        return _names(self.exposed, "computer")

    @property
    def affected_accounts(self) -> tuple[str, ...]:
        """User accounts the finding is about: the exposed side, else the affected one."""
        return self.exposed_accounts or _names(self.weak_points, "user")

    def _affected_account_entities(self) -> tuple[Mapping[str, Any], ...]:
        side = self.exposed if _names(self.exposed, "user") else self.weak_points
        return tuple(e for e in side if str(e.get("type") or "").lower() == "user")

    @property
    def accounts_tiered(self) -> bool:
        """Whether any affected account carries a stamped privilege tier."""
        return any(str(e.get("tier") or "").strip() for e in self._affected_account_entities())

    @property
    def administrative_accounts(self) -> tuple[str, ...]:
        """Affected accounts that hold administrative rights (Tier 0 or Tier 1).

        An account without a stamped tier is counted here, never among the
        standard ones: the administrative action (a reset set by an
        administrator now) is the safe one for an account nobody graded.
        Empty when no affected account carries a tier at all
        (:attr:`accounts_tiered` is then ``False``).
        """
        if not self.accounts_tiered:
            return ()
        return _names(
            [e for e in self._affected_account_entities() if not _is_standard_tier(e)], "user"
        )

    @property
    def standard_accounts(self) -> tuple[str, ...]:
        """Affected accounts graded Tier 2 (standard)."""
        if not self.accounts_tiered:
            return ()
        return _names(
            [e for e in self._affected_account_entities() if _is_standard_tier(e)], "user"
        )

    @property
    def affected_hosts(self) -> tuple[str, ...]:
        """Computers the finding is about: the exposed side, else the affected one."""
        return self.exposed_hosts or _names(self.weak_points, "computer")

    @property
    def exposed_spns(self) -> tuple[str, ...]:
        """Service principal names of the exposed accounts (Kerberoasting)."""
        return tuple(
            dict.fromkeys(
                str(e.get("spn") or "").strip() for e in self.exposed if e.get("spn")
            )
        )

    @property
    def controlled_object_dns(self) -> tuple[str, ...]:
        """Distinguished names of the objects the finding exposes (edge targets).

        Whatever their type: a user, a group, a computer, a Group Policy object,
        an OU or the domain object. A command that reads or changes the ACL of
        the controlled object names it by this DN, the one identifier every
        object class has (a Group Policy object has no ``sAMAccountName``).
        """
        return tuple(
            dict.fromkeys(
                str(e.get("dn") or "").strip()
                for e in self.exposed
                if str(e.get("dn") or "").strip()
            )
        )

    @property
    def gpo_guids(self) -> tuple[str, ...]:
        """GUIDs of the Group Policy objects the finding exposes, from their DN.

        The ``CN`` of a Group Policy object is its GUID in braces; the Group
        Policy cmdlets take it with ``-Guid``, where the display name a report
        shows can be ambiguous.
        """
        out: list[str] = []
        for entity in self.exposed:
            if str(entity.get("type") or "").strip().lower() != "gpo":
                continue
            guid = gpo_guid_from_dn(str(entity.get("dn") or ""))
            if guid and guid.casefold() not in {g.casefold() for g in out}:
                out.append(guid)
        return tuple(out)

    def distinguished_names(self, side: str) -> dict[str, str]:
        """``{identifier: DN}`` of one side (``exploiters`` / ``exposed`` / ``weak_points``)."""
        entities = getattr(self, side, ())
        return {
            str(e.get("identifier") or ""): str(e.get("dn") or "")
            for e in entities
            if e.get("dn") and e.get("identifier")
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the resolved lists (identifiers only) for an API."""
        return {
            "exposed_spns": list(self.exposed_spns),
            "controlled_object_dns": list(self.controlled_object_dns),
            "gpo_guids": list(self.gpo_guids),
            "distinguished_names": {
                side: self.distinguished_names(side)
                for side in ("exploiters", "exposed", "weak_points")
            },
            "attack_step": self.attack_step,
            "templates": list(self.templates),
            "certificate_authorities": list(self.certificate_authorities),
            "trustees": list(self.trustees),
            "exploiter_accounts": list(self.exploiter_accounts),
            "exposed_accounts": list(self.exposed_accounts),
            "exposed_hosts": list(self.exposed_hosts),
            "affected_accounts": list(self.affected_accounts),
            "accounts_tiered": self.accounts_tiered,
            "administrative_accounts": list(self.administrative_accounts),
            "standard_accounts": list(self.standard_accounts),
            "affected_hosts": list(self.affected_hosts),
        }


_GPO_GUID_RE = re.compile(
    r"^\s*CN=\{([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\}\s*,"
)


#: Directory kind -> the ``-TargetType`` the Group Policy cmdlets take.
_GP_TARGET_TYPES: dict[str, str] = {"user": "User", "group": "Group", "computer": "Computer"}


def gp_target_type_for_kind(kind: Any) -> str:
    """The Group Policy cmdlets' ``-TargetType`` for a directory kind, or ``""``.

    ``kind`` is the stamped entity ``type`` (the graph node kind). A kind the
    cmdlets do not take (a GPO, an OU, a well-known identity with no kind) is
    ``""``, so the command keeps its fill-in instead of naming a wrong type.
    """
    return _GP_TARGET_TYPES.get(str(kind or "").strip().lower(), "")


def gpo_guid_from_dn(dn: str) -> str:
    """The GUID of a Group Policy object from its DN (``CN={GUID},CN=Policies,...``).

    Empty when the DN is not a Group Policy object's.
    """
    match = _GPO_GUID_RE.match(str(dn or ""))
    return match.group(1).upper() if match else ""


def resolve_finding_asset_roles(details: Any) -> FindingAssetRoles:
    """Resolve a finding's stamped entities into role lists.

    Accepts the bare ``details`` mapping or a finding record wrapping it.
    """
    entities = stamped_entities(details)
    attack_step = is_attack_step(entities)
    exploiters = tuple(e for e in entities if entity_role(e) == ROLE_SOURCE)
    exposed = tuple(e for e in entities if entity_role(e) == ROLE_TARGET)
    weak_points = tuple(e for e in entities if entity_role(e) == ROLE_AFFECTED)
    return FindingAssetRoles(
        attack_step=attack_step,
        exploiters=exploiters,
        exposed=exposed,
        weak_points=weak_points,
    )


__all__ = [
    "BROAD_SCOPE_NOTES",
    "ASSET_STATUS_DISPLAY",
    "ROLE_LABEL_DISPLAY",
    "FindingAssetRoles",
    "GROUP_AFFECTED",
    "GROUP_EXPLOIT",
    "GROUP_EXPOSED",
    "GROUP_HINTS",
    "GROUP_LABELS",
    "GROUP_ORDER",
    "GROUP_WEAK_POINT",
    "PRINCIPAL_TYPES",
    "ROLE_AFFECTED",
    "ROLE_SOURCE",
    "ROLE_TARGET",
    "RoleGroup",
    "annotate_role_groups",
    "broad_identity_key",
    "broad_scope_note",
    "asset_status_display",
    "role_label_display",
    "command_principal_name",
    "display_only_entities",
    "entity_role",
    "gpo_guid_from_dn",
    "gp_target_type_for_kind",
    "group_entities_by_role",
    "is_attack_step",
    "is_counted_object",
    "repair_legacy_adcs_principal_templates",
    "resolve_finding_asset_roles",
    "role_group_headings",
    "stamped_entities",
    "summary_highlights",
    "unique_objects",
]
