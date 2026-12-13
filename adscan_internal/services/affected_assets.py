"""Resolve which objects a finding is about — shared by both report tiers.

This is a RESOLUTION pass over data the workspace already holds: given a
finding's key and its persisted ``details``, it decides which accounts, hosts,
shares, certificate templates, issuing authorities and artifacts the finding
affects, and normalises them into display strings a reader can act on. It
decides WHICH OBJECT a finding is about — never what to tell the client about
it. The remediation prose, the compliance mapping and the bonus documents stay
paid; this does not.

It lives under ``adscan_internal/services`` (LITE-safe) rather than
``adscan_internal/pro`` because the free exposure report
(:mod:`adscan_internal.services.lite_html_report`) is the only artifact most
readers ever see, and a finding that names no object is one the reader cannot
act on. Both tiers resolve assets through this one implementation, so the free
report and the paid kit can never name different objects for the same finding.

The prose that USES these assets — the per-instance "specifics" sentence woven
into a finding's narrative and remediation — is product knowledge and stays in
``adscan_internal/pro/reporting/finding_specifics.py``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
import re
from typing import Any

from adscan_core.adcs_relations import is_adcs_relation
from adscan_core.graph_secret_refs import note_has_recovered_secret
from adscan_core.reporting.client_secret_redaction import client_secret_display
from adscan_core.reporting.i18n import gettext, gettext_noop, is_translation, pgettext, tr, trn
from adscan_core.reporting.tier_basis import localized_tier_basis
from adscan_core.reporting.vuln_catalog_meta import VULN_CATALOG_STEP_RELATIONS
from adscan_internal.services.adcs_path_display import extract_adcs_template_names
from adscan_internal.services.affected_asset_rules import (
    AssetRule,
    Extra,
    Representation,
    Scope,
    SourceMode,
    TargetMode,
    extract_adcs_ca_names,
    is_ca_setting_finding,
    rule_for,
)
from adscan_core.reporting.affected_assets_contract import (
    AFFECTED_ASSETS_STRUCT_KEY,
)
from adscan_internal.services.compromise_class import (
    PrivilegeTier,
    is_direct_domain_breaker_target,
)
from adscan_internal.services.well_known_principals import (
    deshout_display_label,
    humanize_domain_for_display,
    humanize_principal_for_prose,
)

#: Reserved key under a finding's ``details`` carrying the engine's typed,
#: correlation-ready affected-asset entities. The NAME is owned by
#: :data:`adscan_core.reporting.affected_assets_contract.AFFECTED_ASSETS_STRUCT_KEY`
#: so the engine, the LITE-safe alias collapse, the contextual severity overlay
#: and the web backend cannot disagree about where the entities live (they did:
#: the severity overlay read the legacy flat key for months). This is its engine
#: alias, and :data:`affected_assets_struct.SERIALIZED_KEY` is the name the
#: platform contract is documented under.
SERIALIZED_ENTITIES_KEY = AFFECTED_ASSETS_STRUCT_KEY

#: The flat, client-facing type name for each structured entity type. The typed
#: vocabulary the platform correlates on says ``computer``; every flat surface
#: (the appendix CSV column, the asset-type counts, the priority ladder) has
#: always said ``host``, so the translation happens here rather than by
#: renaming a column the client's GRC import already maps.
_FLAT_TYPE_BY_ENTITY_TYPE: dict[str, str] = {
    "computer": "host",
    "user": "user",
    "group": "group",
    "domain": "domain",
    "template": "template",
    "ca": "ca",
    "share": "share",
    "artifact": "artifact",
    "credential": "credential",
    "access_vector": "access_vector",
}

#: Entity types whose flat string carries a ``Template: ``-style prefix that
#: :func:`classify_asset_type` already reads. Indexing their bare names would
#: risk a collision — a template called ``Administrator`` would then re-type the
#: account of the same name — so only principal entities go in the index.
_PREFIXED_ENTITY_TYPES: frozenset[str] = frozenset(
    {"template", "ca", "share", "artifact", "credential"}
)

_DIRECT_ASSET_KEYS: tuple[str, ...] = (
    "admin_users",
    "priv_users",
    "general_users",
    "all_users",
    "users",
    "all_computers",
    "computers",
    "hosts",
    "hostnames",
    "affected_assets",
    "affected_hosts",
    "affected_computers",
    "vulnerable_hosts",
    "vulnerable_computers",
    "dcs",
    "non_dcs",
    "servers",
    "workstations",
    "sample",
)

_IGNORED_KEYS: tuple[str, ...] = (
    "_affected_assets",
    "_evidence",
    "attack_graph_edges",
    "count",
    "status",
    "value",
)

_SOURCE_RELEVANT_RELATIONS: tuple[str, ...] = ("hassession",)

_CONTEXT_DETAIL_KEYS_BY_RELATION: dict[str, tuple[str, ...]] = {
    "passwordinshare": (
        "host",
        "hostname",
        "hosts",
        "hosts_list",
        "share",
        "shares",
        "shares_list",
        "artifact",
    ),
    "passwordinfile": (
        "host",
        "hostname",
        "artifact",
    ),
    "gpppassword": (
        "artifact",
        "source_xml",
    ),
}

# Maximum number of affected assets rendered inline in any deliverable PDF
# (executive report, AD Hardening Playbook). Above this, the PDF shows the top
# INLINE_AFFECTED_ASSETS_CAP prioritized assets plus a single overflow line that
# points the reader at the bundled machine-readable appendix. Tune here only —
# this is the one knob every render path reads. Kept generous enough that small
# and mid-size findings still list every asset, but bounded so a posture finding
# with thousands of affected hosts can never bloat the PDF or the render path.
INLINE_AFFECTED_ASSETS_CAP = 25

# Filename of the bundled complete affected-asset record, referenced verbatim by
# the overflow line so the reader knows exactly where the untruncated list lives.
AFFECTED_ASSETS_APPENDIX_FILENAME = "affected_assets_appendix.csv"


def _is_non_empty_string(value: Any) -> bool:
    """Return True when value is a meaningful non-empty string."""
    return isinstance(value, str) and bool(value.strip()) and value != "NS"


def _extend_unique(
    target: list[str], values: Iterable[str], seen: set[str] | None = None
) -> None:
    """Append string values preserving order and uniqueness.

    ``seen`` is the set of the strings ``target`` holds, for a caller that
    appends to one list in a loop: rebuilding it on every call made such a loop
    quadratic (hundreds of thousands of edges on a large directory). A caller
    passes it only when every append to ``target`` goes through here.
    """
    if seen is None:
        seen = set(target)
    for value in values:
        normalized = value.strip()
        if not normalized or normalized in seen:
            continue
        target.append(normalized)
        seen.add(normalized)


def _extract_strings(value: Any) -> list[str]:
    """Extract string leaves from a nested list-like value."""
    if _is_non_empty_string(value):
        return [str(value).strip()]
    if isinstance(value, (list, tuple)):
        results: list[str] = []
        seen: set[str] = set()
        for item in value:
            _extend_unique(results, _extract_strings(item), seen)
        return results
    return []


#: ``details`` keys that can carry the share a secret was recovered from, most
#: precise first. ``secret_locations`` is the per-hit record the share-secret
#: scan persists (it carries the full UNC path of the file); the rest are the
#: bare share names the collector / attack-graph edges carry.
SECRET_LOCATION_KEY = "secret_locations"
_SHARE_NAME_KEYS: tuple[str, ...] = (
    "share_path",
    "share",
    "shares",
    "shares_list",
    "share_name",
)


def _split_joined_display_tokens(value: str) -> list[str]:
    """Split a human comma-joined token (``"DEV, HR, SYSVOL"``) into its parts.

    Attack-graph edge notes carry a share list twice: ``shares_list`` (the real
    list) and ``shares`` (the same list pre-joined for display). Reading both
    produced a bogus affected asset whose identifier was the whole joined
    string. Splitting here means either form yields the same tokens.

    A path-like value is returned untouched — a file name may legally contain a
    comma, and splitting a UNC locator would corrupt it.
    """
    text = str(value or "").strip()
    if not text:
        return []
    if "," not in text or "\\" in text or "/" in text:
        return [text]
    return [part for part in (part.strip() for part in text.split(",")) if part]


def extract_share_locations(details: Any) -> list[str]:
    """Return where a share-borne secret actually lives, most precise first.

    Prefers the per-hit UNC path the share-secret scan persists under
    ``details.secret_locations[].unc`` (``\\\\host\\share\\dir\\file.ext``) — that
    is the locator an operator opens to clear the file. Falls back to the bare
    share name(s) only when no path was resolved, and never returns the
    comma-joined display form of a share list.
    """
    view = details if isinstance(details, dict) else {}
    if not view:
        return []

    locations: list[str] = []
    seen: set[str] = set()
    raw_locations = view.get(SECRET_LOCATION_KEY)
    if isinstance(raw_locations, list):
        for entry in raw_locations:
            if not isinstance(entry, dict):
                _extend_unique(locations, _extract_strings(entry), seen)
                continue
            for key in ("unc", "path", "share"):
                value = entry.get(key)
                if _is_non_empty_string(value):
                    _extend_unique(locations, [str(value).strip()], seen)
                    break
    if locations:
        return locations

    for key in _SHARE_NAME_KEYS:
        for value in _extract_strings(view.get(key)):
            _extend_unique(locations, _split_joined_display_tokens(value), seen)
    return locations


def _is_direct_domain_breaker_asset(asset: str) -> bool:
    """Return True when *asset* names a direct domain-breaker target.

    Attack-path/edge extraction picks up the path terminal, which for an
    escalation finding (ADCS ESC1, etc.) is the destination principal — e.g.
    ``DOMAIN ADMINS@ESSOS.LOCAL``, ``Enterprise Admins``, ``krbtgt`` or a DC.
    Those destinations are not the *affected* asset of the finding (the
    vulnerable object + source principals are); they are merely where the path
    ends, so they must be dropped from the affected-assets list.

    Delegates the name resolution (including the ``@domain`` strip) to the
    nomenclature SSOT :func:`is_direct_domain_breaker_target`. A bare domain
    object name (``ESSOS.LOCAL``) is NOT a breaker principal here, so it is
    preserved — domain-wide findings (DCSync) keep the domain as affected.
    """
    text = str(asset or "").strip()
    if not text:
        return False
    return is_direct_domain_breaker_target({"name": text})


def _drop_direct_domain_breaker_assets(assets: Iterable[str]) -> list[str]:
    """Filter out direct domain-breaker targets, keeping every other asset."""
    return [asset for asset in assets if not _is_direct_domain_breaker_asset(asset)]


#: Tokens that are container/realm placeholders, never a concrete principal.
PLACEHOLDER_ASSET_TOKENS = frozenset({"(domain)", "domain", "n/a", "ns", "-", ""})

#: Separator between a principal and the part of it that is affected, e.g.
#: ``david.orelious · description``. Shared by the flat and structured sides so
#: the PDF and the platform render the same label.
ACCOUNT_QUALIFIER_SEPARATOR = " · "

_ACCOUNT_CONTAINER_KEYS: tuple[str, ...] = ("accounts", "hosts")
_ACCOUNT_NAME_KEYS: tuple[str, ...] = (
    "samaccountname",
    "sAMAccountName",
    "name",
    "hostname",
)


def _format_record_qualifier(entry: Mapping[str, Any], qualifier_key: str) -> str:
    """Return the qualifier text for one record, joining a list value.

    A qualifier may be a scalar (the LDAP attribute holding a secret) or a list
    (every HTTP SPN a principal publishes). A list is joined rather than
    stringified, so the reader gets ``CASTELBLACK$ · HTTP/web01.corp.local``
    instead of a Python repr.
    """
    if not qualifier_key:
        return ""
    raw = entry.get(qualifier_key)
    if isinstance(raw, (list, tuple)):
        return ", ".join(_extract_strings(list(raw)))
    return str(raw or "").strip()


def format_account_display(name: str, qualifier: str = "") -> str:
    """Return the display label for one affected principal record."""
    base = str(name or "").strip()
    detail = str(qualifier or "").strip()
    if base and detail:
        return f"{base}{ACCOUNT_QUALIFIER_SEPARATOR}{detail}"
    return base


def iter_account_records(
    details: Any,
    *,
    rule: AssetRule | None = None,
) -> list[tuple[str, str, str]]:
    """Return ``(name, object_sid, qualifier)`` for each principal a finding carries.

    Host- and account-scoped findings (SMB signing, SMBv1, password-not-required,
    stale passwords, secrets in a directory attribute) carry their affected
    principals as a list of dicts, keyed by ``samaccountname`` with an
    ``object_id`` companion. The generic extractor only understands string leaves
    and flat lists, so these dicts are skipped and the bare-domain fallback fires
    — this is the single walker that recovers them, shared by the flat display
    list and the structured entities so the two can never disagree.

    Beyond the conventional ``accounts`` / ``hosts`` containers it reads the
    detector-specific containers the finding's :class:`AssetRule` declares, and
    carries that rule's qualifier field (e.g. the LDAP attribute holding the
    secret) alongside each principal. A rule may also declare which field NAMES
    the record, for a detector that keys its records on its own vocabulary (a
    trust names its counterpart ``partner``).
    """
    if not isinstance(details, dict):
        return []
    containers = list(_ACCOUNT_CONTAINER_KEYS)
    qualifier_key = ""
    name_keys = list(_ACCOUNT_NAME_KEYS)
    if rule is not None:
        containers.extend(rule.record_containers)
        qualifier_key = rule.record_qualifier
        if rule.record_name_field:
            name_keys.insert(0, rule.record_name_field)

    records: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for container_key in containers:
        container = details.get(container_key)
        # A detector that observes exactly one principal persists it as a bare
        # string (``captured_user``), not a list. Read it as a one-entry
        # container so a rule can name it without a second vocabulary.
        if _is_non_empty_string(container):
            container = [container]
        if not isinstance(container, list):
            continue
        for entry in container:
            if not isinstance(entry, dict):
                for value in _extract_strings(entry):
                    key = (value.strip().lower(), "")
                    if value.strip().lower() in PLACEHOLDER_ASSET_TOKENS or key in seen:
                        continue
                    seen.add(key)
                    records.append((value.strip(), "", ""))
                continue
            name = ""
            for name_key in name_keys:
                value = entry.get(name_key)
                if _is_non_empty_string(value):
                    name = str(value).strip()
                    break
            if not name or name.lower() in PLACEHOLDER_ASSET_TOKENS:
                continue
            sid = str(entry.get("object_id") or entry.get("sid") or "").strip()
            qualifier = _format_record_qualifier(entry, qualifier_key)
            key = (name.lower(), qualifier.lower())
            if key in seen:
                continue
            seen.add(key)
            records.append((name, sid, qualifier))
    return _drop_subsumed_records(records)


def _drop_subsumed_records(
    records: list[tuple[str, str, str]],
) -> list[tuple[str, str, str]]:
    """Drop a bare record that a richer record for the same principal covers.

    A finding can carry the same principal through two containers written by two
    detectors, at different fidelity. Two shapes recur, and both read to a client
    as two affected objects when they are one:

    * ``jdoe`` alongside ``jdoe · description`` — one detector says WHICH
      attribute holds the secret, the other does not. The qualified record is
      strictly more informative, so the bare one goes.
    * ``MEEREEN`` alongside ``MEEREEN$`` — one detector persists a plain host
      list, the other the machine account with its SID. Only the record carrying
      the SID names a directory object, so the bare hostname goes.

    The second fold is deliberately narrow: it applies only when the bare record
    has no SID of its own and a ``$``-suffixed record for the same base name
    does, which is exactly the plain-host-list case and not a user who happens to
    share a name with a computer account.
    """
    qualified = {
        name.strip().lower() for name, _sid, qualifier in records if qualifier.strip()
    }
    identified = {
        name.strip().lower().rstrip("$") for name, sid, _q in records if sid.strip()
    }
    if not qualified and not identified:
        return records
    kept: list[tuple[str, str, str]] = []
    for name, sid, qualifier in records:
        lowered = name.strip().lower()
        if not qualifier.strip() and lowered in qualified:
            continue
        if not sid.strip() and lowered.rstrip("$") in identified:
            continue
        kept.append((name, sid, qualifier))
    return kept


def _extract_account_assets(
    details: Any, *, rule: AssetRule | None = None
) -> list[str]:
    """Return the display labels for the principals a finding carries itself."""
    assets: list[str] = []
    seen: set[str] = set()
    for name, _sid, qualifier in iter_account_records(details, rule=rule):
        _extend_unique(assets, [format_account_display(name, qualifier)], seen)
    return assets


def _looks_like_artifact(value: str) -> bool:
    """Return True when a value looks like a file/share artifact."""
    lower = value.lower()
    if "/" in value or "\\" in value:
        return True
    return lower.endswith(
        (
            ".xml",
            ".txt",
            ".log",
            ".csv",
            ".json",
            ".ini",
            ".conf",
            ".config",
            ".bak",
            ".zip",
            ".ps1",
            ".bat",
            ".doc",
            ".docx",
            ".xlsx",
        )
    )


def _artifact_is_client_asset(value: str) -> bool:
    """Whether an ``artifact`` detail value is a client-facing affected asset.

    A concrete file/path-like artifact (a share path, a SYSVOL XML, a UNC path)
    IS an affected asset. A scan-methodology provenance marker — "automated
    share content scan", "AI share loot analysis", "CIFS mounted share scan" —
    describes HOW ADscan looked, not an asset the finding affects, and must
    never surface in the client asset list. The file/path shape is the
    discriminator: a methodology phrase carries no path separator or file
    extension, so :func:`_looks_like_artifact` returns False for it. Generalized
    against any tool/methodology string reaching the ``artifact`` detail, not a
    per-name blocklist.
    """
    return _looks_like_artifact(str(value or "").strip())


def classify_asset_type(value: str) -> str:
    """Guess an asset's type from its display string alone.

    The FALLBACK, for a finding the engine never stamped with typed entities.
    Prefer :func:`resolve_asset_type`, which reads the type the engine resolved
    against the directory.

    A name on its own does not say what kind of object it is, and this function
    is where that showed: ``khal.drogo`` has a dot so it read as a host,
    ``BRAAVOS.ESSOS.LOCAL (192.168.180.23)`` has a space so it read as a user,
    ``sql_svc`` starts with ``sql`` so it read as a host, and every group read
    as a user. Those guesses are only ever right by coincidence; they are kept
    for artifacts that predate the typed entities, where a guess beats nothing.
    """
    text = str(value or "").strip()
    lower = text.lower()
    if not text:
        return "other"
    if lower.startswith("template: "):
        return "template"
    if lower.startswith("ca: "):
        return "ca"
    if lower.startswith("share: "):
        return "share"
    if lower.startswith("artifact: "):
        return "artifact"
    # Asked of the SSOT, never matched on its opening words: the vector label is
    # client copy, so a translated report would file it as a user account.
    from adscan_core.reporting.unauthenticated_reach import (  # noqa: PLC0415
        is_unauthenticated_vector_display,
    )

    if is_unauthenticated_vector_display(text):
        return "access_vector"
    if _looks_like_artifact(text):
        return "artifact"
    if lower.endswith("$"):
        return "host"
    if "@" in text and "/" not in text and "\\" not in text:
        return "user"
    if "." in text and " " not in text:
        return "host"
    if re.match(r"^(dc|srv|sql|fs|ca|pki|wkst|ws|pc|host)[-_0-9a-z]", lower):
        return "host"
    return "user"


def build_asset_type_index(vuln_data: Any) -> dict[str, str]:
    """Map a finding's flat asset strings to the type the engine RESOLVED.

    Built from the typed entities the finalization pass stamped into the
    finding's ``details``, keyed by the same display string the flat extractor
    emits, so a renderer holding only a list of strings can still answer "what
    kind of object is this" from the directory rather than from the name.

    Returns ``{}`` for a finding with no stamped entities; callers then fall
    back to :func:`classify_asset_type`.
    """
    view = _details_view(vuln_data) if isinstance(vuln_data, dict) else {}
    raw = view.get(SERIALIZED_ENTITIES_KEY)
    if not isinstance(raw, list):
        return {}
    index: dict[str, str] = {}
    for entity in raw:
        if not isinstance(entity, dict):
            continue
        entity_type = str(entity.get("type") or "").strip().lower()
        if entity_type in _PREFIXED_ENTITY_TYPES:
            continue
        flat_type = _FLAT_TYPE_BY_ENTITY_TYPE.get(entity_type)
        if not flat_type:
            continue
        for token in (entity.get("display"), entity.get("identifier")):
            text = str(token or "").strip()
            if text:
                index.setdefault(text.casefold(), flat_type)
    return index


#: Sort rank for a stamped privilege tier (smaller = more critical = sorts
#: first). Untiered assets fall to :data:`_UNTIERED_SORT_RANK`, after Tier 2.
_TIER_SORT_RANK: dict[str, int] = {
    PrivilegeTier.TIER0_DIRECT.value: 0,
    PrivilegeTier.TIER0_ESCALATION_CAPABLE.value: 1,
    PrivilegeTier.TIER1.value: 2,
    PrivilegeTier.TIER2.value: 3,
}
_UNTIERED_SORT_RANK = 4


def build_asset_tier_index(vuln_data: Any) -> dict[str, int]:
    """Map a finding's flat asset strings to a privilege-tier SORT RANK.

    Built from the STAMPED ``tier`` the finalization pass wrote onto each
    structured entity (never raw ``isTierZero``), keyed by the same display /
    identifier strings the flat extractor emits. Smaller rank = more critical, so
    the sort puts Tier-0 assets first. Returns ``{}`` for a finding with no
    stamped tier, so an unstamped finding keeps its existing order.
    """
    view = _details_view(vuln_data) if isinstance(vuln_data, dict) else {}
    raw = view.get(SERIALIZED_ENTITIES_KEY)
    if not isinstance(raw, list):
        return {}
    index: dict[str, int] = {}
    for entity in raw:
        if not isinstance(entity, dict):
            continue
        tier = str(entity.get("tier") or "").strip().lower()
        rank = _TIER_SORT_RANK.get(tier)
        if rank is None:
            continue
        for token in (entity.get("display"), entity.get("identifier")):
            text = str(token or "").strip()
            if not text:
                continue
            key = text.casefold()
            # Keep the MOST critical rank when an alias resolves to several.
            if key not in index or rank < index[key]:
                index[key] = rank
    return index


def _asset_tier_rank(asset: str, tier_index: Mapping[str, int] | None) -> int:
    """Return an asset's privilege-tier SORT RANK (Tier-0 first; untiered last)."""
    if tier_index:
        rank = tier_index.get(str(asset or "").strip().casefold())
        if rank is not None:
            return rank
    return _UNTIERED_SORT_RANK


def resolve_asset_type(asset: str, type_index: Mapping[str, str] | None = None) -> str:
    """Return an asset's type, preferring what the engine resolved over a guess.

    ``type_index`` comes from :func:`build_asset_type_index`. When the asset is
    in it the answer is the directory's, which is the whole point: the CSV
    appendix exists to be imported into a GRC tool and filtered by type, so a
    column filled by string heuristics is worse than no column at all.
    """
    if type_index:
        resolved = type_index.get(str(asset or "").strip().casefold())
        if resolved:
            return resolved
    return classify_asset_type(asset)


def _asset_priority(asset: str, asset_type: str) -> tuple[int, str]:
    """Return a priority tuple where smaller values are more critical."""
    lower = asset.lower()
    if asset_type == "host":
        if re.search(r"(^|[-_.])(dc|domaincontroller)([-_.]|$)", lower):
            return 0, lower
        if any(token in lower for token in ("pki", "ca", "adcs", "aia", "cert")):
            return 1, lower
        if any(
            token in lower
            for token in ("sql", "mssql", "exchange", "fs", "file", "hyper", "vcenter")
        ):
            return 2, lower
        if any(token in lower for token in ("srv", "server")):
            return 3, lower
        if any(token in lower for token in ("wkst", "ws", "laptop", "desktop", "pc")):
            return 5, lower
        return 4, lower
    if asset_type in ("user", "group"):
        # Groups keep the account ladder they were sorted by when every group
        # was mis-typed as a user, so naming them correctly does not silently
        # reorder which assets a capped inline list shows.
        if lower in {"administrator", "krbtgt"} or "domain admin" in lower:
            return 1, lower
        if any(token in lower for token in ("admin", "svc", "sql", "backup")):
            return 3, lower
        return 6, lower
    if asset_type == "domain":
        # The domain object is the whole directory. It only ever appears alone
        # (a domain-wide finding names nothing else), so it keeps the mid-table
        # slot the host heuristic used to give it.
        return 4, lower
    if asset_type == "ca":
        return 1, lower
    if asset_type == "template":
        return 2, lower
    if asset_type == "share":
        return 6, lower
    if asset_type == "artifact":
        if "sysvol" in lower or "/policies/" in lower or "\\policies\\" in lower:
            return 2, lower
        return 7, lower
    return 8, lower


def _normalize_relation(value: Any) -> str:
    """Return a normalized relation token."""
    return str(value or "").strip().lower().replace(" ", "")


def _template_cn_from_dn(value: Any) -> str:
    """Return the template CN from a distinguished name or a bare name."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "=" in text and "," in text:
        # CN=VulnTemplate,CN=Certificate Templates,...
        first = text.split(",", 1)[0]
        if "=" in first:
            return first.split("=", 1)[1].strip()
    return text


def _names_no_abused_template(details: Mapping[str, Any]) -> bool:
    """True when the step lists its vulnerable resources and none is a template."""
    resources = details.get("vulnerable_resources")
    if not isinstance(resources, list) or not resources:
        return False
    kinds = [
        str(entry.get("kind") or "").strip().lower()
        for entry in resources
        if isinstance(entry, Mapping)
    ]
    return bool(kinds) and all(kind and kind != "certtemplate" for kind in kinds)


def _adcs_template_names(details: Mapping[str, Any] | None) -> list[str]:
    """Return abused certificate template names via the SSOT extractor.

    Delegates to :func:`adcs_path_display.extract_adcs_template_names` (the
    single source of truth, which understands ``template`` / ``templates`` /
    ``vulnerable_resources`` / ``templates_summary``) and then drops any name
    that is actually an Enterprise CA — the SSOT appends every
    ``vulnerable_resources[].name`` regardless of ``kind``, so a CA would
    otherwise be mislabelled as a template.

    Also recovers the two dominant ESC keys the SSOT does NOT read —
    ``template_dn`` (a distinguished name; the CN is taken) and
    ``template_used_for_run`` (the template name used in the executed run) — so
    findings that only carry those still surface their template.
    """
    if isinstance(details, Mapping) and details.get("ca_setting_observations"):
        # A step a certification authority's own SETTING produces (ESC6, ESC8,
        # ESC11): the weakness and its fix are on the CA. The templates such a
        # step names are the ones a request can go through, and the one the
        # assessment enrolled from to prove it; none of them is abused.
        return []
    template_names = list(extract_adcs_template_names(details))
    if isinstance(details, Mapping):
        cn = _template_cn_from_dn(details.get("template_dn"))
        if cn:
            template_names.append(cn)
        used = str(details.get("template_used_for_run") or "").strip()
        if used and _names_no_abused_template(details):
            # The template the assessment enrolled from to prove a step whose
            # own resources are not templates (an account whose certificate
            # mapping is written, a CA whose permissions are held) is the
            # vehicle of the proof, not the object to correct.
            template_names = [
                name for name in template_names if name.strip().lower() != used.lower()
            ]
        elif used:
            template_names.append(used)

    if not template_names:
        return []

    ca_names = {name.strip().lower() for name in extract_adcs_ca_names(details)}
    result: list[str] = []
    seen: set[str] = set()
    for name in template_names:
        key = name.strip().lower()
        if not key or key in ca_names or key in seen:
            continue
        seen.add(key)
        result.append(name.strip())
    return result


def _adcs_template_and_ca_assets(details: Mapping[str, Any] | None) -> list[str]:
    """Return typed ``Template: ...`` / ``CA: ...`` assets from ADCS details."""
    assets: list[str] = []
    _extend_unique(
        assets, [f"Template: {template}" for template in _adcs_template_names(details)]
    )
    _extend_unique(assets, [f"CA: {ca}" for ca in extract_adcs_ca_names(details)])
    return assets


def _extract_adcs_template_assets(step: dict[str, Any]) -> list[str]:
    """Return template/CA-focused affected assets for ADCS findings when available."""
    details = step.get("details") if isinstance(step.get("details"), dict) else {}
    relation = _normalize_relation(step.get("action") or step.get("relation"))
    if not is_adcs_relation(relation):
        return []

    assets: list[str] = []
    for key in (
        "from",
        "source",
        "source_user",
        "source_username",
        "user",
        "username",
        "credential_username",
    ):
        _extend_unique(assets, _extract_strings(details.get(key)))

    template_assets = _adcs_template_and_ca_assets(details)

    if relation == "adcsesc4" and not template_assets:
        # ESC4 abuses write-access to a template; when no template name is
        # carried in the notes, the target label often IS the template name.
        target_label = str(details.get("to") or details.get("target") or "").strip()
        if target_label:
            candidate = target_label
            if "@" in candidate:
                candidate = candidate.split("@", 1)[0].strip()
            if (
                candidate
                and "." not in candidate
                and "\\" not in candidate
                and "/" not in candidate
            ):
                template_assets = [f"Template: {candidate}"]

    _extend_unique(assets, template_assets)
    return assets


#: Memoized inversion of ``ATTACK_STEP_CATALOG`` (relation -> finding key).
_RELATIONS_BY_VULN_KEY: dict[str, set[str]] | None = None


def _relations_by_vuln_key() -> dict[str, set[str]]:
    """Return ``{vuln_key: {relation, ...}}`` from the attack-step catalog.

    ``ATTACK_STEP_CATALOG`` is keyed by graph relation and each entry declares
    the finding it belongs to, so inverting it recovers every relation a finding
    can appear as. That matters because ``VULN_CATALOG.step_relation`` names at
    most one, and several findings ship under a relation that does not resemble
    their key at all — ``ntlmv1_crack`` edges carry ``CrackNTLMv1``,
    ``laps_readable`` also covers ``SyncLAPSPassword``. Without the inversion the
    edge is filtered out and the finding lists no asset.

    Computed once and memoized; the catalog is a module-level constant.
    """
    global _RELATIONS_BY_VULN_KEY
    if _RELATIONS_BY_VULN_KEY is not None:
        return _RELATIONS_BY_VULN_KEY
    mapping: dict[str, set[str]] = {}
    try:
        from adscan_internal.services.attack_step_catalog import ATTACK_STEP_CATALOG

        for relation, entry in ATTACK_STEP_CATALOG.items():
            vuln_key = (
                entry.get("vuln_key")
                if isinstance(entry, dict)
                else getattr(entry, "vuln_key", None)
            )
            key = str(vuln_key or "").strip().lower()
            alias = _normalize_relation(relation)
            if key and alias:
                mapping.setdefault(key, set()).add(alias)
    except Exception:  # noqa: BLE001 - alias enrichment is never fatal
        mapping = {}
    _RELATIONS_BY_VULN_KEY = mapping
    return mapping


def _relation_aliases_for_vulnerability(vuln_name: str) -> set[str]:
    """Return possible graph relation names associated with a finding key.

    Reads ``step_relation`` from the LITE-safe catalog slice, not the full PRO
    ``VULN_CATALOG``: a graph relation name is a structural join key, not
    product knowledge, and both tiers must resolve the same aliases or the free
    report and the paid kit would name different objects for the same finding.
    """
    key = str(vuln_name or "").strip().lower()
    aliases = {_normalize_relation(vuln_name)}
    step_relation = VULN_CATALOG_STEP_RELATIONS.get(vuln_name)
    if step_relation:
        aliases.add(_normalize_relation(step_relation))
    aliases.update(_relations_by_vuln_key().get(key, set()))
    return {alias for alias in aliases if alias}


def _extract_assets_from_attack_graph_edges(
    target: list[str],
    vuln_name: str,
    attack_graph_edges: Any,
) -> None:
    """Extract correlated assets from attack graph edges."""
    if not isinstance(attack_graph_edges, list):
        return

    relation_aliases = _relation_aliases_for_vulnerability(vuln_name)
    matches: list[str] = []
    seen: set[str] = set()
    for edge in attack_graph_edges:
        if not isinstance(edge, dict):
            continue
        relation = _normalize_relation(edge.get("relation"))
        if relation and relation not in relation_aliases:
            continue
        notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
        if is_adcs_relation(relation):
            _extend_unique(matches, _extract_strings(edge.get("source")), seen)
            _extend_unique(matches, _extract_strings(edge.get("from")), seen)
            adcs_assets = _adcs_template_and_ca_assets(notes)
            _extend_unique(matches, adcs_assets, seen)
            if adcs_assets:
                continue
            # ADCS edge with no template parsed: fall through to target/to, but
            # drop the direct domain-breaker destination (Domain Admins, etc.).
            # The bare domain object is preserved by the filter.
            edge_terminals = _extract_strings(edge.get("target"))
            _extend_unique(edge_terminals, _extract_strings(edge.get("to")))
            _extend_unique(matches, _drop_direct_domain_breaker_assets(edge_terminals), seen)
            continue
        _extend_unique(matches, _extract_strings(edge.get("target")), seen)
        _extend_unique(matches, _extract_strings(edge.get("to")), seen)

    _extend_unique(target, matches)


def _path_relation_tokens(path: dict[str, Any]) -> set[str]:
    """Return every normalized relation token a path carries.

    Reads both places the engine records a step's relation: the flat
    ``relations`` list and the per-step ``action``/``relation`` field. Extracted
    from :func:`_path_matches_vulnerability` so the *one* definition of "which
    relations does this path use" is shared by the per-finding predicate and by
    :func:`count_findings_on_paths`, which needs it once per path rather than
    once per (finding, path) pair.
    """
    tokens: set[str] = set()

    relations = path.get("relations")
    if isinstance(relations, list):
        for relation in relations:
            token = _normalize_relation(relation)
            if token:
                tokens.add(token)

    steps = path.get("steps")
    if isinstance(steps, list):
        for step in steps:
            if not isinstance(step, dict):
                continue
            token = _normalize_relation(step.get("action") or step.get("relation"))
            if token:
                tokens.add(token)

    return tokens


def _path_entry_vector_keys(path: dict[str, Any]) -> set[str]:
    """Return the finding keys whose weakness IS this path's unauthenticated entry.

    A path that begins from a synthetic ``Unauthenticated`` entry node (an SMB
    guest or null session) carries its entry-vector finding as step 0 via the
    SOURCE NODE, not an edge relation, so the relation-alias join below cannot see
    it. This credits it from the shared entry-vector SSOT. Best-effort; never
    raises (a decoder failure degrades to no entry-vector credit).
    """
    try:
        from adscan_core.reporting.unauthenticated_reach import (
            entry_vector_finding_keys_for_path,
        )

        return {
            str(k).strip().lower() for k in entry_vector_finding_keys_for_path(path)
        }
    except Exception:  # noqa: BLE001 — entry-vector enrichment is never fatal
        return set()


def _path_matches_vulnerability(path: dict[str, Any], vuln_name: str) -> bool:
    """Return True when a path contains a step tied to the vulnerability.

    Relation-only by design: this drives affected-ASSET extraction, which reads
    assets off the matching relation STEP. The unauthenticated ENTRY vector
    (guest/null session) is credited only for the on-path COUNT (see
    :func:`count_findings_on_paths` / :func:`_path_entry_vector_keys`), never for
    asset extraction — the entry is a source node with no step to read an asset
    from, and matching it here would pull the path terminal in as a spurious
    affected asset.
    """
    relation_aliases = _relation_aliases_for_vulnerability(vuln_name)
    if not relation_aliases:
        return False
    return bool(_path_relation_tokens(path) & relation_aliases)


def count_findings_on_paths(
    finding_keys: Iterable[Any],
    paths: Iterable[Any],
) -> tuple[int, int]:
    """Count how many findings sit on at least one attack path.

    The topological counterpart to the finding list: a finding that appears on
    no complete path reaches nothing on its own, and the share of findings in
    that state is the field figure this exists to measure. Both halves are
    returned as raw counts and NEVER as a ratio — a percentage cannot be
    re-aggregated across audits, whereas two counts can be summed.

    "On a path" is decided by exactly the same relation-alias join
    :func:`_path_matches_vulnerability` applies (a finding key resolves to the
    graph relations it can appear as, via ``VULN_CATALOG.step_relation`` plus
    the inverted attack-step catalog). Each path's relation tokens are read
    once, so the cost is linear in paths plus one set intersection per finding
    rather than a full re-scan of the path list for every finding.

    Args:
        finding_keys: The finding/vulnerability keys to test, one per finding
            the report counts. Every entry counts toward the denominator —
            including a key with no relation mapping (a posture finding such as
            ``smb_signing_disabled`` has no graph edge and legitimately sits on
            no path) and a blank key — so the denominator matches the finding
            inventory the caller passed in rather than a filtered subset.
        paths: Attack-path dicts (the engine's summary shape). Non-dict entries
            are ignored.

    Returns:
        ``(findings_on_path, findings_total)``. A finding that matches several
        paths counts once.
    """
    dict_paths = [path for path in paths if isinstance(path, dict)]
    path_tokens = [
        tokens
        for tokens in (_path_relation_tokens(path) for path in dict_paths)
        if tokens
    ]
    # The entry-vector finding of each path (guest/null session) is carried as the
    # path's SOURCE NODE, not an edge relation — credit it too, or the guest-entry
    # finding that begins a validated chain never counts as "on the path".
    entry_keys: set[str] = set()
    for path in dict_paths:
        entry_keys |= _path_entry_vector_keys(path)

    findings_total = 0
    findings_on_path = 0
    for key in finding_keys:
        findings_total += 1
        normalized = str(key or "").strip().lower()
        if normalized and normalized in entry_keys:
            findings_on_path += 1
            continue
        aliases = _relation_aliases_for_vulnerability(str(key or ""))
        if not aliases:
            continue
        if any(tokens & aliases for tokens in path_tokens):
            findings_on_path += 1

    return findings_on_path, findings_total


def _extract_assets_from_matching_step(step: dict[str, Any]) -> list[str]:
    """Extract target-like assets from a matching attack step."""
    details = step.get("details") if isinstance(step.get("details"), dict) else {}
    assets: list[str] = []
    relation = _normalize_relation(step.get("action") or step.get("relation"))
    adcs_assets = _extract_adcs_template_assets(step)
    if adcs_assets:
        return adcs_assets
    target_like: list[str] = []
    for key in (
        "to",
        "target",
        "target_host",
        "target_hostname",
        "target_user",
        "target_username",
        "hostname",
        "computer",
        "host",
        "user",
        "username",
        "hosts",
        "hosts_list",
    ):
        _extend_unique(target_like, _extract_strings(details.get(key)))

    # Drop the path TERMINAL when it is a direct domain-breaker destination
    # (e.g. Domain Admins / Enterprise Admins / krbtgt / a DC). That is where
    # the escalation lands, not the asset the finding affects. The bare domain
    # object survives the filter (DCSync / domain-wide).
    _extend_unique(assets, _drop_direct_domain_breaker_assets(target_like))

    if relation in _SOURCE_RELEVANT_RELATIONS:
        for key in (
            "from",
            "source",
            "source_user",
            "source_username",
            "user",
            "username",
            "credential_username",
        ):
            _extend_unique(assets, _extract_strings(details.get(key)))

    _SHARE_KEYS = {"share", "shares", "shares_list"}
    _ARTIFACT_KEYS = {"artifact", "source_xml"}
    for key in _CONTEXT_DETAIL_KEYS_BY_RELATION.get(relation, ()):
        values = _extract_strings(details.get(key))
        if not values:
            continue
        if key in _SHARE_KEYS:
            # A share edge carries the list twice — ``shares_list`` and the
            # pre-joined ``shares`` display string — so split the joined form
            # instead of emitting "DEV, HR, SYSVOL" as one asset.
            tokens: list[str] = []
            for value in values:
                _extend_unique(tokens, _split_joined_display_tokens(value))
            _extend_unique(assets, [f"Share: {token}" for token in tokens])
        elif key in _ARTIFACT_KEYS:
            # Only a concrete file/path-like artifact is a client-facing asset;
            # a scan-methodology marker is dropped (see _artifact_is_client_asset).
            _extend_unique(
                assets,
                [
                    f"Artifact: {value}"
                    for value in values
                    if _artifact_is_client_asset(value)
                ],
            )
        else:
            _extend_unique(assets, values)

    return assets


def _extract_assets_from_attack_paths(
    target: list[str],
    vuln_name: str,
    attack_paths: Any,
) -> None:
    """Extract affected assets from attack paths correlated to the finding."""
    if not isinstance(attack_paths, list):
        return

    relation_aliases = _relation_aliases_for_vulnerability(vuln_name)
    if not relation_aliases:
        return

    matches: list[str] = []
    seen: set[str] = set()
    for path in attack_paths:
        if not isinstance(path, dict) or not _path_matches_vulnerability(
            path, vuln_name
        ):
            continue

        matched_step_assets: list[str] = []
        steps = path.get("steps")
        if isinstance(steps, list):
            for step in steps:
                if not isinstance(step, dict):
                    continue
                relation = step.get("action") or step.get("relation")
                if _normalize_relation(relation) not in relation_aliases:
                    continue
                _extend_unique(
                    matched_step_assets, _extract_assets_from_matching_step(step)
                )

        if matched_step_assets:
            _extend_unique(matches, matched_step_assets, seen)
            continue

        # The path-level target fallback is the terminal; drop it when it is a
        # direct domain-breaker destination (keep the bare domain object).
        _extend_unique(
            matches,
            _drop_direct_domain_breaker_assets(_extract_strings(path.get("target"))),
            seen,
        )

    _extend_unique(target, matches)


def _details_view(vuln_data: Any) -> dict[str, Any]:
    """Return the details mapping for a finding.

    ``vuln_data`` may already BE the flattened details dict (the report-builder /
    HTML path) or may carry a nested ``details`` sub-dict (the technical-report
    path). This merges both views so extractors find the keys either way.
    """
    if not isinstance(vuln_data, dict):
        return {}
    nested = vuln_data.get("details")
    if isinstance(nested, dict):
        merged = dict(vuln_data)
        merged.update(nested)
        return merged
    return vuln_data


def _password_redacted_assets(details: Mapping[str, Any]) -> list[str]:
    """Return a single redacted-password marker when a secret is present.

    The actual secret is never emitted as an affected asset; presence is shown
    via a fixed marker so the report can state that credential material was
    recovered without exposing it.
    """
    for key in ("password", "secret", "plaintext", "cleartext", "value"):
        value = details.get(key)
        if _is_non_empty_string(value):
            return [f"Password: {client_secret_display()}"]
    # A graph-sourced secret is recorded as a credential-store reference.
    if note_has_recovered_secret(details, "password", "secret", "plaintext", "cleartext"):
        return [f"Password: {client_secret_display()}"]
    return []


_SOURCE_PRINCIPAL_KEYS: tuple[str, ...] = (
    "from",
    "source",
    "source_user",
    "source_username",
    "user",
    "username",
    "credential_username",
)


def _extract_registry_extras_from_details(vuln_name: str, vuln_data: Any) -> list[str]:
    """Pull the rule's source principals + typed extras from the finding details.

    Used on the direct (no-attack_path) path where ``vuln_data`` is/contains the
    flattened ``details`` dict. Source principals and target are governed by the
    finding-key rule in ``affected_asset_rules``; the relation-driven path/edge
    extractors handle the same axes when a correlated attack path is in scope.
    """
    details = _details_view(vuln_data)
    if not details:
        return []
    rule = rule_for(vuln_name)

    assets: list[str] = []

    if rule.source is SourceMode.PRINCIPALS:
        for key in _SOURCE_PRINCIPAL_KEYS:
            _extend_unique(assets, _extract_strings(details.get(key)))

    if rule.target is TargetMode.KEEP:
        target_like: list[str] = []
        for key in ("to", "target", "target_user", "target_username", "target_host"):
            _extend_unique(target_like, _extract_strings(details.get(key)))
        _extend_unique(assets, _drop_direct_domain_breaker_assets(target_like))
    elif rule.target is TargetMode.DROP_BREAKER:
        target_like = []
        for key in ("to", "target"):
            _extend_unique(target_like, _extract_strings(details.get(key)))
        _extend_unique(assets, _drop_direct_domain_breaker_assets(target_like))

    if not rule.extras:
        return assets
    if Extra.TEMPLATES in rule.extras:
        _extend_unique(
            assets,
            [f"Template: {template}" for template in _adcs_template_names(details)],
        )
    if Extra.CA in rule.extras:
        _extend_unique(assets, [f"CA: {ca}" for ca in extract_adcs_ca_names(details)])
    if Extra.HOST in rule.extras:
        for key in ("host", "hostname", "hosts", "hosts_list"):
            _extend_unique(assets, _extract_strings(details.get(key)))
    if Extra.SHARE_PATH in rule.extras:
        _extend_unique(
            assets,
            [f"Share: {location}" for location in extract_share_locations(details)],
        )
    if Extra.ARTIFACT in rule.extras:
        for key in ("artifact", "source_xml", "unc_path"):
            values = _extract_strings(details.get(key))
            _extend_unique(
                assets,
                [
                    f"Artifact: {value}"
                    for value in values
                    if _artifact_is_client_asset(value)
                ],
            )
    if Extra.PASSWORD_REDACTED in rule.extras:
        _extend_unique(assets, _password_redacted_assets(details))
    if Extra.READ_SET in rule.extras:
        _extend_unique(assets, _read_set_assets(details))
    if Extra.NULL_SESSION_VECTOR in rule.extras:
        _extend_unique(assets, _null_session_vector_assets(details))
    return assets


def _read_set_assets(details: Mapping[str, Any]) -> list[str]:
    """Flat display strings for the measured READ-set (who can read the file).

    Reads ``details.read_set`` (the mxac/read-set SSOT's ``{"sid","label"}``
    records). Never fabricated — an absent read-set yields no assets.
    """
    raw = details.get("read_set")
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for entry in raw:
        if not isinstance(entry, Mapping):
            continue
        label = str(entry.get("label") or entry.get("sid") or "").strip()
        if label:
            _extend_unique(out, [label], seen)
    return out


def _null_session_vector_assets(details: Mapping[str, Any]) -> list[str]:
    """Flat display for the null/guest access VECTOR, honesty-gated.

    Surfaced ONLY when the finding carries a PROVEN ``unauthenticated_reachable``
    + a known ``reached_via`` token (never from a broad SID alone). Worded from
    the ONE SSOT so the PDF flat list matches the structured entity.
    """
    from adscan_core.reporting.unauthenticated_reach import (  # noqa: PLC0415
        REACHED_VIA_GUEST_SESSION,
        REACHED_VIA_NULL_SESSION,
        unauthenticated_vector_display,
    )

    if details.get("unauthenticated_reachable") is not True:
        return []
    reached_via = str(details.get("reached_via") or "").strip()
    if reached_via.lower() not in {REACHED_VIA_NULL_SESSION, REACHED_VIA_GUEST_SESSION}:
        return []
    return [unauthenticated_vector_display(reached_via)]


def _flat_assets_from_structured_entities(vuln_data: Any) -> list[str]:
    """Lift serialized structured entities into flat, typed display strings.

    Reads ``_affected_assets_struct`` (the engine's standardized entity list,
    when present) and returns the flat strings the PDF/appendix renderers expect.
    Hosts keep their rich ``display`` (FQDN + IP). Template / CA / share /
    artifact entities are re-prefixed (``Template: …`` etc.) so the existing
    ``classify_asset_type`` keeps working. Returns ``[]`` when no structured
    entities are present so the legacy extraction path runs unchanged.
    """
    view = _details_view(vuln_data) if isinstance(vuln_data, dict) else {}
    raw = view.get("_affected_assets_struct")
    if not isinstance(raw, list) or not raw:
        return []
    prefix_by_type = {
        "template": "Template: ",
        "ca": "CA: ",
        "share": "Share: ",
        "artifact": "Artifact: ",
    }
    out: list[str] = []
    seen: set[str] = set()
    from adscan_core.reporting.affected_asset_roles import (  # noqa: PLC0415
        is_synthetic_entry_entity,
    )

    for entry in raw:
        if not isinstance(entry, dict) or is_synthetic_entry_entity(entry):
            continue
        asset_type = str(entry.get("type") or "").strip().lower()
        display = str(entry.get("display") or entry.get("identifier") or "").strip()
        if not display:
            continue
        prefix = prefix_by_type.get(asset_type, "")
        if prefix:
            # Re-prefix using the stable identifier (the bare template/CA name),
            # not the host-style display, so classification stays correct.
            name = str(entry.get("identifier") or display).strip()
            _extend_unique(out, [f"{prefix}{name}"], seen)
        elif asset_type == "credential":
            _extend_unique(out, [f"Password: {client_secret_display()}"], seen)
        else:
            _extend_unique(out, [display], seen)
    return out


def is_precise_share_locator(value: str) -> bool:
    """Return True when a share asset names a file, not just the share."""
    text = str(value or "")
    if text.lower().startswith("share: "):
        text = text[len("share: ") :]
    return "\\" in text or "/" in text


def prefer_precise_share_locators(assets: Iterable[str]) -> list[str]:
    """Drop bare share names once the exact secret-bearing files are known.

    A share-secret finding can learn its shares twice: the per-hit file paths the
    scan recorded, and the coarser share list an attack-graph edge carries (which
    is the scan's SCOPE, not where the secret was). Listing both puts shares the
    secret is not in next to the file it is in. When any locator names a file,
    the coarse names are noise.
    """
    values = list(assets)
    share_values = [value for value in values if classify_asset_type(value) == "share"]
    if not any(is_precise_share_locator(value) for value in share_values):
        return values
    return [
        value
        for value in values
        if classify_asset_type(value) != "share" or is_precise_share_locator(value)
    ]


def extract_affected_assets(
    vuln_name: str,
    vuln_data: Any,
    *,
    domain_name: str | None = None,
    attack_paths: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Return a normalized list of affected assets for a finding.

    The report pipeline mixes legacy values, summarized values, and technical
    report details. This helper prefers explicit asset keys but also handles
    summarized lists stored under ``sample``.
    """
    raw = _extract_affected_assets_raw(
        vuln_name,
        vuln_data,
        domain_name=domain_name,
        attack_paths=attack_paths,
    )
    if is_ca_setting_finding(vuln_name):
        # The weakness is a setting of the certification authority: a template
        # reached through a correlated route is a vehicle, never the asset.
        raw = [value for value in raw if not str(value).lower().startswith("template: ")]
    return _humanize_principal_assets(
        prefer_precise_share_locators(raw),
        vuln_data,
        domain_name,
    )


def _humanize_principal_assets(
    assets: list[str], vuln_data: Any, domain_name: str | None
) -> list[str]:
    """Humanize every PRINCIPAL-typed asset string in place at the flat SSOT.

    This is the ONE seam where the affected-assets flat list is made
    client-ready, so EVERY consumer of :func:`extract_affected_assets` — the SAR
    Affected Assets field, the machine-readable appendix and exports, the
    Playbook, the compliance host scraper, the report builder — names a principal
    exactly as the report graph, the writeup and the web CTEM do. A ``user`` /
    ``group`` asset is routed through the prose humanizer SSOT
    :func:`~adscan_internal.services.well_known_principals.humanize_principal_for_prose`
    so an all-caps user account (``SVC_TGS``) reads ``svc_tgs``, a well-known
    identity renders canonical (``Everyone`` / ``Users``), a ``@WELLKNOWN``
    sentinel is stripped, and a bare SID resolves to a friendly name. A
    LOCALE-translated built-in group renders in the environment's OWN directory
    language (Italian ``Computer del dominio``) — never translated to English:
    the struct entity's ``display`` already carries the directory's real
    mixed-case name, and the prose SSOT preserves it verbatim. A host FQDN, the
    domain object, and a bare machine account (``BRAAVOS$``) are lower-cased
    through the domain SSOT so the whole report renders one casing; a template, a
    CA, a share and an artifact pass through untouched. A trailing qualifier
    (`` · attribute``) is preserved; only the principal name is humanized.
    """
    if not assets:
        return assets
    type_index = build_asset_type_index(vuln_data)
    original_name_index = _principal_original_name_index(vuln_data)
    humanized: list[str] = []
    for asset in assets:
        asset_type = resolve_asset_type(asset, type_index)
        name, sep, qualifier = str(asset).partition(ACCOUNT_QUALIFIER_SEPARATOR)
        if asset_type in ("user", "group"):
            # Prefer the directory's ORIGINAL-cased name (the struct entity's
            # ``display`` / a stored account record) so a localized built-in group
            # keeps its real mixed casing (``Computer del dominio``) rather than a
            # de-shout/title-case. Falls back to the raw asset name when the finding
            # carries no original-cased record. The prose SSOT then only strips a
            # ``@WELLKNOWN`` / intra-domain ``@domain`` suffix, canonicalizes a
            # well-known identity, and lower-cases a shouting user account — it
            # preserves an already-mixed-case name verbatim (never title-cases it).
            source_name = original_name_index.get(
                name.strip().casefold()
            ) or original_name_index.get(
                name.strip().split("@", 1)[0].strip().casefold()
            )
            display = humanize_principal_for_prose(
                label=(source_name or name).strip(),
                kind="Group" if asset_type == "group" else "User",
                report_domain=str(domain_name or ""),
            )
        elif asset_type in ("host", "domain"):
            # A host FQDN (``DC.ACTIVE.HTB``), the domain object (``ACTIVE.HTB``)
            # and a bare machine account (``BRAAVOS$``) are case-insensitive names
            # the graph stores SHOUTING; the rest of the report renders them
            # lower-case (``dc.active.htb`` / ``active.htb`` / ``braavos$``). Route
            # through the same domain SSOT the graph node labels use so the
            # affected-assets list, the Playbook and the appendix name a host the
            # SAME lower-case way as the attack-path diagram. ``humanize_domain_for_display``
            # only lower-cases/trims, so it is safe for an FQDN+IP display, an IP,
            # a bare NetBIOS host, and a machine account alike.
            display = humanize_domain_for_display(name.strip())
        elif asset_type == "template":
            # A directory can return a certificate template's DISPLAY name
            # SHOUTING (a localized default template, Italian ``CONTROLLER DI
            # DOMINIO`` / ``AUTENTICAZIONE KERBEROS``). De-shout it to the
            # directory's own casing (never translated), preserving the
            # ``Template: `` prefix. A CA name (``CORP-CA``) is deliberately NOT
            # de-shouted — it is an acronym/host-style identifier, not a phrase.
            prefix, psep, tname = name.partition(": ")
            if psep and tname.strip():
                display = f"{prefix}: {deshout_display_label(tname.strip())}"
            else:
                display = deshout_display_label(name.strip())
        else:
            humanized.append(asset)
            continue
        if not display:
            humanized.append(asset)
            continue
        humanized.append(f"{display}{sep}{qualifier}" if sep else display)
    return humanized


def _principal_original_name_index(vuln_data: Any) -> dict[str, str]:
    """Map a finding's principal names to the directory's ORIGINAL-cased name.

    Keyed by the casefolded name the flat extractor emits, valued by the
    directory's real mixed-case display (the struct entity ``display``), so the
    flat humanizer can render a LOCALE-translated built-in group in its OWN
    language and casing (``Computer del dominio``) instead of a shouting label it
    would title-case. Built best-effort from the structured entities and the
    account records; a finding with neither yields ``{}`` (the humanizer then
    falls back to the raw asset name). Returns ``{}`` on any failure — the
    original-name lookup is an enrichment, never a hard dependency.
    """
    index: dict[str, str] = {}
    try:
        view = _details_view(vuln_data) if isinstance(vuln_data, dict) else {}

        raw = view.get(SERIALIZED_ENTITIES_KEY)
        if isinstance(raw, list):
            for entity in raw:
                if not isinstance(entity, dict):
                    continue
                # The entity ``display`` of a QUALIFIED record already carries
                # its qualifier (``svc_legacy · description``). The value here
                # is the PRINCIPAL name only: the humanizer splits the asset on
                # the separator and re-appends the qualifier itself, so storing
                # the qualified form made it render twice
                # (``svc_legacy · description · description``, shipped on every
                # directory-attribute-secret finding, and it also broke the
                # per-row badge lookup, which keys on the rendered text).
                original = (
                    str(entity.get("display") or "")
                    .partition(ACCOUNT_QUALIFIER_SEPARATOR)[0]
                    .strip()
                )
                if not original:
                    continue
                for token in (entity.get("display"), entity.get("identifier")):
                    text = str(token or "").strip()
                    if text:
                        index.setdefault(text.casefold(), original)
                        index.setdefault(
                            text.split("@", 1)[0].strip().casefold(), original
                        )

        for source in (view, vuln_data):
            for name, _sid, qualifier in iter_account_records(source):
                bare = str(name or "").strip()
                if not bare:
                    continue
                display = format_account_display(name, qualifier).strip()
                if display:
                    index.setdefault(display.casefold(), bare)
                index.setdefault(bare.casefold(), bare)
    except Exception:  # noqa: BLE001 - original-name lookup is never fatal
        return {}
    return index


def _drop_machine_account_shadows(assets: list[str]) -> list[str]:
    """Drop a bare hostname when the same host's machine account is listed.

    One finding can reach this list through two containers written by two
    detectors: a plain host list (``MEEREEN``) and a per-account record carrying
    the machine account (``MEEREEN$``). They are the same computer, and listing
    both names one host twice — visible to the client as two affected objects.
    The machine account is the directory object, so it is the one kept.
    """
    machine_accounts = {
        asset.strip().lower()[:-1] for asset in assets if asset.strip().endswith("$")
    }
    if not machine_accounts:
        return assets
    return [
        asset
        for asset in assets
        if asset.strip().endswith("$") or asset.strip().lower() not in machine_accounts
    ]


def _extract_affected_assets_raw(
    vuln_name: str,
    vuln_data: Any,
    *,
    domain_name: str | None = None,
    attack_paths: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Collect the affected assets before the precision preference is applied."""
    if isinstance(vuln_data, list):
        return _extract_strings(vuln_data)

    if not isinstance(vuln_data, dict):
        return [domain_name] if _is_non_empty_string(domain_name) and vuln_data else []

    assets: list[str] = []

    precomputed_assets = vuln_data.get("_affected_assets")
    if isinstance(precomputed_assets, list):
        _extend_unique(assets, _extract_strings(precomputed_assets))
        if assets:
            return assets

    # The engine's standardized, structured entities (when serialized into the
    # finding details by the report finalization pass) are the richest source:
    # their host ``display`` already carries BOTH FQDN and IP
    # (``MEEREEN.ESSOS.LOCAL (192.168.180.12)``). Lift them into flat display
    # strings here so the PDF main report AND the bonus appendices — which both
    # route through this extractor — render the SAME IP+FQDN host strings the
    # web shows. The typed prefixes (Template:/CA:/Share:/Artifact:) are
    # reconstructed so downstream classification stays consistent.
    structured_assets = _flat_assets_from_structured_entities(vuln_data)
    if structured_assets:
        _extend_unique(assets, structured_assets)
        return assets

    rule = rule_for(vuln_name)

    # Attack-graph correlation only applies to per-principal attack-step
    # findings. A host / account / domain-scoped finding names its OWN affected
    # principals, so correlating it to an edge would list the same thing twice
    # in two different spellings — and the structured side already gates this
    # way, so gating here is what keeps the PDF and the platform identical.
    if rule.scope is Scope.PER_PRINCIPAL:
        _extract_assets_from_attack_graph_edges(
            assets,
            vuln_name,
            vuln_data.get("attack_graph_edges"),
        )

    for key in _DIRECT_ASSET_KEYS:
        if key not in vuln_data:
            continue
        _extend_unique(assets, _extract_strings(vuln_data.get(key)))

    if rule.scope is Scope.PER_PRINCIPAL:
        _extract_assets_from_attack_paths(assets, vuln_name, attack_paths)

    # Registry-driven typed extras pulled directly from the finding details.
    # The report pipeline often hands us the flattened ``details`` dict as
    # ``vuln_data`` (no attack_paths in scope), so the ESC templates/CA, the
    # share path/host, and the GPP artifact must surface from the details too —
    # not only from a correlated attack path. Composition (which extras apply)
    # is declared per finding-key in ``affected_asset_rules``.
    _extend_unique(assets, _extract_registry_extras_from_details(vuln_name, vuln_data))

    # Host/account-scoped findings (SMB signing, SMBv1, password-not-required,
    # stale passwords, a secret in a directory attribute) carry their affected
    # principals as list-of-dicts under ``details.accounts`` / ``details.hosts``
    # or the detector-specific container their rule declares. The generic list
    # scan below only handles flat lists, so without this the bare-domain
    # fallback would fire.
    _extend_unique(assets, _extract_account_assets(vuln_data.get("details"), rule=rule))
    _extend_unique(assets, _extract_account_assets(vuln_data, rule=rule))

    assets = _drop_machine_account_shadows(assets)

    if assets:
        return assets

    # Last resort: treat ANY list in the details as affected assets. Opt-in per
    # rule and off by default — this is what once rendered a credential
    # detector's rule names ("CMD ConvertTo-SecureString") as the affected
    # assets of a client finding. A finding with no declared locator falls
    # through to the domain below instead: vague, but never wrong.
    if rule.scan_details_lists:
        for key, value in vuln_data.items():
            if key in _IGNORED_KEYS:
                continue
            if isinstance(value, list):
                _extend_unique(assets, _extract_strings(value))

        if assets:
            return assets

    return [domain_name] if _is_non_empty_string(domain_name) and vuln_data else []


def summarize_affected_assets(
    vuln_name: str,
    vuln_data: Any,
    *,
    domain_name: str | None = None,
    attack_paths: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return a structured summary of affected assets for display and exports."""
    assets = extract_affected_assets(
        vuln_name,
        vuln_data,
        domain_name=domain_name,
        attack_paths=attack_paths,
    )
    type_index = build_asset_type_index(vuln_data)
    asset_types = {asset: resolve_asset_type(asset, type_index) for asset in assets}
    asset_type_counts = {
        "host": 0,
        "user": 0,
        "group": 0,
        "domain": 0,
        "template": 0,
        "ca": 0,
        "share": 0,
        "artifact": 0,
        "credential": 0,
        "other": 0,
    }
    for asset_type in asset_types.values():
        if asset_type not in asset_type_counts:
            asset_type_counts["other"] += 1
            continue
        asset_type_counts[asset_type] += 1

    domain_controller_count = 0
    non_dc_count = 0
    privileged_user_count = 0
    general_user_count = 0
    if isinstance(vuln_data, dict):
        dcs = vuln_data.get("dcs")
        non_dcs = vuln_data.get("non_dcs")
        admin_users = vuln_data.get("admin_users")
        priv_users = vuln_data.get("priv_users")
        general_users = vuln_data.get("general_users")
        if isinstance(dcs, list):
            domain_controller_count = len(_extract_strings(dcs))
        if isinstance(non_dcs, list):
            non_dc_count = len(_extract_strings(non_dcs))
        if isinstance(admin_users, list):
            privileged_user_count += len(_extract_strings(admin_users))
        if isinstance(priv_users, list):
            privileged_user_count += len(_extract_strings(priv_users))
        if isinstance(general_users, list):
            general_user_count = len(_extract_strings(general_users))

    # Stamped privilege tier is the PRIMARY sort key (Tier-0 first), so the named
    # assets above the inline cap are the ones that matter; the existing
    # per-type / name priority is the secondary key, unchanged. Reordering only —
    # the collapse / overflow / appendix mechanism is untouched.
    tier_index = build_asset_tier_index(vuln_data)
    prioritized_assets = sorted(
        assets,
        key=lambda asset: (
            _asset_tier_rank(asset, tier_index),
            *_asset_priority(asset, asset_types[asset]),
        ),
    )
    return {
        "total_assets": len(assets),
        "assets": assets,
        "asset_types": asset_types,
        "asset_type_counts": asset_type_counts,
        "domain_controller_count": domain_controller_count,
        "non_dc_count": non_dc_count,
        "privileged_user_count": privileged_user_count,
        "general_user_count": general_user_count,
        "prioritized_assets": prioritized_assets,
    }


def affected_assets_overflow_line(remaining: int) -> str:
    """Return the overflow line shown when a finding's asset list is truncated.

    ``remaining`` is the number of affected assets not shown inline. The line
    points the reader at the bundled complete record so the truncation is never
    a dead end. Single source of truth for the wording across every PDF.
    """
    return trn(
        "… and {n} more asset: full list in {appendix}",
        "… and {n} more assets: full list in {appendix}",
        remaining,
        appendix=AFFECTED_ASSETS_APPENDIX_FILENAME,
    )


def _source_principal_names(vuln_name: str, vuln_data: Any) -> set[str]:
    """Return the lowercased source-principal names for role classification.

    The merged affected-asset list is flat, but the appendix wants a ``role``
    per asset (``source`` / ``target`` / ``affected``). The only axis the SSOT
    distinguishes structurally is the source principals — surfaced when the
    finding's rule sets ``source=PRINCIPALS`` (ESC enrolling principals,
    hassession sources, roastable principals, …). This recovers that set from
    the finding details using the same source-key list the extractor uses, so
    the appendix's role labels stay consistent with the extraction logic and
    cannot drift. Anything not in this set is reported as ``affected`` — the
    honest default for a posture/host/domain-wide finding.
    """
    details = _details_view(vuln_data)
    if not details:
        return set()
    rule = rule_for(vuln_name)
    if rule.source is not SourceMode.PRINCIPALS:
        return set()
    names: list[str] = []
    for key in _SOURCE_PRINCIPAL_KEYS:
        _extend_unique(names, _extract_strings(details.get(key)))
    return {name.strip().lower() for name in names if name.strip()}


def build_affected_asset_records(
    vuln_name: str,
    vuln_data: Any,
    *,
    domain_name: str | None = None,
    attack_paths: list[dict[str, Any]] | None = None,
) -> list[dict[str, str]]:
    """Return the COMPLETE, untruncated affected-asset records for a finding.

    Each record is ``{"asset": str, "asset_type": str, "role": str, "tier": str}``
    where ``role`` is ``"source"`` (a source principal of the finding),
    ``"target"`` (a typed delegation/path target), or ``"affected"`` (the default
    — the vulnerable resource itself, a posture host, or a domain-wide object),
    and ``tier`` is the stamped privilege-tier badge (``Tier 0`` / ``Tier 1`` /
    ``Tier 2``) or ``""`` for an unstamped asset.
    Records are returned in priority order (most critical first), matching the
    inline display ordering, so the appendix and the PDF agree on what the
    "top N" are.

    This is the SSOT the machine-readable appendix iterates. It shares the exact
    extraction path with :func:`summarize_affected_assets` /
    :func:`build_affected_assets_display_entries`, so the appendix can never
    diverge from the PDF's inline list.
    """
    summary = summarize_affected_assets(
        vuln_name,
        vuln_data,
        domain_name=domain_name,
        attack_paths=attack_paths,
    )
    prioritized_assets = list(summary["prioritized_assets"])
    asset_types = summary.get("asset_types") or {}
    source_names = _source_principal_names(vuln_name, vuln_data)
    # The stamped privilege-tier badge per asset (``Tier 0`` / ``Tier 1`` /
    # ``Tier 2``), so the machine-readable appendix carries the same tier signal
    # the inline deliverable lists show. Empty for an unstamped asset.
    meta_index = _build_asset_display_meta_index(vuln_data)

    records: list[dict[str, str]] = []
    for asset in prioritized_assets:
        asset_type = asset_types.get(asset) or classify_asset_type(asset)
        # Source principals are the only axis the SSOT distinguishes
        # structurally; every other asset (the vulnerable resource, a posture
        # host, the domain object, a typed template/CA/share/artifact) is the
        # thing the finding affects. Reporting those as ``affected`` is honest;
        # we never fabricate a ``target`` label we cannot derive reliably.
        role = "source" if asset.strip().lower() in source_names else "affected"
        meta = meta_index.get(str(asset or "").strip().casefold()) or {}
        records.append(
            {
                "asset": asset,
                "asset_type": asset_type,
                "role": role,
                "tier": meta.get("tier_badge") or "",
                # The concrete per-asset measured value (staleness date + age /
                # obsolete-OS string); empty for a finding with no metric.
                "metric": meta.get("metric") or "",
                # Roasting per-account crack status (``cracked`` / ``attempted`` /
                # ``exposed``); ``""`` for every non-roasting asset.
                "crack_status": meta.get("crack_status") or "",
                # Directory-attribute secret: whether the leaked value
                # authenticated as this object (``authenticated`` /
                # ``unproven``); ``""`` when the finding's rows all share one
                # state or it is not that family.
                "secret_status": meta.get("secret_status") or "",
            }
        )
    return records


#: Name fragments (substring match, lowercased leaf) that identify an Exchange
#: health / system mailbox — the accounts Exchange creates and manages for its
#: own monitoring, discovery, migration and federation. A ForceChangePassword
#: grant from an Exchange management group onto one of these is by-design
#: self-management, not an over-scoped delegation.
_EXCHANGE_SYSTEM_MAILBOX_SUBSTRINGS: tuple[str, ...] = (
    "healthmailbox",
    "systemmailbox",
    "discoverysearchmailbox",
    "federatedemail",
    "migration.",
    "exchange online-applicationaccount",
)
#: Name prefixes (lowercased leaf) that identify an Exchange-provisioned account:
#: ``SM_*`` are the linked accounts Exchange creates for shared / room mailboxes.
_EXCHANGE_SYSTEM_MAILBOX_PREFIXES: tuple[str, ...] = ("sm_",)


def _exchange_mailbox_leaf(asset: str) -> str:
    """Return the lowercased account leaf of an affected-asset display string."""
    name = asset.strip().lower()
    if "\\" in name:  # DOMAIN\sAMAccountName
        name = name.rsplit("\\", 1)[-1]
    # A display string may carry a ``account · qualifier`` suffix — the account
    # is the part before the separator.
    name = name.split(" · ", 1)[0]
    return name.strip()


def _is_exchange_system_mailbox(asset: str) -> bool:
    """Return True when the affected asset is an Exchange health/system mailbox.

    Matches on the account name only (HealthMailbox*, SM_*, SystemMailbox,
    DiscoverySearchMailbox, FederatedEmail, Migration.*), so an Exchange source
    principal (``Exchange Windows Permissions``, ``Exchange Servers``) is never
    caught — only the by-design mailbox TARGETS are.
    """
    leaf = _exchange_mailbox_leaf(asset)
    if not leaf:
        return False
    if any(leaf.startswith(prefix) for prefix in _EXCHANGE_SYSTEM_MAILBOX_PREFIXES):
        return True
    return any(fragment in leaf for fragment in _EXCHANGE_SYSTEM_MAILBOX_SUBSTRINGS)


def _exchange_system_mailbox_collapse_line(count: int) -> str:
    """Return the single annotated row that stands in for the Exchange mailboxes."""
    return trn(
        "{n} Exchange system mailbox (HealthMailbox and SM_ accounts), reset by "
        "Exchange as part of normal operation",
        "{n} Exchange system mailboxes (HealthMailbox and SM_ accounts), reset by "
        "Exchange as part of normal operation",
        count,
    )


def build_affected_assets_display_entries(
    vuln_name: str,
    vuln_data: Any,
    *,
    domain_name: str | None = None,
    attack_paths: list[dict[str, Any]] | None = None,
) -> list[tuple[str, str]]:
    """Build display entries for a deliverable PDF's Affected Assets field.

    Each tuple is ``(kind, text)`` where ``kind`` is ``"bullet"`` or
    ``"paragraph"``. The list is capped at :data:`INLINE_AFFECTED_ASSETS_CAP`
    assets, rendered in priority order (most critical first via
    :func:`_asset_priority`). When a finding has more than the cap, the top
    ``cap`` assets render as bullets followed by a single overflow paragraph
    that names the bundled appendix carrying the complete list. The render path
    therefore only ever materialises ``<= cap`` entries, so a finding with
    thousands of affected assets cannot bloat the PDF or the template loop.

    A finding whose :class:`AssetRule` sets
    ``collapse_exchange_system_targets`` (ForceChangePassword) folds every
    Exchange health/system mailbox target into ONE annotated row, so the
    genuinely over-scoped human/service-account grants stay itemized and the
    by-design Exchange self-management does not drown them. Display-only: the
    machine-readable appendix and the structured entities still carry every
    mailbox.
    """
    summary = summarize_affected_assets(
        vuln_name,
        vuln_data,
        domain_name=domain_name,
        attack_paths=attack_paths,
    )
    # Principals are already humanized at the flat SSOT (extract_affected_assets),
    # so every consumer — this display list, the appendix/exports, the Playbook —
    # names them identically. No per-surface humanization here.
    prioritized_assets = list(summary["prioritized_assets"])

    if rule_for(vuln_name).collapse_exchange_system_targets:
        return _build_display_entries_collapsing_exchange(prioritized_assets)

    total_assets = int(summary["total_assets"])
    if total_assets <= INLINE_AFFECTED_ASSETS_CAP:
        return [("bullet", asset) for asset in prioritized_assets]

    shown = prioritized_assets[:INLINE_AFFECTED_ASSETS_CAP]
    entries: list[tuple[str, str]] = [("bullet", asset) for asset in shown]
    remaining = total_assets - len(shown)
    if remaining > 0:
        entries.append(("paragraph", affected_assets_overflow_line(remaining)))
    return entries


def _build_display_entries_collapsing_exchange(
    prioritized_assets: list[str],
) -> list[tuple[str, str]]:
    """Render the affected-asset entries with Exchange system mailboxes folded.

    Non-Exchange assets (source principals + genuinely over-scoped human/service
    targets) are itemized in priority order, capped at
    :data:`INLINE_AFFECTED_ASSETS_CAP` with the usual overflow line. The Exchange
    health/system mailbox targets are replaced by ONE annotated row appended
    last, so they are disclosed but de-emphasized.
    """
    exchange_mailboxes = [
        a for a in prioritized_assets if _is_exchange_system_mailbox(a)
    ]
    other_assets = [a for a in prioritized_assets if not _is_exchange_system_mailbox(a)]

    shown = other_assets[:INLINE_AFFECTED_ASSETS_CAP]
    entries: list[tuple[str, str]] = [("bullet", asset) for asset in shown]
    if exchange_mailboxes:
        entries.append(
            ("bullet", _exchange_system_mailbox_collapse_line(len(exchange_mailboxes)))
        )
    remaining = len(other_assets) - len(shown)
    if remaining > 0:
        entries.append(("paragraph", affected_assets_overflow_line(remaining)))
    return entries


# --------------------------------------------------------------------------- #
# Enriched display rows — role label, tier badge, per-edge pairing             #
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class AffectedAssetPairEndpoint:
    """One end of a PAIRING row, with its own tier badge + basis.

    A PAIRING finding (``da_sessions`` "Privileged Sessions on Lower-Tier Hosts",
    HasSession, ForceChangePassword) pairs two objects that each hold their own
    privilege tier. The ESAE violation IS the pair of tiers (a Tier-0 user on a
    Tier-1 host), so both must be shown, one per endpoint, rather than a single
    pair badge of only the most-critical side.

    Attributes:
        text: The endpoint's humanized display (``msardo`` / ``it-rep.corp.example``).
        tier_badge: The compact tier badge for THIS endpoint (``Tier 0``), or
            ``None`` when the endpoint carries no stamped tier.
        tier_confidence: ``deterministic`` / ``inferred`` for this endpoint's tier.
        tier_basis: The client-safe qualified basis phrase for this endpoint.
    """

    text: str
    tier_badge: str | None = None
    tier_confidence: str | None = None
    tier_basis: str | None = None


@dataclass(frozen=True)
class AffectedAssetDisplayRow:
    """One rendered affected-asset row, enriched for the client deliverable.

    The enriched twin of a :func:`build_affected_assets_display_entries` tuple.
    Each HTML surface (the SAR, the Playbook, the LITE exposure report) renders
    these so a client sees, per asset, its finding-specific ROLE and its privilege
    TIER, and a PAIRING finding reads as who-can-do-what-to-whom rather than two
    unrelated flat lists.

    Attributes:
        kind: ``"bullet"`` (an asset row) or ``"paragraph"`` (the overflow line
            naming the bundled appendix), exactly as the tuple contract.
        text: The humanized display. For a PAIRING finding this is the composed
            pair — a session renders ``logged-on-user signed in to host (IP)``, a control
            pair renders ``holder → target``.
        tier_badge: The compact privilege-tier badge (``Tier 0`` / ``Tier 1`` /
            ``Tier 2``) read from the stamped entity's ``tier_label``, or ``None``
            for an unstamped asset / the overflow line.
        role_label: The finding-specific client role (``holder``,
            ``roastable-target``, ``session-host`` …), or ``None`` when the row is
            a pair (the connector conveys the roles) or the entity carried none.
        pairing_id: The per-edge pair id for a PAIRING row, else ``None``.
    """

    kind: str
    text: str
    tier_badge: str | None = None
    # Axis-1 confidence + client-safe basis for THIS row's tier verdict, read from
    # the stamped entity (``deterministic`` / ``inferred`` and the qualified phrase
    # ``inferred: member server by operating-system role``). Rendered on demand (a
    # tooltip) next to the badge so the client sees WHY the tier was assigned
    # without cluttering the default view. ``None`` for a plain Tier-2 / unstamped
    # asset, or for a pair row (whose per-endpoint bases ride in ``pair_endpoints``).
    tier_confidence: str | None = None
    tier_basis: str | None = None
    role_label: str | None = None
    pairing_id: str | None = None
    # For a PAIRING row (``user @ host``), the per-endpoint tier badge + basis so
    # the client sees BOTH tiers of the ESAE violation (a Tier-0 user on a Tier-1
    # host), not a single pair badge. Ordered left-to-right as the ``text`` reads.
    # ``None``/empty for a non-pair row.
    pair_endpoints: tuple["AffectedAssetPairEndpoint", ...] = ()
    # The connector between the two endpoints of a PAIRING row (`` signed in to `` for a
    # session pair, `` → `` for a control pair), so a renderer can rebuild
    # ``<badge> left <connector> <badge> right``. Empty for a non-pair row.
    pair_connector: str = ""
    # The concrete per-asset measured value for a staleness/age/obsolete-OS
    # finding (``Last rotated 2017-05-23 (~3,418 days ago)`` / ``Windows Server
    # 2003``), read from the stamped entity's ``metric``. ``None`` for a
    # non-staleness asset / the overflow line.
    metric: str | None = None
    # For a ROASTING asset row (kerberoast / asreproast / timeroast): the honest
    # per-account outcome — ``cracked`` / ``attempted`` / ``exposed`` — read from
    # the stamped entity's ``crack_status``. ``None`` for every other finding.
    crack_status: str | None = None
    # For a DIRECTORY-ATTRIBUTE SECRET row whose finding carries BOTH states:
    # ``authenticated`` when the leaked value opened this object,
    # ``unproven`` when it did not, read from the stamped entity's
    # ``secret_status``. ``None`` elsewhere, including when every row of the
    # finding shares one state (its key and severity carry that).
    secret_status: str | None = None
    # For a BROAD built-in identity (Authenticated Users, Domain Users): how many
    # accounts it covers, so it renders as one object with its reach explained.
    scope_note: str | None = None
    # For an AD CS template or authority: its state as an instance of the step
    # (proven, same configuration, not verified), read from the stamped
    # entity's ``adcs_state_label``. ``None`` elsewhere.
    adcs_label: str | None = None
    # The client-facing ROLE GROUP of the row on an attack-step finding
    # (``exploit`` / ``exposed`` / ``weak_point``, from
    # ``adscan_core.reporting.affected_asset_roles``) and its heading (``Who can
    # exploit it`` ...). Rows arrive ordered by group, so a renderer emits the
    # heading whenever it changes. ``None`` on a finding that is not an attack
    # step, which keeps its single flat block.
    role_group: str | None = None
    role_group_label: str | None = None


# Role labels that mark a per-edge pair as a SESSION pair (``user @ host``),
# rendered user-first; any other pair renders ``source → target``.
_PAIR_SESSION_ROLE_LABELS: frozenset[str] = frozenset(
    {"session-host", "logged-on-user"}
)


def _tier_badge_from_label(tier_label: Any) -> str | None:
    """Return the compact badge (``Tier 0``) from a full tier label.

    The stamped entity carries the full legend label (``Tier 0: Domain Control``);
    the inline deliverable shows only the compact tier (``Tier 0``), so split off
    the leading tier token. ``None`` for an empty / missing label.
    """
    text = str(tier_label or "").strip()
    if not text:
        return None
    return text.split(":", 1)[0].strip() or None


def _build_asset_display_meta_index(vuln_data: Any) -> dict[str, dict[str, str | None]]:
    """Map a finding's flat asset strings to ``{tier_badge, role_label}``.

    Built from the stamped structured entities (``_affected_assets_struct``),
    keyed by the same display / identifier strings the flat extractor emits (and,
    for a typed template / CA / share / artifact, the ``Prefix: name`` form the
    flat list carries). Returns ``{}`` for a finding with no stamped entities, so
    an unstamped finding renders with no badge or role — the backward-compatible
    default. Mirrors :func:`build_asset_tier_index` so the enrichment keys the
    same way the Phase-1 tier sort does.
    """
    view = _details_view(vuln_data) if isinstance(vuln_data, dict) else {}
    raw = view.get(SERIALIZED_ENTITIES_KEY)
    if not isinstance(raw, list):
        return {}
    prefix_by_type = {
        "template": "Template: ",
        "ca": "CA: ",
        "share": "Share: ",
        "artifact": "Artifact: ",
    }
    index: dict[str, dict[str, str | None]] = {}
    for entity in raw:
        if not isinstance(entity, dict):
            continue
        tier_badge = _tier_badge_from_label(entity.get("tier_label"))
        tier_basis = localized_tier_basis(entity.get("tier_basis")) or None
        tier_confidence = str(entity.get("tier_confidence") or "").strip() or None
        role_label = str(entity.get("role_label") or "").strip() or None
        metric = _localized_metric(entity.get("metric")) or None
        crack_status = str(entity.get("crack_status") or "").strip() or None
        secret_status = str(entity.get("secret_status") or "").strip() or None
        adcs_label = _adcs_state_label(entity)
        if (
            tier_badge is None
            and role_label is None
            and metric is None
            and crack_status is None
            and secret_status is None
            and adcs_label is None
        ):
            continue
        meta: dict[str, str | None] = {
            "tier_badge": tier_badge,
            "tier_basis": tier_basis,
            "tier_confidence": tier_confidence,
            "role_label": role_label,
            "metric": metric,
            "crack_status": crack_status,
            "secret_status": secret_status,
            "adcs_label": adcs_label,
        }
        tokens: list[Any] = [entity.get("display"), entity.get("identifier")]
        etype = str(entity.get("type") or "").strip().lower()
        prefix = prefix_by_type.get(etype)
        if prefix:
            ident = str(entity.get("identifier") or entity.get("display") or "").strip()
            if ident:
                tokens.append(f"{prefix}{ident}")
        for token in tokens:
            text = str(token or "").strip()
            if text:
                index.setdefault(text.casefold(), meta)
    return index


def _entity_tier_rank(entity: Mapping[str, Any]) -> int:
    """Return a stamped entity's privilege-tier sort rank (Tier-0 first)."""
    tier = str(entity.get("tier") or "").strip().lower()
    return _TIER_SORT_RANK.get(tier, _UNTIERED_SORT_RANK)


def _group_tier_badge(group: list[Mapping[str, Any]]) -> str | None:
    """Return the badge of the most-critical (lowest-rank) tiered member of a pair.

    A session pair pairs a Tier-0 user with a lower-tier host; surfacing the
    most-critical member's tier is the triage signal the client acts on. ``None``
    when no member carries a stamped tier.
    """
    best_rank = _UNTIERED_SORT_RANK
    best_badge: str | None = None
    for entity in group:
        rank = _entity_tier_rank(entity)
        badge = _tier_badge_from_label(entity.get("tier_label"))
        if badge and rank < best_rank:
            best_rank = rank
            best_badge = badge
    return best_badge


def _entity_display(entity: Mapping[str, Any]) -> str:
    """Return a stamped entity's humanized display string, or ``""``."""
    return str(entity.get("display") or entity.get("identifier") or "").strip()


def _endpoint_from_entities(
    entities: list[Mapping[str, Any]], text: str
) -> AffectedAssetPairEndpoint:
    """Build one pair ENDPOINT carrying its own tier badge + basis.

    The ESAE violation a session pair reports IS the pair of tiers (a Tier-0 user
    on a Tier-1 host), so each endpoint shows its OWN tier, not a single pair
    badge. When a side joins several entities, the most-critical member's tier +
    basis represent the side (same triage choice as :func:`_group_tier_badge`).
    """
    best_rank = _UNTIERED_SORT_RANK
    badge: str | None = None
    basis: str | None = None
    confidence: str | None = None
    for entity in entities:
        rank = _entity_tier_rank(entity)
        cand = _tier_badge_from_label(entity.get("tier_label"))
        if cand and rank < best_rank:
            best_rank = rank
            badge = cand
            basis = localized_tier_basis(entity.get("tier_basis")) or None
            confidence = str(entity.get("tier_confidence") or "").strip() or None
    return AffectedAssetPairEndpoint(
        text=text, tier_badge=badge, tier_confidence=confidence, tier_basis=basis
    )


def _render_pair_row(
    group: list[Mapping[str, Any]], pairing_id: str
) -> AffectedAssetDisplayRow | None:
    """Compose one per-edge pair into a single display row.

    A SESSION pair (``session-host`` / ``logged-on-user`` roles) renders
    user-first as ``logged-on-user signed in to host (IP)``; every other pair renders
    ``source → target`` so the client reads who-can-do-what-to-whom. When one side
    was dropped (e.g. a direct-domain-breaker target), the surviving side renders
    on its own. ``None`` when the pair composed no text.

    Both endpoints carry their OWN tier badge + basis (``pair_endpoints``): a
    privileged-session finding's value is precisely the ESAE violation ``Tier-0
    user on a Tier-1 host``, so the client must see BOTH tiers, not a single
    pair badge of the most-critical side.
    """
    role_labels = {
        str(entity.get("role_label") or "").strip().lower() for entity in group
    }
    sources = [
        entity for entity in group if str(entity.get("role") or "").lower() == "source"
    ]
    targets = [
        entity for entity in group if str(entity.get("role") or "").lower() == "target"
    ]

    def _joined(entities: list[Mapping[str, Any]]) -> str:
        return ", ".join(d for d in (_entity_display(e) for e in entities) if d)

    if role_labels & _PAIR_SESSION_ROLE_LABELS:
        users = [
            e for e in group
            if str(e.get("role_label") or "").strip().lower() == "logged-on-user"
        ] or targets
        hosts = [
            e for e in group
            if str(e.get("role_label") or "").strip().lower() == "session-host"
        ] or sources
        left_entities, right_entities = users, hosts
        # Words, not "@": the pair renders with a tier badge before each side,
        # so "robb.stark @" sat alone beside a chip and read as a dangling
        # address, and wrapped onto a line of its own in the roadmap.
        connector = gettext(" signed in to ")
        left, right = _joined(users), _joined(hosts)
        text = f"{left}{connector}{right}" if left and right else (left or right)
    else:
        left_entities, right_entities = sources, targets
        # A grouped multi-relation finding (``excessive_cross_tier_rights``)
        # carries the specific right of this pair, so the connector names the
        # exact excessive right (``holder -> Full Control of the Target Object ->
        # object``) instead of a bare arrow that hides which right it is. A
        # single-relation PAIRING finding carries no ``pair_relation`` and keeps
        # the plain arrow.
        pair_relation = next(
            (
                str(entity.get("pair_relation") or "").strip()
                for entity in group
                if str(entity.get("pair_relation") or "").strip()
            ),
            "",
        )
        # The relation label is stamped onto the stored entity in the source
        # language; a reader that prints the stored entity translates it here,
        # under the context the label SSOT marks it with.
        if pair_relation and not is_translation(pair_relation):
            pair_relation = pgettext("technique", pair_relation)
        connector = f" → {pair_relation} → " if pair_relation else " → "
        left, right = _joined(sources), _joined(targets)
        text = f"{left}{connector}{right}" if left and right else (left or right)
    if not text:
        text = _joined(group)
    if not text:
        return None
    # Per-endpoint tiers, ordered left-to-right exactly as ``text`` reads. Only the
    # sides that actually rendered text (a dropped side leaves its endpoint out).
    endpoints: list[AffectedAssetPairEndpoint] = []
    if left and left_entities:
        endpoints.append(_endpoint_from_entities(list(left_entities), left))
    if right and right_entities:
        endpoints.append(_endpoint_from_entities(list(right_entities), right))
    return AffectedAssetDisplayRow(
        kind="bullet",
        text=text,
        # Keep the single pair badge (most-critical side) for backward-compatible
        # surfaces that read ``tier_badge``; the per-endpoint tiers are the richer,
        # preferred render.
        tier_badge=_group_tier_badge(group),
        pair_endpoints=tuple(endpoints),
        pair_connector=connector if len(endpoints) == 2 else "",
        pairing_id=pairing_id,
        scope_note=_gpo_reach_note(targets or group),
    )


def _gpo_reach_note(entities: list[Mapping[str, Any]]) -> str | None:
    """The full-reach sentence of a controlled Group Policy object, or ``None``.

    Rendered now, in the report's language, from the language-neutral view the
    entity carries (``gpo_reach``), so the free report, the SAR, the Playbook
    and the web state the same counts. Counts and link sites only.
    """
    from adscan_core.reporting.gpo_reach_presentation import (  # noqa: PLC0415
        gpo_reach_breadth_note,
        reach_view_from_details,
    )

    for entity in entities:
        view = reach_view_from_details(entity)
        if view is not None:
            return gpo_reach_breadth_note(view) or None
    return None


def _render_single_entity_row(
    entity: Mapping[str, Any],
) -> AffectedAssetDisplayRow | None:
    """Render one unpaired stamped entity as a display row, or ``None``."""
    text = _entity_display(entity)
    if not text:
        return None
    location = str(entity.get("location") or "").strip()
    if location and str(entity.get("type") or "").strip().lower() == "template":
        # A template is one instance per authority: named with it, in the
        # report language, through the one AD CS instance wording.
        from adscan_core.reporting.adcs_step_instances import instance_label  # noqa: PLC0415

        text = instance_label({"template": text, "ca": location}) or text
    return AffectedAssetDisplayRow(
        kind="bullet",
        text=text,
        tier_badge=_tier_badge_from_label(entity.get("tier_label")),
        tier_confidence=str(entity.get("tier_confidence") or "").strip() or None,
        tier_basis=localized_tier_basis(entity.get("tier_basis")) or None,
        role_label=str(entity.get("role_label") or "").strip() or None,
        metric=_localized_metric(entity.get("metric")) or None,
        crack_status=str(entity.get("crack_status") or "").strip() or None,
        secret_status=str(entity.get("secret_status") or "").strip() or None,
        adcs_label=_adcs_state_label(entity),
        scope_note=_localized_stored_message(entity.get("scope_note"))
        or _gpo_reach_note([entity])
        or None,
    )


def _adcs_state_label(entity: Mapping[str, Any]) -> str | None:
    """An AD CS template or authority's instance state, in the report language.

    The stamped label is English; it is re-worded from the stamped state token
    through the one reader so a Spanish report never prints the English label.
    """
    state = str(entity.get("adcs_state") or "").strip()
    if not state:
        return None
    from adscan_core.reporting.adcs_step_instances import instance_state_label  # noqa: PLC0415

    return instance_state_label(state) or None


def _localized_metric(value: Any) -> str:
    """A stored per-asset metric in the active report language.

    Every reader of a stored entity's metric goes through here, so the free
    report, the SAR and the Playbook cannot print it in two languages.
    """
    # Deferred: ``affected_assets_struct`` imports this module at load time.
    from adscan_internal.services.affected_assets_struct import (  # noqa: PLC0415
        localized_age_metric,
    )

    return localized_age_metric(value)


def stored_entity_metric(entity: Mapping[str, Any]) -> str:
    """A stored entity's per-asset metric, in the active report language."""
    return _localized_metric(entity.get("metric"))


def stored_entity_adcs_label(entity: Mapping[str, Any]) -> str:
    """A stored AD CS entity's instance-state label, in the active report language."""
    return _adcs_state_label(entity) or ""


def stored_entity_tier_basis(entity: Mapping[str, Any]) -> str:
    """A stored entity's tier basis phrase, in the active report language."""
    return localized_tier_basis(entity.get("tier_basis"))


def _localized_stored_message(value: Any) -> str:
    """A fixed sentence stored on an entity, in the active report language.

    The scope note is one of a handful of fixed messages, stamped in the source
    language when the scan writes the entity. A value already in the active
    language (an entity re-derived inside this render) is kept as it is; a
    stored English one is its own message key. The source language returns it
    unchanged.
    """
    text = str(value or "").strip()
    if not text or is_translation(text):
        return text
    return gettext(text)


def _compose_pair_rows(vuln_data: Any) -> list[AffectedAssetDisplayRow]:
    """Return the per-edge pair rows for a PAIRING finding, sorted Tier-0 first.

    Groups the stamped structured entities by ``pairing_id`` and composes each
    group into one row (a session pair, a control pair). Entities with no
    ``pairing_id`` (a typed extra, or the detail-key fallback the struct builder
    emits when a PAIRING finding carried no attack-graph edges) render as their
    own single rows. Returns ``[]`` when the finding carries no stamped entities,
    so the caller falls back to the flat enriched path.
    """
    view = _details_view(vuln_data) if isinstance(vuln_data, dict) else {}
    raw = view.get(SERIALIZED_ENTITIES_KEY)
    if not isinstance(raw, list) or not raw:
        return []
    pairs: dict[str, list[Mapping[str, Any]]] = {}
    pair_order: list[str] = []
    singles: list[Mapping[str, Any]] = []
    for entity in raw:
        if not isinstance(entity, dict):
            continue
        pairing_id = str(entity.get("pairing_id") or "").strip()
        if pairing_id:
            if pairing_id not in pairs:
                pairs[pairing_id] = []
                pair_order.append(pairing_id)
            pairs[pairing_id].append(entity)
        else:
            singles.append(entity)

    ranked: list[tuple[int, AffectedAssetDisplayRow]] = []
    for pairing_id in pair_order:
        group = pairs[pairing_id]
        row = _render_pair_row(group, pairing_id)
        if row is not None:
            ranked.append(
                (min((_entity_tier_rank(e) for e in group), default=_UNTIERED_SORT_RANK), row)
            )
    for entity in singles:
        row = _render_single_entity_row(entity)
        if row is not None:
            ranked.append((_entity_tier_rank(entity), row))
    ranked.sort(key=lambda item: item[0])
    return [row for _rank, row in ranked]


def _cap_display_rows(
    rows: list[AffectedAssetDisplayRow], inline_cap: int
) -> list[AffectedAssetDisplayRow]:
    """Cap bullet rows at ``inline_cap`` with the shared overflow paragraph line."""
    bullets = [row for row in rows if row.kind == "bullet"]
    if len(bullets) <= inline_cap:
        return list(rows)
    shown = bullets[:inline_cap]
    remaining = len(bullets) - len(shown)
    capped: list[AffectedAssetDisplayRow] = list(shown)
    if remaining > 0:
        capped.append(
            AffectedAssetDisplayRow(
                kind="paragraph", text=affected_assets_overflow_line(remaining)
            )
        )
    return capped


def build_affected_assets_pair_rows(
    vuln_name: str, vuln_data: Any
) -> list[AffectedAssetDisplayRow]:
    """Return the UNCAPPED per-edge pair rows for a PAIRING finding, else ``[]``.

    The public seam for a surface that caps the pair rows itself (the LITE report
    uses its own inline cap). Returns ``[]`` for a non-PAIRING finding, or when a
    PAIRING finding carried no stamped entities (the caller then falls back to its
    own flat path). Rows are already composed (``user @ host`` / ``holder →
    target``) and sorted Tier-0 first.
    """
    if rule_for(vuln_name).representation is not Representation.PAIRING:
        return []
    return _compose_pair_rows(vuln_data)


#: Type prefixes a role-grouped row of a typed resource carries (the flat list's).
_ROLE_ROW_TYPE_PREFIX: dict[str, str] = {
    "template": "Template: ",
    "ca": "CA: ",
    "share": "Share: ",
    "artifact": "Artifact: ",
}


def build_affected_assets_role_rows(
    vuln_name: str, vuln_data: Any
) -> list[AffectedAssetDisplayRow]:
    """Return the UNCAPPED role-grouped rows of an attack-step finding, else ``[]``.

    The role split (who can exploit it / what it exposes / where the weakness
    lives) is the one in :mod:`adscan_core.reporting.affected_asset_roles`, read
    from the engine-stamped entities, so the PDF report, the Playbook, the LITE
    report and the web CTEM group the same objects the same way. Each row carries
    its ``role_group`` and heading; rows are ordered by group and, inside a group,
    Tier 0 first (CRACKED first for a roasting finding). The finding-specific
    role tag (``holder``, ``roastable-target``) is kept beside the heading.

    Returns ``[]`` for a PAIRING finding (its pairs already read who-to-whom),
    for a finding that is not an attack step, and for an unstamped finding, so
    the caller keeps its flat path.
    """
    from adscan_core.reporting.affected_asset_roles import (  # noqa: PLC0415
        group_entities_by_role,
        is_attack_step,
        stamped_entities,
    )

    if rule_for(vuln_name).representation is Representation.PAIRING:
        return []
    # Display surface: the escalation's landing point (Domain Admins for ESC1)
    # is shown under "What it exposes". It comes from the display-only key, so
    # no count, score or command derived elsewhere ever sees it.
    entities = stamped_entities(vuln_data, include_display_only=True)
    if not entities or not is_attack_step(entities):
        return []
    rows: list[AffectedAssetDisplayRow] = []
    for group in group_entities_by_role(entities):
        ranked = sorted(
            group.entities,
            key=lambda e: (
                _CRACK_ROW_SORT_RANK.get(
                    str(e.get("crack_status") or "").strip().lower(), 4
                ),
                _entity_tier_rank(e),
            ),
        )
        for entity in ranked:
            row = _render_single_entity_row(entity)
            if row is None:
                continue
            # A typed resource keeps the same ``Template: `` / ``CA: `` prefix
            # the flat list prints, so "ESC1" never reads as an account name.
            prefix = _ROLE_ROW_TYPE_PREFIX.get(str(entity.get("type") or "").lower(), "")
            rows.append(
                replace(
                    row,
                    # The prefix is a display word: the free report reads these
                    # rows directly, so it is put into the report language here.
                    text=_localized_typed_text(f"{prefix}{row.text}") if prefix else row.text,
                    role_group=group.key,
                    role_group_label=group.label,
                )
            )
    return rows


def _cap_role_rows(
    rows: list[AffectedAssetDisplayRow], inline_cap: int
) -> list[AffectedAssetDisplayRow]:
    """Cap each role group at ``inline_cap`` rows, with ONE shared overflow line.

    Every group keeps its leading rows, so a long "what it exposes" list can
    never push "who can exploit it" out of the deliverable.
    """
    kept: list[AffectedAssetDisplayRow] = []
    per_group: dict[str, int] = {}
    remaining = 0
    for row in rows:
        key = row.role_group or ""
        if per_group.get(key, 0) >= inline_cap:
            remaining += 1
            continue
        per_group[key] = per_group.get(key, 0) + 1
        kept.append(row)
    if remaining > 0:
        kept.append(
            AffectedAssetDisplayRow(
                kind="paragraph", text=affected_assets_overflow_line(remaining)
            )
        )
    return kept


#: CRACKED leads, then attempted, then merely exposed — the proven recovery first.
_CRACK_ROW_SORT_RANK: dict[str, int] = {"cracked": 0, "recovered_elsewhere": 1, "attempted": 2, "exposed": 3}


def _sort_rows_cracked_first(rows: list[AffectedAssetDisplayRow]) -> None:
    """Stable in-place sort putting CRACKED roasting rows first.

    A no-op for any finding whose rows carry no ``crack_status`` (every
    non-roasting finding): the rank is identical for all rows, so the stable sort
    preserves the incoming (priority) order untouched. Paragraph rows (the
    overflow line) always sort last.
    """
    if not any(row.crack_status for row in rows):
        return
    rows.sort(
        key=lambda row: (
            0 if row.kind == "bullet" else 1,
            _CRACK_ROW_SORT_RANK.get((row.crack_status or "").strip().lower(), 4),
        )
    )


#: The type prefixes the flat asset strings carry, as display words. The flat
#: string itself keeps the English prefix: it is the key ``classify_asset_type``
#: and the metadata index match on. Only the text a reader sees is translated.
_TYPED_PREFIX_LABELS: dict[str, str] = {
    "Template: ": gettext_noop("Template: "),
    "Share: ": gettext_noop("Share: "),
    "Artifact: ": gettext_noop("Artifact: "),
}


def _localized_typed_text(text: str) -> str:
    """The display text with its English type prefix in the report language."""
    for prefix, label in _TYPED_PREFIX_LABELS.items():
        if text.startswith(prefix):
            return gettext(label) + text[len(prefix):]
    return text


def build_affected_assets_display_rows(
    vuln_name: str,
    vuln_data: Any,
    *,
    domain_name: str | None = None,
    attack_paths: list[dict[str, Any]] | None = None,
    inline_cap: int = INLINE_AFFECTED_ASSETS_CAP,
) -> list[AffectedAssetDisplayRow]:
    """Build the ENRICHED affected-asset display rows for a deliverable.

    The type prefix of a typed asset (``Template: ESC1``) is put into the report
    language here, once, after every lookup that keys on it.
    """
    rows = _build_affected_assets_display_rows(
        vuln_name,
        vuln_data,
        domain_name=domain_name,
        attack_paths=attack_paths,
        inline_cap=inline_cap,
    )
    return [
        replace(row, text=_localized_typed_text(row.text)) if row.text else row
        for row in rows
    ]


def _build_affected_assets_display_rows(
    vuln_name: str,
    vuln_data: Any,
    *,
    domain_name: str | None = None,
    attack_paths: list[dict[str, Any]] | None = None,
    inline_cap: int = INLINE_AFFECTED_ASSETS_CAP,
) -> list[AffectedAssetDisplayRow]:
    """Build the enriched rows; :func:`build_affected_assets_display_rows` localizes them.

    The enriched SSOT the HTML deliverables (SAR, Playbook, LITE) consume, built
    on top of :func:`build_affected_assets_display_entries` (which stays the plain
    ``(kind, text)`` tuple contract the legacy report path keeps). Each row
    carries the asset's finding-specific ROLE label and its privilege TIER badge,
    and a PAIRING finding (HasSession, ForceChangePassword, shadow-creds, LAPS,
    gMSA, RBCD, NTLMv1-relay) renders its per-edge pairs as a pair
    (``logged-on-user signed in to host (IP)``) rather than two flat lists.

    Backward-compatible: a finding carrying no stamped entities (an older
    workspace, or a finding that resolved none) renders exactly the flat text with
    no badge / role, and the cap / collapse / overflow behaviour is inherited
    unchanged from the tuple SSOT.
    """
    rule = rule_for(vuln_name)
    if rule.representation is Representation.PAIRING:
        pair_rows = _compose_pair_rows(vuln_data)
        if pair_rows:
            return _cap_display_rows(pair_rows, inline_cap)

    role_rows = build_affected_assets_role_rows(vuln_name, vuln_data)
    if role_rows:
        return _cap_role_rows(role_rows, inline_cap)

    entries = build_affected_assets_display_entries(
        vuln_name, vuln_data, domain_name=domain_name, attack_paths=attack_paths
    )
    meta_index = _build_asset_display_meta_index(vuln_data)
    rows: list[AffectedAssetDisplayRow] = []
    for kind, text in entries:
        if kind != "bullet":
            rows.append(AffectedAssetDisplayRow(kind=kind, text=text))
            continue
        meta = meta_index.get(str(text or "").strip().casefold()) or {}
        rows.append(
            AffectedAssetDisplayRow(
                kind="bullet",
                text=text,
                tier_badge=meta.get("tier_badge"),
                tier_confidence=meta.get("tier_confidence"),
                tier_basis=meta.get("tier_basis"),
                role_label=meta.get("role_label"),
                metric=meta.get("metric"),
                crack_status=meta.get("crack_status"),
                secret_status=meta.get("secret_status"),
                adcs_label=meta.get("adcs_label"),
            )
        )
    _sort_rows_cracked_first(rows)
    return rows


def _wordlists_from_attempts(details: Mapping[str, Any]) -> tuple[str, list[str]]:
    """Return ``(cracked_wordlist, wordlists_tried)`` from ``details.attempts``.

    Roasting steps record every cracking pass under
    ``details.attempts = [{"wordlist": ..., "status": ..., "at": ...}, ...]``.
    The cracked wordlist is the one on the last SUCCESSFUL attempt, and it is
    empty when none succeeded: what was merely tried is ``wordlists_tried``.
    It once fell back to the last attempt's wordlist, so a finding whose
    cracking recovered nothing still read "recovered offline using <wordlist>".
    """
    attempts = details.get("attempts")
    if not isinstance(attempts, list) or not attempts:
        return "", []

    tried: list[str] = []
    cracked = ""
    for attempt in attempts:
        if not isinstance(attempt, dict):
            continue
        wordlist = str(attempt.get("wordlist") or "").strip()
        if wordlist:
            if wordlist not in tried:
                tried.append(wordlist)
            if attempt_recovered_a_secret(attempt):
                cracked = wordlist
    return cracked, tried


#: Attempt statuses that mean a cracking pass recovered the secret.
_RECOVERED_ATTEMPT_STATUSES = frozenset({"success", "cracked", "ok", "found"})


def attempt_recovered_a_secret(attempt: Any) -> bool:
    """Whether one recorded cracking attempt recovered the secret."""
    return (
        isinstance(attempt, Mapping)
        and str(attempt.get("status") or "").strip().lower() in _RECOVERED_ATTEMPT_STATUSES
    )


def extract_affected_notes(finding_key: str, details: Any) -> dict[str, Any]:
    """Return structured "Detail / Notes" context for a finding.

    The step ``notes`` payload (already flattened into ``step.details`` in
    summaries/snapshots) carries the concrete artifacts of a finding —
    certificate templates and the CA, the cracking wordlist, the share path and
    host where a secret was found, the SYSVOL artifact, the recovered password.
    This surfaces them as a structured block for the report's Notes rendering.

    Host values are wrapped with :func:`mark_sensitive` (telemetry scrubbing).
    A recovered secret is NEVER carried: ``password`` holds its shape
    (:func:`client_secret_display`), because this block renders into client
    deliverables where ``mark_sensitive`` markers are invisible.

    Returns a dict with keys: ``templates``, ``ca``, ``wordlist_cracked``,
    ``wordlists_tried``, ``share_path``, ``host``, ``artifact``, ``password``.
    Empty/absent values are normalised to ``""`` / ``[]``.
    """
    from adscan_core.sensitive import mark_sensitive

    view = _details_view(details)
    rule = rule_for(finding_key)
    extras = set(rule.extras)

    notes: dict[str, Any] = {
        "templates": [],
        "ca": [],
        "wordlist_cracked": "",
        "wordlists_tried": [],
        "share_path": "",
        "host": "",
        "artifact": "",
        "password": "",
    }
    if not view:
        return notes

    if Extra.TEMPLATES in extras:
        notes["templates"] = _adcs_template_names(view)
    if Extra.CA in extras:
        notes["ca"] = extract_adcs_ca_names(view)
    if Extra.WORDLIST in extras:
        cracked, tried = _wordlists_from_attempts(view)
        notes["wordlist_cracked"] = cracked
        notes["wordlists_tried"] = tried
    if Extra.SHARE_PATH in extras:
        # The per-hit UNC path first (what the reader opens), then the bare
        # share name the attack-graph edge / legacy collector carries.
        shares = extract_share_locations(view)
        if shares:
            notes["share_path"] = shares[0]
    if Extra.HOST in extras:
        hosts: list[str] = []
        for key in ("host", "hostname", "hosts", "hosts_list"):
            _extend_unique(hosts, _extract_strings(view.get(key)))
        if hosts:
            notes["host"] = mark_sensitive(hosts[0], "hostname")
    if Extra.ARTIFACT in extras:
        artifacts: list[str] = []
        for key in ("artifact", "source_xml"):
            _extend_unique(artifacts, _extract_strings(view.get(key)))
        # Drop scan-methodology markers; only a file/path-like artifact is shown.
        artifacts = [a for a in artifacts if _artifact_is_client_asset(a)]
        if artifacts:
            notes["artifact"] = artifacts[0]
    if Extra.PASSWORD_REDACTED in extras:
        # This block is client-facing (SAR, Playbook, docx). A recovered secret
        # is shown by its SHAPE, never its value: ``mark_sensitive`` would not
        # hide it, its markers are invisible in a rendered page.
        for key in ("password", "secret", "plaintext", "cleartext"):
            value = view.get(key)
            if _is_non_empty_string(value):
                notes["password"] = client_secret_display(value)
                break
        else:
            # Graph-sourced secrets are references, never values: state that one
            # was recovered without carrying it into the deliverable.
            if note_has_recovered_secret(view, "password", "secret", "plaintext", "cleartext"):
                notes["password"] = client_secret_display()

    return notes


def build_affected_notes_display_entries(
    finding_key: str, details: Any
) -> list[tuple[str, str]]:
    """Build ``(kind, text)`` display entries for the Notes context block.

    Returns an empty list when the finding carries no surfaceable notes, so the
    report renderers can skip the block entirely.
    """
    from adscan_core.reporting.credential_testing import FINDING_KIND  # noqa: PLC0415

    notes = extract_affected_notes(finding_key, details)
    entries: list[tuple[str, str]] = []
    if str(finding_key or "").strip().lower() in FINDING_KIND:
        # What came of cracking each account of a finding credential testing
        # covers is said once, by its statement and its badges
        # (credential_testing.finding_credential_testing). A wordlist read off
        # the roasting edges here is a second derivation that sees only this
        # kind of hash, and it named a wordlist beside the statement's pass.
        notes["wordlist_cracked"] = ""
        notes["wordlists_tried"] = []

    templates = notes.get("templates") or []
    if templates:
        entries.append(("bullet", gettext("Templates: ") + ", ".join(templates)))
    ca = notes.get("ca") or []
    if ca:
        entries.append(("bullet", gettext("Certification authority: ") + ", ".join(ca)))
    if notes.get("wordlist_cracked"):
        from adscan_core.reporting.cracking_coverage import (  # noqa: PLC0415
            client_wordlist_label,
        )

        entries.append(
            (
                "bullet",
                tr(
                    "Cracked with wordlist: {wordlist}",
                    wordlist=client_wordlist_label(notes["wordlist_cracked"]),
                ),
            )
        )
    elif notes.get("wordlists_tried"):
        from adscan_core.reporting.cracking_coverage import (  # noqa: PLC0415
            client_wordlist_label,
        )

        _tried: list[str] = []
        for _wl in notes["wordlists_tried"]:
            _label = client_wordlist_label(_wl)
            if _label and _label not in _tried:
                _tried.append(_label)
        entries.append(("bullet", gettext("Wordlists tried: ") + ", ".join(_tried)))
    if notes.get("host"):
        entries.append(("bullet", tr("Host: {host}", host=notes["host"])))
    # The files the finding was read out of, named well enough for the client's
    # administrator to open them on their own server: a scan may keep no copy
    # (the Production-sensitive default), so this is all they get. ONE
    # derivation, shared with the LITE report and the web.
    from adscan_core.reporting.file_evidence import (  # noqa: PLC0415
        file_evidence_lines,
        file_evidence_method_line,
        file_evidence_omitted_line,
    )

    evidence_lines = file_evidence_lines(details)
    for line in evidence_lines:
        entries.append(("bullet", tr("File: {file}", file=line)))
    omitted = file_evidence_omitted_line(details)
    if omitted:
        entries.append(("bullet", omitted))
    method = file_evidence_method_line(details)
    if method:
        entries.append(("bullet", method))
    if notes.get("share_path") and not evidence_lines:
        entries.append(("bullet", tr("Share: {share}", share=notes["share_path"])))
    if notes.get("artifact"):
        entries.append(("bullet", tr("Artifact: {artifact}", artifact=notes["artifact"])))
    if notes.get("password"):
        entries.append(
            ("bullet", tr("Recovered credential: {credential}", credential=notes["password"]))
        )
    if finding_key == "recovered_account_passwords":
        from adscan_core.reporting.password_hygiene import (  # noqa: PLC0415
            recovered_password_population_note,
        )

        population = recovered_password_population_note(details)
        if population:
            entries.append(("bullet", population))

    return entries
