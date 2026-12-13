"""Directory-to-token extractors for the organisation-wide context sources.

The directory says things about the organisation a pentester would try (§11.3 A):
the site a user sits in, the business they are in, the services they run, and the
share names they store. This module turns one inventory record into
``(token, provenance)`` observations, keyed by the context provenance values.

It is pure and does its own tokenization, but it does NOT own normalization: the
caller injects its ``normalize`` (the miner's ``_normalize_token``) and its
``service_words`` lookup, so this module never duplicates the miner's normalizer
nor reaches into the service-vocabulary table directly. The miner ranks and caps
the observations (``password_context.ranking``); this module only extracts them.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Iterable, Iterator

#: The context provenance values this module emits. Declared here so a test can
#: assert the extractors never invent an undeclared provenance.
NEW_PROVENANCES: tuple[str, ...] = (
    "site_city",
    "site_region",
    "site_country",
    "site_street",
    "site_office",
    "site_postcode",
    "company",
    "org_department",
    "org_title",
    "org_group",
    "service",
    "mail_domain",
    "share_name",
)

#: Record property keys are persisted lowercase; each field is looked up under
#: every spelling the collector may have written.
_SITE_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("site_city", ("l",)),
    ("site_region", ("st",)),
    ("site_country", ("co",)),
    ("site_street", ("streetaddress", "street_address")),
    ("site_office", ("physicaldeliveryofficename", "office")),
    ("site_postcode", ("postalcode", "postal_code")),
)
_BUSINESS_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("company", ("company",)),
    ("org_department", ("department",)),
    ("org_title", ("title",)),
)

Normalize = Callable[[str], str]


def _chunks(value: Any) -> Iterator[str]:
    """Split a raw field value into word chunks on non-word boundaries.

    Uses the Unicode ``[\\W_]+`` split (the miner's rule) so non-Latin scripts
    (Han, kana, Hangul, Cyrillic) survive as chunks rather than being treated as
    separators and dropped.
    """
    for chunk in re.split(r"[\W_]+", str(value or ""), flags=re.UNICODE):
        if chunk:
            yield chunk


def _get(record: dict[str, Any], props: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in props and props[key]:
            return props[key]
        if key in record and record[key]:
            return record[key]
    return None


def _spn_values(props: dict[str, Any], record: dict[str, Any]) -> list[str]:
    raw = (
        props.get("serviceprincipalname")
        or props.get("serviceprincipalnames")
        or record.get("serviceprincipalname")
        or record.get("serviceprincipalnames")
        or ()
    )
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, (list, tuple)):
        return [str(v) for v in raw if v]
    return []


def _group_cns(props: dict[str, Any], record: dict[str, Any]) -> Iterator[str]:
    raw = props.get("memberof") or record.get("memberof") or ()
    values = [raw] if isinstance(raw, str) else list(raw) if isinstance(raw, (list, tuple)) else []
    for dn in values:
        for match in re.finditer(r"CN=([^,]+)", str(dn), flags=re.IGNORECASE):
            yield match.group(1)


def org_observations(
    record: dict[str, Any],
    *,
    normalize: Normalize,
    service_words,
) -> Iterator[tuple[str, str]]:
    """Yield ``(token, provenance)`` for one inventory record's org-wide context.

    Args:
        record: An inventory record (``properties`` sub-dict plus top-level keys).
        normalize: The caller's token normalizer (the miner's ``_normalize_token``).
            Applied to every word chunk; an empty result is dropped.
        service_words: The caller's service-vocabulary lookup
            (``service_vocabulary.service_words``), called with ``service_class``
            and ``host_label`` to turn an SPN into administrator words.

    Yields:
        ``(normalized_token, provenance)`` for site, business, service, mail-domain
        and group context. Domain/NetBIOS naming and share names are mined
        elsewhere (the miner, and :func:`share_name_observations`).
    """
    if not isinstance(record, dict):
        return
    props = record.get("properties")
    props = props if isinstance(props, dict) else {}

    # Site + business free-text fields.
    for provenance, keys in _SITE_FIELDS + _BUSINESS_FIELDS:
        value = _get(record, props, keys)
        if value is None:
            continue
        for chunk in _chunks(value):
            token = normalize(chunk)
            if token:
                yield token, provenance

    # Group names (org_group).
    for cn in _group_cns(props, record):
        for chunk in _chunks(cn):
            token = normalize(chunk)
            if token:
                yield token, "org_group"

    # Services (SPN class + host label -> administrator words).
    for spn in _spn_values(props, record):
        part = spn.split("/", 1)
        service_class = part[0]
        host_label = ""
        if len(part) == 2:
            host = part[1].split(":", 1)[0].split("/", 1)[0]
            host_label = host.split(".", 1)[0]
        for word in service_words(service_class=service_class, host_label=host_label):
            token = normalize(word)
            if token:
                yield token, "service"

    # Mail / UPN domain (mail_domain) -> the first label of the suffix.
    for key in ("mail", "userprincipalname", "user_principal_name"):
        value = _get(record, props, (key,))
        if not value:
            continue
        suffix = str(value).split("@", 1)[-1]
        first_label = suffix.split(".", 1)[0]
        token = normalize(first_label)
        if token:
            yield token, "mail_domain"


def share_name_observations(
    names: Iterable[str],
    *,
    normalize: Normalize,
) -> Iterator[tuple[str, str]]:
    """Yield ``(token, "share_name")`` for share names already read by share mapping."""
    for name in names or ():
        for chunk in _chunks(name):
            token = normalize(chunk)
            if token:
                yield token, "share_name"


__all__ = [
    "NEW_PROVENANCES",
    "org_observations",
    "share_name_observations",
]
