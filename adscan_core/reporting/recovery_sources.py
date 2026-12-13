"""Which published password list a recovered password came from, worded for the client.

ONE SSOT for the "where did this password come from" vocabulary. The recovery
PASS (:mod:`adscan_core.reporting.recovery_passes`) says how the crack found a
password (reuse, the organisation's context, a general list); this module says,
for a password a list recovered, WHICH list held it and whether the password
was the list's word as written or a variant of it. The client action differs:
a password that sits in Hashmob is one any attacker tries first, so it belongs
on a banned-password list.

What a record carries, per account (never the password, never the list's word,
never the rule):

* ``lists``: the source tokens below, in :data:`SOURCE_ORDER`;
* ``derivation``: ``exact`` (the list's word as written), ``variant`` (the word
  changed by a mangling rule, the KIND of change in ``rule_classes``), or
  ``unknown`` (recovered, but the cracker reported no candidate to trace it to);
* ``rule_classes``: the kinds of change a variant went through
  (:data:`RULE_CLASS_ORDER`), never the rule itself.

How the tokens are decided lives in the engine
(``adscan_internal.services.cracking.word_sources``): hashcat's debug output
names the list word and the rule of each recovery, a per-source index of the
combined audit list names the list a word belongs to, and the John lane, which
has no such output, credits only a password found in a list as written.

Import-safe (stdlib, the report i18n and the licensed-list catalog only), so the
engine, the PDF and the web backend read the same tokens and the same wording.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any, Iterable, Mapping

from adscan_core.reporting.i18n import format_int, gettext, gettext_noop, tr, trn
from adscan_core.reporting.i18n.formatting import join_sentences

#: Hashmob's founds list, the bulk of the audit list (passwords recovered from
#: public breaches, ordered by frequency).
SOURCE_HASHMOB = "hashmob"
#: kerberoast_pws, a published list of service-account passwords.
SOURCE_KERBEROAST_PWS = "kerberoast_pws"
#: The Kaonashi list (passwords from public breaches), shipped as its own file.
SOURCE_KAONASHI = "kaonashi"
#: RockYou, the public breach list the lab profile cracks with.
SOURCE_ROCKYOU = "rockyou"
#: The combined audit list when the engine could not tell which of its public
#: lists holds the word (the per-source index was missing or did not match).
#: True for every word in it: the list is only those public lists merged.
SOURCE_AUDIT_BASE = "audit_base"
#: The client's own words: the organisation's or the account's context.
SOURCE_CONTEXT = "context"
#: Another password already recovered in this assessment (reuse).
SOURCE_RECOVERED = "recovered"
#: A list supplied for this run that ADscan does not ship.
SOURCE_CUSTOM = "custom"
#: ``locale:<pack code>``: a word of one of ADscan's language packs.
LOCALE_PREFIX = "locale:"
#: ``licensed:<source>``: a published, licensed list a language pack carries
#: (``adscan_core.password_locales.data.licensed.catalog``).
LICENSED_PREFIX = "licensed:"

#: Fixed tokens in the order every surface lists them: the published lists
#: first, the client's own context and reuse after.
SOURCE_ORDER: tuple[str, ...] = (
    SOURCE_HASHMOB,
    SOURCE_KERBEROAST_PWS,
    SOURCE_KAONASHI,
    SOURCE_ROCKYOU,
    SOURCE_AUDIT_BASE,
    SOURCE_RECOVERED,
    SOURCE_CONTEXT,
    SOURCE_CUSTOM,
)

#: The tokens naming a list that is published and that anyone can download, so
#: a password in it is among the first an attacker tries. ``licensed:<source>``
#: tokens are published too (:func:`is_published_list`).
PUBLISHED_LISTS: frozenset[str] = frozenset(
    {SOURCE_HASHMOB, SOURCE_KERBEROAST_PWS, SOURCE_KAONASHI, SOURCE_ROCKYOU, SOURCE_AUDIT_BASE}
)

DERIVATION_EXACT = "exact"
DERIVATION_VARIANT = "variant"
DERIVATION_UNKNOWN = "unknown"
DERIVATIONS: tuple[str, ...] = (DERIVATION_EXACT, DERIVATION_VARIANT, DERIVATION_UNKNOWN)

#: The kinds of change a mangling rule makes, never the rule itself.
RULE_CASE = "case"
RULE_APPEND = "append"
RULE_PREPEND = "prepend"
RULE_SUBSTITUTE = "substitute"
RULE_INSERT_DELETE = "insert_delete"
RULE_REORDER = "reorder"
RULE_DUPLICATE = "duplicate"
RULE_OTHER = "other"
RULE_CLASS_ORDER: tuple[str, ...] = (
    RULE_CASE,
    RULE_APPEND,
    RULE_PREPEND,
    RULE_SUBSTITUTE,
    RULE_INSERT_DELETE,
    RULE_REORDER,
    RULE_DUPLICATE,
    RULE_OTHER,
)

_LOCALE_CODE = re.compile(r"^[a-z]{2,3}(-[a-z0-9]{2,8})?$")
_LICENSED_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")

#: The published lists by their own names, which no language translates.
_LIST_NAMES: dict[str, str] = {
    SOURCE_HASHMOB: "Hashmob",
    SOURCE_KERBEROAST_PWS: "kerberoast_pws",
    SOURCE_KAONASHI: "Kaonashi",
    SOURCE_ROCKYOU: "RockYou",
}
#: The sources described rather than named.
_DESCRIBED_LABELS: dict[str, str] = {
    SOURCE_RECOVERED: gettext_noop("another password recovered in this assessment"),
    SOURCE_CONTEXT: gettext_noop("the organisation's or the account's own context"),
    SOURCE_CUSTOM: gettext_noop("a list supplied for this assessment"),
}
_LOCALE_LABEL = gettext_noop("common passwords and words of the environment's language")

_RULE_CLASS_LABELS: dict[str, str] = {
    RULE_CASE: gettext_noop("a change of letter case"),
    RULE_APPEND: gettext_noop("characters added at the end"),
    RULE_PREPEND: gettext_noop("characters added at the start"),
    RULE_SUBSTITUTE: gettext_noop("letters swapped for look-alike characters"),
    RULE_INSERT_DELETE: gettext_noop("characters inserted or removed"),
    RULE_REORDER: gettext_noop("characters reordered"),
    RULE_DUPLICATE: gettext_noop("the word repeated"),
    RULE_OTHER: gettext_noop("another small change"),
}


# --------------------------------------------------------------------------- #
# Tokens                                                                       #
# --------------------------------------------------------------------------- #


def normalize_source(token: object) -> str:
    """A known source token, lower-cased, or ``""`` for anything else."""
    text = str(token or "").strip().lower()
    if text in SOURCE_ORDER:
        return text
    if text.startswith(LOCALE_PREFIX) and _LOCALE_CODE.match(text[len(LOCALE_PREFIX):]):
        return text
    if text.startswith(LICENSED_PREFIX) and _LICENSED_NAME.match(text[len(LICENSED_PREFIX):]):
        return text
    return ""


def is_published_list(token: object) -> bool:
    """Whether ``token`` names a published list anyone can download."""
    key = normalize_source(token)
    return key in PUBLISHED_LISTS or key.startswith(LICENSED_PREFIX)


def ordered_sources(tokens: Iterable[object]) -> list[str]:
    """Known tokens, de-duplicated, in :data:`SOURCE_ORDER` (prefixed ones after, sorted)."""
    keys = {normalize_source(t) for t in tokens or ()}
    keys.discard("")
    fixed = [t for t in SOURCE_ORDER if t in keys]
    licensed = sorted(k for k in keys if k.startswith(LICENSED_PREFIX))
    locale = sorted(k for k in keys if k.startswith(LOCALE_PREFIX))
    # Published lists first: the licensed ones sit with them, before reuse/context.
    published = [t for t in fixed if t in PUBLISHED_LISTS]
    rest = [t for t in fixed if t not in PUBLISHED_LISTS]
    return [*published, *licensed, *locale, *rest]


def normalize_derivation(value: object) -> str:
    """A derivation token, ``unknown`` for anything unrecognised."""
    text = str(value or "").strip().lower()
    return text if text in DERIVATIONS else DERIVATION_UNKNOWN


def normalize_rule_classes(values: Iterable[object]) -> list[str]:
    """Known rule classes, de-duplicated, in :data:`RULE_CLASS_ORDER`."""
    keys = {str(v or "").strip().lower() for v in values or ()}
    return [c for c in RULE_CLASS_ORDER if c in keys]


def source_record(lists: Iterable[object], derivation: object, rule_classes: Iterable[object] = ()) -> dict[str, Any]:
    """The persisted per-account record. Tokens only, never a word or a password."""
    token = normalize_derivation(derivation)
    return {
        "lists": ordered_sources(lists),
        "derivation": token,
        "rule_classes": normalize_rule_classes(rule_classes) if token == DERIVATION_VARIANT else [],
    }


def normalize_source_record(record: object) -> dict[str, Any] | None:
    """A stored record re-validated, or ``None`` when it carries nothing usable."""
    if not isinstance(record, Mapping):
        return None
    out = source_record(record.get("lists") or (), record.get("derivation"), record.get("rule_classes") or ())
    if not out["lists"] and out["derivation"] == DERIVATION_UNKNOWN:
        return None
    return out


# --------------------------------------------------------------------------- #
# Labels                                                                       #
# --------------------------------------------------------------------------- #


def _licensed_title(name: str) -> str:
    try:
        from adscan_core.password_locales.data.licensed.catalog import ALL_LISTS  # noqa: PLC0415

        for entry in ALL_LISTS:
            if entry.source == name:
                return entry.title
    except Exception:  # noqa: BLE001 - an unknown list keeps its own name
        pass
    return name


def source_label(token: object) -> str:
    """The client label of a source token (``""`` if unknown)."""
    key = normalize_source(token)
    if not key:
        return ""
    if key.startswith(LICENSED_PREFIX):
        return _licensed_title(key[len(LICENSED_PREFIX):])
    if key.startswith(LOCALE_PREFIX):
        return gettext(_LOCALE_LABEL)
    if key in _LIST_NAMES:
        return _LIST_NAMES[key]
    if key == SOURCE_AUDIT_BASE:
        # The combined list, its own lists not told apart: name both.
        return _join([_LIST_NAMES[SOURCE_HASHMOB], _LIST_NAMES[SOURCE_KERBEROAST_PWS]])
    return gettext(_DESCRIBED_LABELS[key])


def rule_class_label(token: object) -> str:
    """The client label of a rule class (``""`` if unknown)."""
    key = str(token or "").strip().lower()
    return gettext(_RULE_CLASS_LABELS[key]) if key in _RULE_CLASS_LABELS else ""


def _join(labels: Iterable[str]) -> str:
    items = [label for label in dict.fromkeys(labels) if label]
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    return tr("{names} and {last}", names=", ".join(items[:-1]), last=items[-1])


def published_list_names(tokens: Iterable[object]) -> str:
    """The published lists among ``tokens``, named and joined (``""`` when none)."""
    return _join(source_label(t) for t in ordered_sources(tokens) if is_published_list(t))


def source_record_label(record: object) -> str:
    """One account's source, as a short phrase for a table cell (``""`` if unknown).

    Names the list and whether the password was its word as written or a
    variant; never the word, the rule or the password.
    """
    data = normalize_source_record(record)
    if data is None:
        return ""
    names = _join(source_label(t) for t in data["lists"])
    if not names:
        return ""
    if data["derivation"] == DERIVATION_EXACT:
        return tr("in {lists}, as written", lists=names)
    if data["derivation"] == DERIVATION_VARIANT:
        changes = _join(rule_class_label(c) for c in data["rule_classes"])
        if changes:
            return tr("a variant of a word in {lists} ({changes})", lists=names, changes=changes)
        return tr("a variant of a word in {lists}", lists=names)
    return tr("from {lists}", lists=names)


# --------------------------------------------------------------------------- #
# Aggregate block and statement                                                #
# --------------------------------------------------------------------------- #


def recovered_by_source(records: Iterable[object]) -> dict[str, Any]:
    """Count the recovered accounts by source, one record per account.

    Returns a persist-ready block: ``attributed`` (accounts whose record names a
    list), ``published`` (accounts whose password, as written or as a variant,
    is in a published list), ``published_exact`` and ``published_variant`` (the
    split of that figure), and ``by_list`` (``{token: accounts}``, an account
    counted once per list that holds it). Counts only.
    """
    attributed = published = published_exact = published_variant = 0
    by_list: Counter = Counter()
    for raw in records or ():
        record = normalize_source_record(raw)
        if record is None or not record["lists"]:
            continue
        attributed += 1
        for token in record["lists"]:
            by_list[token] += 1
        if any(is_published_list(t) for t in record["lists"]):
            published += 1
            if record["derivation"] == DERIVATION_EXACT:
                published_exact += 1
            elif record["derivation"] == DERIVATION_VARIANT:
                published_variant += 1
    return {
        "attributed": attributed,
        "published": published,
        "published_exact": published_exact,
        "published_variant": published_variant,
        "by_list": {t: int(by_list[t]) for t in ordered_sources(by_list)},
    }


def _non_negative(value: object) -> int:
    try:
        return max(int(value or 0), 0)
    except (TypeError, ValueError):
        return 0


def recovered_by_source_statement(block: object, *, recovered_total: int, this_scan: bool = False) -> str:
    """The client sentence: how many recovered passwords sit in a published list.

    ``recovered_total`` is the count the sentence is "of" (the offline
    recoveries of the same block), so the figure can never exceed it. ``""``
    when no recovered password was traced to a published list. ``this_scan``
    says the figures cover this scan's recoveries only, for a table beside it
    that also counts an earlier scan's.
    """
    if not isinstance(block, Mapping):
        return ""
    published = _non_negative(block.get("published"))
    total = _non_negative(recovered_total)
    if not published or not total:
        return ""
    published = min(published, total)
    listed = [t for t in ordered_sources((block.get("by_list") or {}).keys()) if is_published_list(t)]
    names = published_list_names(listed)
    if not names:
        return ""
    # The list phrase agrees with how many lists it names, the verb with how
    # many passwords: one password can sit in two lists.
    where = trn(
        "a published password list ({lists})",
        "published password lists ({lists})",
        len(listed) if SOURCE_AUDIT_BASE not in listed else 2,
        lists=names,
    )
    if this_scan:
        if published == total == 1:
            lead = tr(
                "The password recovered offline in this scan appears in {where}, as written or as a close variant.",
                where=where,
            )
        elif published == total:
            lead = tr(
                "All {total} passwords recovered offline in this scan appear in {where}, as written or as a "
                "close variant.",
                total=format_int(total),
                where=where,
            )
        else:
            lead = trn(
                "{n} of the {total} passwords recovered offline in this scan appears in {where}, as written or "
                "as a close variant.",
                "{n} of the {total} passwords recovered offline in this scan appear in {where}, as written or "
                "as a close variant.",
                published,
                n=format_int(published),
                total=format_int(total),
                where=where,
            )
    elif published == total == 1:
        lead = tr(
            "The password recovered offline appears in {where}, as written or as a close variant.",
            where=where,
        )
    elif published == total:
        lead = tr(
            "All {total} passwords recovered offline appear in {where}, as written or as a close variant.",
            total=format_int(total),
            where=where,
        )
    else:
        lead = trn(
            "{n} of the {total} passwords recovered offline appears in {where}, as written or as a close variant.",
            "{n} of the {total} passwords recovered offline appear in {where}, as written or as a close variant.",
            published,
            n=format_int(published),
            total=format_int(total),
            where=where,
        )
    exact = min(_non_negative(block.get("published_exact")), published)
    variant = min(_non_negative(block.get("published_variant")), published - exact)
    if exact and variant:
        split = trn(
            "{n} of them appears exactly as written and {variant} as a variant.",
            "{n} of them appear exactly as written and {variant} as a variant.",
            exact,
            n=format_int(exact),
            variant=format_int(variant),
        )
        return join_sentences((lead, split))
    return lead


def recovered_by_source_action(block: object) -> str:
    """The remediation sentence that goes with the statement (``""`` when none applies)."""
    if not isinstance(block, Mapping) or not _non_negative(block.get("published")):
        return ""
    return gettext(
        "Attackers try these lists first. Add their passwords to a banned-password list that is "
        "checked at every password change, so these passwords and their close variants cannot be "
        "set again, and change the passwords of the accounts listed."
    )


def recovered_by_source_view(block: object, *, recovered_total: int, this_scan: bool = False) -> dict[str, Any]:
    """The render shape: the statement, the action and one row per list.

    ``present`` is ``False`` when nothing was traced to a list, so a surface
    draws nothing rather than an empty table.
    """
    data = block if isinstance(block, Mapping) else {}
    by_list = data.get("by_list") if isinstance(data.get("by_list"), Mapping) else {}
    rows = [
        {
            "key": token,
            "label": source_label(token),
            "published": is_published_list(token),
            "count": _non_negative(by_list.get(token)),
        }
        for token in ordered_sources(by_list)
        if source_label(token) and _non_negative(by_list.get(token))
    ]
    statement = recovered_by_source_statement(data, recovered_total=recovered_total, this_scan=this_scan)
    return {
        "present": bool(rows),
        "rows": rows,
        "statement": statement,
        "action": recovered_by_source_action(data) if statement else "",
        "published": _non_negative(data.get("published")),
        "published_exact": _non_negative(data.get("published_exact")),
        "published_variant": _non_negative(data.get("published_variant")),
    }


__all__ = [
    "DERIVATIONS",
    "DERIVATION_EXACT",
    "DERIVATION_UNKNOWN",
    "DERIVATION_VARIANT",
    "LICENSED_PREFIX",
    "LOCALE_PREFIX",
    "PUBLISHED_LISTS",
    "RULE_CLASS_ORDER",
    "SOURCE_AUDIT_BASE",
    "SOURCE_CONTEXT",
    "SOURCE_CUSTOM",
    "SOURCE_HASHMOB",
    "SOURCE_KAONASHI",
    "SOURCE_KERBEROAST_PWS",
    "SOURCE_ORDER",
    "SOURCE_RECOVERED",
    "SOURCE_ROCKYOU",
    "is_published_list",
    "normalize_derivation",
    "normalize_rule_classes",
    "normalize_source",
    "normalize_source_record",
    "ordered_sources",
    "published_list_names",
    "recovered_by_source",
    "recovered_by_source_action",
    "recovered_by_source_statement",
    "recovered_by_source_view",
    "rule_class_label",
    "source_label",
    "source_record",
    "source_record_label",
]
