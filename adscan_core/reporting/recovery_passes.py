"""Which cracking PASS recovered a password, worded for the client.

ONE SSOT for the "how was this password recovered" vocabulary, shared by every
surface a client reads a recovered password on:

* the aggregate ``recovered_by_pass`` block of the AD Password Hygiene Report,
  the SAR cracking coverage and the web CTEM credential panel (counts only);
* the per-step ``notes.crack_pass`` phrase on an attack-step edge whose
  credential came from a crack (Kerberoasting, AS-REP, a captured NetNTLM, DCC2,
  the Windows time-service hash), rendered in the PDF step narrative and the web
  edge-detail panel.

Import-safe (stdlib + the report i18n only), so the engine, the report and the
web backend all read the same tokens, the same order and the same client wording,
and none of them names an offensive tool or a password.

THE PASSES, COARSE AND CLIENT-FACING
------------------------------------
A crack walks several passes; the one that first recovered a password is its
origin. The passes are coarser than the context-attribution classes
(:data:`adscan_core.reporting.cracking_coverage.CONTEXT_CLASS_REPORT_LABELS`):
the client wants "it was a variant of another compromised password" or "it came
from the organisation's own context", not the internal tier name. The order is
most-telling first: a reused password is the sharpest finding, a hit from a
general list the mildest.

A password that was never cracked (found in cleartext already) is not a pass and
is not in this vocabulary.
"""

from __future__ import annotations

from collections import Counter
from typing import Iterable, Mapping

from adscan_core.reporting.i18n import format_int, gettext, gettext_noop, pgettext, tr

#: Not cracked at all: the password was FOUND in the client's environment (a
#: directory description, a share, a policy file) and a sign-in with it
#: succeeded. The sharpest finding of all, since nothing had to be guessed.
PASS_FOUND_IN_ENVIRONMENT = "found_in_environment"
#: Recovered by trying a password already known this engagement, or a variant of
#: one, against the remaining hashes. The sharpest finding: a shared or lightly
#: mutated password. (Step 4b "recovered" tier and its pattern templates.)
PASS_REUSE = "reuse"
#: Recovered from the account's OWN context: its name, the service it runs, its
#: own dates. (The per-account context tier, ``context_account``.)
PASS_ACCOUNT_CONTEXT = "account_context"
#: Recovered from the ORGANISATION's context: its name, its sites, its domain.
#: (The custom per-domain targeted tier, ``custom``.)
PASS_ORG_CONTEXT = "org_context"
#: Recovered from the words and patterns of the environment's own language.
PASS_LANGUAGE = "language"
#: Recovered from a general list of common passwords. (The generic corpus.)
PASS_GENERIC = "generic"
#: Recovered from the Kaonashi supplementary list. (Wired by a separate change;
#: the token and its wording are reserved here so the block has its slot.)
PASS_KAONASHI = "kaonashi"

#: The passes in the order every surface renders them, most-telling first.
RECOVERY_PASS_ORDER: tuple[str, ...] = (
    PASS_FOUND_IN_ENVIRONMENT,
    PASS_REUSE,
    PASS_ACCOUNT_CONTEXT,
    PASS_ORG_CONTEXT,
    PASS_LANGUAGE,
    PASS_GENERIC,
    PASS_KAONASHI,
)

_RECOVERY_PASS_SET = frozenset(RECOVERY_PASS_ORDER)

#: The client-facing label for each pass. English at source; the report renders
#: it in the active language (ES, and zh-TW where the pack applies). Named with
#: ``gettext_noop`` so the extractor sees the string without translating it here.
_PASS_LABELS: dict[str, str] = {
    PASS_FOUND_IN_ENVIRONMENT: gettext_noop("the environment itself (a description, a share or a policy file)"),
    PASS_REUSE: gettext_noop("reuse or a variant of another compromised password"),
    PASS_ACCOUNT_CONTEXT: gettext_noop("the account's own context (name, service, year)"),
    PASS_ORG_CONTEXT: gettext_noop("the organisation's context (name, sites, domain)"),
    PASS_LANGUAGE: gettext_noop("words and patterns of the environment's language"),
    PASS_GENERIC: gettext_noop("a general list of common passwords"),
    PASS_KAONASHI: gettext_noop("the Kaonashi supplementary password list"),
}

#: The per-step narrative sentence for an attack step whose credential was
#: recovered by each pass. Stated as a fact about the password's weakness, never
#: the method, and never the secret. English at source.
_PASS_STEP_PHRASES: dict[str, str] = {
    PASS_FOUND_IN_ENVIRONMENT: gettext_noop(
        "The password was found in the environment, in plain sight, and signing in with it succeeded."
    ),
    PASS_REUSE: gettext_noop(
        "The password was recovered offline because it was a reuse or a variant of "
        "another password already compromised in this assessment."
    ),
    PASS_ACCOUNT_CONTEXT: gettext_noop(
        "The password was recovered offline from the account's own context: its "
        "name, the service it runs or its own dates."
    ),
    PASS_ORG_CONTEXT: gettext_noop(
        "The password was recovered offline from the organisation's own context: "
        "its name, its sites or its domain."
    ),
    PASS_LANGUAGE: gettext_noop(
        "The password was recovered offline from the words and patterns of the "
        "environment's own language."
    ),
    PASS_GENERIC: gettext_noop(
        "The password was recovered offline because it appears on a general list "
        "of common passwords."
    ),
    PASS_KAONASHI: gettext_noop(
        "The password was recovered offline from a supplementary password list."
    ),
}


#: The passes the crack ladder can run today, listed on every surface whether
#: or not they ran, so a pass that never executed reads "not run" rather than
#: vanishing. :data:`PASS_LANGUAGE` is not among them: the language words ride in
#: the organisation-context list rather than a pass of their own, so a row
#: saying that pass "did not run" would misstate what was tried. It is listed
#: only when a recovery or a run is recorded under it.
LISTED_PASSES: tuple[str, ...] = (
    PASS_REUSE,
    PASS_ACCOUNT_CONTEXT,
    PASS_ORG_CONTEXT,
    PASS_GENERIC,
    PASS_KAONASHI,
)

_NOT_RUN_LABEL = gettext_noop("not run")
_UNATTRIBUTED_LABEL = gettext_noop("not attributed to one pass")


def pass_account_key(account: object) -> str:
    """The one normalisation of an account name for the per-account pass map.

    Case-folded, with a ``DOMAIN\\`` prefix or an ``@realm`` suffix dropped, so
    the crack lanes (which echo whatever the hash file carried) and the hygiene
    block (which reads the replicated ``sAMAccountName``) key the same account
    the same way.
    """
    text = str(account or "").strip()
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.strip().casefold()


def recovery_pass_detail_view(graph_notes: object) -> str | None:
    """The client sentence for an edge's ``notes.crack_pass``, or ``None``.

    The ONE reader both the PDF step narrative and the web edge-detail panel
    call, so the two word a crack-resolved step identically. Reads only the
    pass token, never the password the notes may also carry.
    """
    if not isinstance(graph_notes, Mapping):
        return None
    return recovery_pass_step_phrase(graph_notes.get("crack_pass")) or None


def is_recovery_pass(token: object) -> bool:
    """Whether ``token`` names a known recovery pass."""
    return str(token or "").strip().lower() in _RECOVERY_PASS_SET


def normalize_pass(token: object) -> str:
    """A known pass token lower-cased, or ``""`` for anything else."""
    text = str(token or "").strip().lower()
    return text if text in _RECOVERY_PASS_SET else ""


def recovery_pass_label(token: object) -> str:
    """The client-facing label for a pass, in the active language (``""`` if unknown)."""
    key = normalize_pass(token)
    if not key:
        return ""
    return gettext(_PASS_LABELS[key])


def recovery_pass_step_phrase(token: object) -> str:
    """The per-step narrative sentence for a recovered-by-``token`` step.

    The shared translator for an edge's ``notes.crack_pass`` (the PDF step
    narrative and the web edge-detail panel both read this). Never the method,
    never the secret. ``""`` for an unknown token, so a step with no recorded
    pass renders nothing rather than a guess.
    """
    key = normalize_pass(token)
    if not key:
        return ""
    return gettext(_PASS_STEP_PHRASES[key])


#: How a crack tier NAME (or a crack-job method label) maps to a client pass.
#: The tier names are the engine's (``cracking_wordlist_policy`` /
#: ``context_account_crack`` / the step-4b recovered tier / the kaonashi tier);
#: they are matched here by their stable string so ``adscan_core`` never imports
#: ``adscan_internal``. A label like ``"custom_targeted.txt + OneRuleToRule..."``
#: is matched on its leading token.
_TIER_PREFIX_TO_PASS: tuple[tuple[str, str], ...] = (
    ("recovered", PASS_REUSE),
    ("context_account", PASS_ACCOUNT_CONTEXT),
    ("custom_targeted", PASS_ORG_CONTEXT),
    ("custom", PASS_ORG_CONTEXT),
    ("kaonashi", PASS_KAONASHI),
    ("language", PASS_LANGUAGE),
    ("locale", PASS_LANGUAGE),
)


def pass_for_tier(label: object) -> str:
    """Map a crack tier name / method label to its client pass token.

    Returns the pass a recovery credited to ``label`` belongs to, or
    :data:`PASS_GENERIC` for any tier that ran a crack but is not one of the
    named contextual lists (rockyou, the audit base, the effort levels). ``""``
    only for an empty label, so a recovery is never silently dropped from the
    by-pass total.
    """
    text = str(label or "").strip().lower()
    if not text:
        return ""
    head = text.split(" + ", 1)[0].strip()
    if head in _RECOVERY_PASS_SET:
        # Already a pass token (a lane that knows its pass, e.g. the breach
        # lookup crediting the general list).
        return head
    for prefix, token in _TIER_PREFIX_TO_PASS:
        if head == prefix or head.startswith(prefix):
            return token
    return PASS_GENERIC


def pass_for_recovery(label: object, source: object = None) -> str:
    """The client pass of one recovery: its tier's pass, refined by its traced source.

    The organisation's targeted list also carries the language packs (their
    words, their published lists, their keyboard phrases), so a password traced
    ONLY to a pack (``locale:<code>`` / ``licensed:<name>``) was recovered by the
    language pass, not by the organisation's context. Every other recovery keeps
    :func:`pass_for_tier`. ``source`` is a ``recovery_sources.source_record``.
    """
    token = pass_for_tier(label)
    if token != PASS_ORG_CONTEXT or not isinstance(source, Mapping):
        return token
    lists = [str(item or "").strip().lower() for item in source.get("lists") or () if str(item or "").strip()]
    if lists and all(item.startswith(("locale:", "licensed:")) for item in lists):
        return PASS_LANGUAGE
    return token


#: The wordlist FILE names the engine writes for a named pass, matched exactly
#: (or as the leading part of a capped prefix copy) by :func:`pass_for_wordlist`.
_WORDLIST_FILE_TO_PASS: tuple[tuple[str, str], ...] = (
    ("recovered_passwords", PASS_REUSE),
    ("custom_targeted", PASS_ORG_CONTEXT),
    ("kaonashi14m_delta", PASS_KAONASHI),
)


def pass_for_wordlist(path: object) -> str:
    """The client pass of a crack that ran ONE wordlist file.

    Matches the file names the engine itself writes (the recovered-password
    list, the organisation's targeted list and a capped copy of it, the Kaonashi
    list); any other list, an operator's own file included, is the generic pass.
    ``""`` for an empty path.
    """
    text = str(path or "").strip()
    if not text:
        return ""
    name = text.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    stem = name.split(".", 1)[0]
    for file_stem, token in _WORDLIST_FILE_TO_PASS:
        if stem == file_stem:
            return token
    return PASS_GENERIC


def recovered_by_pass(
    pass_by_account: Mapping[str, str],
    *,
    executed_passes: Iterable[str] = (),
) -> dict[str, object]:
    """Count the recovered accounts per client pass.

    Args:
        pass_by_account: ``{account: pass token}`` for every account a crack
            recovered, the pass being the one that first recovered it.
        executed_passes: The passes that actually RAN, so a pass that ran and
            recovered nothing shows ``0`` while a pass that never ran is marked
            not executed. A pass with a recovery is always treated as executed.
            Empty means "only the passes with recoveries are known to have run".

    Returns:
        A persist-ready block: ``counts`` (``{pass: int}`` for every executed
        pass, in :data:`RECOVERY_PASS_ORDER`), ``executed`` (the executed passes
        in order) and ``total`` (the sum, which reconciles against the report's
        recovered total). Counts only; never an account.
    """
    counts = Counter()
    for token in (pass_by_account or {}).values():
        key = normalize_pass(token)
        if key:
            counts[key] += 1
    executed = {normalize_pass(p) for p in executed_passes if normalize_pass(p)}
    executed |= {p for p in counts}
    ordered_executed = [p for p in RECOVERY_PASS_ORDER if p in executed]
    return {
        "counts": {p: int(counts.get(p, 0)) for p in ordered_executed},
        "executed": ordered_executed,
        "total": int(sum(counts.values())),
    }


def recovery_pass_rows(
    block: object,
    *,
    recovered_total: int,
    also_executed: Iterable[str] = (),
) -> dict[str, object]:
    """The render shape of a persisted by-pass block, one row per pass.

    The ONE projection the hygiene report, the SAR and the web CTEM draw, so the
    three cannot list the passes differently. Every listed pass gets a row: a
    pass that ran carries its count (``0`` when it recovered nothing), a pass
    that did not run carries ``count=None`` and ``executed=False`` with the
    "not run" label, which is a different statement from a zero.

    Args:
        block: The persisted ``recovered_by_pass`` block (``counts``,
            ``executed``, ``total``), or ``None`` for a block written before it.
        recovered_total: The hygiene block's recovered total. Recoveries that no
            pass accounts for are reported as ``unattributed`` so the rows and
            that row together always add up to it.
        also_executed: Passes another record proves ran (the Kaonashi tier from
            ``cracking_coverage.corpus_tiers``), unioned in.

    Returns:
        ``{"present", "rows", "unattributed", "unattributed_label", "total",
        "statement"}``. ``present`` is ``False`` for a block that carries no
        attribution at all (an older scan), so a surface draws nothing rather
        than a table of "not run" rows that never applied.
    """
    counts: dict[str, int] = {}
    executed: set[str] = set()
    if isinstance(block, Mapping):
        raw_counts = block.get("counts")
        if isinstance(raw_counts, Mapping):
            for token, count in raw_counts.items():
                key = normalize_pass(token)
                if not key:
                    continue
                try:
                    counts[key] = max(int(count or 0), 0)
                except (TypeError, ValueError):
                    continue
        for token in block.get("executed") or ():
            key = normalize_pass(token)
            if key:
                executed.add(key)
    present = isinstance(block, Mapping)
    executed |= {p for p in counts}
    executed |= {normalize_pass(p) for p in also_executed or () if normalize_pass(p)}
    try:
        total = max(int(recovered_total or 0), 0)
    except (TypeError, ValueError):
        total = 0
    attributed = sum(counts.values())
    rows: list[dict[str, object]] = []
    for token in RECOVERY_PASS_ORDER:
        ran = token in executed
        if not ran and token not in LISTED_PASSES:
            continue
        rows.append(
            {
                "key": token,
                "label": recovery_pass_label(token),
                "executed": ran,
                "count": int(counts.get(token, 0)) if ran else None,
                "status_label": "" if ran else gettext(_NOT_RUN_LABEL),
            }
        )
    statement = recovered_by_pass_statement(
        {"counts": {p: counts[p] for p in RECOVERY_PASS_ORDER if counts.get(p)}}
    )
    return {
        "present": present,
        "rows": rows if present else [],
        "unattributed": max(total - attributed, 0) if present else 0,
        "unattributed_label": gettext(_UNATTRIBUTED_LABEL),
        "total": total,
        "statement": statement if present else "",
    }


def recovered_by_pass_statement(block: object) -> str:
    """One client sentence naming how many passwords each pass recovered.

    ``""`` when no pass recovered anything. The breakdown block carries the
    method; this sentence states the result per pass, never a tool or a secret.
    """
    if not isinstance(block, Mapping):
        return ""
    counts = block.get("counts")
    if not isinstance(counts, Mapping):
        return ""
    parts = [
        pgettext("recovery pass", "{count} from {label}").format(
            count=format_int(int(count)), label=recovery_pass_label(token)
        )
        for token, count in counts.items()
        if int(count or 0) > 0 and recovery_pass_label(token)
    ]
    if not parts:
        return ""
    breakdown = ", ".join(parts)
    return tr(
        "Recovered passwords, by how they were found: {breakdown}.",
        breakdown=breakdown,
    )


__all__ = [
    "PASS_ACCOUNT_CONTEXT",
    "PASS_FOUND_IN_ENVIRONMENT",
    "PASS_GENERIC",
    "PASS_KAONASHI",
    "PASS_LANGUAGE",
    "PASS_ORG_CONTEXT",
    "LISTED_PASSES",
    "PASS_REUSE",
    "RECOVERY_PASS_ORDER",
    "is_recovery_pass",
    "normalize_pass",
    "pass_account_key",
    "pass_for_wordlist",
    "pass_for_recovery",
    "pass_for_tier",
    "recovered_by_pass",
    "recovered_by_pass_statement",
    "recovery_pass_rows",
    "recovery_pass_label",
    "recovery_pass_detail_view",
    "recovery_pass_step_phrase",
]
