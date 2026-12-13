"""Credential testing coverage: what ADscan tried per account, and what came of it.

ONE derivation, stamped per domain in ``technical_report.json`` under
:data:`CREDENTIAL_TESTING_KEY` and read by every surface that tells the client
what the assessment tried against their passwords and did NOT get:

* each Kerberoasting and AS-REP finding (the result for ITS accounts), and the
  recovered-passwords finding (how each listed account was recovered);
* the short credential-testing coverage section of the Security Assessment
  Report (crack passes run, accounts sprayed, accounts left out by reason, the
  lockout margin, what was not reached);
* the per-account table of the AD Password Hygiene Report and of the web CTEM.

WHY IT EXISTS
-------------
A password the assessment did not recover is two different facts depending on
what was tried: a ticket that held against every pass, a hash whose pass was
cut short by its time budget, an account that was never sprayed because it was
two attempts from lockout. Rendered as silence, all three read as "this
password is fine", which is the false negative the Exposure-Validation doctrine
forbids. This module keeps them apart and words each one once.

"HELD" NEVER MEANS "SAFE"
-------------------------
An account whose password held against every pass is reported as such, with
the passes named. The ticket can still be requested and attacked with more time,
so the finding's remediation stands; the client sentence says so.

WHAT THE BLOCK NEVER CARRIES
----------------------------
A password, a candidate, or a hash. Spraying is described by CATEGORY (the
stable ``SprayCategory`` values the per-account queue uses) and cracking by PASS
(:mod:`adscan_core.reporting.recovery_passes`). The block carries account names,
tokens and counts only. A grep gate in the tests renders the SAR, the Password
Hygiene Report and the web view and fails on any candidate.

SCALE
-----
The persisted per-account list is bounded (:data:`DEFAULT_ROW_LIMIT`): the most
telling accounts are named, recovered first, then the ones cut short, then the
ones that held; the rest are counted per outcome, the same shape as
``user_exposure_ranking``. The headline counts always cover every account.

SOURCE
------
A recovered offline row may carry ``source``: the published list the password
came from, and whether it was the list's word as written or a variant
(:mod:`adscan_core.reporting.recovery_sources`, tokens only). The block counts
them in ``offline.by_source`` over EVERY recovered account, named or not, so
the client sentence "N of the M passwords recovered offline appear in published
password lists" holds whatever the row limit.

ALREADY RECOVERED ANOTHER WAY
-----------------------------
A password the assessment already holds is never reported as untested. One
account's hash comes in several kinds (a service ticket, a pre-authentication
reply, its password hash), and recovering the password from ONE of them is a
reason not to attack the others, not a gap. So the block carries
``already_recovered``, ``{account: route}`` over every account whose password
the assessment holds, with the route it came by
(:data:`RECOVERY_ROUTES`), and a finding whose kind of hash was never
attacked for such an account reads :data:`OUTCOME_ALREADY_RECOVERED` rather
than :data:`OUTCOME_NOT_TESTED`. The map covers accounts this block records no
test for at all, which the engine reads from the credential registry, so the
distinction holds for a password recovered by a route that attacked no hash.

ORIGIN
------
Every row carries ``origin``. ``this_scan`` for an account tested in this
assessment; ``earlier_scan``, with the date in ``origin.at``, for an account
whose password is unchanged since an earlier scan of the workspace tested it,
so this scan did not repeat those tests (the cross-scan credential testing
ledger, ``adscan_core.credential_ledger``). The reuse pass, which runs first
against every hash in every scan, is not a repeat: an account it alone touched
keeps the earlier scan's row. Such a row carries what that scan
ran in the same ``offline`` and ``spray`` shapes, and the block counts them in
``earlier_scan``; the ``offline`` and ``spray`` headline counts stay this
scan's.

Import-safe (stdlib + the report i18n only): the engine, the PRO renderer and
the web backend read the same tokens and the same wording.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable, Mapping

from adscan_core.reporting.i18n import format_int, gettext, gettext_noop, pgettext, pgettext_noop, tr, trn
from adscan_core.reporting.recovery_passes import (
    PASS_FOUND_IN_ENVIRONMENT,
    PASS_REUSE,
    RECOVERY_PASS_ORDER,
    normalize_pass,
    pass_account_key,
    recovery_pass_label,
)
from adscan_core.reporting.recovery_sources import (
    normalize_source_record,
    recovered_by_source,
    recovered_by_source_action,
    recovered_by_source_statement,
    recovered_by_source_view,
    source_record_label,
)
from adscan_core.reporting.held_credentials import (
    EXPOSED_METHODS,
    METHOD_CRACKED,
    METHOD_FOUND_STORED,
    METHOD_GUESSED,
    METHOD_SET_BY_ASSESSMENT,
    WEAK_METHODS,
    build_held_credentials,
    classify_origin,
    held_counts,
)
from adscan_core.reporting.i18n.formatting import join_sentences
from adscan_core.reporting.i18n.formatting import join_clauses
from adscan_core.reporting.i18n.formatting import join_items

#: Per-domain key this block is stamped under, in ``technical_report.json`` and
#: in the renderer's ``report_data``. One name for the writer, the PDF and the web.
CREDENTIAL_TESTING_KEY = "credential_testing"

#: How many accounts the persisted block names. The rest are counted.
DEFAULT_ROW_LIMIT = 200

# --------------------------------------------------------------------------- #
# Tokens                                                                       #
# --------------------------------------------------------------------------- #

#: Offline hash kinds an account was tested under.
KIND_KERBEROAST = "kerberoast"
KIND_ASREPROAST = "asreproast"
KIND_NETNTLM = "netntlm"
KIND_NT = "nt"
KIND_OTHER = "other"
OFFLINE_KINDS: tuple[str, ...] = (KIND_KERBEROAST, KIND_ASREPROAST, KIND_NETNTLM, KIND_NT, KIND_OTHER)

#: How one crack pass ended for an account's hash.
PASS_COMPLETED = "completed"
PASS_TRUNCATED = "truncated"

#: Outcome of one method for one account, and of the account overall.
OUTCOME_RECOVERED = "recovered"
OUTCOME_TRUNCATED = "truncated"
OUTCOME_RESISTED = "resisted"
OUTCOME_NOT_TESTED = "not_tested"
#: This method's hash was never attacked for the account BECAUSE the assessment
#: already held its password, recovered another way. An outcome of the METHOD
#: only: the account's own row reads :data:`OUTCOME_RECOVERED`, since its
#: password was in fact recovered. Reporting it as "not tested" is the false
#: negative the Exposure-Validation doctrine forbids, because it invites the
#: client to read a password ADscan holds as one it never reached.
OUTCOME_ALREADY_RECOVERED = "already_recovered"
#: Order the per-account list reads in: what the client acts on first.
OUTCOME_ORDER: tuple[str, ...] = (
    OUTCOME_RECOVERED,
    OUTCOME_ALREADY_RECOVERED,
    OUTCOME_TRUNCATED,
    OUTCOME_RESISTED,
    OUTCOME_NOT_TESTED,
)

#: How the assessment came to hold an account's password, when that is why a
#: hash of another kind was never attacked. A closed set, worded by
#: :func:`recovery_route_phrase`. ``other`` is the honest floor for a route
#: neither this block nor the credential registry can attribute, and it is never
#: a guess at a technique.
ROUTE_CRACKED_HASH = "cracked_hash"
ROUTE_GUESSED = "guessed"
ROUTE_ENVIRONMENT = "environment"
#: The assessment set the password itself during a step (a reset the route
#: needed). The account's own password was never recovered.
ROUTE_SET_BY_ASSESSMENT = "set_by_assessment"
ROUTE_OTHER = "other"
RECOVERY_ROUTES: tuple[str, ...] = (
    ROUTE_CRACKED_HASH,
    ROUTE_GUESSED,
    ROUTE_ENVIRONMENT,
    ROUTE_SET_BY_ASSESSMENT,
    ROUTE_OTHER,
)

#: The recovery route each held method reads as (``held_credentials``).
_ROUTE_FOR_METHOD: dict[str, str] = {
    METHOD_CRACKED: ROUTE_CRACKED_HASH,
    METHOD_GUESSED: ROUTE_GUESSED,
    METHOD_FOUND_STORED: ROUTE_ENVIRONMENT,
    METHOD_SET_BY_ASSESSMENT: ROUTE_SET_BY_ASSESSMENT,
}

#: Why an account received no spray guess. Owned is an engagement success; the
#: two offline reasons hand the account to offline work; the rest are safety or
#: contract decisions.
EXCLUDED_OWNED = "owned"
EXCLUDED_MANAGED_SERVICE = "managed_service_account"
EXCLUDED_CRACKABLE_HASH_HELD = "crackable_hash_held"
EXCLUDED_LOCKOUT_MARGIN = "lockout_margin"
EXCLUDED_LOCKED_OUT = "locked_out"
EXCLUDED_OUT_OF_SCOPE = "out_of_scope"
EXCLUDED_CLEANUP_ACCOUNT = "cleanup_account"
EXCLUSION_ORDER: tuple[str, ...] = (
    EXCLUDED_OWNED,
    EXCLUDED_CRACKABLE_HASH_HELD,
    EXCLUDED_MANAGED_SERVICE,
    EXCLUDED_LOCKOUT_MARGIN,
    EXCLUDED_LOCKED_OUT,
    EXCLUDED_OUT_OF_SCOPE,
    EXCLUDED_CLEANUP_ACCOUNT,
)

#: Where a row's testing happened. ``earlier_scan`` is reserved for the
#: cross-scan ledger and carries the date of that scan in ``origin.at``.
ORIGIN_THIS_SCAN = "this_scan"
ORIGIN_EARLIER_SCAN = "earlier_scan"
ORIGIN_KINDS: tuple[str, ...] = (ORIGIN_THIS_SCAN, ORIGIN_EARLIER_SCAN)

#: Spray categories in the order the queue spends them, for stable rendering.
#: The values are ``SprayCategory`` values (``adscan_internal``), matched here as
#: strings so ``adscan_core`` never imports the engine.
SPRAY_CATEGORY_ORDER: tuple[str, ...] = (
    "default_password",
    "recovered_template",
    "pwdlastset_season",
    "pwdlastset_month",
    "context",
    "service_word",
    "licensed_list",
    "useraspass",
    "blank_password",
    "recovered_doubtful",
    "computer_pre2k",
    "chosen_password",
)

#: Older by-type spray keys folded onto the queue category they meant.
_SPRAY_CATEGORY_ALIASES: dict[str, str] = {
    "useraspass_lower": "useraspass",
    "useraspass_upper": "useraspass",
    "month_year": "pwdlastset_month",
    "season_year": "pwdlastset_season",
    "reuse": "recovered_template",
    # The operator's own passwords and their variations (interactive sprays).
    "password": "chosen_password",
    "custom_password": "chosen_password",
    "variation": "chosen_password",
    "adaptive_year": "chosen_password",
    "batch": "chosen_password",
}

# --------------------------------------------------------------------------- #
# Client labels (English at source)                                            #
# --------------------------------------------------------------------------- #

#: What a spray category TRIED, as a short label for tables and lists. The
#: sentence for a HIT lives in ``spray_category_phrasing``; this is the method.
_SPRAY_CATEGORY_LABELS: dict[str, str] = {
    "default_password": pgettext_noop("spray tried", "a default or leaked password"),
    "recovered_template": pgettext_noop("spray tried", "the pattern of a recovered password"),
    "recovered_doubtful": pgettext_noop("spray tried", "the pattern of a recovered password"),
    "pwdlastset_season": pgettext_noop("spray tried", "season and year of the last change"),
    "pwdlastset_month": pgettext_noop("spray tried", "month and year of the last change"),
    "context": pgettext_noop("spray tried", "an account or organisation word with a year"),
    "service_word": pgettext_noop("spray tried", "the service name with a year"),
    "licensed_list": pgettext_noop("spray tried", "common passwords"),
    "useraspass": pgettext_noop("spray tried", "the username as password"),
    "blank_password": pgettext_noop("spray tried", "a blank password"),
    "computer_pre2k": pgettext_noop("spray tried", "the pre-Windows 2000 computer default"),
    "chosen_password": pgettext_noop("spray tried", "a password chosen for this assessment"),
}

_EXCLUSION_LABELS: dict[str, str] = {
    EXCLUDED_OWNED: gettext_noop("Credential already held by the assessment"),
    EXCLUDED_CRACKABLE_HASH_HELD: gettext_noop("Tested offline instead, from a hash already held"),
    EXCLUDED_MANAGED_SERVICE: gettext_noop("Managed service account, password set by the system"),
    EXCLUDED_LOCKOUT_MARGIN: gettext_noop("Held back to stay clear of the lockout threshold"),
    EXCLUDED_LOCKED_OUT: gettext_noop("Already locked out when spraying ran"),
    EXCLUDED_OUT_OF_SCOPE: gettext_noop("Outside the engagement scope"),
    EXCLUDED_CLEANUP_ACCOUNT: gettext_noop("The account supplied to undo the assessment's changes"),
}

_OUTCOME_LABELS: dict[str, str] = {
    OUTCOME_RECOVERED: pgettext_noop("credential testing outcome", "Recovered"),
    OUTCOME_ALREADY_RECOVERED: pgettext_noop("credential testing outcome", "Recovered another way"),
    OUTCOME_TRUNCATED: pgettext_noop("credential testing outcome", "Tested in part"),
    OUTCOME_RESISTED: pgettext_noop("credential testing outcome", "Held"),
    OUTCOME_NOT_TESTED: pgettext_noop("credential testing outcome", "Not tested"),
}

#: What a route reads as inside "already had its password recovered ...".
#: Number-neutral, so the same phrase serves one account and several.
_ROUTE_PHRASES: dict[str, str] = {
    ROUTE_CRACKED_HASH: pgettext_noop("already recovered route", "by cracking a different hash"),
    ROUTE_GUESSED: pgettext_noop("already recovered route", "by password spraying"),
    ROUTE_ENVIRONMENT: pgettext_noop("already recovered route", "from a value found in the environment"),
    ROUTE_SET_BY_ASSESSMENT: pgettext_noop("already recovered route", "because the assessment reset it"),
    ROUTE_OTHER: pgettext_noop("already recovered route", "by another route"),
}

_KIND_LABELS: dict[str, str] = {
    KIND_KERBEROAST: pgettext_noop("offline hash kind", "service ticket"),
    KIND_ASREPROAST: pgettext_noop("offline hash kind", "pre-authentication reply"),
    KIND_NETNTLM: pgettext_noop("offline hash kind", "captured network challenge"),
    KIND_NT: pgettext_noop("offline hash kind", "password hash"),
    KIND_OTHER: pgettext_noop("offline hash kind", "captured hash"),
}

#: The finding keys whose accounts this block reports on, and how.
FINDING_KIND: dict[str, str] = {
    "kerberoast": KIND_KERBEROAST,
    "kerberoasting": KIND_KERBEROAST,
    "asreproast": KIND_ASREPROAST,
    "asreproasting": KIND_ASREPROAST,
    # Broadcast name-resolution poisoning: one captured NetNTLM response per account.
    "llmnr_nbtns_poisoning": KIND_NETNTLM,
}
#: The findings that list recovered accounts by any method (spraying included).
RECOVERED_FINDING_KEYS: frozenset[str] = frozenset({"recovered_account_passwords"})


# --------------------------------------------------------------------------- #
# Normalisation helpers                                                        #
# --------------------------------------------------------------------------- #


def normalize_spray_category(category: object) -> str:
    """A spray category value lower-cased, older by-type keys folded; ``""`` if unknown."""
    text = str(category or "").strip().lower()
    text = _SPRAY_CATEGORY_ALIASES.get(text, text)
    return text if text in _SPRAY_CATEGORY_LABELS else ""


def spray_category_tried_label(category: object) -> str:
    """The client label of what a spray category tried (``""`` if unknown)."""
    key = normalize_spray_category(category)
    return pgettext("spray tried", _SPRAY_CATEGORY_LABELS[key]) if key else ""


def exclusion_reason_label(reason: object) -> str:
    """The client label of a spray exclusion reason (``""`` if unknown)."""
    key = str(reason or "").strip().lower()
    return gettext(_EXCLUSION_LABELS[key]) if key in _EXCLUSION_LABELS else ""


def outcome_label(outcome: object) -> str:
    """The client label of an outcome token (``""`` if unknown)."""
    key = str(outcome or "").strip().lower()
    return pgettext("credential testing outcome", _OUTCOME_LABELS[key]) if key in _OUTCOME_LABELS else ""


def normalize_recovery_route(route: object) -> str:
    """A recovery route token; anything unrecognised is :data:`ROUTE_OTHER`."""
    text = str(route or "").strip().lower()
    return text if text in _ROUTE_PHRASES else ROUTE_OTHER


def recovery_route_phrase(route: object) -> str:
    """How a route reads after "already had its password recovered"."""
    return pgettext("already recovered route", _ROUTE_PHRASES[normalize_recovery_route(route)])


def normalize_offline_kind(kind: object) -> str:
    """An offline hash kind token; an unrecognised value is :data:`KIND_OTHER`."""
    text = str(kind or "").strip().lower()
    return text if text in OFFLINE_KINDS else KIND_OTHER


def _ordered_categories(values: Iterable[object]) -> list[str]:
    keys = {normalize_spray_category(v) for v in values}
    keys.discard("")
    return [c for c in SPRAY_CATEGORY_ORDER if c in keys]


def _ordered_passes(values: Iterable[object]) -> list[str]:
    keys = {normalize_pass(v) for v in values}
    keys.discard("")
    return [p for p in RECOVERY_PASS_ORDER if p in keys]


def _non_negative(value: object) -> int:
    try:
        return max(int(value or 0), 0)
    except (TypeError, ValueError):
        return 0


# --------------------------------------------------------------------------- #
# Derivation                                                                   #
# --------------------------------------------------------------------------- #


def _offline_row(
    record: Mapping[str, Any], recovered_pass: str, source: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """One account's offline result from its recorded crack attempts."""
    kinds = sorted({normalize_offline_kind(k) for k in record.get("kinds") or ()})
    raw_passes = record.get("passes") if isinstance(record.get("passes"), Mapping) else {}
    passes: list[dict[str, Any]] = []
    for token in RECOVERY_PASS_ORDER:
        entry = raw_passes.get(token)
        if not isinstance(entry, Mapping):
            continue
        status = PASS_TRUNCATED if entry.get("status") == PASS_TRUNCATED else PASS_COMPLETED
        passes.append({"pass": token, "status": status, "rules": bool(entry.get("rules"))})
    if recovered_pass or record.get("recovered"):
        outcome = OUTCOME_RECOVERED
    elif any(p["status"] == PASS_TRUNCATED for p in passes):
        outcome = OUTCOME_TRUNCATED
    elif passes:
        outcome = OUTCOME_RESISTED
    else:
        outcome = OUTCOME_NOT_TESTED
    row: dict[str, Any] = {"kinds": kinds or [KIND_OTHER], "passes": passes, "outcome": outcome}
    if recovered_pass:
        row["recovered_pass"] = recovered_pass
    if outcome == OUTCOME_RECOVERED and source:
        row["source"] = dict(source)
    return row


def _repeated_this_scan(offline: Mapping[str, Mapping[str, Any]], tried: Mapping[str, Any]) -> set[str]:
    """The accounts THIS scan tested beyond the reuse pass, or recovered.

    The ONE answer to "did this scan test the account again", which decides
    whether its row reads this scan's result or an earlier scan's. A spray
    guess, any offline pass other than :data:`PASS_REUSE`, and a recovery count;
    the reuse pass alone does not (it always runs first, against every hash, and
    tries the session's known passwords, which is no repeat of an earlier pass).
    """
    repeated = set(tried)
    for key, row in offline.items():
        if row.get("outcome") == OUTCOME_RECOVERED:
            repeated.add(key)
            continue
        if any(p.get("pass") != PASS_REUSE for p in row.get("passes") or ()):
            repeated.add(key)
    return repeated


def _earlier_rows(
    earlier_by_account: Mapping[str, Mapping[str, Any]] | None, *, exclude: set[str]
) -> tuple[list[dict[str, Any]], str | None]:
    """The rows of accounts an earlier scan tested and this one did not repeat."""
    rows: list[dict[str, Any]] = []
    latest = ""
    for account, info in (earlier_by_account or {}).items():
        key = pass_account_key(account)
        if not key or key in exclude or not isinstance(info, Mapping):
            continue
        recovered = info.get("recovered") if isinstance(info.get("recovered"), Mapping) else None
        method = str((recovered or {}).get("method") or "")
        passes = {
            normalize_pass(p): {"status": PASS_TRUNCATED if st == PASS_TRUNCATED else PASS_COMPLETED}
            for p, st in (info.get("passes") or {}).items()
            if normalize_pass(p)
        }
        categories = _ordered_categories(info.get("categories") or ())
        row: dict[str, Any] = {"account": str(account).strip()}
        offline_outcome = spray_outcome = ""
        if passes or (recovered and method != "spray"):
            earlier_pass = normalize_pass((recovered or {}).get("detail")) if recovered and method != "spray" else ""
            if (
                recovered
                and method != "spray"
                and classify_origin((recovered or {}).get("detail"))[0] == METHOD_FOUND_STORED
            ):
                # The earlier scan found this password stored, it did not crack
                # it (held_credentials classifies the same slug).
                earlier_pass = PASS_FOUND_IN_ENVIRONMENT
            offline_row = _offline_row(
                {"kinds": info.get("kinds") or [KIND_OTHER], "passes": passes},
                earlier_pass,
            )
            if recovered and method != "spray":
                offline_row["outcome"] = OUTCOME_RECOVERED
            row["offline"] = offline_row
            offline_outcome = offline_row["outcome"]
        if categories or method == "spray":
            spray_outcome = OUTCOME_RECOVERED if method == "spray" else OUTCOME_RESISTED
            spray_row: dict[str, Any] = {"categories": categories, "outcome": spray_outcome}
            category = normalize_spray_category((recovered or {}).get("detail")) if method == "spray" else ""
            if category:
                spray_row["recovered_category"] = category
            row["spray"] = spray_row
        if "offline" not in row and "spray" not in row:
            continue
        at = str(info.get("at") or "") or None
        row["outcome"] = _overall_outcome(offline_outcome, spray_outcome)
        row["origin"] = {"kind": ORIGIN_EARLIER_SCAN, "at": at}
        latest = max(latest, at or "")
        rows.append(row)
    return rows, (latest or None)


def _row_recovery_route(row: Mapping[str, Any]) -> str:
    """The route one row's OWN record proves, or ``""`` when it proves none."""
    if row.get("outcome") != OUTCOME_RECOVERED:
        return ""
    offline = row.get("offline") if isinstance(row.get("offline"), Mapping) else {}
    spray = row.get("spray") if isinstance(row.get("spray"), Mapping) else {}
    if offline.get("outcome") == OUTCOME_RECOVERED:
        if offline.get("recovered_pass") == PASS_FOUND_IN_ENVIRONMENT:
            return ROUTE_ENVIRONMENT
        return ROUTE_CRACKED_HASH
    if spray.get("outcome") == OUTCOME_RECOVERED:
        return ROUTE_GUESSED
    return ""


def _already_recovered_map(
    rows: Iterable[Mapping[str, Any]],
    declared: Mapping[str, str] | None,
    *,
    display: Mapping[str, str],
    hits: Mapping[str, str],
) -> dict[str, str]:
    """``{account: route}`` for every account whose password the assessment holds.

    A route this block can establish from the account's own record wins over
    the declared one, so a specific route is never a guess; a declared account
    this block recorded nothing for keeps its declared route. Keyed by the
    account as it is displayed.
    """
    out: dict[str, str] = {}
    for row in rows or ():
        route = _row_recovery_route(row)
        name = str(row.get("account") or "").strip()
        if route and name:
            out[name] = route
    for account, route in (declared or {}).items():
        key = pass_account_key(account)
        name = display.get(key) or str(account).strip()
        if not key or not name or name in out:
            continue
        resolved = normalize_recovery_route(route)
        if resolved == ROUTE_OTHER and hits.get(key):
            resolved = ROUTE_GUESSED
        out[name] = resolved
    return out


#: Key, under the block's ``offline``, of each account's offline result counted
#: over EVERY account row (this scan's and an earlier scan's, named or not): the
#: figures the offline table states, from the same rows the account list shows
#: (gate 15.1.0: the table read "Held 0 / Tested in part 14" beside an account
#: list showing 6 held and 8 of those 14 recovered by an earlier scan). Stamped
#: by the scan so the report and the web read one figure (technical_report 2.54).
OFFLINE_PER_ACCOUNT_KEY = "per_account"
#: Of :func:`final_offline_counts`' ``recovered``, how many an earlier scan recovered.
OFFLINE_FINAL_EARLIER_RECOVERED = "earlier_recovered"


def final_offline_counts(rows: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Each account's offline result as its row states it, counted once.

    ``recovered``: cracked offline, in this scan or an earlier one (a password
    found stored in the environment was not cracked, so it is not counted).
    ``resisted`` and ``truncated`` only for an account whose password no method
    recovered, so "not shown to be strong" never covers a recovered password.
    """
    counts: Counter[str] = Counter()
    earlier = 0
    for row in rows or ():
        if not isinstance(row, Mapping):
            continue
        offline = _block(row.get("offline"))
        outcome = str(offline.get("outcome") or "")
        overall = str(row.get("outcome") or "")
        if outcome == OUTCOME_RECOVERED:
            if offline.get("recovered_pass") == PASS_FOUND_IN_ENVIRONMENT:
                continue
            counts[OUTCOME_RECOVERED] += 1
            if _block(row.get("origin")).get("kind") == ORIGIN_EARLIER_SCAN:
                earlier += 1
        elif outcome in (OUTCOME_RESISTED, OUTCOME_TRUNCATED) and overall != OUTCOME_RECOVERED:
            counts[outcome] += 1
    return {
        OUTCOME_RECOVERED: counts[OUTCOME_RECOVERED],
        OUTCOME_RESISTED: counts[OUTCOME_RESISTED],
        OUTCOME_TRUNCATED: counts[OUTCOME_TRUNCATED],
        OFFLINE_FINAL_EARLIER_RECOVERED: earlier,
    }


def _overall_outcome(*outcomes: str) -> str:
    present = [o for o in outcomes if o]
    for token in OUTCOME_ORDER:
        if token in present:
            return token
    return OUTCOME_NOT_TESTED


def with_environment_pass(
    recovered_pass_by_account: Mapping[str, str] | None,
    environment_found: Iterable[str] = (),
) -> dict[str, str]:
    """The recovered-pass map with the environment as one more pass.

    A password FOUND in the environment (a description, a share, a policy file)
    and proven by a sign-in was recovered, and that is how: the environment is
    its pass. It replaces only a reuse credit, which for such an account means
    the reuse list merely contained the password the environment had already
    given (the same rule as an account's own known password); a list that
    recovered the password on its own keeps the credit.
    """
    out = {
        pass_account_key(k): normalize_pass(v)
        for k, v in (recovered_pass_by_account or {}).items()
        if pass_account_key(k) and normalize_pass(v)
    }
    for account in environment_found or ():
        key = pass_account_key(account)
        if key and out.get(key, PASS_REUSE) == PASS_REUSE:
            out[key] = PASS_FOUND_IN_ENVIRONMENT
    return out


def recovered_accounts(block: object) -> dict[str, str]:
    """``{account: pass}`` for every account the block reads as recovered.

    The ONE recovered set every surface reads: offline (with its pass, the
    environment included), a spray hit (``spray:<category>``) or an earlier
    scan's recovery (pass ``""`` when none is attributed). Complete only for a
    block built without a row limit, which is how the engine builds it for this.
    """
    out: dict[str, str] = {}
    for row in _block(block).get("accounts") or ():
        if not isinstance(row, Mapping) or row.get("outcome") != OUTCOME_RECOVERED:
            continue
        name = str(row.get("account") or "").strip()
        if not name:
            continue
        offline = row.get("offline") if isinstance(row.get("offline"), Mapping) else {}
        spray = row.get("spray") if isinstance(row.get("spray"), Mapping) else {}
        if offline.get("outcome") == OUTCOME_RECOVERED:
            out[name] = str(offline.get("recovered_pass") or "")
        elif spray.get("outcome") == OUTCOME_RECOVERED:
            out[name] = "spray:" + str(spray.get("recovered_category") or "")
        else:
            out[name] = ""
    return out


def build_credential_testing(
    *,
    offline_attempts: Mapping[str, Mapping[str, Any]] | None = None,
    recovered_pass_by_account: Mapping[str, str] | None = None,
    recovered_source_by_account: Mapping[str, Mapping[str, Any]] | None = None,
    spray_tried: Mapping[str, Iterable[str]] | None = None,
    spray_tested_at: Mapping[str, str] | None = None,
    spray_hits: Mapping[str, str] | None = None,
    spray_run: Mapping[str, Any] | None = None,
    executed_passes: Iterable[str] = (),
    earlier_by_account: Mapping[str, Mapping[str, Any]] | None = None,
    row_limit: int = DEFAULT_ROW_LIMIT,
    environment_found: Iterable[str] = (),
    already_recovered_by_account: Mapping[str, str] | None = None,
    held_origins_by_account: Mapping[str, Any] | None = None,
    epoch_by_account: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Derive the per-domain credential testing block.

    Args:
        offline_attempts: ``{account: {"kinds": [...], "passes": {pass: {"status",
            "rules"}}, "at": iso}}`` for every account whose hash a crack pass
            ran against (recorded by the engine at each crack lane).
        recovered_pass_by_account: ``{account: pass}`` for every account a
            crack recovered, the pass that recovered it first.
        recovered_source_by_account: ``{account: source record}`` for the
            recovered accounts traced to the list that held the password
            (``recovery_sources.source_record``). Tokens only.
        spray_tried: ``{account: [spray category, ...]}``, the categories each
            account received a guess from (never the guesses).
        spray_tested_at: ``{account: iso}``, when the account was last sprayed.
        spray_hits: ``{account: spray category}`` for every account a spray
            guess recovered.
        spray_run: The last spray run's summary: ``excluded_by_reason``
            (``{reason: count}``), ``not_run_by_category`` (``{category:
            candidates left}``), ``reserve_attempts``, ``threshold_ignored``
            and ``lockout_enforced``.
        executed_passes: Every crack pass that ran for the domain.
        earlier_by_account: ``{account: {"at", "kinds", "passes": {pass:
            status}, "categories": [...], "recovered": {"method", "detail"} |
            None}}`` for every account whose password is unchanged since an
            earlier scan tested it (the credential testing ledger). An account
            this scan tested again keeps its ``this_scan`` row; the reuse pass
            alone is not a test again (:func:`_repeated_this_scan`).
        row_limit: How many accounts to name.
        environment_found: Accounts whose password was FOUND in the
            environment and proven by a sign-in. Recovered, with the
            environment as their pass (:func:`with_environment_pass`); one whose
            hash no crack ran against is a recovered row that adds nothing to
            the tested counts.
        already_recovered_by_account: ``{account: route}`` for every account
            whose password the assessment HOLDS, read from the credential
            registry (:data:`RECOVERY_ROUTES`; ``other`` where the registry
            cannot attribute the route). Only the route is taken from it: a
            route this block can establish from its own record of the account
            wins, and an account recovered here needs no entry. It creates no
            row and enters no count; it is what lets a finding say why a hash
            was never attacked instead of calling the account untested.
        held_origins_by_account: ``{account: [acquisition record, ...]}`` for
            every client account whose plaintext the credential store holds
            (``credentials_meta[...]["origins"]``: ``origin``, ``at``,
            ``evidence``). Classified with the rows into ``held``
            (:mod:`adscan_core.reporting.held_credentials`), the ONE answer to
            which passwords the assessment holds and how.
        epoch_by_account: ``{account: {"pwdlastset", "kvno"}}``, the password
            epoch each held entry applies to, when known.

    Returns:
        The persist-ready block. Never a password, a candidate or a hash.
    """
    recovered_pass = with_environment_pass(recovered_pass_by_account, environment_found)
    environment_keys = {pass_account_key(a) for a in environment_found or () if pass_account_key(a)}
    attempted_keys = {pass_account_key(a) for a in (offline_attempts or {}) if pass_account_key(a)}
    offline_attempts = dict(offline_attempts or {})
    for account in environment_found or ():
        key = pass_account_key(account)
        if key and key not in attempted_keys:
            offline_attempts[str(account).strip()] = {"kinds": [], "passes": {}}
    environment_only = environment_keys - attempted_keys
    sources: dict[str, dict[str, Any]] = {}
    for account_name, raw_source in (recovered_source_by_account or {}).items():
        normalized = normalize_source_record(raw_source)
        if pass_account_key(account_name) and normalized is not None:
            sources[pass_account_key(account_name)] = normalized
    # Found in plain sight, so no list is its source: a trace another pass left
    # (the reuse list holding the very password the environment gave) is dropped.
    sources = {k: v for k, v in sources.items() if recovered_pass.get(k) != PASS_FOUND_IN_ENVIRONMENT}
    offline: dict[str, dict[str, Any]] = {}
    display: dict[str, str] = {}
    for account, record in (offline_attempts or {}).items():
        key = pass_account_key(account)
        if not key or not isinstance(record, Mapping):
            continue
        display.setdefault(key, str(account).strip())
        offline[key] = _offline_row(record, recovered_pass.get(key, ""), sources.get(key))
        offline[key]["_at"] = str(record.get("at") or "") or None
    tried: dict[str, list[str]] = {}
    for account, categories in (spray_tried or {}).items():
        key = pass_account_key(account)
        cats = _ordered_categories(categories or ())
        if key and cats:
            display.setdefault(key, str(account).strip())
            tried[key] = cats
    hits: dict[str, str] = {}
    for account, category in (spray_hits or {}).items():
        key = pass_account_key(account)
        if not key:
            continue
        display.setdefault(key, str(account).strip())
        hits[key] = normalize_spray_category(category)
        tried.setdefault(key, [c for c in [hits[key]] if c])
    tested_at = {pass_account_key(k): str(v) for k, v in (spray_tested_at or {}).items() if v}

    # An account an earlier scan tested reads that scan's result unless THIS
    # scan repeated work on it (:func:`_repeated_this_scan`). The reuse pass
    # alone repeats nothing: it always runs first, against every hash, so on a
    # second scan it touches every unchanged account and would otherwise hide
    # every earlier result.
    earlier_keys = {pass_account_key(a) for a in (earlier_by_account or {}) if pass_account_key(a)}
    repeated = _repeated_this_scan(offline, tried)
    reuse_only = (earlier_keys & set(offline)) - repeated

    rows: list[dict[str, Any]] = []
    for key in sorted((set(offline) | set(tried)) - reuse_only, key=str.casefold):
        row: dict[str, Any] = {"account": display.get(key) or key}
        offline_row = offline.get(key)
        offline_at = None
        if offline_row is not None:
            offline_at = offline_row.pop("_at", None)
            row["offline"] = offline_row
        spray_outcome = ""
        if key in tried:
            spray_outcome = OUTCOME_RECOVERED if key in hits else OUTCOME_RESISTED
            spray_row: dict[str, Any] = {"categories": tried[key], "outcome": spray_outcome}
            if hits.get(key):
                spray_row["recovered_category"] = hits[key]
            row["spray"] = spray_row
        row["outcome"] = _overall_outcome(
            offline_row["outcome"] if offline_row else "", spray_outcome
        )
        row["origin"] = {"kind": ORIGIN_THIS_SCAN, "at": tested_at.get(key) or offline_at}
        rows.append(row)

    earlier_rows, earlier_latest = _earlier_rows(earlier_by_account, exclude=repeated)
    rows.extend(earlier_rows)
    # An earlier entry that yields no row (nothing it could show) leaves this
    # scan's reuse row in place: every tested account keeps a row.
    shown = {pass_account_key(r["account"]) for r in rows}
    for key in sorted(reuse_only - shown, key=str.casefold):
        offline_row = dict(offline[key])
        offline_at = offline_row.pop("_at", None)
        rows.append(
            {
                "account": display.get(key) or key,
                "offline": offline_row,
                "outcome": _overall_outcome(offline_row["outcome"], ""),
                "origin": {"kind": ORIGIN_THIS_SCAN, "at": offline_at},
            }
        )

    already_recovered = _already_recovered_map(
        rows, already_recovered_by_account, display=display, hits=hits
    )
    held = build_held_credentials(
        rows,
        held_origins_by_account,
        account_key=pass_account_key,
        epoch_by_account=epoch_by_account,
        earlier_origin_by_account={
            account: (
                str((info.get("recovered") or {}).get("method") or ""),
                str((info.get("recovered") or {}).get("detail") or ""),
            )
            for account, info in (earlier_by_account or {}).items()
            if isinstance(info, Mapping) and isinstance(info.get("recovered"), Mapping)
        },
    )
    # A reuse crack that only matched the account's OWN held password (found
    # stored, set by the assessment) did not crack anything: the offline method
    # reads "recovered another way", and the account's row stays recovered.
    for name, entry in held.items():
        if entry.get("method") in WEAK_METHODS:
            continue
        own = offline.get(pass_account_key(name))
        if own is not None and own.get("outcome") == OUTCOME_RECOVERED and own.get("recovered_pass", "") in (
            PASS_REUSE,
            "",
        ):
            own["outcome"] = OUTCOME_ALREADY_RECOVERED
            own.pop("recovered_pass", None)
            own.pop("source", None)
    # The route a finding words comes from the held classification, so a reuse
    # crack of an account's own held password never reads as a cracked hash.
    by_key = {pass_account_key(name): name for name in already_recovered}
    for name, entry in held.items():
        route = _ROUTE_FOR_METHOD.get(str(entry.get("method") or ""), ROUTE_OTHER)
        existing = by_key.get(pass_account_key(name))
        if route == ROUTE_OTHER and existing:
            continue
        if existing and existing != name:
            already_recovered.pop(existing, None)
        already_recovered[name] = route
        by_key[pass_account_key(name)] = name

    def _rank(row: Mapping[str, Any]) -> tuple[int, int, str]:
        return (
            OUTCOME_ORDER.index(row["outcome"]),
            0 if "offline" in row else 1,
            str(row["account"]).casefold(),
        )

    rows.sort(key=_rank)
    limit = max(int(row_limit or 0), 0)
    listed = rows[:limit]
    omitted = Counter(row["outcome"] for row in rows[limit:])

    offline_counts = Counter(r["outcome"] for r in offline.values())
    by_kind: dict[str, dict[str, int]] = {}
    for key, r in offline.items():
        if key in environment_only:
            # Found in the environment, no hash attacked: recovered, not tested.
            continue
        for kind in r["kinds"]:
            bucket = by_kind.setdefault(kind, {"tested": 0, OUTCOME_RECOVERED: 0, OUTCOME_RESISTED: 0, OUTCOME_TRUNCATED: 0})
            bucket["tested"] += 1
            if r["outcome"] in bucket:
                bucket[r["outcome"]] += 1
    run = spray_run if isinstance(spray_run, Mapping) else {}
    excluded_raw = run.get("excluded_by_reason") if isinstance(run.get("excluded_by_reason"), Mapping) else {}
    not_run_raw = run.get("not_run_by_category") if isinstance(run.get("not_run_by_category"), Mapping) else {}
    hits_by_category = Counter(c for c in hits.values() if c)
    tried_by_category = Counter(c for cats in tried.values() for c in cats)
    reserve = run.get("reserve_attempts")
    return {
        "offline": {
            "accounts_tested": len(set(offline) - environment_only),
            OUTCOME_RECOVERED: offline_counts.get(OUTCOME_RECOVERED, 0),
            OUTCOME_TRUNCATED: offline_counts.get(OUTCOME_TRUNCATED, 0),
            OUTCOME_RESISTED: offline_counts.get(OUTCOME_RESISTED, 0),
            "passes_run": _ordered_passes(
                [*executed_passes, *(p["pass"] for r in offline.values() for p in r["passes"])]
            ),
            "by_kind": {k: by_kind[k] for k in OFFLINE_KINDS if k in by_kind},
            OFFLINE_PER_ACCOUNT_KEY: final_offline_counts(rows),
            # Every recovered account counted, named or not (the row limit only
            # bounds the list of names).
            "by_source": recovered_by_source(
                r.get("source") for r in offline.values() if r["outcome"] == OUTCOME_RECOVERED
            ),
        },
        "spray": {
            "ran": bool(tried) or bool(run.get("ran")),
            "accounts_sprayed": len(tried),
            OUTCOME_RECOVERED: len(hits),
            "hits_by_category": {c: hits_by_category[c] for c in SPRAY_CATEGORY_ORDER if hits_by_category.get(c)},
            "tried_by_category": {c: tried_by_category[c] for c in SPRAY_CATEGORY_ORDER if tried_by_category.get(c)},
            "not_run_by_category": {
                c: _non_negative(not_run_raw.get(c))
                for c in SPRAY_CATEGORY_ORDER
                if _non_negative(not_run_raw.get(c))
            },
            "excluded_by_reason": {
                r: _non_negative(excluded_raw.get(r))
                for r in EXCLUSION_ORDER
                if _non_negative(excluded_raw.get(r))
            },
            "reserve_attempts": _non_negative(reserve) if reserve is not None else None,
            "threshold_ignored": bool(run.get("threshold_ignored")),
            "lockout_enforced": bool(run.get("lockout_enforced", True)),
        },
        "earlier_scan": {
            "accounts": len(earlier_rows),
            OUTCOME_RECOVERED: sum(1 for r in earlier_rows if r["outcome"] == OUTCOME_RECOVERED),
            "at": earlier_latest,
        },
        # Every account whose password the assessment holds, and the route it
        # came by, whether or not this block records a test for it. Not bounded
        # by the row limit: a finding reads it for the accounts IT lists.
        "already_recovered": already_recovered,
        # Every account whose password the assessment holds, classified by how
        # (held_credentials): weak (cracked, guessed), found stored, set by the
        # assessment, other. Not bounded by the row limit.
        "held": held,
        "held_counts": held_counts(held),
        "accounts": listed,
        "accounts_total": len(rows),
        "accounts_listed": len(listed),
        "accounts_not_listed": {o: omitted[o] for o in OUTCOME_ORDER if omitted.get(o)},
    }


# --------------------------------------------------------------------------- #
# Render views                                                                 #
# --------------------------------------------------------------------------- #


def _block(block: object) -> Mapping[str, Any]:
    return block if isinstance(block, Mapping) else {}


def _join(labels: Iterable[str]) -> str:
    items = [label for label in labels if label]
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    return tr("{names} and {last}", names=join_items(items[:-1]), last=items[-1])


def _pass_labels(tokens: Iterable[object]) -> list[str]:
    return [recovery_pass_label(t) for t in _ordered_passes(tokens) if recovery_pass_label(t)]


def _offline_final(data: Mapping[str, Any]) -> dict[str, int] | None:
    """The per-account offline figures, or ``None`` when the block cannot give them.

    Read from the figures the scan stamped (:data:`OFFLINE_PER_ACCOUNT_KEY`).
    A block written before 15.1.1 has none: they are counted over its account
    rows when it lists every account, else ``None``, and the surface then states
    that scan's pass counts as before.
    """
    stamped = _block(data.get("offline")).get(OFFLINE_PER_ACCOUNT_KEY)
    if isinstance(stamped, Mapping):
        return {str(k): _non_negative(v) for k, v in stamped.items()}
    rows = [r for r in data.get("accounts") or () if isinstance(r, Mapping)]
    if rows and not any(_non_negative(n) for n in _block(data.get("accounts_not_listed")).values()):
        return final_offline_counts(rows)
    return None


def _offline_statement(offline: Mapping[str, Any], final: Mapping[str, int] | None = None) -> str:
    tested = _non_negative(offline.get("accounts_tested"))
    if not tested:
        return ""
    passes = _join(_pass_labels(offline.get("passes_run") or ()))
    lead = trn(
        "Offline password recovery ran against the hash of {n} account",
        "Offline password recovery ran against the hashes of {n} accounts",
        tested,
        n=format_int(tested),
    )
    parts = [tr("{lead}.", lead=lead)]
    if passes:
        parts.append(tr("The passes covered {passes}.", passes=passes))
    truncated = _non_negative((final if final is not None else offline).get(OUTCOME_TRUNCATED))
    if truncated:
        parts.append(
            trn(
                "For {n} account the time budget ended a pass before it finished, so that "
                "password is not shown to be strong.",
                "For {n} accounts the time budget ended a pass before it finished, so those "
                "passwords are not shown to be strong.",
                truncated,
                n=format_int(truncated),
            )
        )
    return join_sentences(parts)


def _spray_statement(spray: Mapping[str, Any]) -> str:
    sprayed = _non_negative(spray.get("accounts_sprayed"))
    if not sprayed and not spray.get("ran"):
        return ""
    recovered = _non_negative(spray.get(OUTCOME_RECOVERED))
    return trn(
        "Password spraying sent guesses to {n} account and recovered {recovered}.",
        "Password spraying sent guesses to {n} accounts and recovered {recovered}.",
        sprayed,
        n=format_int(sprayed),
        recovered=format_int(recovered),
    )


def _lockout_statement(spray: Mapping[str, Any]) -> str:
    if not spray.get("ran") and not spray.get("accounts_sprayed"):
        return ""
    if spray.get("threshold_ignored"):
        return gettext(
            "The scan policy for this run did not apply the lockout margin, as set for a lab "
            "environment."
        )
    if spray.get("lockout_enforced") is False:
        return gettext(
            "The domain enforces no account lockout threshold, so no lockout margin applied."
        )
    reserve = spray.get("reserve_attempts")
    if reserve is None:
        return ""
    return trn(
        "No account was sent a guess that would leave it with fewer than {n} attempt before its "
        "lockout threshold.",
        "No account was sent a guess that would leave it with fewer than {n} attempts before "
        "its lockout threshold.",
        _non_negative(reserve),
        n=format_int(_non_negative(reserve)),
    )


def _earlier_statement(earlier: Mapping[str, Any]) -> str:
    accounts = _non_negative(earlier.get("accounts"))
    if not accounts:
        return ""
    stamp = str(earlier.get("at") or "")[:10]
    if stamp:
        return trn(
            "{n} account still had the password an earlier scan of this environment tested "
            "(last on {date}), so those tests were not repeated; its result is listed with that date.",
            "{n} accounts still had the password an earlier scan of this environment tested "
            "(last on {date}), so those tests were not repeated; their results are listed with that date.",
            accounts,
            n=format_int(accounts),
            date=stamp,
        )
    return trn(
        "{n} account still had the password an earlier scan of this environment tested, so "
        "those tests were not repeated.",
        "{n} accounts still had the password an earlier scan of this environment tested, so "
        "those tests were not repeated.",
        accounts,
        n=format_int(accounts),
    )


def credential_testing_view(block: object) -> dict[str, Any]:
    """The render shape of one domain's block, for the SAR section and the web.

    ``present`` is ``False`` for a block that records no test at all, so a
    surface draws nothing rather than an empty table.
    """
    data = _block(block)
    offline = _block(data.get("offline"))
    spray = _block(data.get("spray"))
    final = _offline_final(data)
    offline_statement = _offline_statement(offline, final)
    spray_statement = _spray_statement(spray)
    excluded_rows = [
        {"key": reason, "label": exclusion_reason_label(reason), "count": _non_negative(count)}
        for reason, count in _block(spray.get("excluded_by_reason")).items()
        if exclusion_reason_label(reason) and _non_negative(count)
    ]
    not_run_rows = [
        {"key": cat, "label": spray_category_tried_label(cat), "count": _non_negative(count)}
        for cat, count in _block(spray.get("not_run_by_category")).items()
        if spray_category_tried_label(cat) and _non_negative(count)
    ]
    tried_rows = [
        {
            "key": cat,
            "label": spray_category_tried_label(cat),
            "accounts": _non_negative(count),
            "recovered": _non_negative(_block(spray.get("hits_by_category")).get(cat)),
        }
        for cat, count in _block(spray.get("tried_by_category")).items()
        if spray_category_tried_label(cat)
    ]
    # The table counts each account's result as the account list states it
    # (earlier-scan results included), so the two never disagree.
    counts_source: Mapping[str, Any] = final if final is not None else offline
    offline_rows = [
        {"key": o, "label": outcome_label(o), "count": _non_negative(counts_source.get(o))}
        for o in (OUTCOME_RECOVERED, OUTCOME_RESISTED, OUTCOME_TRUNCATED)
        if offline_statement
    ]
    earlier_statement = _earlier_statement(_block(data.get("earlier_scan")))
    present = bool(offline_statement or spray_statement or excluded_rows or earlier_statement)
    # The published-list figure is "of" the passwords a list could hold: one
    # found in the environment came from no list.
    found_in_environment = sum(
        1
        for row in data.get("accounts") or ()
        if isinstance(row, Mapping)
        and _block(row.get("offline")).get("recovered_pass") == PASS_FOUND_IN_ENVIRONMENT
    )
    sources = recovered_by_source_view(
        offline.get("by_source"),
        recovered_total=max(_non_negative(offline.get(OUTCOME_RECOVERED)) - found_in_environment, 0),
        # The list tracing covers this scan's recoveries only; say so when the
        # table above also counts an earlier scan's.
        this_scan=bool(final and _non_negative(final.get(OFFLINE_FINAL_EARLIER_RECOVERED))),
    )
    return {
        "present": present,
        # Which published lists the recovered passwords came from: the client
        # sentence, the banned-password action and one row per list.
        "sources": sources,
        "earlier_statement": earlier_statement,
        "offline_statement": offline_statement,
        "spray_statement": spray_statement,
        "offline_rows": offline_rows,
        "lockout_statement": _lockout_statement(spray),
        "tried_rows": tried_rows,
        "excluded_rows": excluded_rows,
        "not_run_rows": not_run_rows,
        "not_run_statement": (
            gettext(
                "Spraying stopped at its attempt budget for this run. These candidates were not "
                "sent and remain untested."
            )
            if not_run_rows
            else ""
        ),
        "held_note": (
            gettext(
                "A password that held was not recovered with the passes and guesses listed. "
                "That is not proof of strength, and the remediation of the finding still applies."
            )
            if present
            else ""
        ),
    }


def _method_label(row: Mapping[str, Any]) -> str:
    parts: list[str] = []
    offline = _block(row.get("offline"))
    if offline:
        kinds = [
            pgettext("offline hash kind", _KIND_LABELS[k])
            for k in offline.get("kinds") or ()
            if k in _KIND_LABELS
        ]
        passes = _pass_labels(p.get("pass") for p in offline.get("passes") or () if isinstance(p, Mapping))
        text = tr("Offline, {kinds}", kinds=_join(kinds)) if kinds else gettext("Offline")
        if passes:
            text = tr("{method} ({passes})", method=text, passes=_join(passes))
        parts.append(text)
    spray = _block(row.get("spray"))
    if spray:
        labels = [spray_category_tried_label(c) for c in spray.get("categories") or ()]
        text = gettext("Spraying")
        if any(labels):
            text = tr("{method} ({passes})", method=text, passes=_join(labels))
        parts.append(text)
    return join_clauses(parts)


def _result_detail(row: Mapping[str, Any]) -> str:
    offline = _block(row.get("offline"))
    spray = _block(row.get("spray"))
    if offline.get("recovered_pass"):
        detail = tr("from {label}", label=recovery_pass_label(offline["recovered_pass"]))
        source = source_record_label(offline.get("source"))
        return tr("{detail}; {source}", detail=detail, source=source) if source else detail
    if spray.get("recovered_category"):
        return tr("guessed, {label}", label=spray_category_tried_label(spray["recovered_category"]))
    if offline.get("outcome") == OUTCOME_TRUNCATED:
        return gettext("a pass ended at its time budget")
    return ""


def _account_held_result(row: Mapping[str, Any], held_routes: Mapping[str, str]) -> tuple[str, str]:
    """The account's displayed result once the held classification is applied.

    Returns ``(outcome, route)``. The per-account table and the web CTEM render
    the OVERALL result of an account, so a password the assessment HOLDS by any
    route must read :data:`OUTCOME_RECOVERED` (a weak crack or guess) or
    :data:`OUTCOME_ALREADY_RECOVERED` (found stored, set by the assessment, or
    cracked from a different hash), never :data:`OUTCOME_TRUNCATED` or
    :data:`OUTCOME_RESISTED`. This is the SAME held reconciliation
    :func:`_account_kind_outcome` already applies for a finding's accounts, read
    from the ONE held set (:func:`_held_routes` over the block's
    ``already_recovered`` map and each row's own record), so the Password
    Hygiene Report and the web CTEM never disagree with the Security Assessment
    Report about whether a password is known. Reading "tested in part" or "held"
    of a password ADscan holds is the false negative the Exposure-Validation
    doctrine forbids. ``route`` is non-empty only for an already-recovered
    result, for the detail phrase.
    """
    data = _block(row)
    outcome = str(data.get("outcome") or OUTCOME_NOT_TESTED)
    if outcome not in OUTCOME_ORDER:
        outcome = OUTCOME_NOT_TESTED
    route = held_routes.get(pass_account_key(data.get("account")), "")
    if not route:
        return outcome, ""
    if route in (ROUTE_CRACKED_HASH, ROUTE_GUESSED):
        # The password is WEAK: it fell to a crack or a guess. That is the
        # account's overall result whether or not this account's own hash test
        # finished, so it never reads "tested in part" or "held".
        return OUTCOME_RECOVERED, ""
    # Held, but not by a weak crack or guess: found stored in the environment,
    # set by the assessment, or an unattributed route. ADscan holds the
    # cleartext, so it reads "recovered another way", never "still safe".
    return OUTCOME_ALREADY_RECOVERED, route


def _reconciled_detail(row: Mapping[str, Any], outcome: str, route: str) -> str:
    """The detail line for a row whose result was reconciled against the held set.

    A held password recovered another way states its route; a weak password the
    account's OWN test did not finish (a later crack the block was stamped
    before) shows no detail rather than "a pass ended at its time budget", which
    would contradict the "Recovered" result. Everything else keeps its own
    detail.
    """
    if outcome == OUTCOME_ALREADY_RECOVERED and route:
        return recovery_route_phrase(route)
    if outcome == OUTCOME_RECOVERED and str(_block(row).get("outcome") or "") != OUTCOME_RECOVERED:
        return ""
    return _result_detail(row)


def credential_testing_account_rows(block: object, *, limit: int | None = None) -> dict[str, Any]:
    """The per-account table: one row per named account, the rest counted.

    Each account's displayed RESULT is reconciled against the held
    classification (:func:`_account_held_result`), so a password the assessment
    holds is never shown as "tested in part" or "held" — the same reading the
    Security Assessment Report's finding card gives.

    Args:
        block: One domain's persisted block.
        limit: Name at most this many of the persisted rows (``None``: all).

    Returns:
        ``{"rows", "remainder", "remainder_statement", "total"}``. Each row
        carries the raw tokens (``outcome``, ``methods``, ``origin``) for the
        web's filters and the worded labels for both surfaces.
    """
    data = _block(block)
    held = _held_routes(data)
    raw_rows = [r for r in data.get("accounts") or () if isinstance(r, Mapping)]
    cap = len(raw_rows) if limit is None else max(int(limit), 0)
    rows: list[dict[str, Any]] = []
    for row in raw_rows[:cap]:
        outcome, route = _account_held_result(row, held)
        origin = _block(row.get("origin"))
        methods = [m for m in ("offline", "spray") if _block(row.get(m))]
        rows.append(
            {
                "account": str(row.get("account") or ""),
                "outcome": outcome,
                "outcome_label": outcome_label(outcome),
                "methods": methods,
                "method_label": (
                    tr("In an earlier scan: {methods}", methods=_method_label(row))
                    if str(origin.get("kind") or "") == ORIGIN_EARLIER_SCAN and _method_label(row)
                    else _method_label(row)
                ),
                "detail": _reconciled_detail(row, outcome, route),
                # The list tokens of a recovered row, for the web's filters.
                "source_lists": list(
                    (normalize_source_record(_block(row.get("offline")).get("source")) or {}).get("lists") or []
                ),
                "origin": str(origin.get("kind") or ORIGIN_THIS_SCAN),
                "tested_at": origin.get("at") or None,
            }
        )
    remainder = Counter(
        {o: _non_negative(n) for o, n in _block(data.get("accounts_not_listed")).items() if o in OUTCOME_ORDER}
    )
    for row in raw_rows[cap:]:
        remainder[_account_held_result(row, held)[0]] += 1
    remainder_rows = [
        {"outcome": o, "outcome_label": outcome_label(o), "count": remainder[o]}
        for o in OUTCOME_ORDER
        if remainder.get(o)
    ]
    hidden = sum(remainder.values())
    return {
        "rows": rows,
        "remainder": remainder_rows,
        "remainder_statement": (
            trn(
                "{n} more account was tested and is counted by result rather than named.",
                "{n} more accounts were tested and are counted by result rather than named.",
                hidden,
                n=format_int(hidden),
            )
            if hidden
            else ""
        ),
        "total": _non_negative(data.get("accounts_total")) or len(raw_rows),
    }


def finding_account_names(details: object) -> list[str]:
    """The account names a roasting or recovered-passwords finding lists.

    Reads the lists the writers stamp (``users``, ``accounts``,
    ``general_users``, ``admin_users``) and the edge targets, realm dropped,
    case-insensitively unique and in first-seen order.
    """
    if not isinstance(details, Mapping):
        return []
    seen: set[str] = set()
    names: list[str] = []

    def _add(value: object) -> None:
        if isinstance(value, Mapping):
            value = value.get("samaccountname") or value.get("name") or value.get("account")
        text = str(value or "").strip()
        key = pass_account_key(text)
        if key and key not in seen:
            seen.add(key)
            names.append(text.split("@", 1)[0].rsplit("\\", 1)[-1])

    # A finding may arrive flattened (the report's vulnerability map) or with
    # its lists under ``details`` (``technical_report.json``): read both.
    views = [details]
    if isinstance(details.get("details"), Mapping):
        views.append(details["details"])
    for view in views:
        for field in ("admin_users", "general_users", "users", "accounts", "enabled_recovered_usernames"):
            values = view.get(field)
            if isinstance(values, (list, tuple)):
                for value in values:
                    _add(value)
        edges = view.get("attack_graph_edges")
        if isinstance(edges, list):
            for edge in edges:
                if isinstance(edge, Mapping):
                    _add(edge.get("target") or edge.get("to"))
    return names


def _held_routes(data: Mapping[str, Any]) -> dict[str, str]:
    """``{account key: route}`` for every account whose password the assessment holds.

    The block's ``already_recovered`` map, completed by each row's own record:
    a block written before the map existed (15.0.x) still carries a recovered
    row for an account whose password came from another kind of hash, and that
    row is proof enough. One reading for every per-account result of a finding,
    so the sentence and the badge never disagree about whether a password is
    known.
    """
    held: dict[str, str] = {}
    for row in data.get("accounts") or ():
        if isinstance(row, Mapping):
            route = _row_recovery_route(row)
            key = pass_account_key(row.get("account"))
            if route and key:
                held[key] = route
    for account, route in _block(data.get("already_recovered")).items():
        key = pass_account_key(account)
        if key:
            held[key] = normalize_recovery_route(route)
    return held


def _account_kind_outcome(
    account: object, row: object, kind: str, held: Mapping[str, str]
) -> tuple[str, str, bool]:
    """One listed account's result for ONE kind of hash: ``(outcome, route, attacked)``.

    The single per-account reading behind both the finding sentence
    (:func:`finding_credential_testing`) and the affected-account badge
    (:func:`credential_crack_status`), for every finding :data:`FINDING_KIND`
    maps. ``attacked`` says whether a crack pass ran against this kind of hash.

    * This kind's hash was cracked: :data:`OUTCOME_RECOVERED`.
    * The assessment holds the password by ANY route (another kind of hash, a
      spray, a share, DPAPI, an earlier scan; ``held``):
      :data:`OUTCOME_ALREADY_RECOVERED`, with the route, whether this kind was
      never attacked or was attacked and not cracked. "Held every pass" or "not
      tested" of a password ADscan holds reads as "still safe", the false
      negative the Exposure-Validation doctrine forbids.
    * Otherwise this kind's own outcome (held, tested in part), or
      :data:`OUTCOME_NOT_TESTED` when its hash was never attacked.
    """
    data = _block(row)
    offline = _block(data.get("offline"))
    attacked = bool(offline) and kind in (offline.get("kinds") or ())
    outcome = str(offline.get("outcome") or OUTCOME_NOT_TESTED) if attacked else OUTCOME_NOT_TESTED
    if outcome not in OUTCOME_ORDER:
        outcome = OUTCOME_NOT_TESTED
    route = held.get(pass_account_key(account), "")
    if outcome == OUTCOME_RECOVERED:
        if route in (ROUTE_ENVIRONMENT, ROUTE_SET_BY_ASSESSMENT):
            # The crack only confirmed a password the assessment already held
            # (the reuse pass tries the account's own known password): held, not
            # cracked (held_credentials).
            return OUTCOME_ALREADY_RECOVERED, route, attacked
        return outcome, "", attacked
    if route:
        return OUTCOME_ALREADY_RECOVERED, route, attacked
    return outcome, "", attacked


def finding_credential_testing(block: object, finding_key: object, accounts: Iterable[str]) -> dict[str, Any]:
    """What credential testing found for the accounts of ONE finding.

    The ONE function the SAR finding card and the web finding detail call, so
    the two state the per-account result identically.

    Args:
        block: The domain's persisted block (``None`` renders nothing).
        finding_key: The finding's key (Kerberoasting, AS-REP, recovered passwords).
        accounts: The account names the finding lists.

    Returns:
        ``{"present", "statement", "counts"}``.
    """
    key = str(finding_key or "").strip().lower()
    names = [str(a) for a in accounts or () if pass_account_key(a)]
    empty = {"present": False, "statement": "", "counts": {}}
    data = _block(block)
    if not names or not data or (key not in FINDING_KIND and key not in RECOVERED_FINDING_KEYS):
        return empty
    by_account = {
        pass_account_key(r.get("account")): r for r in data.get("accounts") or () if isinstance(r, Mapping)
    }
    if key in RECOVERED_FINDING_KEYS:
        return _recovered_finding_statement(names, by_account)
    kind = FINDING_KIND[key]
    held = _held_routes(data)
    counts: Counter = Counter()
    recovered_passes: list[str] = []
    resisted_passes: set[str] = set()
    already_routes: set[str] = set()
    # Recovered another way, split by whether this kind of hash was attacked:
    # the sentence differs ("so its ticket was not attacked" against "although
    # its ticket was not cracked"), the outcome and the badge do not.
    later_names: list[str] = []
    later_routes: set[str] = set()
    by_outcome: dict[str, list[str]] = {o: [] for o in OUTCOME_ORDER}
    per_account: list[dict[str, str]] = []
    for name in names:
        display = _account_display(name)
        row = by_account.get(pass_account_key(name))
        offline = _block(_block(row).get("offline"))
        outcome, route, attacked = _account_kind_outcome(name, row, kind, held)
        counts[outcome] += 1
        if outcome == OUTCOME_ALREADY_RECOVERED and attacked:
            later_names.append(display)
            later_routes.add(route)
        else:
            by_outcome[outcome].append(display)
            if route:
                already_routes.add(route)
        per_account.append({"account": display, "outcome": outcome, "outcome_label": outcome_label(outcome)})
        if outcome == OUTCOME_RECOVERED and offline.get("recovered_pass"):
            recovered_passes.append(str(offline["recovered_pass"]))
        if outcome == OUTCOME_RESISTED:
            resisted_passes.update(str(p.get("pass")) for p in offline.get("passes") or () if isinstance(p, Mapping))
    total = len(names)
    if counts.get(OUTCOME_NOT_TESTED, 0) == total and not data.get("accounts"):
        return empty
    result: dict[str, Any] = {"present": True, "counts": dict(counts), "accounts": per_account}
    if total == 1:
        lead = _single_account_lead(
            next(iter(counts)),
            _pass_labels(recovered_passes),
            _pass_labels(resisted_passes),
            route=next(iter(already_routes | later_routes), ""),
            kind=kind,
            attacked=bool(later_names),
        )
        published = _published_list_sentences(names, by_account)
        result["statement"] = _with_held_note(join_sentences((lead, published)) if published else lead, counts, kind)
        return result
    clauses: list[str] = []
    if by_outcome[OUTCOME_RECOVERED]:
        clause = trn(
            "{names} was recovered offline",
            "{names} were recovered offline",
            len(by_outcome[OUTCOME_RECOVERED]),
            names=_name_list(by_outcome[OUTCOME_RECOVERED]),
        )
        labels = _pass_labels(recovered_passes)
        if labels:
            clause = tr("{clause} (from {passes})", clause=clause, passes=_join(labels))
        clauses.append(clause)
    if by_outcome[OUTCOME_ALREADY_RECOVERED]:
        clauses.append(
            trn(
                "{names} already had its password recovered {route}, so its {kind} was not attacked",
                "{names} already had their passwords recovered {route}, so their {kind} was not attacked",
                len(by_outcome[OUTCOME_ALREADY_RECOVERED]),
                names=_name_list(by_outcome[OUTCOME_ALREADY_RECOVERED]),
                # One route when they share it, the honest floor when they do not.
                route=recovery_route_phrase(
                    next(iter(already_routes)) if len(already_routes) == 1 else ROUTE_OTHER
                ),
                kind=pgettext("offline hash kind", _KIND_LABELS[kind]),
            )
        )
    if later_names:
        clauses.append(
            trn(
                "{names} had its password recovered {route}, although its {kind} was not cracked",
                "{names} had their passwords recovered {route}, although their {kind} was not cracked",
                len(later_names),
                names=_name_list(later_names),
                route=recovery_route_phrase(next(iter(later_routes)) if len(later_routes) == 1 else ROUTE_OTHER),
                kind=pgettext("offline hash kind", _KIND_LABELS[kind]),
            )
        )
    if by_outcome[OUTCOME_RESISTED]:
        clause = trn(
            "{names} held against every pass that ran",
            "{names} held against every pass that ran",
            len(by_outcome[OUTCOME_RESISTED]),
            names=_name_list(by_outcome[OUTCOME_RESISTED]),
        )
        labels = _pass_labels(resisted_passes)
        if labels:
            clause = tr("{clause} ({passes})", clause=clause, passes=_join(labels))
        clauses.append(clause)
    if by_outcome[OUTCOME_TRUNCATED]:
        clauses.append(
            trn(
                "{names} was tested only in part, because the time budget ended a pass first",
                "{names} were tested only in part, because the time budget ended a pass first",
                len(by_outcome[OUTCOME_TRUNCATED]),
                names=_name_list(by_outcome[OUTCOME_TRUNCATED]),
            )
        )
    if by_outcome[OUTCOME_NOT_TESTED]:
        clauses.append(
            trn(
                "{names} was not tested offline in this assessment",
                "{names} were not tested offline in this assessment",
                len(by_outcome[OUTCOME_NOT_TESTED]),
                names=_name_list(by_outcome[OUTCOME_NOT_TESTED]),
            )
        )
    lead = trn(
        "Of the {n} account listed here, {clauses}.",
        "Of the {n} accounts listed here, {clauses}.",
        total,
        n=format_int(total),
        clauses=join_clauses(clauses),
    )
    published = _published_list_sentences(names, by_account)
    result["statement"] = _with_held_note(join_sentences((lead, published)) if published else lead, counts, kind)
    return result


#: How many accounts a finding sentence names per outcome before it counts the rest.
_NAMED_PER_OUTCOME = 6


def _account_display(name: str) -> str:
    """An account as a client reads it: the sAMAccountName, lower-cased, realm dropped."""
    text = str(name or "").strip()
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1]
    return text.split("@", 1)[0].lower()


def _name_list(names: list[str]) -> str:
    """The accounts of one outcome, named, the long tail counted."""
    shown = names[:_NAMED_PER_OUTCOME]
    if len(names) > len(shown):
        return tr("{names} and {n} more", names=join_items(shown), n=format_int(len(names) - len(shown)))
    return _join(shown)


def _with_held_note(lead: str, counts: Mapping[str, int], kind: str) -> str:
    """``lead``, plus the reminder that a password that held is not safe, when one did."""
    if not (counts.get(OUTCOME_RESISTED) or counts.get(OUTCOME_TRUNCATED) or counts.get(OUTCOME_NOT_TESTED)):
        return lead
    return tr(
        "{lead} An account whose password held is not safe. Its {kind} can still be "
        "requested and attacked with more time, so the remediation applies to every account "
        "listed.",
        lead=lead,
        kind=pgettext("offline hash kind", _KIND_LABELS[kind]),
    )


def _single_account_lead(
    outcome: str,
    recovered: list[str],
    resisted: list[str],
    *,
    route: str = "",
    kind: str = KIND_OTHER,
    attacked: bool = False,
) -> str:
    """The lead for a finding that lists ONE account, worded about that account."""
    if outcome == OUTCOME_ALREADY_RECOVERED and attacked:
        return tr(
            "The password of the account listed here was recovered {route}, although its {kind} was not cracked.",
            route=recovery_route_phrase(route),
            kind=pgettext("offline hash kind", _KIND_LABELS.get(kind, _KIND_LABELS[KIND_OTHER])),
        )
    if outcome == OUTCOME_ALREADY_RECOVERED:
        return tr(
            "The account listed here already had its password recovered {route}, so its {kind} "
            "was not attacked.",
            route=recovery_route_phrase(route),
            kind=pgettext("offline hash kind", _KIND_LABELS.get(kind, _KIND_LABELS[KIND_OTHER])),
        )
    if outcome == OUTCOME_RECOVERED:
        if recovered:
            return tr(
                "The password of the account listed here was recovered offline, from {passes}.",
                passes=_join(recovered),
            )
        return gettext("The password of the account listed here was recovered offline.")
    if outcome == OUTCOME_RESISTED:
        if resisted:
            return tr(
                "The account listed here held against every pass that ran ({passes}).",
                passes=_join(resisted),
            )
        return gettext("The account listed here held against every pass that ran.")
    if outcome == OUTCOME_TRUNCATED:
        return gettext(
            "The account listed here was tested only in part, because the time budget ended a pass first."
        )
    return gettext("The account listed here was not tested offline in this assessment.")


def _published_list_sentences(names: Iterable[str], by_account: Mapping[str, Mapping[str, Any]]) -> str:
    """The published-list sentence and its action for the accounts of one finding.

    Counted over the listed accounts recovered offline, so the figure is "of"
    those and never of the whole domain. ``""`` when none was traced to a
    published list.
    """
    offline_rows = [
        _block(_block(by_account.get(pass_account_key(name))).get("offline")) for name in names
    ]
    # "Of" the passwords the finding's own sentence says were recovered offline:
    # a recovery credited to a crack pass. One found in the environment came
    # from no list, and one known another way is stated as such.
    recovered_rows = [
        row
        for row in offline_rows
        if row.get("outcome") == OUTCOME_RECOVERED
        and row.get("recovered_pass")
        and row.get("recovered_pass") != PASS_FOUND_IN_ENVIRONMENT
    ]
    block = recovered_by_source(row.get("source") for row in recovered_rows)
    statement = recovered_by_source_statement(block, recovered_total=len(recovered_rows))
    if not statement:
        return ""
    return join_sentences((statement, recovered_by_source_action(block))).strip()


def _recovered_finding_statement(names: list[str], by_account: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    offline_passes: list[str] = []
    spray_categories: list[str] = []
    environment = 0
    earlier = 0
    other = 0
    for name in names:
        row = _block(by_account.get(pass_account_key(name)))
        offline = _block(row.get("offline"))
        spray = _block(row.get("spray"))
        from_earlier_scan = _block(row.get("origin")).get("kind") == ORIGIN_EARLIER_SCAN
        if offline.get("recovered_pass") == PASS_FOUND_IN_ENVIRONMENT:
            # Not cracked: found in plain sight and proven by a sign-in.
            environment += 1
        elif offline.get("recovered_pass"):
            offline_passes.append(str(offline["recovered_pass"]))
        elif spray.get("recovered_category"):
            spray_categories.append(str(spray["recovered_category"]))
        elif from_earlier_scan and row.get("outcome") == OUTCOME_RECOVERED:
            # Recovered by an earlier scan of this environment (gate 15.1.0: it
            # read "recovered another way, described in the attack paths", and
            # no route describes it). The account list carries that scan's date.
            earlier += 1
        else:
            other += 1
    if not offline_passes and not spray_categories and not environment and not earlier:
        return {"present": False, "statement": "", "counts": {}}
    if len(names) == 1 and earlier and not (offline_passes or spray_categories or environment):
        return {
            "present": True,
            "statement": gettext(
                "The password of the account listed here was recovered by an earlier scan of this environment."
            ),
            "counts": {"offline": 0, "spray": 0, "environment": 0, "earlier_scan": 1, "other": 0},
        }
    if len(names) == 1:
        statement = (
            tr(
                "The password of the account listed here was recovered offline, from {passes}.",
                passes=_join(_pass_labels(offline_passes)),
            )
            if offline_passes
            else gettext(
                "The password of the account listed here was found in the environment (a description, "
                "a share or a policy file) and a sign-in with it succeeded."
            )
            if environment
            else tr(
                "The password of the account listed here was guessed by password spraying ({categories}).",
                categories=_join(spray_category_tried_label(c) for c in _ordered_categories(spray_categories)),
            )
        )
        published = _published_list_sentences(names, by_account)
        return {
            "present": True,
            "statement": join_sentences((statement, published)).strip() if published else statement,
            "counts": {
                "offline": len(offline_passes),
                "spray": len(spray_categories),
                "environment": environment,
                "earlier_scan": 0,
                "other": 0,
            },
        }
    clauses: list[str] = []
    if environment:
        clauses.append(
            trn(
                "{n} was found in the environment (a description, a share or a policy file) and proven by a sign-in",
                "{n} were found in the environment (a description, a share or a policy file) and proven by a sign-in",
                environment,
                n=format_int(environment),
            )
        )
    if offline_passes:
        clauses.append(
            trn(
                "{n} was recovered offline (from {passes})",
                "{n} were recovered offline (from {passes})",
                len(offline_passes),
                n=format_int(len(offline_passes)),
                passes=_join(_pass_labels(offline_passes)),
            )
        )
    if spray_categories:
        labels = [spray_category_tried_label(c) for c in _ordered_categories(spray_categories)]
        clauses.append(
            trn(
                "{n} was guessed by password spraying ({categories})",
                "{n} were guessed by password spraying ({categories})",
                len(spray_categories),
                n=format_int(len(spray_categories)),
                categories=_join(labels),
            )
        )
    if earlier:
        clauses.append(
            trn(
                "{n} was recovered by an earlier scan of this environment",
                "{n} were recovered by an earlier scan of this environment",
                earlier,
                n=format_int(earlier),
            )
        )
    if other:
        clauses.append(
            trn(
                "{n} was obtained another way, stated beside the account in the list below",
                "{n} were obtained other ways, stated beside each account in the list below",
                other,
                n=format_int(other),
            )
        )
    statement = trn(
        "Of the {n} account listed here, {clauses}.",
        "Of the {n} accounts listed here, {clauses}.",
        len(names),
        n=format_int(len(names)),
        clauses=join_clauses(clauses),
    )
    published = _published_list_sentences(names, by_account)
    if published:
        statement = join_sentences((statement, published))
    return {
        "present": True,
        "statement": statement,
        "counts": {
            "offline": len(offline_passes),
            "spray": len(spray_categories),
            "environment": environment,
            "earlier_scan": earlier,
            "other": other,
        },
    }


#: The per-account badge tokens a roasting finding's affected account carries
#: once credential testing refines the engine's coarse ``attempted``: the
#: account held against every pass that ran, or a pass against it was cut short
#: by its time budget. ``cracked`` and ``exposed`` keep their meaning. Worded by
#: ``affected_asset_roles.asset_status_display``.
CRACK_STATUS_CRACKED = "cracked"
CRACK_STATUS_HELD = "held"
CRACK_STATUS_TIME_CAPPED = "time_capped"
CRACK_STATUS_EXPOSED = "exposed"
#: This kind of hash was never attacked because the assessment already holds
#: the account's password from another route (:data:`OUTCOME_ALREADY_RECOVERED`).
#: Never ``exposed``, which beside a recovered password reads as "still out of reach".
CRACK_STATUS_RECOVERED_ELSEWHERE = "recovered_elsewhere"
_CRACK_STATUS_FOR_OUTCOME: dict[str, str] = {
    OUTCOME_RECOVERED: CRACK_STATUS_CRACKED,
    OUTCOME_ALREADY_RECOVERED: CRACK_STATUS_RECOVERED_ELSEWHERE,
    OUTCOME_RESISTED: CRACK_STATUS_HELD,
    OUTCOME_TRUNCATED: CRACK_STATUS_TIME_CAPPED,
}


def credential_crack_status(block: object, finding_key: object, account: object, current: object) -> str:
    """One roasted account's badge token, refined by what credential testing recorded.

    ``current`` is the engine's token from the edge step status (``cracked`` /
    ``attempted`` / ``exposed``). The block's per-account reading decides
    (:func:`_account_kind_outcome`, the same one the finding sentence uses):
    recovered, recovered another way, held against every pass, or tested only in
    part. Anything the block does not know keeps ``current``, so a scan
    predating the block renders as before.
    """
    token = str(current or "").strip().lower()
    kind = FINDING_KIND.get(str(finding_key or "").strip().lower())
    data = _block(block)
    if not kind or not data or not token:
        return token
    wanted = pass_account_key(account)
    row = next(
        (
            r
            for r in data.get("accounts") or ()
            if isinstance(r, Mapping) and pass_account_key(r.get("account")) == wanted
        ),
        None,
    )
    outcome, _route, _attacked = _account_kind_outcome(account, row, kind, _held_routes(data))
    if outcome == OUTCOME_ALREADY_RECOVERED and token == CRACK_STATUS_CRACKED:
        # The engine proved this very step recovered the password; the block
        # merely recorded no attempt of this kind. The proof stands.
        return token
    return _CRACK_STATUS_FOR_OUTCOME.get(outcome, token)


def apply_credential_outcomes(details: object, block: object, finding_key: object) -> Any:
    """``details`` with each roasted account's badge refined from the block.

    The ONE seam both the report (``report_builder``) and the web finding detail
    pass a roasting finding through before its affected accounts are drawn, so
    the SAR, the Playbook and the platform badge an account that held, one cut
    short and one never tried differently and identically. Returns ``details``
    unchanged (the same object) when there is nothing to refine.
    """
    from adscan_core.reporting.affected_assets_contract import AFFECTED_ASSETS_STRUCT_KEY  # noqa: PLC0415

    if not isinstance(details, Mapping) or str(finding_key or "").strip().lower() not in FINDING_KIND:
        return details
    if not _block(block).get("accounts"):
        return details
    out = dict(details)
    changed = False
    for scope_key in (None, "details"):
        scope = out if scope_key is None else out.get(scope_key)
        if not isinstance(scope, Mapping) or not isinstance(scope.get(AFFECTED_ASSETS_STRUCT_KEY), list):
            continue
        entities = []
        for entity in scope[AFFECTED_ASSETS_STRUCT_KEY]:
            if isinstance(entity, Mapping) and entity.get("crack_status"):
                refined = credential_crack_status(
                    block, finding_key, entity.get("identifier"), entity.get("crack_status")
                )
                if refined != entity.get("crack_status"):
                    entity = {**entity, "crack_status": refined}
                    changed = True
            entities.append(entity)
        if scope_key is None:
            out[AFFECTED_ASSETS_STRUCT_KEY] = entities
        else:
            out["details"] = {**scope, AFFECTED_ASSETS_STRUCT_KEY: entities}
    return out if changed else details


def apply_credential_outcomes_to_vulnerabilities(vulnerabilities: object, block: object) -> None:
    """Refine, in place, the badges of every roasting finding in a vulnerability map.

    The report's own copy of the map is re-stamped with fresh affected-asset
    entities after it was built (``report_service.ensure_report_attack_paths``),
    which brings back the engine's coarse tokens. Every seam that hands the map
    to a renderer calls this last, so the badge a client reads is always the
    credential testing reading the statement beside it uses. Never raises on a
    malformed map; findings other than roasting are left untouched.
    """
    if not isinstance(vulnerabilities, dict) or not _block(block).get("accounts"):
        return
    for vuln_key, vuln_data in list(vulnerabilities.items()):
        vulnerabilities[vuln_key] = apply_credential_outcomes(vuln_data, block, vuln_key)


def credential_step_phrases(notes: object) -> dict[str, str]:
    """The client sentences of an attack step whose credential was guessed or cracked.

    ``spray_detail`` is why a sprayed password fell (its ``spray_category``,
    ``spray_category_phrasing``); ``crack_pass_detail`` is the cracking pass that
    recovered it (its ``crack_pass``, ``recovery_passes``). The ONE reader the
    SAR step and the web edge-detail panel call over the same edge notes, so the
    two word a step identically. Reads the two tokens only, never the password
    the notes also carry. ``""`` for a step with neither.
    """
    from adscan_core.reporting.recovery_passes import recovery_pass_detail_view  # noqa: PLC0415
    from adscan_core.reporting.spray_category_phrasing import spray_category_detail_view  # noqa: PLC0415

    view = notes if isinstance(notes, Mapping) else {}
    return {
        "spray_detail": spray_category_detail_view(view) or "",
        "crack_pass_detail": recovery_pass_detail_view(view) or "",
    }


#: What a held route token means as a held method, for a block written before
#: the ``held`` map existed (15.1.0 and older).
_METHOD_FOR_ROUTE: dict[str, str] = {
    ROUTE_CRACKED_HASH: METHOD_CRACKED,
    ROUTE_GUESSED: METHOD_GUESSED,
    ROUTE_ENVIRONMENT: METHOD_FOUND_STORED,
    ROUTE_SET_BY_ASSESSMENT: METHOD_SET_BY_ASSESSMENT,
}


def held_credentials(block: object) -> dict[str, dict[str, Any]]:
    """``{account: held entry}``: every account whose password the assessment holds, and how.

    THE reader of the held classification (:mod:`adscan_core.reporting.held_credentials`).
    Each entry carries ``method`` (cracked, guessed, found_stored,
    set_by_assessment, other), ``detail``, ``weak``, ``origin`` and, when known,
    ``epoch``. A block written before the map existed is classified from its
    rows and its ``already_recovered`` routes, so an older workspace reads the
    same way. Pure.
    """
    data = _block(block)
    stored = data.get("held")
    if isinstance(stored, Mapping):
        return {str(k): dict(v) for k, v in stored.items() if isinstance(v, Mapping)}
    held = build_held_credentials(
        [row for row in data.get("accounts") or () if isinstance(row, Mapping)],
        {},
        account_key=pass_account_key,
    )
    have = {pass_account_key(name) for name in held}
    for account, route in _block(data.get("already_recovered")).items():
        key = pass_account_key(account)
        if not key or key in have:
            continue
        method = _METHOD_FOR_ROUTE.get(normalize_recovery_route(route), "other")
        held[str(account).strip()] = {
            "method": method,
            "detail": "",
            "weak": method in WEAK_METHODS,
            "origin": {"kind": ORIGIN_THIS_SCAN, "at": None},
        }
        have.add(key)
    return held


def weak_password_accounts(block: object) -> list[str]:
    """The accounts whose password was cracked or guessed: proof it is WEAK.

    What the Password Hygiene figures and the recovered-passwords finding count.
    A password found stored, or set by the assessment, is never in it.
    """
    return [name for name, entry in held_credentials(block).items() if entry.get("method") in WEAK_METHODS]


def exposed_password_accounts(block: object) -> list[str]:
    """The accounts whose password was found stored: proof it is EXPOSED, not weak."""
    return [name for name, entry in held_credentials(block).items() if entry.get("method") in EXPOSED_METHODS]


def held_not_weak(block: object) -> list[dict[str, Any]]:
    """``[{account, method, detail}]`` for every held password that is not a weak one."""
    return [
        {"account": name, "method": str(entry.get("method") or ""), "detail": str(entry.get("detail") or "")}
        for name, entry in held_credentials(block).items()
        if entry.get("method") not in WEAK_METHODS
    ]


def held_accounts_for_domain(technical_report: object, domain: object) -> list[str]:
    """Every held account of *domain* as persisted in ``technical_report.json``.

    :func:`held_credentials` over the domain's stamped block, whatever the
    method (a route member whose password was found stored is held just the
    same), for a render that runs in a later process or on the web backend.
    ``[]`` when the report carries no block. Pure.
    """
    domains = technical_report.get("domains") if isinstance(technical_report, Mapping) else None
    entry = domains.get(str(domain or "")) if isinstance(domains, Mapping) else None
    block = entry.get(CREDENTIAL_TESTING_KEY) if isinstance(entry, Mapping) else None
    return list(held_credentials(block)) if isinstance(block, Mapping) else []


def recovered_accounts_for_kind(block: object, kind: object) -> list[str]:
    """The accounts whose ``kind`` of hash was cracked offline, from the block.

    ``kind`` is an offline kind token, or a finding / technique key that
    :data:`FINDING_KIND` maps to one. An account counts when the block records
    it as ``recovered`` under that kind, this scan or an earlier one. Names only,
    in the block's own order (recovered first), de-duplicated by account.
    """
    token = str(kind or "").strip().lower()
    token = FINDING_KIND.get(token, token)
    if token not in OFFLINE_KINDS:
        return []
    names: list[str] = []
    seen: set[str] = set()
    data = _block(block)
    held = {
        key: route
        for key, route in _held_routes(data).items()
        if route in (ROUTE_ENVIRONMENT, ROUTE_SET_BY_ASSESSMENT)
    }
    for row in data.get("accounts") or ():
        if not isinstance(row, Mapping):
            continue
        # The same per-account reading as the finding sentence and the badge.
        # Only the held routes that mean "not cracked" are passed, because this
        # note names cracked hashes of THIS kind only, never a password
        # recovered another way.
        if _account_kind_outcome(row.get("account"), row, token, held)[0] != OUTCOME_RECOVERED:
            continue
        key = pass_account_key(row.get("account"))
        if key and key not in seen:
            seen.add(key)
            names.append(_account_display(row.get("account")))
    return names


def cracked_accounts_note(kind: object, accounts: Iterable[str], *, named: Iterable[str] = ()) -> str:
    """The sentence naming the cracked accounts a ranked fix row does not already name.

    ``accounts`` are every account whose ``kind`` of hash was cracked
    (:func:`recovered_accounts_for_kind`); ``named`` are the ones the row's own
    sentence already names, which are left out. ``""`` when nothing is left. With
    a named account the sentence reads "And N more accounts whose service ticket
    was cracked: ..."; a row that names none counts them all, so a surface that
    does not name the row's holders (the free report) states the whole set.
    """
    token = FINDING_KIND.get(str(kind or "").strip().lower(), str(kind or "").strip().lower())
    if token not in _KIND_LABELS:
        return ""
    skip = {pass_account_key(name) for name in named or () if pass_account_key(name)}
    rest: list[str] = []
    seen: set[str] = set()
    for name in accounts or ():
        key = pass_account_key(name)
        if not key or key in skip or key in seen:
            continue
        seen.add(key)
        rest.append(_account_display(name))
    if not rest:
        return ""
    label = pgettext("offline hash kind", _KIND_LABELS[token])
    names = _name_list(rest)
    if skip:
        return trn(
            "And {n} more account whose {kind} was cracked: {names}.",
            "And {n} more accounts whose {kind} was cracked: {names}.",
            len(rest),
            n=format_int(len(rest)),
            kind=label,
            names=names,
        )
    return trn(
        "{n} account whose {kind} was cracked: {names}.",
        "{n} accounts whose {kind} was cracked: {names}.",
        len(rest),
        n=format_int(len(rest)),
        kind=label,
        names=names,
    )


def iter_credential_testing(domain_entries: Iterable[tuple[str, Any]]) -> list[tuple[str, Mapping[str, Any]]]:
    """``(domain, block)`` for each domain whose block records any test."""
    out: list[tuple[str, Mapping[str, Any]]] = []
    for name, entry in domain_entries or ():
        block = entry.get(CREDENTIAL_TESTING_KEY) if isinstance(entry, Mapping) else None
        if isinstance(block, Mapping) and credential_testing_view(block)["present"]:
            out.append((str(name), block))
    return out


__all__ = [
    "CREDENTIAL_TESTING_KEY",
    "DEFAULT_ROW_LIMIT",
    "ROUTE_SET_BY_ASSESSMENT",
    "exposed_password_accounts",
    "held_credentials",
    "held_not_weak",
    "weak_password_accounts",
    "EXCLUDED_CLEANUP_ACCOUNT",
    "EXCLUDED_CRACKABLE_HASH_HELD",
    "EXCLUDED_LOCKED_OUT",
    "EXCLUDED_LOCKOUT_MARGIN",
    "EXCLUDED_MANAGED_SERVICE",
    "EXCLUDED_OUT_OF_SCOPE",
    "EXCLUDED_OWNED",
    "EXCLUSION_ORDER",
    "FINDING_KIND",
    "KIND_ASREPROAST",
    "KIND_KERBEROAST",
    "KIND_NETNTLM",
    "KIND_NT",
    "KIND_OTHER",
    "ORIGIN_EARLIER_SCAN",
    "ORIGIN_THIS_SCAN",
    "CRACK_STATUS_RECOVERED_ELSEWHERE",
    "OUTCOME_ALREADY_RECOVERED",
    "OUTCOME_NOT_TESTED",
    "OUTCOME_ORDER",
    "OUTCOME_RECOVERED",
    "OUTCOME_RESISTED",
    "OUTCOME_TRUNCATED",
    "PASS_COMPLETED",
    "PASS_TRUNCATED",
    "RECOVERED_FINDING_KEYS",
    "RECOVERY_ROUTES",
    "ROUTE_CRACKED_HASH",
    "ROUTE_ENVIRONMENT",
    "ROUTE_GUESSED",
    "ROUTE_OTHER",
    "SPRAY_CATEGORY_ORDER",
    "build_credential_testing",
    "recovered_accounts",
    "with_environment_pass",
    "apply_credential_outcomes",
    "apply_credential_outcomes_to_vulnerabilities",
    "credential_crack_status",
    "credential_step_phrases",
    "credential_testing_account_rows",
    "credential_testing_view",
    "cracked_accounts_note",
    "exclusion_reason_label",
    "finding_account_names",
    "finding_credential_testing",
    "held_accounts_for_domain",
    "iter_credential_testing",
    "normalize_offline_kind",
    "normalize_recovery_route",
    "normalize_spray_category",
    "outcome_label",
    "recovered_accounts_for_kind",
    "recovery_route_phrase",
    "spray_category_tried_label",
]
