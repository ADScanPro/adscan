"""Held credentials: which accounts' passwords the assessment holds, and HOW.

ONE classification, called by :func:`adscan_core.reporting.credential_testing.build_credential_testing`
and stamped in the per-domain ``credential_testing`` block as ``held``. Every
surface that counts, names or words a held password reads it from there
(``credential_testing.held_credentials`` and its helpers), never from the
credential store or the crack records again.

WHY THE METHOD MATTERS
----------------------
How a password was obtained decides what it proves about the client:

* ``cracked`` (a hash fell to a wordlist pass) and ``guessed`` (a spray guess,
  a reused password tried against another account) prove the password is WEAK:
  an attacker with the same material recovers it the same way. These, and only
  these, are the "weak password" figures of the Password Hygiene Report and of
  the recovered-passwords finding.
* ``found_stored`` (a directory description, a share or a script, a Group Policy
  preference, an autologon value, a vault, an LSA secret, process memory, a
  directory-held secret such as LAPS) proves the password is EXPOSED. It says
  nothing about its strength, and the finding that owns the place it was stored
  (the description, the share, the policy file) reports it.
* ``set_by_assessment``: ADscan itself set the password during a step (a
  password reset the route needed). It is neither weak nor exposed: the client
  never chose it, and the change ledger reports the reset.
* ``other``: the assessment holds the password and no record settles how. Never
  counted as weak, never guessed at.

THE REUSE PASS AND AN ACCOUNT'S OWN PASSWORD
--------------------------------------------
The reuse crack pass tries every cleartext the session holds against every hash,
the account's own held password included. A held password therefore "cracks" its
own hash, which is not a weak password: it is the password the assessment
already held. So a reuse crack of an account that already held a non-weak
plaintext is classified by that plaintext's method (generalising
``credential_testing.with_environment_pass``). A reuse crack of an account that
held nothing else is a shared password, and that is weak.

PRECEDENCE
----------
1. A crack by any pass other than reuse (or the environment), or a spray hit:
   the password fell on its own, so it is weak whatever else is known.
2. A guessed origin on record (an older spray lane with no hit record).
3. A reuse crack, or an offline recovery no pass is attributed to: the
   account's own non-weak plaintext when one is on record, otherwise
   ``cracked``.
4. A row whose pass is the environment: ``found_stored``.
5. The latest non-weak origin on record (the current password is the most
   recent one obtained).
6. A hash-only origin on record (an older crack lane): ``cracked``.
7. Otherwise ``other``.

An earlier scan's recovery (the cross-scan ledger) is classified from the origin
slug that scan recorded, and carries ``origin.kind = earlier_scan`` with the
method in ``original_method``.

Stdlib only: the engine, the PRO renderer and the web backend import it.
Names, tokens and dates only; never a password or a hash.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

#: How the assessment came to hold an account's password.
METHOD_CRACKED = "cracked"
METHOD_GUESSED = "guessed"
METHOD_FOUND_STORED = "found_stored"
METHOD_SET_BY_ASSESSMENT = "set_by_assessment"
METHOD_OTHER = "other"
HELD_METHODS: tuple[str, ...] = (
    METHOD_CRACKED,
    METHOD_GUESSED,
    METHOD_FOUND_STORED,
    METHOD_SET_BY_ASSESSMENT,
    METHOD_OTHER,
)
#: The methods that prove a password is weak.
WEAK_METHODS: frozenset[str] = frozenset({METHOD_CRACKED, METHOD_GUESSED})
#: The methods that prove a password is exposed (stored where it could be read).
EXPOSED_METHODS: frozenset[str] = frozenset({METHOD_FOUND_STORED})

#: Where a stored password was found (``detail`` of ``found_stored``).
WHERE_DESCRIPTION = "description"
WHERE_SHARE = "share"
WHERE_FILE = "file"
WHERE_GROUP_POLICY = "group_policy"
WHERE_AUTOLOGON = "autologon"
WHERE_VAULT = "vault"
WHERE_BROWSER = "browser"
WHERE_LSA_SECRET = "lsa_secret"
WHERE_MEMORY = "memory"
WHERE_DPAPI = "dpapi"
WHERE_DIRECTORY_SECRET = "directory_secret"
WHERE_ENVIRONMENT = "environment"

#: Origin of the fact: this scan, or an earlier scan of the workspace.
ORIGIN_THIS_SCAN = "this_scan"
ORIGIN_EARLIER_SCAN = "earlier_scan"

#: Crack passes that do not prove a password fell on its own.
_REUSE_PASS = "reuse"
_ENVIRONMENT_PASS = "found_in_environment"


def _norm(origin: object) -> str:
    """The comparison form of an origin slug (the credential-origin SSOT's form)."""
    return str(origin or "").strip().lower().replace("-", "").replace("_", "")


#: ``{normalized origin slug: (method, detail)}``. Drift-locked against the
#: engine's slug constants (``credential_origin_core``) by a test; a slug not
#: listed is ``other``, never a guess at the technique.
_ORIGIN_METHOD: dict[str, tuple[str, str]] = {
    # Hash-only origins: a plaintext held under them came from cracking that hash.
    "kerberoasting": (METHOD_CRACKED, "kerberoast"),
    "kerberoast": (METHOD_CRACKED, "kerberoast"),
    "asreproasting": (METHOD_CRACKED, "asreproast"),
    "asreproast": (METHOD_CRACKED, "asreproast"),
    "asrep": (METHOD_CRACKED, "asreproast"),
    "timeroasting": (METHOD_CRACKED, "other"),
    "poisoncapturentlmv2crack": (METHOD_CRACKED, "netntlm"),
    "crackntlmv1": (METHOD_CRACKED, "netntlm"),
    "dcsync": (METHOD_CRACKED, "nt"),
    "ntds": (METHOD_CRACKED, "nt"),
    "secretsdump": (METHOD_CRACKED, "nt"),
    "samdump": (METHOD_CRACKED, "nt"),
    "rodckeylist": (METHOD_CRACKED, "nt"),
    "offlinecrack": (METHOD_CRACKED, "nt"),
    "shadowcredentials": (METHOD_CRACKED, "nt"),
    "backupoperators": (METHOD_CRACKED, "nt"),
    "offline": (METHOD_CRACKED, "other"),
    # Guesses: a spray family, or a known password tried against another account.
    "spray": (METHOD_GUESSED, ""),
    "spraying": (METHOD_GUESSED, ""),
    "passwordspray": (METHOD_GUESSED, ""),
    "useraspass": (METHOD_GUESSED, "useraspass"),
    "blankpassword": (METHOD_GUESSED, "blank_password"),
    "computerpre2k": (METHOD_GUESSED, "computer_pre2k"),
    "credentialreuse": (METHOD_GUESSED, "reuse"),
    "localcredretry": (METHOD_GUESSED, "reuse"),
    # A password an earlier assessment recovered, unchanged and verified again
    # this assessment instead of re-cracked: still weak, counted as reused, and
    # never as recovered by a crack pass of this scan (held_credentials docstring,
    # "THE REUSE PASS"; spec 2026-12-09 section 5.3 rule 1).
    "earlierrecovery": (METHOD_GUESSED, "reuse"),
    # Found stored in the client's environment.
    "userdescription": (METHOD_FOUND_STORED, WHERE_DESCRIPTION),
    "passwordinshares": (METHOD_FOUND_STORED, WHERE_SHARE),
    "passwordinshare": (METHOD_FOUND_STORED, WHERE_SHARE),
    "passwordinfile": (METHOD_FOUND_STORED, WHERE_FILE),
    "gppcpassword": (METHOD_FOUND_STORED, WHERE_GROUP_POLICY),
    "gpppassword": (METHOD_FOUND_STORED, WHERE_GROUP_POLICY),
    "gppautologon": (METHOD_FOUND_STORED, WHERE_AUTOLOGON),
    "autologon": (METHOD_FOUND_STORED, WHERE_AUTOLOGON),
    "passwordinkeepass": (METHOD_FOUND_STORED, WHERE_VAULT),
    "browsercredentialstore": (METHOD_FOUND_STORED, WHERE_BROWSER),
    "lsasecrets": (METHOD_FOUND_STORED, WHERE_LSA_SECRET),
    "lsassdump": (METHOD_FOUND_STORED, WHERE_MEMORY),
    "dpapi": (METHOD_FOUND_STORED, WHERE_DPAPI),
    "readlapspassword": (METHOD_FOUND_STORED, WHERE_DIRECTORY_SECRET),
    "synclapspassword": (METHOD_FOUND_STORED, WHERE_DIRECTORY_SECRET),
    "gmsa": (METHOD_FOUND_STORED, WHERE_DIRECTORY_SECRET),
    # Set by the assessment during a step.
    "forcechangepassword": (METHOD_SET_BY_ASSESSMENT, "force_change_password"),
    "adscanprovisioned": (METHOD_SET_BY_ASSESSMENT, "account_created"),
}


def classify_origin(origin: object) -> tuple[str, str]:
    """``(method, detail)`` for one credential origin slug; unknown is ``other``."""
    return _ORIGIN_METHOD.get(_norm(origin), (METHOD_OTHER, ""))


def is_weak_method(method: object) -> bool:
    """Whether a held method proves the password is weak."""
    return str(method or "") in WEAK_METHODS


def _origin_entries(raw: object) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for entry in raw or () if isinstance(raw, (list, tuple)) else ():
        if isinstance(entry, Mapping) and str(entry.get("origin") or "").strip():
            out.append(
                {
                    "origin": str(entry.get("origin")),
                    "at": str(entry.get("at") or ""),
                    "evidence": str(entry.get("evidence") or ""),
                }
            )
        elif isinstance(entry, str) and entry.strip():
            out.append({"origin": entry, "at": "", "evidence": ""})
    return out


def _entry(
    method: str,
    detail: str = "",
    *,
    origin_kind: str = ORIGIN_THIS_SCAN,
    at: str = "",
    evidence: str = "",
    original_method: str = "",
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "method": method,
        "detail": detail,
        "weak": method in WEAK_METHODS,
        "origin": {"kind": origin_kind, "at": at or None},
    }
    if original_method:
        out["original_method"] = original_method
    if evidence:
        out["evidence"] = evidence
    for key, value in (extra or {}).items():
        if value not in (None, "", [], {}):
            out[key] = value
    return out


def _row_part(row: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = row.get(key)
    return value if isinstance(value, Mapping) else {}


def classify_held_account(
    row: Mapping[str, Any] | None,
    origins: object = (),
    *,
    earlier_origin: object = None,
) -> dict[str, Any] | None:
    """Classify ONE account the assessment holds, or ``None`` when it holds nothing.

    Args:
        row: The account's ``credential_testing`` row (``offline`` / ``spray`` /
            ``origin``), or ``None`` when the block records no test for it.
        origins: The account's acquisition records (``credentials_meta[...]
            ["origins"]`` entries: ``origin``, ``at``, ``evidence``), or bare
            origin slugs, for an account whose plaintext the store holds.
        earlier_origin: For an earlier scan's row, the ``(method, detail)``
            that scan's ledger recorded (``"spray"`` / ``"offline"`` and the
            origin slug), so its method is classified, not assumed a crack.
    """
    data = row if isinstance(row, Mapping) else {}
    entries = _origin_entries(origins)
    classified = [(classify_origin(e["origin"]), e) for e in entries]
    row_origin = _row_part(data, "origin")
    earlier = row_origin.get("kind") == ORIGIN_EARLIER_SCAN
    at = str(row_origin.get("at") or "")
    offline = _row_part(data, "offline")
    spray = _row_part(data, "spray")
    recovered_row = data.get("outcome") == "recovered"
    non_weak = [(mc, e) for mc, e in classified if mc[0] not in WEAK_METHODS]
    guessed = [(mc, e) for mc, e in classified if mc[0] == METHOD_GUESSED]

    def _latest(items: list[tuple[tuple[str, str], dict[str, str]]]) -> tuple[tuple[str, str], dict[str, str]]:
        return max(items, key=lambda item: item[1]["at"])

    def _wrap(method: str, detail: str, *, evidence: str = "", extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if earlier:
            return _entry(
                method,
                detail,
                origin_kind=ORIGIN_EARLIER_SCAN,
                at=at,
                evidence=evidence,
                original_method=method,
                extra=extra,
            )
        return _entry(method, detail, at=at, evidence=evidence, extra=extra)

    if recovered_row and offline.get("outcome") == "recovered":
        recovered_pass = str(offline.get("recovered_pass") or "")
        kinds = [str(k) for k in offline.get("kinds") or () if str(k)]
        kind = kinds[0] if kinds else "other"
        if earlier and isinstance(earlier_origin, (tuple, list)) and len(earlier_origin) == 2:
            # An earlier scan's recovery: its ledger recorded the origin slug.
            ledger_method, slug = (str(v or "") for v in earlier_origin)
            method, detail = classify_origin(slug) if slug else (METHOD_CRACKED, kind)
            if ledger_method == "spray":
                method, detail = METHOD_GUESSED, detail
            return _wrap(method, (detail or kind) if method == METHOD_CRACKED else detail)
        if recovered_pass and recovered_pass not in (_REUSE_PASS, _ENVIRONMENT_PASS):
            return _wrap(METHOD_CRACKED, kind, extra={"pass": recovered_pass})
    if recovered_row and spray.get("outcome") == "recovered":
        return _wrap(METHOD_GUESSED, str(spray.get("recovered_category") or ""))
    if guessed:
        (method, detail), entry = _latest(guessed)
        return _wrap(method, detail, evidence=entry["evidence"])
    if recovered_row and offline.get("outcome") == "recovered":
        recovered_pass = str(offline.get("recovered_pass") or "")
        if recovered_pass in (_REUSE_PASS, ""):
            # The reuse pass, or a recovery no pass is attributed to: the
            # account's own held password when it held one.
            if non_weak:
                (method, detail), entry = _latest(non_weak)
                return _wrap(method, detail, evidence=entry["evidence"])
            kinds = [str(k) for k in offline.get("kinds") or () if str(k)]
            return _wrap(METHOD_CRACKED, kinds[0] if kinds else "other", extra={"pass": recovered_pass})
        stored = [(mc, e) for mc, e in non_weak if mc[0] == METHOD_FOUND_STORED]
        if stored:
            (method, detail), entry = _latest(stored)
            return _wrap(method, detail, evidence=entry["evidence"])
        return _wrap(METHOD_FOUND_STORED, WHERE_ENVIRONMENT)
    if non_weak:
        (method, detail), entry = _latest(non_weak)
        return _wrap(method, detail, evidence=entry["evidence"])
    if classified:
        (method, detail), entry = _latest(classified)
        return _wrap(method, detail, evidence=entry["evidence"])
    if recovered_row:
        return _wrap(METHOD_OTHER, "")
    return None


def build_held_credentials(
    rows: Iterable[Mapping[str, Any]],
    held_origins_by_account: Mapping[str, Any] | None = None,
    *,
    account_key: Any = None,
    epoch_by_account: Mapping[str, Mapping[str, Any]] | None = None,
    earlier_origin_by_account: Mapping[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """``{account: held entry}`` over every recovered row and every held account.

    Args:
        rows: The credential testing rows (every row, not the listed ones).
        held_origins_by_account: ``{account: [origin record, ...]}`` for every
            client account whose plaintext the credential store holds.
        account_key: The account-key function (``recovery_passes.pass_account_key``).
        epoch_by_account: ``{account key: {"pwdlastset", "kvno"}}`` when known.
        earlier_origin_by_account: ``{account: (ledger method, origin slug)}``
            for the earlier-scan rows (:func:`classify_held_account`).
    """
    key_of = account_key or (lambda value: str(value or "").strip().casefold())
    origins_by_key: dict[str, Any] = {}
    display: dict[str, str] = {}
    for account, origins in (held_origins_by_account or {}).items():
        key = key_of(account)
        if key:
            origins_by_key[key] = origins
            display.setdefault(key, str(account).strip())
    rows_by_key: dict[str, Mapping[str, Any]] = {}
    for row in rows or ():
        if not isinstance(row, Mapping):
            continue
        key = key_of(row.get("account"))
        if key:
            rows_by_key[key] = row
            display[key] = str(row.get("account")).strip()
    epochs = {key_of(k): v for k, v in (epoch_by_account or {}).items() if key_of(k)}
    earlier_origins = {key_of(k): v for k, v in (earlier_origin_by_account or {}).items() if key_of(k)}
    out: dict[str, dict[str, Any]] = {}
    for key in sorted(set(rows_by_key) | set(origins_by_key), key=str.casefold):
        row = rows_by_key.get(key)
        if row is not None and row.get("outcome") != "recovered" and key not in origins_by_key:
            continue
        if row is not None and row.get("outcome") != "recovered":
            row = None
        entry = classify_held_account(row, origins_by_key.get(key, ()), earlier_origin=earlier_origins.get(key))
        if entry is None:
            continue
        epoch = epochs.get(key)
        if isinstance(epoch, Mapping):
            clean = {k: epoch[k] for k in ("pwdlastset", "kvno") if epoch.get(k) is not None}
            if clean:
                entry["epoch"] = clean
        out[display.get(key) or key] = entry
    return out


def held_counts(held: Mapping[str, Mapping[str, Any]]) -> dict[str, int]:
    """``{method: count}`` over a held map, every method present, plus ``weak``."""
    counts = {method: 0 for method in HELD_METHODS}
    for entry in (held or {}).values():
        method = str((entry or {}).get("method") or METHOD_OTHER)
        counts[method if method in counts else METHOD_OTHER] += 1
    counts["weak"] = counts[METHOD_CRACKED] + counts[METHOD_GUESSED]
    return counts


__all__ = [
    "EXPOSED_METHODS",
    "HELD_METHODS",
    "METHOD_CRACKED",
    "METHOD_FOUND_STORED",
    "METHOD_GUESSED",
    "METHOD_OTHER",
    "METHOD_SET_BY_ASSESSMENT",
    "ORIGIN_EARLIER_SCAN",
    "ORIGIN_THIS_SCAN",
    "WEAK_METHODS",
    "build_held_credentials",
    "classify_held_account",
    "classify_origin",
    "held_counts",
    "is_weak_method",
]
