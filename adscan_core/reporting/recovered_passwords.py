"""The recovered-passwords finding: which accounts to rotate, and how each password was obtained.

``recovered_account_passwords`` lists EVERY client account whose password the
assessment holds in cleartext, whatever obtained it: a hash that fell to a
crack (a roasted ticket, a captured network authentication, a dumped hash), a
guess, or a password found stored (a description, a share, a Group Policy
file, an LSA secret, memory). Every one of them is to be changed. A hash that
was never cracked (a directory replication dump) is not a held password and is
never asked to be rotated: ADscan never asks a client to rotate a credential it
only read.

Which passwords are held, and how, comes ONLY from the held classification
(:mod:`adscan_core.reporting.held_credentials`, stamped in the credential
testing block). This module adds the two things the finding states per
account, both derived from that classification's ``(method, detail)``:

* :func:`obtained_label`: how the password was obtained, in client words,
  translated at render time (the finding stores tokens, never a sentence);
* :func:`source_finding_for`: the finding that explains that way of obtaining
  it (Kerberoasting, secrets in shares, a password in a description...). The
  candidates per method are the finding keys of the detector family that
  observes the step the method stands for (``adscan_core.engagement.detectors``,
  drift-locked by a test), and a link is drawn only to a finding the domain
  actually recorded, so a reader never follows a link to nothing.

Weak against exposed is kept on each account (``weak``): the strength figures
(the Password Hygiene Report, F-010) count the weak ones only.

It also folds the retired ``password_known_not_rotated`` finding of a workspace
written before 15.2 into this one (:func:`fold_retired_unrotated_finding`),
called by the one read normalizer every consumer shares.

Stdlib and the report i18n runtime only: the engine, the PRO renderer and the
web backend import it. Names and tokens only; never a password.
"""

from __future__ import annotations

import copy
from typing import Any, Iterable, Mapping

from adscan_core.reporting.held_credentials import (
    METHOD_CRACKED,
    METHOD_FOUND_STORED,
    METHOD_GUESSED,
    METHOD_OTHER,
    WEAK_METHODS,
    WHERE_AUTOLOGON,
    WHERE_BROWSER,
    WHERE_DESCRIPTION,
    WHERE_DIRECTORY_SECRET,
    WHERE_DPAPI,
    WHERE_ENVIRONMENT,
    WHERE_FILE,
    WHERE_GROUP_POLICY,
    WHERE_LSA_SECRET,
    WHERE_MEMORY,
    WHERE_SHARE,
    WHERE_VAULT,
)
from adscan_core.reporting.i18n.runtime import gettext, gettext_noop

#: The finding key.
RECOVERED_PASSWORDS_FINDING_KEY = "recovered_account_passwords"
#: The retired key its per-account content used to be split into (until 15.1).
RETIRED_UNROTATED_FINDING_KEY = "password_known_not_rotated"

#: The held methods whose password the client is asked to change. A password
#: the assessment SET (``set_by_assessment``) is not the client's: the change
#: ledger reports that reset.
ROTATION_METHODS: frozenset[str] = frozenset({METHOD_CRACKED, METHOD_GUESSED, METHOD_FOUND_STORED, METHOD_OTHER})

#: ``{(method, detail): client words}``. ``(method, "")`` is the method's fallback.
_OBTAINED: dict[tuple[str, str], str] = {
    (METHOD_CRACKED, "kerberoast"): gettext_noop("cracked offline from a Kerberos service ticket"),
    (METHOD_CRACKED, "asreproast"): gettext_noop("cracked offline from a Kerberos sign-in response without pre-authentication"),
    (METHOD_CRACKED, "netntlm"): gettext_noop("cracked offline from a captured NTLM network sign-in"),
    (METHOD_CRACKED, "nt"): gettext_noop("cracked offline from a password hash"),
    (METHOD_CRACKED, ""): gettext_noop("cracked offline from a password hash"),
    (METHOD_GUESSED, "reuse"): gettext_noop("guessed by reusing a password found for another account"),
    (METHOD_GUESSED, "useraspass"): gettext_noop("guessed because the password matches the account name"),
    (METHOD_GUESSED, "blank_password"): gettext_noop("guessed because the password is empty"),
    (METHOD_GUESSED, "computer_pre2k"): gettext_noop("guessed from the default pre-Windows 2000 computer account password"),
    (METHOD_GUESSED, ""): gettext_noop("guessed by password spraying"),
    (METHOD_FOUND_STORED, WHERE_DESCRIPTION): gettext_noop("found in the account's description attribute in the directory"),
    (METHOD_FOUND_STORED, WHERE_SHARE): gettext_noop("found in a file on a network share"),
    (METHOD_FOUND_STORED, WHERE_FILE): gettext_noop("found in a file"),
    (METHOD_FOUND_STORED, WHERE_GROUP_POLICY): gettext_noop("found in a Group Policy preference file in SYSVOL"),
    (METHOD_FOUND_STORED, WHERE_AUTOLOGON): gettext_noop("found in a host's automatic sign-in (autologon) setting"),
    (METHOD_FOUND_STORED, WHERE_VAULT): gettext_noop("found in a password manager file"),
    (METHOD_FOUND_STORED, WHERE_BROWSER): gettext_noop("found in passwords saved by a web browser"),
    (METHOD_FOUND_STORED, WHERE_LSA_SECRET): gettext_noop("found in LSA secrets stored on a host"),
    (METHOD_FOUND_STORED, WHERE_MEMORY): gettext_noop("read from the memory of a host"),
    (METHOD_FOUND_STORED, WHERE_DPAPI): gettext_noop("found in DPAPI-protected Windows credentials saved on a host"),
    (METHOD_FOUND_STORED, WHERE_DIRECTORY_SECRET): gettext_noop("read from a managed password stored in the directory"),
    (METHOD_FOUND_STORED, WHERE_ENVIRONMENT): gettext_noop("found stored in the environment"),
    (METHOD_FOUND_STORED, ""): gettext_noop("found stored in the environment"),
    (METHOD_OTHER, ""): gettext_noop("obtained during the assessment by another method"),
}

#: ``{(method, detail): (step relation, candidate finding keys in preference order)}``.
#: The step is the one that obtains the password this way; the candidates are
#: the finding keys of the detector family observing that step (a test locks it
#: against ``adscan_core.engagement.detectors``). A way of obtaining a password
#: that no finding explains (a spray, a credential dump) has no entry, and
#: neither has one whose family holds findings it cannot tell apart (an autologon
#: value read from a host's registry is not the Group Policy file).
SOURCE_FINDINGS: dict[tuple[str, str], tuple[str, tuple[str, ...]]] = {
    (METHOD_CRACKED, "kerberoast"): ("kerberoasting", ("kerberoast",)),
    (METHOD_CRACKED, "asreproast"): ("asreproasting", ("asreproast",)),
    (METHOD_CRACKED, "netntlm"): ("poisoncapturentlmv2crack", ("llmnr_nbtns_poisoning",)),
    (METHOD_FOUND_STORED, WHERE_DESCRIPTION): ("userdescription", ("credential_in_ldap_attribute",)),
    (METHOD_FOUND_STORED, WHERE_SHARE): ("passwordinshare", ("smb_share_secrets", "smb_guest_shares")),
    (METHOD_FOUND_STORED, WHERE_FILE): ("passwordinfile", ("smb_share_secrets", "smb_guest_shares")),
    (METHOD_FOUND_STORED, WHERE_GROUP_POLICY): ("gpppassword", ("gpp_passwords", "gpp_autologin")),
}


def _token(value: object) -> str:
    return str(value or "").strip()


def is_rotation_method(method: object) -> bool:
    """Whether a held password obtained this way is one the client is asked to change."""
    return _token(method) in ROTATION_METHODS


def obtained_label(method: object, detail: object = "") -> str:
    """How a held password was obtained, in client words (translated); ``""`` when unknown."""
    m, d = _token(method), _token(detail)
    if not m:
        return ""
    message = _OBTAINED.get((m, d)) or _OBTAINED.get((m, "")) or _OBTAINED[(METHOD_OTHER, "")]
    return gettext(message)


def source_finding_for(method: object, detail: object, present_keys: Iterable[str]) -> str:
    """The recorded finding that explains how a password was obtained, or ``""``.

    Args:
        present_keys: The finding keys the domain recorded (canonical or alias
            spellings). Only one of them is ever returned.
    """
    entry = SOURCE_FINDINGS.get((_token(method), _token(detail)))
    if not entry:
        return ""
    from adscan_core.reporting.finding_aliases import canonical_finding_key  # noqa: PLC0415

    present: dict[str, str] = {}
    for key in present_keys or ():
        text = _token(key)
        if text:
            present.setdefault(canonical_finding_key(text) or text, text)
    for candidate in entry[1]:
        canonical = canonical_finding_key(candidate) or candidate
        if canonical in present:
            return canonical
    return ""


def rotation_account_record(name: str, held_entry: Mapping[str, Any], *, is_admin_like: bool) -> dict[str, Any]:
    """The finding's record of one account: name and tokens, never a sentence."""
    method = _token(held_entry.get("method")) or METHOD_OTHER
    return {
        "samaccountname": name,
        "is_admin_like": bool(is_admin_like),
        "method": method,
        "detail": _token(held_entry.get("detail")),
        "weak": method in WEAK_METHODS,
    }


def _details_of(finding: Any) -> Mapping[str, Any]:
    if not isinstance(finding, Mapping):
        return {}
    details = finding.get("details")
    return details if isinstance(details, Mapping) else finding


def recovered_password_accounts_view(details: Any, present_keys: Iterable[str] = ()) -> dict[str, Any]:
    """Each account of the finding with how its password was obtained and the finding that explains it.

    The ONE function the Security Assessment Report's finding card and the web
    finding detail call. A record written before the method was stored (a
    workspace from before 15.2) carries no method and states none.

    Returns:
        ``{"present", "accounts": [{"account", "is_admin_like", "method",
        "detail", "weak", "obtained", "source_finding", "source_title"}]}``.
    """
    from adscan_core.reporting.vuln_catalog_meta import vuln_title  # noqa: PLC0415

    data = _details_of(details)
    rows: list[dict[str, Any]] = []
    present = [str(k) for k in present_keys or () if _token(k)]
    for record in data.get("accounts") or () if isinstance(data.get("accounts"), (list, tuple)) else ():
        if not isinstance(record, Mapping):
            continue
        name = _token(record.get("samaccountname") or record.get("account") or record.get("name"))
        if not name:
            continue
        method = _token(record.get("method"))
        detail = _token(record.get("detail"))
        source = source_finding_for(method, detail, present) if method else ""
        rows.append(
            {
                "account": name,
                "is_admin_like": bool(record.get("is_admin_like")),
                "method": method,
                "detail": detail,
                "weak": bool(record.get("weak")) if "weak" in record else method in WEAK_METHODS,
                "obtained": obtained_label(method, detail) if method else "",
                "source_finding": source,
                "source_title": vuln_title(source) if source else "",
            }
        )
    return {"present": any(row["obtained"] for row in rows), "accounts": rows}


def fold_retired_unrotated_finding(findings: list[Any]) -> list[Any] | None:
    """Fold a workspace's retired ``password_known_not_rotated`` finding into this one.

    Until 15.1 the accounts whose password an earlier assessment recovered and
    that still had it were a separate finding. They are accounts whose password
    the assessment holds, so they belong to ``recovered_account_passwords``: an
    account the recovered finding does not list yet is added to it (with no
    method, which the record did not carry); the retired finding goes. When no
    recovered finding exists the retired one becomes it.

    Returns:
        The new findings list, or ``None`` when there was nothing to fold.
    """
    if not isinstance(findings, list):
        return None
    retired = [f for f in findings if isinstance(f, Mapping) and f.get("key") == RETIRED_UNROTATED_FINDING_KEY]
    if not retired:
        return None
    rest = [f for f in findings if not (isinstance(f, Mapping) and f.get("key") == RETIRED_UNROTATED_FINDING_KEY)]
    target = next(
        (f for f in rest if isinstance(f, dict) and f.get("key") == RECOVERED_PASSWORDS_FINDING_KEY),
        None,
    )
    names: list[str] = []
    for finding in retired:
        data = _details_of(finding)
        for record in data.get("accounts") or () if isinstance(data.get("accounts"), (list, tuple)) else ():
            name = _token(record.get("samaccountname") if isinstance(record, Mapping) else record)
            if name and name.casefold() not in {n.casefold() for n in names}:
                names.append(name)
    if target is None:
        target = copy.deepcopy(dict(retired[0]))
        target["key"] = RECOVERED_PASSWORDS_FINDING_KEY
        target["details"] = {
            "accounts": [{"samaccountname": n, "is_admin_like": False} for n in names],
            "username": names[0] if names else "",
        }
        rest.append(target)
        return rest
    details = target.setdefault("details", {})
    if not isinstance(details, dict):
        return rest
    accounts = details.get("accounts")
    accounts = list(accounts) if isinstance(accounts, list) else []
    listed = {
        _token(r.get("samaccountname") if isinstance(r, Mapping) else r).casefold() for r in accounts
    }
    for name in names:
        if name.casefold() not in listed:
            accounts.append({"samaccountname": name, "is_admin_like": False})
    details["accounts"] = accounts
    return rest


__all__ = [
    "RECOVERED_PASSWORDS_FINDING_KEY",
    "RETIRED_UNROTATED_FINDING_KEY",
    "ROTATION_METHODS",
    "SOURCE_FINDINGS",
    "fold_retired_unrotated_finding",
    "is_rotation_method",
    "obtained_label",
    "recovered_password_accounts_view",
    "rotation_account_record",
    "source_finding_for",
]
