"""Account-type classifier: person, service, test/temporary, shared or unknown.

ONE source of truth for "what kind of account is this", used to ORDER each
account's spray candidates (a service account's strongest guess differs from a
person's). It never authorises anything: a classification is a hint for ordering,
never a gate (see CLAUDE.md, "Principal kind"). Principal KIND (user vs group vs
computer) is a different question answered by ``services/principal_kind.py``.

The decision is structural first: a gMSA/sMSA, an SPN, the human-identity
attributes (``givenName``/``sn``/``mail``) and ``passwordNeverExpires`` are read
from the directory. The NAME (``svc_``, ``test``) is only a weak tiebreaker, used
when the structural signals do not decide. Stdlib only, importable everywhere.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Any

from adscan_core.kerberos_roasting import AccountSignals, is_managed_service_account


class AccountType(str, Enum):
    """What kind of account this is, for candidate ordering."""

    PERSON = "person"
    SERVICE = "service"
    TEST_TEMP = "test_temp"
    SHARED = "shared"
    UNKNOWN = "unknown"


# Weak name/description hints, whole-token. Only a tiebreaker, never a gate.
_SERVICE_TOKENS = frozenset(
    {
        "svc", "service", "srv", "srvc", "daemon", "app", "application", "sql", "mssql",
        "iis", "api", "backup", "task", "sched", "scheduler", "job", "agent", "bot",
        "sync", "ldap", "smtp", "exchange", "sharepoint", "monitor", "nagios", "jenkins",
    }
)
_TEST_TOKENS = frozenset(
    {"test", "tst", "temp", "tmp", "prueba", "demo", "poc", "sandbox", "dummy", "qa", "staging", "lab"}
)
_SHARED_TOKENS = frozenset(
    {"shared", "generic", "common", "team", "role", "mailbox", "dept", "department", "functional"}
)


def _nonempty(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, (list, tuple, set)):
        return any(str(item or "").strip() for item in value)
    return bool(str(value).strip())


def _tokens(text: str) -> set[str]:
    return {token for token in re.split(r"[^a-z0-9]+", text.lower()) if token}


def _name_hint(blob: str) -> AccountType | None:
    """A weak type hint from the name/description tokens, or ``None``.

    Test wins over service wins over shared when several match, because a
    ``test_svc`` account is foremost a throwaway.
    """
    tokens = _tokens(blob)
    if tokens & _TEST_TOKENS:
        return AccountType.TEST_TEMP
    if tokens & _SERVICE_TOKENS:
        return AccountType.SERVICE
    if tokens & _SHARED_TOKENS:
        return AccountType.SHARED
    return None


def classify_account_type(props: Any) -> AccountType:
    """Classify an account from its flat inventory / graph-node properties.

    Args:
        props: A mapping of lower-cased property names (``hasspn``,
            ``givenname``, ``sn``, ``mail``, ``pwdneverexpires``,
            ``samaccountname``, ``description``, ...). A non-mapping yields
            ``UNKNOWN``.

    Returns:
        The account type. Ordering only, never authorisation.
    """
    if not isinstance(props, dict):
        return AccountType.UNKNOWN

    signals = AccountSignals.from_properties(props)
    if is_managed_service_account(signals):
        return AccountType.SERVICE

    has_spn = bool(props.get("hasspn")) or _nonempty(props.get("serviceprincipalnames")) or _nonempty(
        props.get("serviceprincipalname")
    )
    has_name_identity = _nonempty(props.get("givenname")) or _nonempty(props.get("sn")) or _nonempty(
        props.get("surname")
    )
    has_mail = _nonempty(props.get("mail"))
    pwd_never = bool(props.get("pwdneverexpires")) or bool(props.get("password_never_expires"))
    name_blob = " ".join(
        str(props.get(field) or "")
        for field in ("samaccountname", "name", "displayname", "description", "info")
    )
    hint = _name_hint(name_blob)

    if has_spn and not has_name_identity:
        return AccountType.SERVICE
    if has_name_identity:
        return AccountType.PERSON
    if hint is not None:
        return hint
    if has_spn or pwd_never:
        return AccountType.SERVICE
    if has_mail:
        return AccountType.PERSON
    return AccountType.UNKNOWN


__all__ = ["AccountType", "classify_account_type"]
