"""Whether a domain's KDC accepts certificate authentication (PKINIT), for this session.

Shadow Credentials writes a key credential to an account and then authenticates
as it with PKINIT. When the KDC answers ``KDC_ERR_PADATA_TYPE_NOSUPP`` to that
request, it has no certificate-authentication support at all (no domain
controller certificate, no enterprise CA enrolment), and every later Shadow
Credentials attempt against the same domain would write a key credential, fail
the same way and revert it. That answer is a definitive observation from the
domain controller, so it is recorded once per domain and later attempts go
straight to the next technique.

It is recorded for the SESSION ONLY, in memory on the shell, and never written
to ``domains_data``: the state can be transient (a KDC that has not loaded its
certificate yet answers the same way until it restarts), so a later run probes
again. A timeout or any error the KDC did not send is never recorded (see the
posture caching policy: cache observations, never absences).
"""

from __future__ import annotations

import re
from typing import Any

#: KDC answers that mean "this KDC does not accept PKINIT at all".
PKINIT_UNSUPPORTED_KDC_ERRORS: frozenset[str] = frozenset({"KDC_ERR_PADATA_TYPE_NOSUPP"})

_SHELL_ATTR = "_pkinit_unavailable_by_domain"
_KERBEROS_ERROR_NAME_RE = re.compile(r"\b(KDC_ERR_[A-Z_]+|KRB_(?:AP_)?ERR_[A-Z_]+)\b")


def kerberos_error_name(exc: BaseException | None) -> str | None:
    """Return the Kerberos error name a KDC sent, read from ``exc`` or its causes.

    kerbad raises ``KerberosError`` carrying ``errorcode`` (a ``KerberosErrorCode``
    member); a wrapper may chain it as ``__cause__``/``__context__`` or only keep
    its text. Returns ``None`` when no Kerberos error is found (a timeout, a
    socket error): that is not an answer from the KDC.
    """
    seen: set[int] = set()
    current: BaseException | None = exc
    depth = 0
    while current is not None and id(current) not in seen and depth < 8:
        seen.add(id(current))
        code = getattr(current, "errorcode", None)
        name = getattr(code, "name", None)
        if isinstance(name, str) and name and name != "ERR_NOT_FOUND":
            return name
        match = _KERBEROS_ERROR_NAME_RE.search(str(current))
        if match:
            return match.group(1)
        current = current.__cause__ or current.__context__
        depth += 1
    return None


def _domain_key(domain: str | None) -> str:
    return str(domain or "").strip().rstrip(".").lower()


def record_pkinit_answer(shell: Any, domain: str | None, kdc_error: str | None) -> bool:
    """Record the KDC's answer to a PKINIT request when it says PKINIT is unsupported.

    Returns True when the answer was recorded as "this domain does not accept
    certificate authentication" (the caller then words it for the operator).
    Any other answer, or none, is not recorded.
    """
    code = str(kdc_error or "").strip().upper()
    key = _domain_key(domain)
    if not key or code not in PKINIT_UNSUPPORTED_KDC_ERRORS:
        return False
    store = getattr(shell, _SHELL_ATTR, None)
    if not isinstance(store, dict):
        store = {}
        try:
            setattr(shell, _SHELL_ATTR, store)
        except Exception:  # noqa: BLE001 - a read-only shell keeps no memory
            return True
    store[key] = code
    return True


def pkinit_unavailable_code(shell: Any, domain: str | None) -> str | None:
    """The KDC error recorded this session for ``domain``, or ``None`` when none was."""
    store = getattr(shell, _SHELL_ATTR, None)
    if not isinstance(store, dict):
        return None
    code = store.get(_domain_key(domain))
    return str(code) if code else None


def pkinit_unavailable_sentence(domain: str) -> str:
    """Operator wording for a domain whose KDC refused certificate authentication."""
    return (
        f"The domain controller for {domain} does not accept certificate "
        "authentication (PKINIT), so Shadow Credentials cannot recover a credential there."
    )
