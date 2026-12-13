"""Every cleartext password the session holds, read in memory for candidate generation.

ONE place that answers "which passwords does this engagement already know", for
the two consumers that turn a known password into candidates for the accounts
still unknown:

* the per-account context crack (C1), which instantiates each recovered
  password's PATTERN template for the account it is cracking (a ``Summer2024!``
  recovered on one account becomes ``Winter2023!`` for an account whose password
  was last set in that winter);
* the ``recovered`` crack tier, which runs every cleartext (random ones
  included: offline, there is no lockout) first on the ladder.

Read from the workspace's credential store (domain credentials of every domain,
and the local credentials captured on hosts), the scan's start credential
included, then the passwords an EARLIER scan of this workspace recovered (the
credential testing ledger, :mod:`adscan_internal.services.credential_ledger_state`):
an unchanged password is verified first, in seconds, and a changed one still
lends its pattern to the account's new date. Hashes and empty values are
skipped. The result lives in memory only:
it is never written by this module, never logged and never reaches telemetry or
a report.

Bounded: the count is capped (:data:`MAX_SESSION_CLEARTEXTS`) so a run that
recovered a very large population does not hold an unbounded list; the passwords
kept are the first ones the store yields, deduplicated.
"""

from __future__ import annotations

from typing import Any, Iterator, Mapping

from adscan_core import telemetry
from adscan_core.rich_output import print_exception

#: The most distinct cleartexts a crack pass takes from the session. A recovered
#: password population larger than this is a reuse problem the report already
#: states; the candidates past it add little to a crack and would grow the
#: wordlist with the estate.
MAX_SESSION_CLEARTEXTS = 20_000


def _is_cleartext(value: object) -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    from adscan_internal.services.credential_routing import (  # noqa: PLC0415
        looks_like_ntlm_hash,
    )

    return not looks_like_ntlm_hash(text)


def _iter_values(shell: Any) -> Iterator[str]:
    domains_data = getattr(shell, "domains_data", None) or {}
    if not isinstance(domains_data, Mapping):
        return
    for domain_data in domains_data.values():
        if not isinstance(domain_data, Mapping):
            continue
        creds = domain_data.get("credentials")
        if isinstance(creds, Mapping):
            for secret in creds.values():
                if _is_cleartext(secret):
                    yield str(secret)
        local = domain_data.get("local_credentials")
        if isinstance(local, Mapping):
            for services in local.values():
                if not isinstance(services, Mapping):
                    continue
                for users in services.values():
                    if not isinstance(users, Mapping):
                        continue
                    for secret in users.values():
                        if _is_cleartext(secret):
                            yield str(secret)
    from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
        earlier_known_passwords,
    )

    for secret in earlier_known_passwords(shell):
        if _is_cleartext(secret):
            yield str(secret)


def session_cleartext_passwords(shell: Any, *, limit: int = MAX_SESSION_CLEARTEXTS) -> tuple[str, ...]:
    """The distinct cleartext passwords the session holds, in store order, capped.

    Best-effort: an unreadable store yields ``()``.
    """
    seen: dict[str, None] = {}
    try:
        for secret in _iter_values(shell):
            if secret not in seen:
                seen[secret] = None
                if len(seen) >= max(int(limit), 0):
                    break
    except Exception as exc:  # noqa: BLE001 - candidates are best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ()
    return tuple(seen)


__all__ = ["MAX_SESSION_CLEARTEXTS", "session_cleartext_passwords"]
