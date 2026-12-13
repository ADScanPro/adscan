"""Which credential store a credential belongs to: one decision, never a guess.

``add_credential`` files a credential in one of two stores: the DOMAIN store
(valid anywhere as that principal) or the LOCAL store of one host
(``local_credentials[host][service]``, a principal that exists only in that
host's account database). The store used to be inferred from the arguments:
host AND service meant local, anything else meant domain. A caller that named a
host and forgot the service therefore got a domain credential silently, which
was then verified against a domain controller that has no such account.

The scope is now explicit where it could be misread:

* host AND service              -> local (``scope="local"`` may say so);
* neither                       -> domain (``scope="domain"`` may say so);
* ``scope="domain"`` plus a host -> a DOMAIN credential that merely records the
  host it was seen on (a label, never a store key);
* a host without a service, or a service without a host, and no explicit
  ``scope="domain"`` -> :class:`ValueError`. It is a programming error, not a
  label.
"""

from __future__ import annotations

from typing import Literal

__all__ = ["CredentialScope", "resolve_credential_scope"]

CredentialScope = Literal["domain", "local"]

_VALID = ("domain", "local")


def resolve_credential_scope(
    host: str | None,
    service: str | None,
    scope: str | None = None,
) -> CredentialScope:
    """Return ``"local"`` or ``"domain"`` for the arguments, or raise.

    Raises:
        ValueError: ``scope`` is not ``"domain"``/``"local"``; ``scope="local"``
            lacks the host or the service; ``scope="domain"`` carries a service;
            or the scope is implicit and only one of host/service is given.
    """
    has_host = bool(host)
    has_service = bool(service)
    if scope is not None and scope not in _VALID:
        raise ValueError(
            f"add_credential: scope must be 'domain' or 'local', got {scope!r}."
        )
    if scope == "local":
        if not (has_host and has_service):
            raise ValueError(
                "add_credential: scope='local' stores a host-local account and "
                "needs BOTH host= and service=."
            )
        return "local"
    if scope == "domain":
        if has_service:
            raise ValueError(
                "add_credential: scope='domain' cannot carry service=; a service "
                "names a host-local credential (use scope='local' with host= and "
                "service=). host= is accepted as a label of where it was seen."
            )
        return "domain"
    if has_host and has_service:
        return "local"
    if has_host or has_service:
        raise ValueError(
            "add_credential: a host or a service was given without the other. "
            "Use scope='local' with host= AND service= for a host-local account, "
            "or scope='domain' (host= is then only a label of where the credential "
            "was seen)."
        )
    return "domain"
