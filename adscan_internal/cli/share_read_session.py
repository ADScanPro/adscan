"""One share read's identity, scope and connections, for the CLI share flows.

The share mapping and the share copies (``cli/smb.py``) read many hosts as one
principal. This module turns that principal into what the aiosmb share reader
(``services/share_reader.py``) needs, once per read:

* the effective identity (``null`` is an anonymous session, a guest request is
  the declared guest name, anything else passes through);
* ONE pre-minted ticket for the whole sweep (``resolve_sweep_credential``): the
  secret reaches the wire once, never once per host, and a failed pre-mint
  aborts the read before any host is contacted;
* a per-host ``SMBConfig`` from ``_build_smb_config_for_host`` (posture, the
  ccache SSOT, the Kerberos SPN, the guest builder), opened through
  ``smb_machine_with_fallback``, so every sign-in passes the lockout guard;
* the engagement scope's per-host gate, asked right before a host is contacted.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Iterable

from adscan_core import telemetry
from adscan_core.rich_output import mark_sensitive, print_exception, print_info_debug

from adscan_internal.services.share_reader import SHARE_SCOPE_SURFACE


@dataclass
class ShareReadSession:
    """The identity and per-host connection factory of one share read."""

    shell: Any
    domain: str
    username: str
    credential: str
    is_anonymous: bool
    timeout: int = 30
    aborted: bool = False
    abort_reason: str = ""
    _configs: dict[str, Any] = field(default_factory=dict)

    def config_for(self, host: str) -> Any:
        """The ``SMBConfig`` of one host (built once, then reused)."""
        key = str(host).strip().lower()
        cached = self._configs.get(key)
        if cached is not None:
            return cached
        from adscan_internal.cli.smb_shares_view import _build_smb_config_for_host  # noqa: PLC0415

        config = _build_smb_config_for_host(
            shell=self.shell,
            domain=self.domain,
            target_host=str(host).strip(),
            timeout=self.timeout,
            username_override=self.username,
            credential_override=self.credential,
        )
        self._configs[key] = config
        return config

    def open_machine_for(self, host: str) -> Callable[[], Any]:
        """A callable that opens one authenticated machine to ``host``."""
        from adscan_internal.services.smb_transport import smb_machine_with_fallback  # noqa: PLC0415

        def _open() -> Any:
            return smb_machine_with_fallback(self.config_for(host))

        return _open


def prepare_share_read_session(
    shell: Any,
    *,
    domain: str,
    username: str,
    password: str,
    timeout: int = 30,
) -> ShareReadSession:
    """Resolve the identity of a share read and pre-mint its sweep ticket."""
    from adscan_internal.cli.smb import _resolve_share_tree_walk_credential  # noqa: PLC0415
    from adscan_internal.services.sweep_credential import resolve_sweep_credential  # noqa: PLC0415

    eff_user, eff_cred, is_anonymous = _resolve_share_tree_walk_credential(
        shell, domain=domain, username=str(username or ""), password=str(password or "")
    )
    session = ShareReadSession(
        shell=shell,
        domain=str(domain or "").strip(),
        username=eff_user,
        credential=eff_cred,
        is_anonymous=is_anonymous,
        timeout=timeout,
    )
    if is_anonymous or not eff_user or not eff_cred:
        return session
    is_hash = bool(callable(getattr(shell, "is_hash", None)) and shell.is_hash(eff_cred))
    sweep = resolve_sweep_credential(
        shell,
        domain=domain,
        username=eff_user,
        password=None if is_hash else eff_cred,
        nt_hash=eff_cred if is_hash else None,
    )
    if sweep.aborted:
        session.aborted = True
        session.abort_reason = sweep.abort_reason or "the credential could not be verified"
        return session
    if sweep.ccache_path:
        session.credential = sweep.ccache_path
    return session


def run_share_read(
    shell: Any,
    session: ShareReadSession,
    hosts: Iterable[str],
    worker: Callable[[Any], Awaitable[Any]],
    *,
    what: str,
    on_done: Callable[[int, int], None] | None = None,
) -> Any:
    """Read ``hosts`` as ``session``'s principal (``share_reader.read_hosts_sync``)."""
    from adscan_internal.services.share_reader import read_hosts_sync  # noqa: PLC0415

    return read_hosts_sync(
        shell,
        hosts,
        worker,
        domain=session.domain,
        open_machine_for=session.open_machine_for,
        what=what,
        on_done=on_done,
    )


def report_host_errors(result: Any, *, what: str) -> int:
    """Log the hosts whose read raised; returns how many did."""
    failures = 0
    for host, outcome in result.completed():
        if isinstance(outcome, BaseException):
            failures += 1
            telemetry.capture_exception(outcome)
            print_exception(exception=outcome)
            print_info_debug(
                f"{what} could not read {mark_sensitive(host, 'hostname')}: "
                f"{type(outcome).__name__}"
            )
    return failures


__all__ = [
    "SHARE_SCOPE_SURFACE",
    "ShareReadSession",
    "prepare_share_read_session",
    "report_host_errors",
    "run_share_read",
]
