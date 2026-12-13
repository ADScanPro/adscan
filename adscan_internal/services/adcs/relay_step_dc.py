"""The domain controller an AD CS web-enrolment relay step coerces.

An ESC8 / ESC11 relay step coerces a DC to authenticate to us and relays that to
the CA. The DC is the one of the domain the step acts from (the source axis), not
the path's auth domain: on a forest route the step whose source is
``DOMAIN CONTROLLERS@PARENT`` belongs to the parent while the path domain is the
child. Using the path domain's DC proved the child avenue and reported it as the
parent's.

One helper resolves it: the domain from ``resolve_step_domains`` (the same SSOT
every attack-step executor uses) and the address from the DC topology SSOT
(``resolve_dc_ip`` / ``resolve_domain_controllers``). It never substitutes another
domain's DC: when the step's own domain cannot be resolved the caller ends the
step as not executed with the returned reason.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional


@dataclass(frozen=True)
class RelayStepDc:
    """The coerced DC of a relay step: its domain, address and FQDN."""

    domain: str
    dc_ip: str
    dc_fqdn: Optional[str]


@dataclass(frozen=True)
class RelayStepDcResolution:
    """A resolved :class:`RelayStepDc`, or the reason the step cannot run."""

    dc: Optional[RelayStepDc]
    reason: str = ""


def resolve_relay_step_dc(
    shell: Any,
    *,
    from_label: str | None,
    to_label: str | None,
    path_domain: str,
    exec_username: str | None = None,
) -> RelayStepDcResolution:
    """Resolve the DC a relay step coerces, from the step's own domain."""
    from adscan_internal.models.domain import (  # noqa: PLC0415
        resolve_dc_ip,
        resolve_domain_controllers,
    )
    from adscan_internal.services.attack_step_domain_resolution import (  # noqa: PLC0415
        resolve_step_domains,
    )

    domains = resolve_step_domains(
        shell,
        from_label=from_label,
        to_label=to_label,
        path_domain=path_domain,
        exec_username=exec_username,
    )
    step_domain = str(domains.source_domain or "").strip()
    domains_data = getattr(shell, "domains_data", None) or {}
    domain_data = None
    for key, value in domains_data.items():
        if isinstance(key, str) and key.lower() == step_domain.lower() and step_domain:
            domain_data = value
            step_domain = key
            break
    if not isinstance(domain_data, dict) or not domain_data:
        return RelayStepDcResolution(
            None,
            f"the domain controller of {step_domain or 'the step domain'} is not known, "
            "so the relay was not run (another domain's controller is never used)",
        )
    dc_ip = str(resolve_dc_ip(domain_data) or "").strip()
    if not dc_ip:
        return RelayStepDcResolution(
            None,
            f"no domain controller address is recorded for {step_domain}, "
            "so the relay was not run (another domain's controller is never used)",
        )
    return RelayStepDcResolution(
        RelayStepDc(
            domain=step_domain,
            dc_ip=dc_ip,
            dc_fqdn=resolve_domain_controllers(domain_data).primary_fqdn,
        )
    )
