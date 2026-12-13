"""The decommissioned-CA decision, shared by the collector, the doctor and the recheck.

A tiny module with no collection dependency, so the doctor (which collects
nothing and must never reference the collector) asks the same function the scan
does and the form's checklist lists the same CAs as the report.
"""

from __future__ import annotations


def ca_host_is_orphaned(
    *,
    ca_host: str,
    name_unresolvable: bool,
    computer_hostnames: "set[str] | frozenset[str]",
) -> bool:
    """Return whether an enterprise CA is ORPHANED (the observed-certain hygiene case).

    A CA is orphaned — a decommissioned CA object still registered in Active
    Directory — when BOTH conditions hold:

    * ``name_unresolvable`` — the CA host name did not resolve to any usable
      address after the full resolver ladder (the web probe's ``could_not_verify``
      / NXDOMAIN signal). A host that RESOLVES but is merely unreachable
      (timeout / firewall) is NOT unresolvable and is a DATA GAP, never orphaned.
    * no collected Computer object owns that hostname — a live CA runs on a
      domain-joined member server that has a Computer object; its absence is what
      distinguishes a decommissioned host from one that is only unreachable.

    Both are required (Exposure-Validation: cache observations, never absences).
    An IP-only CA host is never orphaned — without an FQDN there is no NXDOMAIN to
    observe. Returns ``False`` on any uncertainty, so the hygiene finding is only
    ever emitted on observed-certain decommissioning.
    """
    from adscan_internal.services._kerberos_spn import is_ip_address

    host = str(ca_host or "").strip().rstrip(".")
    if not host or is_ip_address(host):
        return False
    if not name_unresolvable:
        return False
    host_lower = host.lower()
    if host_lower in computer_hostnames:
        return False
    if host_lower.split(".", 1)[0] in computer_hostnames:
        return False
    return True


def owning_computer_hostnames(conn: object, domain_dn: str, ca_host: str) -> "set[str] | None":
    """Names of the computer objects that own ``ca_host`` (lower-cased), read from LDAP.

    The doctor and the read-only recheck collect no Computer objects, so they ask
    the directory the one question :func:`ca_host_is_orphaned` needs. ``None``
    when the read failed: the caller keeps the CA live (never an orphan by a
    lookup that did not happen).
    """
    from adscan_internal import telemetry  # noqa: PLC0415
    from adscan_internal.services.ldap_query_service import (  # noqa: PLC0415
        _extract_attribute_values,
    )

    host = str(ca_host or "").strip().rstrip(".")
    if not host:
        return set()
    try:
        escaped = (
            host.replace("\\", "\\5c").replace("*", "\\2a").replace("(", "\\28").replace(")", "\\29")
        )
        short = escaped.split(".", 1)[0]
        conn.search(  # type: ignore[attr-defined]
            domain_dn,
            f"(&(objectCategory=computer)(|(dNSHostName={escaped})(sAMAccountName={short}$)))",
            attributes=["dNSHostName", "sAMAccountName"],
            search_scope="SUBTREE",
        )
        entries = conn.entries  # type: ignore[attr-defined]
        owners: set[str] = set()
        for value in _extract_attribute_values(entries, "dNSHostName"):
            owners.add(str(value).strip().lower().rstrip("."))
        for value in _extract_attribute_values(entries, "sAMAccountName"):
            owners.add(str(value).strip().lower().rstrip("$"))
        return owners
    except Exception as exc:  # noqa: BLE001 - cannot read the computers: keep the CA live
        telemetry.capture_exception(exc)
        return None
