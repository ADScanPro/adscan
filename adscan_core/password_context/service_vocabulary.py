"""Service vocabulary: the words an administrator of a given product uses.

A keyword found in an SPN service class, an SPN host label, an account name or a
description maps to the words an administrator of that product tends to put in a
password (``jira`` -> jira, atlassian, tickets). These are facts about product
names, so there is no licence question, and the table is bounded (about 60
entries, at most 6 words each).

This table is **English only**. Translations of words such as "mail" or "backup"
come from the active language packs, never from here. Generic Windows service
classes (``HOST``, ``cifs``, ``RestrictedKrbHost``, ``ldap``, ``GC``, ``DNS``)
map to nothing: they say nothing about what the account runs.

Data only, no I/O. The miner reads it through :func:`service_words`; nothing
re-implements the lookup.
"""

from __future__ import annotations

import re
from typing import Iterator

#: Product keyword -> the administrator words for that product. Keys are
#: lowercase; a keyword may appear as an SPN class (``MSSQLSvc`` -> ``mssqlsvc``),
#: a host label (``jira01`` -> ``jira``), an account token or a description word.
SERVICE_VOCABULARY: dict[str, tuple[str, ...]] = {
    "mssqlsvc": ("sql", "mssql", "sqlserver", "database", "db"),
    "sql": ("sql", "mssql", "sqlserver", "database", "db"),
    "mssql": ("sql", "mssql", "sqlserver", "database", "db"),
    "jira": ("jira", "atlassian", "tickets", "issues", "helpdesk"),
    "confluence": ("confluence", "wiki", "atlassian"),
    "sap": ("sap", "hana", "erp", "abap"),
    "hana": ("sap", "hana", "erp", "abap"),
    "exchange": ("exchange", "mail", "outlook"),
    "exchangemdb": ("exchange", "mail", "outlook"),
    "sharepoint": ("sharepoint", "intranet", "portal"),
    "veeam": ("veeam", "backup"),
    "backup": ("backup", "veeam"),
    "vcenter": ("vmware", "vcenter", "esxi", "vsphere"),
    "esx": ("vmware", "vcenter", "esxi", "vsphere"),
    "vmware": ("vmware", "vcenter", "esxi", "vsphere"),
    "oracle": ("oracle", "ora", "database", "db"),
    "postgres": ("postgres", "postgresql", "database", "db"),
    "mysql": ("mysql", "mariadb", "database", "db"),
    "sccm": ("sccm", "configmgr", "wsus", "updates"),
    "mecm": ("mecm", "configmgr", "sccm", "updates"),
    "wsus": ("wsus", "updates", "sccm"),
    "citrix": ("citrix", "xenapp", "netscaler"),
    "adfs": ("adfs", "federation", "sso"),
    "jenkins": ("jenkins", "ci", "build"),
    "gitlab": ("gitlab", "git", "ci"),
    "splunk": ("splunk", "siem", "logs"),
    "zabbix": ("zabbix", "monitoring"),
    "tableau": ("tableau", "bi", "reporting"),
    "print": ("print", "printer", "spooler"),
    "spooler": ("print", "printer", "spooler"),
    "scan": ("scan", "scanner"),
    "nagios": ("nagios", "monitoring"),
    "grafana": ("grafana", "dashboards", "monitoring"),
    "nextcloud": ("nextcloud", "files", "cloud"),
    "owncloud": ("owncloud", "files", "cloud"),
    "rdp": ("rdp", "remote", "terminal"),
    "ssh": ("ssh", "remote"),
    "ftp": ("ftp", "files", "transfer"),
    "nginx": ("nginx", "web", "proxy"),
    "apache": ("apache", "web", "httpd"),
    "iis": ("iis", "web"),
    "tomcat": ("tomcat", "java", "web"),
    "kibana": ("kibana", "elastic", "logs"),
    "elastic": ("elastic", "elasticsearch", "search"),
    "redis": ("redis", "cache"),
    "mongodb": ("mongodb", "mongo", "database", "db"),
    "rabbitmq": ("rabbitmq", "queue", "messaging"),
    "kafka": ("kafka", "streaming", "messaging"),
    "docker": ("docker", "containers"),
    "kubernetes": ("kubernetes", "k8s", "cluster"),
    "ansible": ("ansible", "automation"),
    "terraform": ("terraform", "iac"),
    "proxmox": ("proxmox", "pve", "virtualization"),
    "hyperv": ("hyperv", "virtualization"),
    "nutanix": ("nutanix", "cluster", "virtualization"),
    "netapp": ("netapp", "storage", "nas"),
    "pure": ("pure", "storage"),
    "commvault": ("commvault", "backup"),
    "rubrik": ("rubrik", "backup"),
    "cohesity": ("cohesity", "backup"),
    "okta": ("okta", "sso", "identity"),
    "duo": ("duo", "mfa", "auth"),
    "servicenow": ("servicenow", "snow", "itsm", "tickets"),
    "salesforce": ("salesforce", "sfdc", "crm"),
}

#: Generic Windows / Kerberos service classes that say nothing about a product.
_GENERIC: frozenset[str] = frozenset(
    {
        "host",
        "cifs",
        "restrictedkrbhost",
        "ldap",
        "gc",
        "dns",
        "http",
        "termsrv",
        "wsman",
        "krbtgt",
    }
)

#: Every keyword the table recognises (for callers that want to test membership).
KNOWN_KEYWORDS: frozenset[str] = frozenset(SERVICE_VOCABULARY)


def _tokens(value: str) -> Iterator[str]:
    """Yield lowercase alnum tokens of a raw field, splitting on non-alnum."""
    for chunk in re.split(r"[^0-9a-zA-Z]+", str(value or "")):
        token = chunk.strip().lower()
        if token:
            yield token


def service_words(
    *,
    service_class: str = "",
    host_label: str = "",
    account_name: str = "",
    description: str = "",
) -> tuple[str, ...]:
    """Return the administrator words implied by any product keyword in the inputs.

    Each input is tokenized on non-alphanumeric boundaries and each token looked
    up in :data:`SERVICE_VOCABULARY`. A generic Windows/Kerberos service class is
    ignored. The result is the deduplicated union of every matched product's
    words, in table-match order (so the first product keyword encountered leads).

    Args:
        service_class: An SPN service class (``MSSQLSvc``, ``HTTP``).
        host_label: An SPN host label or dNSHostName prefix (``jira01``).
        account_name: A sAMAccountName (``svc_jira``).
        description: Free text that may name a product.

    Returns:
        The deduped administrator words, English only; ``()`` when nothing matched
        (a generic service class included).
    """
    out: list[str] = []
    seen: set[str] = set()
    for value in (service_class, host_label, account_name, description):
        for token in _tokens(value):
            # A host label or account token carries a site/index suffix
            # (``jira01``, ``sql02``); match the product keyword under it too.
            stripped = re.sub(r"\d+$", "", token)
            if token in _GENERIC or stripped in _GENERIC:
                continue
            words = SERVICE_VOCABULARY.get(token) or (
                SERVICE_VOCABULARY.get(stripped) if stripped != token else None
            )
            if not words:
                continue
            for word in words:
                if word not in seen:
                    seen.add(word)
                    out.append(word)
    return tuple(out)


__all__ = [
    "KNOWN_KEYWORDS",
    "SERVICE_VOCABULARY",
    "service_words",
]
