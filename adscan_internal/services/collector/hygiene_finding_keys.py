"""Which finding each directory-hygiene audit category is reported as.

The collector's hygiene audit groups what it observed by CATEGORY
(``pwd_never_expires``, ``machine_quota_risk``...). Each category is persisted as
one finding of the finding catalog, and that finding's stamped rating
(``adscan_severity``) is the rating every client surface shows. The hygiene panel
(the CLI panel and the platform's "Domain Hygiene Audit" widget) lists the same
categories, so it reads that rating through this map rather than the audit's own
per-observation severity, which used to put "Weak password policy" at High in the
panel beside a Medium finding in the reports.

One map, two readers: the finding recorder (``cli/intelligence``) and the hygiene
widget (``cli/widgets/widget_builders``).
"""

from __future__ import annotations

__all__ = ["HYGIENE_CATEGORY_FINDING_KEYS"]

#: Audit-finding category -> canonical finding-catalog key.
#: Earlier aliases (``stale_user_accounts``, ``pwd_never_expires_accounts``,
#: ``obsolete_operating_systems``) duplicated canonical keys with divergent
#: scores and were collapsed into these.
HYGIENE_CATEGORY_FINDING_KEYS: dict[str, str] = {
    "stale_user": "stale_enabled_users",
    "pwd_never_expires": "password_never_expires",
    "pwd_predates_policy": "stale_passwords",
    "passwd_notreqd": "password_not_required",
    "krbtgt_age": "krbtgt_password_age",
    "machine_quota_risk": "machine_account_quota_risk",
    "obsolete_os": "obsolete_computers",
    "stale_computer": "stale_enabled_computers",
    "duplicate_dns_fqdn": "duplicate_computer_dns",
    "machine_pwd_rotation_disabled": "machine_password_rotation_disabled",
    "machine_pwd_rotation_relaxed": "machine_password_rotation_relaxed",
    "smb_v1_enabled": "smb_v1_enabled",
    "smb_signing_disabled": "smb_signing_disabled",
    "rc4_only": "rc4_only_accounts",
    "weak_password_policy": "weak_password_policy",
    "reversible_encryption_enabled": "reversible_encryption_enabled",
    # Host-local registry credential-protection posture (admin-gated \winreg
    # reads; audit_analyzer._registry_hardening_findings). Identity maps: the
    # category equals the canonical catalog key.
    "lsa_protection_disabled": "lsa_protection_disabled",
    "wdigest_enabled": "wdigest_enabled",
    "lm_hash_storage_enabled": "lm_hash_storage_enabled",
    "weak_lm_compatibility_level": "weak_lm_compatibility_level",
    "ntlm_min_session_security_weak": "ntlm_min_session_security_weak",
    "lsass_custom_ssp_allowed": "lsass_custom_ssp_allowed",
}
