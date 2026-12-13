"""The client title of each positive control, in the report language.

A scan stores the English title it emitted on each positive-control record
(``adscan_internal.services.positive_control_evidence``). A report printed in
another language read that stored English, so the evidence index of the AD
Control Coverage Report said "Observado: Endpoint Protection Software Deployed".
This table holds each title once as a message, so the renderers translate it
by key; a key not listed here keeps its stored title.

Keep the English identical to what the emitter writes (a test compares them).
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop

POSITIVE_CONTROL_TITLES: dict[str, str] = {
    "ldap_signing_required": gettext_noop("LDAP Signing Enforced"),
    "ldap_channel_binding_required": gettext_noop("LDAP Channel Binding Enforced"),
    "smb_signing_required": gettext_noop("SMB Signing Enforced"),
    "ldaps_available": gettext_noop("LDAPS Available for Encrypted Directory Traffic"),
    "starttls_available": gettext_noop("StartTLS Available for Encrypted Directory Traffic"),
    "kerberos_aes_only": gettext_noop("Kerberos AES Encryption Enforced (RC4 Refused)"),
    "zerologon_not_vulnerable": gettext_noop("Domain Controller Patched Against Zerologon"),
    "nopac_not_vulnerable": gettext_noop(
        "Domain Controller Patched Against NoPac (sAMAccountName Spoofing)"
    ),
    "ms17_010_not_present": gettext_noop("Host Patched Against MS17-010 (EternalBlue)"),
    "strong_password_policy": gettext_noop("Strong Default Domain Password Policy"),
    "reversible_encryption_disabled": gettext_noop("Reversible Password Storage Disabled in Policy"),
    "machine_account_quota_zero": gettext_noop("Machine Account Quota Set to Zero"),
    "smbv1_disabled": gettext_noop("SMBv1 Protocol Disabled"),
    "endpoint_protection_present": gettext_noop("Endpoint Protection Software Deployed"),
    "lsa_protection_enabled": gettext_noop("LSASS Protection (RunAsPPL) Enabled"),
    "wdigest_disabled": gettext_noop("WDigest Cleartext Credential Caching Disabled"),
    "lm_hash_storage_disabled": gettext_noop("LAN Manager Hash Storage Disabled"),
    "lm_compatibility_hardened": gettext_noop("LAN Manager Authentication Level Hardened"),
    "ntlm_min_session_security_hardened": gettext_noop("NTLM SSP Minimum Session Security Enforced"),
    "lsass_custom_ssp_disallowed": gettext_noop("Custom SSP/AP Loading Into LSASS Disallowed"),
    "esc15_application_policy_injection_mitigated": gettext_noop(
        "ADCS Application-Policy Injection Not Honoured (ESC15 / EKUwu Patched)"
    ),
    "esc14_weak_explicit_mapping_mitigated": gettext_noop(
        "Strong Certificate Binding Enforced (ESC14 Explicit-Mapping Abuse Mitigated)"
    ),
    "esc9_implicit_mapping_mitigated": gettext_noop(
        "Strong Certificate Binding Enforced (ESC9 / ESC10 Implicit-Mapping Abuse Mitigated)"
    ),
}


def localized_positive_control_title(key: object, stored: object = "") -> str:
    """The title of a positive control in the active report language.

    A key in the table reads its translated title; any other key keeps the
    title the scan stored (or ``""``).
    """
    message = POSITIVE_CONTROL_TITLES.get(str(key or "").strip())
    if message:
        return gettext(message)
    return str(stored or "").strip()


__all__ = ["POSITIVE_CONTROL_TITLES", "localized_positive_control_title"]
