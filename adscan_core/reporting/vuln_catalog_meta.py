"""LITE-safe slice of the vulnerability catalog metadata.

This module is the **single source of truth** for the non-sensitive,
open-source-shippable slice of ``VULN_CATALOG`` -- the per-finding-key
``severity``, ``title`` and ATT&CK ``mitre`` mapping. It lives under
``adscan_core`` so it survives the LITE image strip (``adscan_internal/pro``
and ``reporting`` are physically removed from the LITE runtime) and is
importable from any tier.

The full ``VULN_CATALOG`` (descriptions, remediation prose, impact text,
references) stays PRO-only in ``adscan_internal/pro/reporting/vuln_catalog.py``.
Only the three fields below are reproduced here -- ATT&CK technique IDs,
severity labels and human titles are all non-sensitive reference data.

Drift between this slice and the PRO catalog is caught at CI time by
``tests/unit/test_vuln_catalog_meta_drift.py``: every ``VULN_CATALOG`` key
must exist here with a byte-identical ``mitre`` list.

Entries whose ``mitre`` list is empty are findings that map to a hygiene /
configuration weakness with no single ATT&CK technique (e.g. obsolete OS,
krbtgt password age, machine-account-quota, RC4-only accounts). They are kept
in the slice so the keyset stays complete; the Navigator builder simply emits
no technique cell for them.
"""

from __future__ import annotations

from typing import Any, Mapping

VULN_CATALOG_META: dict[str, dict[str, Any]] = {'kerberoast': {'severity': 'medium',
                'title': 'Kerberoasting',
                'mitre': [{'id': 'T1558.003',
                           'name': 'Steal or Forge Kerberos Tickets: Kerberoasting'}]},
 'asreproast': {'severity': 'medium',
                'title': 'AS-REP Roasting',
                'mitre': [{'id': 'T1558.004',
                           'name': 'Steal or Forge Kerberos Tickets: AS-REP Roasting'}]},
 'timeroast': {'severity': 'high',
               'title': 'Weak Machine Account Password Recovered (Timeroasting)',
               'mitre': [{'id': 'T1110.002',
                          'name': 'Brute Force: Password Cracking'}]},
 'smb_null_domain': {'severity': 'medium',
                     'title': 'SMB Null Session Authentication on DC',
                     'mitre': [{'id': 'T1021.002',
                                'name': 'Remote Services: SMB/Windows Admin Shares'}]},
 'smb_guest_shares': {'severity': 'medium',
                      'title': 'SMB Guest Session Share Access',
                      'mitre': [{'id': 'T1021.002',
                                 'name': 'Remote Services: SMB/Windows Admin Shares'}]},
 'ldap_anonymous': {'severity': 'medium',
                    'title': 'LDAP Anonymous Bind Enabled',
                    'mitre': [{'id': 'T1087.002', 'name': 'Account Discovery: Domain Account'}]},
 'ldap_security_posture': {'severity': 'medium',
                           'title': 'LDAP Signing / Channel Binding Not Hardened',
                           'mitre': [{'id': 'T1557', 'name': 'Adversary-in-the-Middle'},
                                     {'id': 'T1557.001',
                                      'name': 'Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and '
                                              'SMB Relay'}]},
 'ntlmv1_enabled': {'severity': 'medium',
                    'title': 'Domain Controller Accepts NTLMv1 Authentication',
                    'mitre': [{'id': 'T1557', 'name': 'Adversary-in-the-Middle'},
                              {'id': 'T1078', 'name': 'Valid Accounts'}]},
 'stale_passwords': {'severity': 'low',
                     'title': 'Passwords Predating Current Policy',
                     'mitre': [{'id': 'T1078', 'name': 'Valid Accounts'}]},
 'stale_enabled_users': {'severity': 'low',
                         'title': 'Enabled Stale User Accounts Detected',
                         'mitre': [{'id': 'T1078', 'name': 'Valid Accounts'}]},
 'tier0_highvalue_sprawl': {'severity': 'medium',
                            'title': 'Excessive Tier-0 / High-Value Identity Concentration',
                            'mitre': [{'id': 'T1078', 'name': 'Valid Accounts'}]},
 'privileged_group_standing_members': {'severity': 'high',
                                       'title': 'Standing Members in Groups That Should Stay Empty',
                                       'mitre': [{'id': 'T1078.002',
                                                  'name': 'Valid Accounts: Domain Accounts'}]},
 'tier0_access_exposure': {'severity': 'high',
                           'title': 'Non-Privileged Accounts With Access to a Tier-0 Asset',
                           'mitre': [{'id': 'T1078.002',
                                      'name': 'Valid Accounts: Domain Accounts'},
                                     {'id': 'T1021', 'name': 'Remote Services'}]},
 'llmnr_nbtns_poisoning': {'severity': 'medium',
                           'title': 'Broadcast Name-Resolution Poisoning (LLMNR, NBT-NS, mDNS)',
                           'mitre': [{'id': 'T1557.001',
                                      'name': 'Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and '
                                              'SMB Relay'}]},
 'smb_relay_targets': {'severity': 'medium',
                       'title': 'Unsigned SMB Relay Targets Detected',
                       'mitre': [{'id': 'T1557.001',
                                  'name': 'Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB '
                                          'Relay'}]},
 'smbv1_enabled': {'severity': 'medium',
                   'title': 'SMBv1 Protocol Enabled (Legacy Posture)',
                   'mitre': [{'id': 'T1021.002',
                              'name': 'Remote Services: SMB/Windows Admin Shares'}]},
 'smb_share_secrets': {'severity': 'high',
                       'title': 'Sensitive Data Found in SMB Shares',
                       'mitre': [{'id': 'T1552.001',
                                  'name': 'Unsecured Credentials: Credentials In Files'}]},
 'gpp_autologin': {'severity': 'high',
                   'title': 'GPP Autologin Credentials Exposed',
                   'mitre': [{'id': 'T1552.006',
                              'name': 'Unsecured Credentials: Group Policy Preferences'}]},
 'gpp_passwords': {'severity': 'high',
                   'title': 'GPP Passwords Exposed in SYSVOL',
                   'mitre': [{'id': 'T1552.006',
                              'name': 'Unsecured Credentials: Group Policy Preferences'}]},
 'laps': {'severity': 'medium',
          'title': 'LAPS Not Deployed on Domain Hosts (Posture)',
          'mitre': [{'id': 'T1078.003', 'name': 'Valid Accounts: Local Accounts'}]},
 'laps_readable': {'severity': 'high',
                   'title': 'LAPS Password Readable by Non-Admins',
                   'mitre': [{'id': 'T1555', 'name': 'Credentials from Password Stores'}]},
 'obsolete_computers': {'severity': 'medium', 'title': 'Obsolete Operating Systems', 'mitre': []},
 'stale_enabled_computers': {'severity': 'low',
                             'title': 'Enabled Stale Computer Accounts Detected',
                             'mitre': []},
 'duplicate_computer_dns': {'severity': 'medium',
                            'title': 'Multiple Enabled Computers Resolve to One IP',
                            'mitre': []},
 'machine_password_rotation_disabled': {'severity': 'high',
                                        'title': 'Machine Account Password Rotation Disabled',
                                        'mitre': []},
 'machine_password_rotation_relaxed': {'severity': 'medium',
                                       'title': 'Machine Account Password Max Age Relaxed',
                                       'mitre': []},
 'gmsa_readable': {'severity': 'high',
                   'title': 'gMSA Password Readable by Non-Admins',
                   'mitre': [{'id': 'T1555', 'name': 'Credentials from Password Stores'}]},
 'dcsync': {'severity': 'critical',
            'title': 'DCSync Privilege Abuse',
            'mitre': [{'id': 'T1003.006', 'name': 'OS Credential Dumping: DCSync'}]},
 'recovered_account_passwords': {
     'severity': 'high',
     'title': 'Account Passwords Recovered in This Assessment',
     'mitre': [{'id': 'T1110.002', 'name': 'Brute Force: Password Cracking'}]},
 'unauthorized_external_tenant_replication': {
     'severity': 'high',
     'title': 'Possible Unauthorized Directory Replication to an External Tenant',
     'mitre': [{'id': 'T1003.006', 'name': 'OS Credential Dumping: DCSync'}]},
 'rbcd_configured': {'severity': 'medium',
                      'title': 'Inbound Resource-Based Constrained Delegation Configured',
                      'mitre': [{'id': 'T1134.001',
                                 'name': 'Access Token Manipulation: Token Impersonation/Theft'}]},
 'excessive_cross_tier_rights': {'severity': 'high',
                                 'title': 'Excessive Rights Across a Tier Boundary',
                                 'mitre': [{'id': 'T1098', 'name': 'Account Manipulation'}]},
 'adcs_esc1': {'severity': 'critical',
               'title': 'ADCS ESC1 - Misconfigured Certificate Template',
               'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc2': {'severity': 'critical',
               'title': 'ADCS ESC2 - Any Purpose Certificate Template',
               'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc3': {'severity': 'critical',
               'title': 'ADCS ESC3 - Enrollment Agent Template Abuse',
               'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc4': {'severity': 'critical',
               'title': 'ADCS ESC4 - Vulnerable Certificate Template ACL',
               'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc5': {'severity': 'critical',
               'title': 'ADCS ESC5 - Vulnerable CA Object ACL',
               'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc6': {'severity': 'critical',
               'title': 'ADCS ESC6 - EDITF_ATTRIBUTESUBJECTALTNAME2 Enabled on CA',
               'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc7': {'severity': 'critical',
               'title': 'ADCS ESC7 - Certificate Authority Privilege Abuse',
               'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc8': {'severity': 'high',
               'title': 'ADCS ESC8 - NTLM Relay to Web Enrollment',
               'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc9': {'severity': 'critical',
               'title': 'ADCS ESC9 - No Security Extension on Certificate Template',
               'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc10': {'severity': 'high',
                'title': 'ADCS ESC10 - Weak Certificate Mapping via Registry Settings',
                'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc11': {'severity': 'high',
                'title': 'ADCS ESC11 - NTLM Relay to RPC Certificate Enrollment',
                'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc12': {'severity': 'high',
                'title': 'ADCS ESC12 - CA Key in a YubiHSM with a Readable HSM Password',
                'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc13': {'severity': 'critical',
                'title': 'ADCS ESC13 - Issuance Policy with Group Link Abuse',
                'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc14': {'severity': 'critical',
                'title': 'ADCS ESC14 - Weak Explicit Certificate Mapping Abuse',
                'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'certighost': {'severity': 'high',
                'title': 'Certighost - AD CS Chase-Fallback Domain Controller Impersonation',
                'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_orphaned_ca_ntauth': {'severity': 'medium',
                             'title': 'Decommissioned Certificate Authority Still Trusted for '
                                      'Authentication',
                             'mitre': [{'id': 'T1649',
                                        'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_unpublished_template_write_acl': {'severity': 'low',
                                         'title': 'Writable Certificate Template Not '
                                                  'Currently Published',
                                         'mitre': [{'id': 'T1649',
                                                    'name': 'Steal or Forge Authentication '
                                                            'Certificates'}]},
 'adcs_orphaned_ca': {'severity': 'low',
                      'title': 'Decommissioned Certificate Authority Still Registered in '
                               'Active Directory',
                      'mitre': []},
 'gpo_latent_control': {'severity': 'low',
                        'title': 'Control Over a Group Policy Object That Applies to Nobody',
                        'mitre': [{'id': 'T1484.001',
                                   'name': 'Domain or Tenant Policy Modification: Group Policy '
                                           'Modification'}]},
 'nopac': {'severity': 'high',
           'title': 'noPac/sAMAccountName Spoofing (CVE-2021-42278 + CVE-2021-42287)',
           'mitre': [{'id': 'T1068', 'name': 'Exploitation for Privilege Escalation'},
                     {'id': 'T1558', 'name': 'Steal or Forge Kerberos Tickets'}]},
 'zerologon': {'severity': 'critical',
               'title': 'ZeroLogon (CVE-2020-1472)',
               'mitre': [{'id': 'T1210', 'name': 'Exploitation of Remote Services'}]},
 'printnightmare': {'severity': 'high',
                    'title': 'PrintNightmare (CVE-2021-34527) Exposure in the Print Spooler',
                    'mitre': [{'id': 'T1068', 'name': 'Exploitation for Privilege Escalation'}]},
 'ms17-010': {'severity': 'critical',
              'title': 'MS17-010 (EternalBlue) Vulnerable Hosts Detected',
              'mitre': [{'id': 'T1210', 'name': 'Exploitation of Remote Services'}]},
 'webdav': {'severity': 'medium',
            'title': 'WebDAV Coercion Attack Surface Detected',
            'mitre': [{'id': 'T1187', 'name': 'Forced Authentication'}]},
 'dfscoerce': {'severity': 'medium',
               'title': 'DFSCoerce Authentication Coercion Primitive',
               'mitre': [{'id': 'T1187', 'name': 'Forced Authentication'}]},
 'mseven': {'severity': 'medium',
            'title': 'MS-EVEN Coercion Primitive (EventLog Remoting)',
            'mitre': [{'id': 'T1187', 'name': 'Forced Authentication'}]},
 'petitpotam': {'severity': 'medium',
                'title': 'PetitPotam Authentication Coercion Primitive',
                'mitre': [{'id': 'T1187', 'name': 'Forced Authentication'}]},
 'printerbug': {'severity': 'medium',
                'title': 'PrinterBug (SpoolSample) Authentication Coercion Primitive',
                'mitre': [{'id': 'T1187', 'name': 'Forced Authentication'}]},
 'unconstrained_delegation': {'severity': 'high',
                              'title': 'Unconstrained Kerberos Delegation Enabled',
                              'mitre': [{'id': 'T1558',
                                         'name': 'Steal or Forge Kerberos Tickets'}]},
 'constrained_delegation': {'severity': 'medium',
                            'title': 'Constrained Kerberos Delegation Misconfiguration',
                            'mitre': [{'id': 'T1558', 'name': 'Steal or Forge Kerberos Tickets'}]},
 'password_not_req': {'severity': 'medium',
                      'title': 'Accounts with Password Not Required Flag',
                      'mitre': [{'id': 'T1078', 'name': 'Valid Accounts'}]},
 'password_not_required': {'severity': 'low',
                           'title': 'Accounts with No Password Required (PASSWD_NOTREQD)',
                           'mitre': [{'id': 'T1078', 'name': 'Valid Accounts'}]},
 'password_never_expires': {'severity': 'low',
                            'title': 'Accounts with Non-Expiring Passwords',
                            'mitre': [{'id': 'T1078', 'name': 'Valid Accounts'}]},
 'da_sessions': {'severity': 'high',
                 'title': 'Privileged Sessions on Lower-Tier Hosts',
                 'mitre': [{'id': 'T1078.002', 'name': 'Valid Accounts: Domain Accounts'}]},
 'cross_tier_local_admin': {'severity': 'high',
                 'title': 'Local Administrator Rights Across a Tier Boundary',
                 'mitre': [{'id': 'T1078.002', 'name': 'Valid Accounts: Domain Accounts'}]},
 'cross_tier_remote_session': {'severity': 'high',
                 'title': 'Remote Session Rights Across a Tier Boundary',
                 'mitre': [{'id': 'T1021.001', 'name': 'Remote Services: Remote Desktop Protocol'},
                           {'id': 'T1021.006', 'name': 'Remote Services: Windows Remote Management'}]},
 'cross_tier_sql_admin': {'severity': 'high',
                 'title': 'SQL Server Sysadmin Across a Tier Boundary',
                 'mitre': [{'id': 'T1078.002', 'name': 'Valid Accounts: Domain Accounts'},
                           {'id': 'T1505.001', 'name': 'Server Software Component: SQL Stored Procedures'}]},
 'cross_tier_sql_login': {'severity': 'medium',
                 'title': 'SQL Server Access Across a Tier Boundary',
                 'mitre': [{'id': 'T1078.002', 'name': 'Valid Accounts: Domain Accounts'}]},
 'krbtgt_pass': {'severity': 'critical',
                 'title': 'KRBTGT Password Exposure Detected',
                 'mitre': [{'id': 'T1558.001',
                            'name': 'Steal or Forge Kerberos Tickets: Golden Ticket'}]},
 'adcs_esc15': {'severity': 'high',
                'title': 'ADCS ESC15 - Schema Version 1 Authentication Abuse',
                'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc16': {'severity': 'high',
                'title': 'ADCS ESC16 - Missing SID Security Extension on the CA',
                'mitre': [{'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'adcs_esc17': {'severity': 'high',
                'title': 'ADCS ESC17 - Server Authentication Certificate Abuse',
                'mitre': [{'id': 'T1557', 'name': 'Adversary-in-the-Middle'},
                          {'id': 'T1649', 'name': 'Steal or Forge Authentication Certificates'}]},
 'shadow_credentials_present': {'severity': 'high',
                                'title': 'Shadow Credentials (msDS-KeyCredentialLink) Present',
                                'mitre': [{'id': 'T1098',
                                           'name': 'Account Manipulation'}]},
 'mssql_bulk_operations_overprivilege': {'severity': 'medium',
                                         'title': 'SQL Server Bulk-Operations Over-Privilege (Arbitrary File Read)',
                                         'mitre': [{'id': 'T1005',
                                                    'name': 'Data from Local System'}]},
 'krbtgt_password_age': {'severity': 'medium',
                         'title': 'krbtgt Account Password Not Rotated',
                         'mitre': []},
 'weak_password_policy': {'severity': 'medium',
                          'title': 'Weak Default Domain Password Policy',
                          'mitre': [{'id': 'T1110.003', 'name': 'Brute Force: Password Spraying'},
                                    {'id': 'T1110.002', 'name': 'Brute Force: Password Cracking'}]},
 'machine_account_quota_risk': {'severity': 'low',
                                'title': 'Machine Account Quota Allows Domain Join',
                                'mitre': []},
 'smb_v1_enabled': {'severity': 'medium',
                    'title': 'SMBv1 Protocol Enabled',
                    'mitre': [{'id': 'T1210', 'name': 'Exploitation of Remote Services'}]},
 'smb_signing_disabled': {'severity': 'medium',
                          'title': 'SMB Signing Not Required',
                          'mitre': [{'id': 'T1557.001',
                                     'name': 'LLMNR/NBT-NS Poisoning and SMB Relay'}]},
 'reversible_encryption_enabled': {'severity': 'medium',
                                   'title': 'Passwords Stored With Reversible Encryption',
                                   'mitre': [{'id': 'T1003', 'name': 'OS Credential Dumping'}]},
 'lsa_protection_disabled': {'severity': 'medium',
                             'title': 'LSASS Not Running as a Protected Process (RunAsPPL Disabled)',
                             'mitre': [{'id': 'T1003.001',
                                        'name': 'OS Credential Dumping: LSASS Memory'}]},
 'wdigest_enabled': {'severity': 'medium',
                     'title': 'WDigest Cleartext Credential Caching Enabled',
                     'mitre': [{'id': 'T1003.001',
                                'name': 'OS Credential Dumping: LSASS Memory'}]},
 'lm_hash_storage_enabled': {'severity': 'medium',
                             'title': 'LM Password Hash Storage Enabled',
                             'mitre': [{'id': 'T1003',
                                        'name': 'OS Credential Dumping'}]},
 'weak_lm_compatibility_level': {'severity': 'medium',
                                 'title': 'Weak LAN Manager Authentication Level',
                                 'mitre': [{'id': 'T1557',
                                            'name': 'Adversary-in-the-Middle'},
                                           {'id': 'T1550.002',
                                            'name': 'Use Alternate Authentication Material: '
                                                    'Pass the Hash'}]},
 'ntlm_min_session_security_weak': {'severity': 'medium',
                                    'title': 'Weak Minimum NTLM SSP Session Security',
                                    'mitre': [{'id': 'T1557',
                                               'name': 'Adversary-in-the-Middle'}]},
 'lsass_custom_ssp_allowed': {'severity': 'medium',
                              'title': 'Custom Security Support Providers Allowed in LSASS',
                              'mitre': [{'id': 'T1547.005',
                                         'name': 'Boot or Logon Autostart Execution: '
                                                 'Security Support Provider'}]},
 'rc4_only_accounts': {'severity': 'medium',
                       'title': 'RC4-Only Kerberos Accounts (No AES Support)',
                       'mitre': []},
 'credential_in_ldap_attribute': {'severity': 'high',
                                  'title': 'Credentials Stored in Directory Account Attributes',
                                  'mitre': [{'id': 'T1552',
                                             'name': 'Unsecured Credentials'}]},
 'ldap_user_description_password_leak': {'severity': 'medium',
                                         'title': 'Password Material in User Description Attributes (LDAP)',
                                         'mitre': [{'id': 'T1552',
                                                    'name': 'Unsecured Credentials'}]},
 'user_description_credential_leak': {'severity': 'medium',
                                      'title': 'Password Material in Account Description Attributes',
                                      'mitre': [{'id': 'T1552',
                                                 'name': 'Unsecured Credentials'}]},
 'ntlm_authentication_accepted': {'severity': 'medium',
                                  'title': 'Domain Controller Accepts NTLM Authentication',
                                  'mitre': [{'id': 'T1557', 'name': 'Adversary-in-the-Middle'},
                                            {'id': 'T1557.001',
                                             'name': 'Adversary-in-the-Middle: LLMNR/NBT-NS '
                                                     'Poisoning and SMB Relay'},
                                            {'id': 'T1550.002',
                                             'name': 'Use Alternate Authentication Material: Pass '
                                                     'the Hash'}]},
 'ldaps_unavailable': {'severity': 'medium',
                       'title': 'LDAPS (LDAP over TLS) Not Available on Domain Controller',
                       'mitre': [{'id': 'T1040', 'name': 'Network Sniffing'},
                                 {'id': 'T1557.001',
                                  'name': 'Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB '
                                          'Relay'}]},
 'kerberos_rc4_domain_accepted': {'severity': 'medium',
                                  'title': 'Domain Controller Accepts RC4 Kerberos Encryption',
                                  'mitre': [{'id': 'T1558.003',
                                             'name': 'Steal or Forge Kerberos Tickets: '
                                                     'Kerberoasting'},
                                            {'id': 'T1558.004',
                                             'name': 'Steal or Forge Kerberos Tickets: AS-REP '
                                                     'Roasting'}]},
 'kerberos_aes_not_forced': {'severity': 'medium',
                             'title': 'Domain Does Not Force AES Encryption for Kerberos',
                             'mitre': [{'id': 'T1558.003',
                                        'name': 'Steal or Forge Kerberos Tickets: Kerberoasting'}]},
 'ntlmv1_crack': {'severity': 'high',
                  'title': 'NTLMv1 Offline Crack to Machine Account Hash',
                  'mitre': [{'id': 'T1187', 'name': 'Forced Authentication'},
                            {'id': 'T1110', 'name': 'Brute Force'}]},
 'ntlmv1_relay_rbcd': {'severity': 'high',
                       'title': 'NTLMv1 Coerce-and-Relay to Resource-Based Constrained Delegation',
                       'mitre': [{'id': 'T1187', 'name': 'Forced Authentication'},
                                 {'id': 'T1557', 'name': 'Adversary-in-the-Middle'},
                                 {'id': 'T1134', 'name': 'Access Token Manipulation'}]},
 'ntlmv1_relay_shadowcreds': {'severity': 'high',
                              'title': 'NTLMv1 Coerce-and-Relay to Shadow Credentials',
                              'mitre': [{'id': 'T1187', 'name': 'Forced Authentication'},
                                        {'id': 'T1557', 'name': 'Adversary-in-the-Middle'},
                                        {'id': 'T1556', 'name': 'Modify Authentication Process'}]},
 'trust_tgt_delegation_enabled': {'severity': 'high',
                                  'title': 'Kerberos TGT Delegation Enabled Across a Forest Trust',
                                  'mitre': [{'id': 'T1558',
                                             'name': 'Steal or Forge Kerberos Tickets'}]},
 'trust_sid_filtering_disabled': {'severity': 'high',
                                  'title': 'SID Filtering Not Enforced on a Cross-Forest / External Trust',
                                  'mitre': [{'id': 'T1134.005',
                                             'name': 'Access Token Manipulation: SID-History Injection'}]},
 'raise_child_forest_root': {'severity': 'high',
                             'title': 'Child Domain Can Escalate to Forest Root (Intra-Forest Trust)',
                             'mitre': [{'id': 'T1134.005',
                                        'name': 'Access Token Manipulation: SID-History Injection'}]},
 'http_spn_relay_surface': {'severity': 'medium',
                            'title': 'Kerberos Web Service (HTTP SPN) Relay and Coercion Surface',
                            'mitre': [{'id': 'T1187', 'name': 'Forced Authentication'},
                                      {'id': 'T1557', 'name': 'Adversary-in-the-Middle'}]}}

#: The attack-graph relation each finding ships under, for the keys the PRO
#: catalog declares one for. A relation name is a structural join key -- it is
#: what lets affected-asset resolution correlate a finding to the graph edges
#: that carry its concrete hosts and accounts -- so it belongs in the LITE-safe
#: slice alongside severity and ATT&CK. Without it the free report resolves
#: fewer assets than the paid kit for the same scan, which is precisely the
#: drift the shared derivation layer exists to prevent.
#:
#: Most relations are also recoverable by inverting ``ATTACK_STEP_CATALOG`` on
#: ``vuln_key``; three are not (``ldapanonymousbind``, ``passwordinshare``,
#: ``gpppassword`` carry no ``vuln_key`` there), which is why this mapping is
#: carried explicitly rather than derived. Drift-guarded against the PRO catalog
#: by ``tests/unit/test_vuln_catalog_meta_drift.py``.
VULN_CATALOG_STEP_RELATIONS: dict[str, str] = {
    "kerberoast": "kerberoasting",
    "asreproast": "asreproasting",
    "timeroast": "timeroasting",
    "llmnr_nbtns_poisoning": "poisoncapturentlmv2crack",
    "smb_guest_shares": "guestsession",
    "ldap_anonymous": "ldapanonymousbind",
    "smb_share_secrets": "passwordinshare",
    "credential_in_ldap_attribute": "userdescription",
    "gpp_passwords": "gpppassword",
    "laps_readable": "readlapspassword",
    "gmsa_readable": "readgmsapassword",
    "dcsync": "dcsync",
    "rbcd_configured": "allowedtoact",
    "excessive_cross_tier_rights": "genericall",
    "adcs_esc1": "adcsesc1",
    "adcs_esc2": "adcsesc2",
    "adcs_esc3": "adcsesc3",
    "adcs_esc4": "adcsesc4",
    "adcs_esc5": "adcsesc5",
    "adcs_esc6": "adcsesc6",
    "adcs_esc7": "adcsesc7",
    "adcs_esc8": "adcsesc8",
    "adcs_esc9": "adcsesc9",
    "adcs_esc10": "adcsesc10",
    "adcs_esc11": "adcsesc11",
    "adcs_esc12": "adcsesc12",
    "adcs_esc13": "adcsesc13",
    "adcs_esc14": "adcsesc14",
    "nopac": "nopac",
    "zerologon": "zerologon",
    "printnightmare": "printnightmare",
    "ms17-010": "ms17-010",
    "dfscoerce": "dfscoerce",
    "mseven": "mseven",
    "petitpotam": "petitpotam",
    "printerbug": "printerbug",
    "unconstrained_delegation": "unconstraineddelegation",
    "constrained_delegation": "allowedtodelegate",
    "da_sessions": "hassession",
    "cross_tier_local_admin": "adminto",
    "cross_tier_remote_session": "canrdp",
    "cross_tier_sql_admin": "sqladmin",
    "cross_tier_sql_login": "sqlaccess",
    "adcs_esc15": "adcsesc15",
    "adcs_esc16": "adcsesc16",
    "adcs_esc17": "adcsesc17",
    "certighost": "certighost",
    "shadow_credentials_present": "hasshadowcredentials",
}

#: The family each finding is filed under, as the catalog words it. One line of
#: client-visible text per finding, shown under its title on the card of every
#: report, so it belongs in the LITE-safe slice beside the title: without it the
#: free report reads the value the SCAN stored (always English) while the paid
#: report reads the translated catalog, and the same scan renders two different
#: categories. Read it through :func:`vuln_category`, never from the artifact.
#: Drift-guarded against the PRO catalog by
#: ``tests/unit/test_vuln_catalog_meta_drift.py``.
VULN_CATALOG_CATEGORIES: dict[str, str] = {
    "adcs_esc1": "ADCS",
    "adcs_esc10": "ADCS",
    "adcs_esc11": "ADCS",
    "adcs_esc12": "ADCS",
    "adcs_esc13": "ADCS",
    "adcs_esc14": "ADCS",
    "adcs_esc15": "ADCS",
    "adcs_esc16": "ADCS",
    "adcs_esc17": "ADCS",
    "adcs_esc2": "ADCS",
    "adcs_esc3": "ADCS",
    "adcs_esc4": "ADCS",
    "adcs_esc5": "ADCS",
    "adcs_esc6": "ADCS",
    "adcs_esc7": "ADCS",
    "adcs_esc8": "ADCS",
    "adcs_esc9": "ADCS",
    "adcs_orphaned_ca": "ADCS",
    "adcs_unpublished_template_write_acl": "ADCS",
    "adcs_orphaned_ca_ntauth": "ADCS",
    "asreproast": "Kerberos",
    "certighost": "ADCS",
    "constrained_delegation": "Delegation",
    "credential_in_ldap_attribute": "Credential Exposure",
    "da_sessions": "Privilege",
    "dcsync": "Active Directory",
    "dfscoerce": "Coercion",
    "duplicate_computer_dns": "Asset Hygiene",
    "excessive_cross_tier_rights": "Permissions",
    "gpo_latent_control": "Permissions",
    "gmsa_readable": "GMSA",
    "gpp_autologin": "GPP",
    "gpp_passwords": "GPP",
    "http_spn_relay_surface": "Kerberos",
    "kerberoast": "Kerberos",
    "kerberos_aes_not_forced": "Kerberos Security",
    "kerberos_rc4_domain_accepted": "Kerberos Security",
    "krbtgt_pass": "Privilege",
    "krbtgt_password_age": "Kerberos Security",
    "laps": "Posture/Hygiene",
    "laps_readable": "LAPS",
    "ldap_anonymous": "LDAP",
    "ldap_security_posture": "LDAP",
    "ldap_user_description_password_leak": "Credential Exposure",
    "ldaps_unavailable": "LDAP",
    "lm_hash_storage_enabled": "Credential Protection",
    "lsa_protection_disabled": "Credential Protection",
    "lsass_custom_ssp_allowed": "Credential Protection",
    "machine_account_quota_risk": "Domain Configuration",
    "machine_password_rotation_disabled": "Active Directory",
    "machine_password_rotation_relaxed": "Active Directory",
    "ms17-010": "CVE",
    "mseven": "Coercion",
    "mssql_bulk_operations_overprivilege": "Excessive Privilege",
    "nopac": "CVE",
    "ntlm_authentication_accepted": "Authentication",
    "ntlm_min_session_security_weak": "Credential Protection",
    "ntlmv1_crack": "Authentication",
    "ntlmv1_enabled": "Authentication",
    "ntlmv1_relay_rbcd": "Authentication",
    "ntlmv1_relay_shadowcreds": "Authentication",
    "obsolete_computers": "Asset Hygiene",
    "password_never_expires": "Policy",
    "password_not_req": "Policy",
    "password_not_required": "Policy",
    "petitpotam": "Coercion",
    "printerbug": "Coercion",
    "printnightmare": "CVE",
    "raise_child_forest_root": "Trust",
    "rbcd_configured": "Delegation",
    "rc4_only_accounts": "Kerberos Security",
    "recovered_account_passwords": "Credential Access",
    "reversible_encryption_enabled": "Domain Configuration",
    "shadow_credentials_present": "Persistence",
    "smb_guest_shares": "SMB",
    "smb_null_domain": "SMB",
    "llmnr_nbtns_poisoning": "Network Security",
    "smb_relay_targets": "SMB",
    "smb_share_secrets": "SMB",
    "smb_signing_disabled": "Network Security",
    "smb_v1_enabled": "Network Security",
    "smbv1_enabled": "SMB",
    "stale_enabled_computers": "Asset Hygiene",
    "stale_enabled_users": "Identity Hygiene",
    "stale_passwords": "Identity Hygiene",
    "privileged_group_standing_members": "Privileged Access",
    "tier0_access_exposure": "Privileged Access",
    "cross_tier_local_admin": "Privileged Access",
    "cross_tier_remote_session": "Privileged Access",
    "cross_tier_sql_admin": "Privileged Access",
    "cross_tier_sql_login": "Privileged Access",
    "tier0_highvalue_sprawl": "Identity Hygiene",
    "timeroast": "Kerberos",
    "trust_sid_filtering_disabled": "Trust",
    "trust_tgt_delegation_enabled": "Trust",
    "unauthorized_external_tenant_replication": "Active Directory",
    "unconstrained_delegation": "Delegation",
    "user_description_credential_leak": "Credential Exposure",
    "wdigest_enabled": "Credential Protection",
    "weak_lm_compatibility_level": "Credential Protection",
    "weak_password_policy": "Domain Configuration",
    "webdav": "CVE",
    "zerologon": "CVE",
}


# ── Scan-policy declarations (docs/superpowers/specs/2026-11-04-scan-policy-
# checks-by-family-design.md § 4.4.5 and § 5.5) ──────────────────────────────
# Kept as SIBLING maps rather than new keys inside ``VULN_CATALOG_META`` entries,
# so no consumer that iterates an entry's items sees a new field. Both maps must
# cover the exact keyset (locked by tests/unit/scan_policy/test_family_total.py).

#: Family of every finding key (closed taxonomy:
#: ``adscan_core.scan_policy.families``).
FINDING_FAMILY: dict[str, str] = {
    _key: _fam
    for _fam, _keys in (
        ("kerberos_roasting", ("kerberoast", "asreproast", "timeroast")),
        ("unauthenticated", ("smb_null_domain", "smb_guest_shares", "ldap_anonymous")),
        (
            "auth_hardening",
            (
                "ldap_security_posture", "ntlmv1_enabled", "smb_relay_targets",
                "smbv1_enabled", "smb_v1_enabled", "smb_signing_disabled",
                "ntlm_authentication_accepted", "ldaps_unavailable",
                "kerberos_rc4_domain_accepted", "kerberos_aes_not_forced",
                "rc4_only_accounts", "weak_lm_compatibility_level",
                "ntlm_min_session_security_weak", "lsa_protection_disabled",
                "wdigest_enabled", "lm_hash_storage_enabled", "lsass_custom_ssp_allowed",
            ),
        ),
        (
            "coercion_relay",
            (
                "ntlmv1_relay_rbcd", "ntlmv1_relay_shadowcreds", "ntlmv1_crack",
                "llmnr_nbtns_poisoning",
                "http_spn_relay_surface", "webdav", "dfscoerce", "mseven",
                "petitpotam", "printerbug",
            ),
        ),
        (
            "hygiene",
            (
                "stale_passwords", "stale_enabled_users", "password_not_req",
                "password_not_required", "password_never_expires",
                "weak_password_policy", "reversible_encryption_enabled",
                "obsolete_computers", "stale_enabled_computers",
                "duplicate_computer_dns", "machine_password_rotation_disabled",
                "machine_password_rotation_relaxed", "laps",
                "machine_account_quota_risk", "krbtgt_password_age",
            ),
        ),
        (
            "privileged_groups",
            (
                "tier0_highvalue_sprawl", "tier0_access_exposure", "da_sessions",
                "privileged_group_standing_members",
            ),
        ),
        (
            "credentials_exposed",
            (
                "smb_share_secrets", "gpp_autologin", "gpp_passwords",
                "credential_in_ldap_attribute", "ldap_user_description_password_leak",
                "user_description_credential_leak",
            ),
        ),
        (
            "credential_dumping",
            (
                "laps_readable", "gmsa_readable", "dcsync", "krbtgt_pass",
                "shadow_credentials_present", "unauthorized_external_tenant_replication",
            ),
        ),
        ("password_attacks", ("recovered_account_passwords",)),
        (
            "delegation_trusts",
            (
                "rbcd_configured", "constrained_delegation", "unconstrained_delegation",
                "trust_tgt_delegation_enabled", "raise_child_forest_root",
                "trust_sid_filtering_disabled",
            ),
        ),
        ("acl_abuse", ("excessive_cross_tier_rights", "gpo_latent_control")),
        (
            "adcs",
            (
                "adcs_esc1", "adcs_esc2", "adcs_esc3", "adcs_esc4", "adcs_esc5",
                "adcs_orphaned_ca_ntauth", "adcs_orphaned_ca",
                "adcs_unpublished_template_write_acl", "adcs_esc6", "adcs_esc7", "adcs_esc8",
                "certighost", "adcs_esc9", "adcs_esc10", "adcs_esc11", "adcs_esc12",
                "adcs_esc13",
                "adcs_esc14", "adcs_esc15", "adcs_esc16", "adcs_esc17",
            ),
        ),
        ("cve", ("nopac", "zerologon", "printnightmare", "ms17-010")),
        ("mssql", ("mssql_bulk_operations_overprivilege", "cross_tier_sql_admin", "cross_tier_sql_login")),
        ("lateral_movement", ("cross_tier_local_admin", "cross_tier_remote_session")),
    )
    for _key in _keys
}

#: Mandatory evidence sources: always collected, so a finding that lists one is
#: never dependency-excluded by a scan policy.
EVIDENCE_MANDATORY_SOURCES: frozenset[str] = frozenset(
    {"directory", "posture_probe", "host_collection", "technique_outcome"}
)

#: What produces each finding, ANY-OF semantics. A finding is excluded by
#: dependency only when EVERY entry is a check id and every one is excluded, so a
#: finding with a second producer is never wrongly silenced. Check ids follow the
#: registry scheme (``step:`` / ``module:`` / ``probe:``). Where a producer could
#: not be pinned from the code, a mandatory source is listed so the finding stays
#: assessed (the conservative direction: no false "not assessed").
FINDING_EVIDENCE: dict[str, tuple[str, ...]] = {
    **{_key: ("directory",) for _key in FINDING_FAMILY},
    # Posture probe verdicts (domain_posture / posture_findings_emitter).
    **{
        _key: ("posture_probe",)
        for _key in (
            "ldap_security_posture", "ntlm_authentication_accepted",
            "ldaps_unavailable", "kerberos_rc4_domain_accepted",
            "kerberos_aes_not_forced", "ntlmv1_enabled",
        )
    },
    # Host collector: SMB negotiate and the admin-gated HKLM reads analysed by
    # collector/audit_analyzer.py (the registry stage always runs).
    **{
        _key: ("host_collection",)
        for _key in (
            "smb_relay_targets", "smbv1_enabled", "smb_v1_enabled",
            "smb_signing_disabled", "duplicate_computer_dns",
            "lsa_protection_disabled", "wdigest_enabled", "lm_hash_storage_enabled",
            "weak_lm_compatibility_level", "ntlm_min_session_security_weak",
            "lsass_custom_ssp_allowed",
        )
    },
    "recovered_account_passwords": ("technique_outcome",),
    "krbtgt_pass": ("technique_outcome",),
    "timeroast": ("step:timeroasting",),
    # Produced by the background poisoning module's captures, not by the step.
    "llmnr_nbtns_poisoning": ("module:poisoning",),
    "da_sessions": ("module:domain_collection.samr",),
    "mssql_bulk_operations_overprivilege": ("module:domain_collection.mssql",),
    "zerologon": ("probe:cve-2020-1472",),
    "nopac": ("probe:cve-2021-42278",),
    "printnightmare": ("probe:cve-2021-34527",),
    "ms17-010": ("probe:cve-2017-0144",),
    "webdav": ("probe:adscan-webdav-enabled",),
    "petitpotam": ("probe:adscan-coercion-petitpotam", "module:domain_analysis.ntlm_auth_type_sweep"),
    "printerbug": (
        "probe:adscan-coercion-printerbug",
        "probe:adscan-printerbug-surface",
        "module:domain_analysis.ntlm_auth_type_sweep",
    ),
    "dfscoerce": ("probe:adscan-coercion-dfscoerce", "module:domain_analysis.ntlm_auth_type_sweep"),
    "mseven": ("probe:adscan-coercion-msevencoerce", "module:domain_analysis.ntlm_auth_type_sweep"),
}

def title_tables() -> dict[str, Mapping[str, str]]:
    """Language code to its finding-title table (``vuln_catalog_meta_<suffix>``).

    Static imports inside the function, so every build carries the tables and
    importing this module stays cheap. A new language adds one line here.
    """
    from adscan_core.reporting import vuln_catalog_meta_es, vuln_catalog_meta_zh_tw  # noqa: PLC0415

    return {"es": vuln_catalog_meta_es.TITLES, "zh-TW": vuln_catalog_meta_zh_tw.TITLES}


def category_tables() -> dict[str, Mapping[str, str]]:
    """Language code to its finding-category table, keyed by the ENGLISH category.

    The category is a controlled vocabulary of a couple of dozen values shared
    by many findings, not per-finding prose, so each language translates the
    VALUE once. Drift-locked to the PRO overlays by
    ``tests/unit/i18n/test_catalog_completeness.py``, which also fails when an
    overlay words the same English category two different ways.
    """
    from adscan_core.reporting import vuln_catalog_meta_es, vuln_catalog_meta_zh_tw  # noqa: PLC0415

    return {"es": vuln_catalog_meta_es.CATEGORIES, "zh-TW": vuln_catalog_meta_zh_tw.CATEGORIES}


def vuln_title(key: str, lang: str | None = None) -> str:
    """The finding's title in ``lang`` (default: the active report language).

    Falls back to the English title and records the gap, like every other
    translation; an unknown key returns ``""`` so the caller keeps its own
    fallback.

    Raises:
        ValueError: ``lang`` is not a registered report language.
    """
    from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE, resolve_language_code  # noqa: PLC0415
    from adscan_core.reporting.i18n.runtime import (  # noqa: PLC0415
        active_report_language,
        record_translation_gap,
    )

    english = str((VULN_CATALOG_META.get(key) or {}).get("title") or "")
    code = active_report_language() if lang is None else resolve_language_code(lang)
    if code == SOURCE_LANGUAGE or not english:
        return english
    translated = title_tables().get(code, {}).get(key)
    if translated:
        return translated
    record_translation_gap(f"catalog:vuln_catalog_meta:{key}")
    return english


def vuln_category(key: str, lang: str | None = None) -> str:
    """The finding's category in ``lang`` (default: the active report language).

    The counterpart of :func:`vuln_title` for the family line under a finding's
    title, and the reason it exists: a scan stores the English category inside
    its artifact, so a renderer that printed the stored value showed English in
    a translated report, and the paid report (which reads the translated
    catalog) and the free one disagreed on the same scan. Both tiers read this.

    Falls back to the English category and records the gap; an unknown key
    returns ``""`` so the caller keeps its own fallback.

    Raises:
        ValueError: ``lang`` is not a registered report language.
    """
    from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE, resolve_language_code  # noqa: PLC0415
    from adscan_core.reporting.i18n.runtime import (  # noqa: PLC0415
        active_report_language,
        record_translation_gap,
    )

    english = VULN_CATALOG_CATEGORIES.get(key, "")
    code = active_report_language() if lang is None else resolve_language_code(lang)
    if code == SOURCE_LANGUAGE or not english:
        return english
    translated = category_tables().get(code, {}).get(english)
    if translated:
        return translated
    record_translation_gap(f"catalog:vuln_catalog_meta:category:{english}")
    return english


__all__ = (
    "EVIDENCE_MANDATORY_SOURCES",
    "FINDING_EVIDENCE",
    "FINDING_FAMILY",
    "VULN_CATALOG_CATEGORIES",
    "VULN_CATALOG_META",
    "VULN_CATALOG_STEP_RELATIONS",
    "category_tables",
    "title_tables",
    "vuln_category",
    "vuln_title",
)
