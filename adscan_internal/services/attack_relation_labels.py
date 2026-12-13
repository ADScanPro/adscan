"""Attack-relation label vocabulary — shared by every reporting surface.

Layer 1 of the four-layer reporting split (``CLAUDE.md`` § "Dual-tier
reporting"): the label vocabulary is **shared data**, so the free report, the
paid deliverable and the web CTEM say the same words about the same edge.

Two registers, one data model (the Nomenclature Standard):

``format_relation_label``
    The TECHNICAL token, normalised — ``genericall`` becomes ``GenericAll``.
    What the CLI speaks.
``format_business_relation_label``
    The CLIENT headline — ``"Full Control of the Target Object (GenericAll)"``.
    What the report and the web speak, so a CISO never reads a bare
    BloodHound edge token as a headline.

It lives outside ``adscan_internal/pro`` because a table that translates public
BloodHound edge names into plain English is vocabulary, not product knowledge,
and the LITE image deletes the whole PRO tree — leaving the map there meant the
free report had no way to say "Replicate Directory Secrets" and fell back to
printing ``DCSync:`` at a client. ``pro.reporting.attack_path_narratives``
re-exports both functions, so every existing import keeps resolving.

The technical map is ALSO the name a client reads in the scan-policy editor,
because the check registry builds each technique's title from
``format_relation_label``. A relation with no entry there does not fail, it
renders its own identifier in the table a client reads while deciding what to
authorise against their production directory. So an entry here is client-facing
prose and is bound by the catalog rules (no offensive tool or competitor product
names, no em-dash); Microsoft feature and privilege names are welcome, because
the reader who owns the feature is the one who has to allow it.
``tests/unit/scan_policy/test_check_titles_are_named.py`` fails when a catalog
relation has no name in either map.

The business headlines are translated when read (``pgettext``, context
``technique``), so a report rendered inside ``report_language_scope`` names each
technique in its language; the web backend, which never opens a scope, reads
English. The technical tokens are technique names and stay as they are.

Standard library only, so any tier and the appliance backend can import it.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import pgettext, pgettext_noop

#: Translation context of the business headlines (a headline reads like a
#: title, and the same words can carry another sense elsewhere).
_TECHNIQUE_CONTEXT = "technique"


def _relation_key(relation: str) -> str:
    """The lookup key for a relation token, case- and underscore-insensitive.

    The same technique arrives under two token shapes: the attack-step catalog
    declares the ADscan-native relations with underscores
    (``mssql_token_theft_escalation``), while the BloodHound-derived ones and
    both label maps below are written without them. Folding the underscore out
    means one entry serves both, so a name can never be authored under a key
    the catalog's own token will not reach. That is the defect this normalizer
    exists to prevent: eight SQL Server relations carried a written name that
    nothing ever looked up, and the scan-policy editor fell through to the raw
    identifier in front of a client deciding what to authorise.
    """
    return str(relation).strip().lower().replace("_", "")


#: Technical token per relation, the register the CLI and the scan-policy
#: editor speak. Keys are matched through :func:`_relation_key`, so either
#: token shape resolves. A relation with a recognised public token keeps it
#: (``DumpSAM``, ``HasSession``); an ADscan-native technique with no public
#: token gets the terse noun phrase that names the thing
#: (``OPENROWSET Bulk File Read``). Client-facing, so the catalog prose rules
#: bind these: Microsoft feature and privilege names are welcome, offensive
#: tool and competitor product names are not.
_TECHNICAL_RELATION_LABELS: dict[str, str] = {
    "asreproasting": "ASREPRoasting",
    "kerberoasting": "Kerberoasting",
    "timeroasting": "Timeroasting",
    "adcsesc1": "ADCS ESC1",
    "adcsesc3": "ADCS ESC3",
    "adcsesc4": "ADCS ESC4",
    "adcsesc5": "ADCS ESC5",
    "adcsesc6": "ADCS ESC6",
    "adcsesc6a": "ADCS ESC6a",
    "adcsesc6b": "ADCS ESC6b",
    "adcsesc7": "ADCS ESC7",
    "adcsesc8": "ADCS ESC8",
    "adcsesc9": "ADCS ESC9",
    "adcsesc9a": "ADCS ESC9a",
    "adcsesc9b": "ADCS ESC9b",
    "adcsesc2": "ADCS ESC2",
    "adcsesc11": "ADCS ESC11",
    "adcsesc12": "ADCS ESC12",
    "adcsesc13": "ADCS ESC13",
    "adcsesc14": "ADCS ESC14",
    "adcsesc15": "ADCS ESC15",
    "adcsesc16": "ADCS ESC16",
    "adcsesc17": "ADCS ESC17",
    "adcsesc10": "ADCS ESC10",
    "adcsesc10a": "ADCS ESC10a",
    "adcsesc10b": "ADCS ESC10b",
    "certighost": "Certighost (AD CS)",
    "zerologon": "Zerologon",
    "nopac": "NoPac",
    "printnightmare": "PrintNightmare",
    "dfscoerce": "DFSCoerce",
    "petitpotam": "PetitPotam",
    "ms17-010": "MS17-010",
    # MS-EVEN is the EventLog remoting coercion; EFS coercion is PetitPotam
    # (pentester review 3, NP4).
    "mseven": "MS-EVEN (EventLog) Coercion",
    "printerbug": "PrinterBug",
    "genericall": "GenericAll",
    "genericwrite": "GenericWrite",
    "writedacl": "WriteDACL",
    "writeowner": "WriteOwner",
    "owns": "Owns",
    "forcechangepassword": "ForceChangePassword",
    "addmember": "AddMember",
    "addself": "AddSelf",
    "writespn": "WriteSPN",
    "writelogonscript": "WriteLogonScript",
    "addkeycredentiallink": "AddKeyCredentialLink",
    "readlapspassword": "ReadLAPSPassword",
    "readgmsapassword": "ReadGMSAPassword",
    "allowedtodelegate": "AllowedToDelegate",
    "unconstraineddelegation": "UnconstrainedDelegation",
    "allowedtoactonbehalfofotheridentity": "AllowedToActOnBehalfOfOtherIdentity",
    "adminto": "AdminTo",
    "canrdp": "CanRDP",
    "canpsremote": "CanPSRemote",
    "executedcom": "ExecuteDCOM",
    "dcsync": "DCSync",
    "dumplsa": "DumpLSA",
    "dumpdpapi": "DumpDPAPI",
    "dumplsass": "DumpLSASS",
    "getchanges": "GetChanges",
    "getchangesall": "GetChangesAll",
    "sqladmin": "SQLAdmin",
    "sqlaccess": "SQLAccess",
    "managerodcprp": "ManageRODCPrp",
    "writesmbpath": "WriteSmbPath",
    "memberof": "MemberOf",
    "gplink": "GPLink",
    "gpoimmediatetask": "GPOImmediateTask",
    "ldapanonymousbind": "LDAPAnonymousBind",
    "userdescription": "UserDescription",
    "passwordinshare": "PasswordInShare",
    "passwordinfile": "PasswordInFile",
    "gpppassword": "GPPPassword",
    "domainpassreuse": "Domain Pass Reuse",
    "domainpassreusesource": "Domain Pass Reuse Source",
    "localadminpassreuse": "Local Admin Pass Reuse",
    "localcredreusesource": "Local Credential Reuse Source",
    "localcredtodomainreuse": "Local Credential To Domain Reuse",
    "ntlmv1enabled": "NTLMv1 Enabled",
    "ntlmv1relayrbcd": "NTLMv1 Relay → RBCD",
    "ntlmv1relayshadowcreds": "NTLMv1 Relay → Shadow Credentials",
    "crackntlmv1": "NTLMv1 Offline Crack",
    "backupoperatorescalation": "BackupOperatorEscalation",
    "allextendedrights": "AllExtendedRights",
    "allowedtoact": "AllowedToAct",
    "blankpassword": "BlankPassword",
    "coerceandrelayntlmtoadcs": "CoerceAndRelayNTLMToADCS",
    "computerpre2k": "ComputerPre2k",
    "fullcontrolshare": "FullControlShare",
    "getchangesinfilteredset": "GetChangesInFilteredSet",
    "guestsession": "GuestSession",
    "hasshadowcredentials": "HasShadowCredentials",
    "ms17010": "MS17010",
    # SQL Server. These relations are ADscan-native and have no BloodHound
    # token, so each is named after the SQL Server or Windows feature it turns
    # on: the reader who has to decide whether to allow it is the DBA who owns
    # that feature, and the remediation line names the same knob.
    "mssql_impersonate_login": "SQL Login Impersonation",
    "mssql_linked_server_lateral": "Linked Server Execution",
    "mssql_ntlmv2_theft": "SQL Server Coerced Authentication",
    "mssql_openrowset_bulk_read": "OPENROWSET Bulk File Read",
    "mssql_seimpersonate_escalation": "SeImpersonate Privilege Abuse",
    "mssql_token_theft_escalation": "SQL Service Token Theft",
    "mssql_trustworthy_db_escalation": "Trustworthy Database Escalation",
    "xp_cmdshell": "xp_cmdshell Command Execution",
    "passwordspray": "PasswordSpray",
    "poisoncapturentlmv2crack": "PoisonCaptureNtlmv2Crack",
    "readshare": "ReadShare",
    "spnjack": "SPNJack",
    "synclapspassword": "SyncLAPSPassword",
    "useraspass": "UserAsPass",
    "writeaccountrestrictions": "WriteAccountRestrictions",
    "writeshare": "WriteShare",
    "dnsadminabuse": "DnsAdminAbuse",
    "extractrodckrbtgtsecret": "ExtractRODCKrbtgtSecret",
    "forgerodcgoldenticket": "ForgeRODCGoldenTicket",
    "kerberoskeylist": "KerberosKeyList",
    "preparerodccredentialcaching": "PrepareRODCCredentialCaching",
    "printoperatorabuse": "PrintOperatorAbuse",
    "privilegedgroupcontrol": "PrivilegedGroupControl",
    "dumpsam": "DumpSAM",
    "hassession": "HasSession",
    "scheduledtask": "ScheduledTask",
    "crossorgtgtdelegation": "Cross-Org TGT Delegation",
    "raisechild": "Child Domain Escalation",
}

#: Resolved lookup, keyed through :func:`_relation_key` so a token written with
#: underscores and one written without reach the same entry.
_TECHNICAL_LABELS_BY_KEY: dict[str, str] = {
    _relation_key(token): label for token, label in _TECHNICAL_RELATION_LABELS.items()
}


def format_relation_label(relation: str) -> str:
    """Normalize a relation label into a human-readable title."""
    if not relation:
        return "Step"
    rel = str(relation).strip()
    return _TECHNICAL_LABELS_BY_KEY.get(_relation_key(rel), rel)


# ── Business-headline map (client report + web) ─────────────────────────────
# Nomenclature Standard: "one canonical data model, two translations". The CLI
# speaks technical (raw BloodHound edge tokens); the client report and web
# dashboard speak business. Rendering a raw ``GENERICALL`` / ``DCSYNC`` /
# ``ADMINTO`` as a client HEADLINE breaks that rule — a CISO reads it as jargon.
#
# This map is the single source of truth for the BUSINESS phrase of each edge.
# ``format_business_relation_label`` pairs it with the canonical technical token
# in parentheses (e.g. "Replicate Directory Secrets (DCSync)"), so the executive
# reader gets plain-language impact while the technical reader still sees the
# exact edge. The technical ``format_relation_label`` above is NOT removed — the
# CLI keeps using it; this is the report/web translation only.
#
# Keys mirror the normalized (lowercase) relation tokens of ``format_relation_label``.
_BUSINESS_RELATION_HEADLINES: dict[str, str] = {
    # Object-control edges (ACL abuse) ────────────────────────────────────
    "genericall": pgettext_noop("technique", "Full Control of the Target Object"),
    "genericwrite": pgettext_noop("technique", "Modify the Target Object"),
    "writedacl": pgettext_noop("technique", "Rewrite Object Permissions"),
    "writeowner": pgettext_noop("technique", "Seize Object Ownership"),
    "owns": pgettext_noop("technique", "Object Ownership"),
    "forcechangepassword": pgettext_noop("technique", "Reset the Account Password"),
    "addmember": pgettext_noop("technique", "Add a Member to the Group"),
    "addself": pgettext_noop("technique", "Add Self to the Group"),
    "writespn": pgettext_noop("technique", "Set a Service Principal Name"),
    "writelogonscript": pgettext_noop("technique", "Set the Account Logon Script"),
    "addkeycredentiallink": pgettext_noop("technique", "Add Shadow Credentials"),
    "readlapspassword": pgettext_noop("technique", "Read the Local Administrator Password"),
    "readgmsapassword": pgettext_noop("technique", "Read the Managed Service Account Password"),
    "allowedtodelegate": pgettext_noop("technique", "Constrained Delegation Abuse"),
    "unconstraineddelegation": pgettext_noop("technique", "Unconstrained Kerberos Delegation"),
    "allowedtoactonbehalfofotheridentity": pgettext_noop("technique", "Resource-Based Delegation Abuse"),
    # Access / lateral-movement edges ─────────────────────────────────────
    "adminto": pgettext_noop("technique", "Local Administrator Access"),
    "canrdp": pgettext_noop("technique", "Remote Desktop Access"),
    "canpsremote": pgettext_noop("technique", "Remote PowerShell Access"),
    "executedcom": pgettext_noop("technique", "Remote DCOM Execution"),
    "sqladmin": pgettext_noop("technique", "Database Administrator Access"),
    "sqlaccess": pgettext_noop("technique", "Database Session Access"),
    "writesmbpath": pgettext_noop("technique", "Write Access to a Network Share"),
    "hassession": pgettext_noop("technique", "Abuse a Logged-On User Session"),
    "mssql_linked_server_lateral": pgettext_noop("technique", "SQL Server Linked-Server Lateral Movement"),
    # Membership / structural ─────────────────────────────────────────────
    "memberof": pgettext_noop("technique", "Group Membership"),
    "gplink": pgettext_noop("technique", "Group Policy Link"),
    "gpoimmediatetask": pgettext_noop("technique", "Group Policy Code Execution"),
    "managerodcprp": pgettext_noop("technique", "Read-Only Domain Controller Replication Control"),
    # Credential access / post-exploitation ───────────────────────────────
    "dcsync": pgettext_noop("technique", "Replicate Directory Secrets"),
    "dumplsa": pgettext_noop("technique", "Extract LSA Secrets"),
    "dumpdpapi": pgettext_noop("technique", "Extract Stored Credentials"),
    "dumplsass": pgettext_noop("technique", "Extract Credentials from Memory"),
    "dumpsam": pgettext_noop("technique", "Extract Local Account Hashes"),
    "getchanges": pgettext_noop("technique", "Directory Replication Right"),
    "getchangesall": pgettext_noop("technique", "Directory Replication Right"),
    "scheduledtask": pgettext_noop("technique", "Session User Impersonation via Scheduled Task"),
    "xp_cmdshell": pgettext_noop("technique", "Command Execution on the SQL Server Host"),
    # Credential-theft roasting ───────────────────────────────────────────
    "kerberoasting": pgettext_noop("technique", "Service Account Credential Theft"),
    "asreproasting": pgettext_noop("technique", "Pre-Authentication-less Credential Theft"),
    "timeroasting": pgettext_noop("technique", "Computer Account Credential Theft"),
    # ADCS certificate-services escalation ────────────────────────────────
    "adcsesc1": pgettext_noop("technique", "Certificate Template Privilege Escalation"),
    "adcsesc2": pgettext_noop("technique", "Any-Purpose Certificate Template Abuse"),
    "adcsesc3": pgettext_noop("technique", "Certificate Request-Agent Escalation"),
    "adcsesc4": pgettext_noop("technique", "Certificate Template Takeover"),
    "adcsesc5": pgettext_noop("technique", "Certificate Infrastructure Takeover"),
    "adcsesc6": pgettext_noop("technique", "Certificate Authority Accepts Requester-Supplied Names"),
    "adcsesc6a": pgettext_noop("technique", "Certificate Authority Accepts Requester-Supplied Names"),
    "adcsesc6b": pgettext_noop("technique", "Certificate Authority Accepts Requester-Supplied Names"),
    "adcsesc7": pgettext_noop("technique", "Certificate Authority Administration Abuse"),
    "adcsesc8": pgettext_noop("technique", "Credential Relay to Web Certificate Enrollment"),
    "adcsesc9": pgettext_noop("technique", "Certificate Mapping Abuse via a Template Without the SID Extension"),
    "adcsesc9a": pgettext_noop("technique", "Certificate Mapping Abuse via a Template Without the SID Extension"),
    "adcsesc9b": pgettext_noop("technique", "Certificate Mapping Abuse via a Template Without the SID Extension"),
    "adcsesc10": pgettext_noop("technique", "Certificate Mapping Abuse via Weak Domain Controller Mapping Settings"),
    "adcsesc10a": pgettext_noop("technique", "Certificate Mapping Abuse via Weak Domain Controller Mapping Settings"),
    "adcsesc10b": pgettext_noop("technique", "Certificate Mapping Abuse via Weak Domain Controller Mapping Settings"),
    "adcsesc11": pgettext_noop("technique", "Credential Relay to RPC Certificate Enrollment"),
    "adcsesc12": pgettext_noop("technique", "Certificate Authority Key Misuse"),
    "adcsesc13": pgettext_noop("technique", "Certificate-Bound Group Escalation"),
    "adcsesc14": pgettext_noop("technique", "Certificate Mapping Abuse via a Weak Explicit Mapping"),
    "adcsesc15": pgettext_noop("technique", "Certificate Application-Policy Abuse"),
    "adcsesc16": pgettext_noop("technique", "Certificate Mapping Abuse via a CA Without the SID Extension"),
    "adcsesc17": pgettext_noop("technique", "Server Authentication Certificate Abuse"),
    "certighost": pgettext_noop("technique", "Certificate Authority Domain Controller Impersonation"),
    # Named CVEs / coercion ───────────────────────────────────────────────
    "zerologon": pgettext_noop("technique", "Domain Controller Takeover"),
    "nopac": pgettext_noop("technique", "Kerberos Privilege Escalation"),
    "printnightmare": pgettext_noop("technique", "Remote Code Execution via Print Spooler"),
    "dfscoerce": pgettext_noop("technique", "Authentication Coercion"),
    "petitpotam": pgettext_noop("technique", "Authentication Coercion"),
    "printerbug": pgettext_noop("technique", "Authentication Coercion"),
    "mseven": pgettext_noop("technique", "Authentication Coercion"),
    "ms17-010": pgettext_noop("technique", "Remote Code Execution via SMBv1"),
    # Findings / credential exposure ──────────────────────────────────────
    "ldapanonymousbind": pgettext_noop("technique", "Anonymous Directory Access"),
    "userdescription": pgettext_noop("technique", "Credentials in an Account Description"),
    "passwordinshare": pgettext_noop("technique", "Credentials in a Network Share"),
    "passwordinfile": pgettext_noop("technique", "Credentials in a File"),
    "gpppassword": pgettext_noop("technique", "Password in Group Policy Preferences"),
    "domainpassreuse": pgettext_noop("technique", "Domain Password Reuse"),
    "domainpassreusesource": pgettext_noop("technique", "Domain Password Reuse Source"),
    "localadminpassreuse": pgettext_noop("technique", "Local Administrator Password Reuse"),
    "localcredreusesource": pgettext_noop("technique", "Local Credential Reuse Source"),
    "localcredtodomainreuse": pgettext_noop("technique", "Local-to-Domain Credential Reuse"),
    "ntlmv1enabled": pgettext_noop("technique", "Legacy NTLMv1 Authentication Allowed"),
    "ntlmv1relayrbcd": pgettext_noop("technique", "Credential Relay to Delegation"),
    "ntlmv1relayshadowcreds": pgettext_noop("technique", "Credential Relay to Shadow Credentials"),
    "crackntlmv1": pgettext_noop("technique", "Offline NTLMv1 Credential Recovery"),
    # Trust abuse ──────────────────────────────────────────────────────────
    "crossorgtgtdelegation": pgettext_noop("technique", "Cross-Forest Kerberos Ticket Delegation"),
    "raisechild": pgettext_noop("technique", "Child-to-Forest-Root Escalation"),
    # Backup-privilege escalation ─────────────────────────────────────────
    "backupoperatorescalation": pgettext_noop("technique", "Backup Operators Escalation to Domain Secrets"),
    # Additional object-control / ACL edges ───────────────────────────────
    "allextendedrights": pgettext_noop("technique", "Full Extended-Rights Control of the Target Object"),
    "allowedtoact": pgettext_noop("technique", "Resource-Based Constrained Delegation Abuse"),
    "getchangesinfilteredset": pgettext_noop("technique", "Directory Replication Right"),
    "hasshadowcredentials": pgettext_noop("technique", "Shadow Credential Authentication Key"),
    "writeaccountrestrictions": pgettext_noop("technique", "Modify Delegation Settings via Account Restrictions"),
    # Share access ─────────────────────────────────────────────────────────
    "readshare": pgettext_noop("technique", "Read Access to a Network Share"),
    "writeshare": pgettext_noop("technique", "Write Access to a Network Share"),
    "fullcontrolshare": pgettext_noop("technique", "Full Control of a Network Share"),
    "guestsession": pgettext_noop("technique", "Anonymous Guest Session Access"),
    # Credential-recovery / weak-secret findings ──────────────────────────
    "blankpassword": pgettext_noop("technique", "Authentication with a Blank Password"),
    "computerpre2k": pgettext_noop("technique", "Legacy Pre-Windows-2000 Computer Password"),
    "useraspass": pgettext_noop("technique", "Username Used as the Account Password"),
    "passwordspray": pgettext_noop("technique", "Password Spraying Across Many Accounts"),
    "poisoncapturentlmv2crack": pgettext_noop("technique", "Network Authentication Poisoning and Credential Recovery"),
    "synclapspassword": pgettext_noop("technique", "Replicate the Local Administrator Password"),
    "spnjack": pgettext_noop("technique", "Service Principal Name Hijack for Delegation Abuse"),
    # Named CVEs / coercion ────────────────────────────────────────────────
    "ms17010": pgettext_noop("technique", "Remote Code Execution via SMBv1"),
    "coerceandrelayntlmtoadcs": pgettext_noop("technique", "Certificate Enrollment via Coerced Authentication Relay"),
    # Privileged-group escalation ──────────────────────────────────────────
    "dnsadminabuse": pgettext_noop("technique", "DNS Administrators Escalation to Domain Controller Compromise"),
    "printoperatorabuse": pgettext_noop("technique", "Print Operators Escalation to Domain Controller Compromise"),
    "privilegedgroupcontrol": pgettext_noop("technique", "Control of a Privileged Group"),
    # RODC credential-theft chain ──────────────────────────────────────────
    "preparerodccredentialcaching": pgettext_noop("technique", "Read-Only Domain Controller Credential Caching Setup"),
    "extractrodckrbtgtsecret": pgettext_noop("technique", "Read-Only Domain Controller Credential Extraction"),
    "forgerodcgoldenticket": pgettext_noop("technique", "Forged Golden Ticket via a Read-Only Domain Controller"),
    "kerberoskeylist": pgettext_noop("technique", "Kerberos Key List Credential Recovery"),
    # MSSQL escalation / lateral movement ──────────────────────────────────
    "mssql_impersonate_login": pgettext_noop("technique", "SQL Login Impersonation Escalation"),
    "mssql_trustworthy_db_escalation": pgettext_noop("technique", "Privilege Escalation via a Trusted SQL Database"),
    "mssql_ntlmv2_theft": pgettext_noop("technique", "Credential Theft via SQL Server-Coerced Authentication"),
    "mssql_seimpersonate_escalation": pgettext_noop("technique", "Privilege Escalation to SYSTEM via SQL Service Impersonation"),
    "mssql_token_theft_escalation": pgettext_noop("technique", "Privilege Escalation to SYSTEM via SQL Session Token Theft"),
    "mssql_openrowset_bulk_read": pgettext_noop("technique", "Arbitrary File Read via the SQL Server"),
}

#: Resolved lookup, keyed exactly like the technical one above.
_BUSINESS_HEADLINES_BY_KEY: dict[str, str] = {
    _relation_key(token): phrase for token, phrase in _BUSINESS_RELATION_HEADLINES.items()
}

#: Relations whose technical token is a RECOGNISED, client-lookupable technique
#: identifier, so the business headline keeps it in parentheses (the executive
#: reads the phrase, the engineer verifies the exact edge). "Recognised" means a
#: reader can search the token and find documentation for it: a standard
#: BloodHound edge primitive, a named technique (the roasting family, DCSync), a
#: named CVE or coercion method, or an ADCS ESC identifier.
#:
#: Every OTHER relation drops the parenthetical and renders the business phrase
#: alone. Its technical token is an ADscan-coined relation name, an action verb
#: or a finding descriptor (``DumpLSA``, ``GPOImmediateTask``, ``UserDescription``,
#: ``PoisonCaptureNtlmv2Crack``) a client cannot look up, so appending it to a
#: client headline is jargon noise, not the verification aid the parenthetical
#: exists to be. Keyed through :func:`_relation_key`, so either token shape
#: resolves. Locked by ``tests/unit/test_business_relation_headlines.py``.
_RECOGNISED_TECHNIQUE_KEYS: frozenset[str] = frozenset(
    _relation_key(token)
    for token in (
        # Named roasting techniques + DCSync.
        "kerberoasting",
        "asreproasting",
        "timeroasting",
        "dcsync",
        # ADCS ESC series (every variant).
        "adcsesc1",
        "adcsesc2",
        "adcsesc3",
        "adcsesc4",
        "adcsesc5",
        "adcsesc6",
        "adcsesc6a",
        "adcsesc6b",
        "adcsesc7",
        "adcsesc8",
        "adcsesc9",
        "adcsesc9a",
        "adcsesc9b",
        "adcsesc10",
        "adcsesc10a",
        "adcsesc10b",
        "adcsesc11",
        "adcsesc12",
        "adcsesc13",
        "adcsesc14",
        "adcsesc15",
        "adcsesc16",
        "adcsesc17",
        # Named CVEs / coercion methods.
        "zerologon",
        "nopac",
        "printnightmare",
        "dfscoerce",
        "petitpotam",
        "printerbug",
        "mseven",
        "ms17-010",
        "ms17010",
        # BloodHound standard edge primitives (ACL / access / membership /
        # replication): the exact identifiers a technical reader verifies.
        "genericall",
        "genericwrite",
        "writedacl",
        "writeowner",
        "owns",
        "forcechangepassword",
        "addmember",
        "addself",
        "writespn",
        "addkeycredentiallink",
        "readlapspassword",
        "readgmsapassword",
        "synclapspassword",
        "allowedtodelegate",
        "unconstraineddelegation",
        "allowedtoactonbehalfofotheridentity",
        "allowedtoact",
        "writeaccountrestrictions",
        "allextendedrights",
        "adminto",
        "canrdp",
        "canpsremote",
        "executedcom",
        "sqladmin",
        "sqlaccess",
        "hassession",
        "memberof",
        "gplink",
        "getchanges",
        "getchangesall",
        "getchangesinfilteredset",
    )
)


def relation_token_is_recognised(relation: str) -> bool:
    """Whether a relation's technical token is kept in a client headline.

    ``True`` when the token is a recognised, lookupable technique identifier
    (:data:`_RECOGNISED_TECHNIQUE_KEYS`); ``False`` for an ADscan-coined relation
    name a client cannot search for, which drops the parenthetical.
    """
    return bool(relation) and _relation_key(relation) in _RECOGNISED_TECHNIQUE_KEYS


def format_business_relation_label(relation: str) -> str:
    """Business-facing headline for a relation/edge (client report + web).

    Returns ``"<business phrase> (<technical token>)"`` when the token is a
    RECOGNISED technique identifier (a BloodHound edge, a named technique, a
    named CVE, an ADCS ESC) so the executive reads the plain-language impact
    while the engineer verifies the exact edge. For an ADscan-coined relation
    token a client cannot look up (``DumpLSA``, ``GPOImmediateTask``,
    ``UserDescription``, ``PoisonCaptureNtlmv2Crack``), returns the business
    phrase ALONE: the token would be jargon, not a verification aid. When no
    business phrase is defined, falls back to the technical label
    (``format_relation_label``).

    This is the Nomenclature Standard's "one data model, two translations", and
    it is the report/web translation ONLY; the CLI keeps using
    ``format_relation_label``.
    """
    technical = format_relation_label(relation)
    if not relation:
        return technical
    business = _BUSINESS_HEADLINES_BY_KEY.get(_relation_key(relation))
    if not business:
        return technical
    phrase = pgettext(_TECHNIQUE_CONTEXT, business)
    if _relation_key(relation) in _RECOGNISED_TECHNIQUE_KEYS:
        return f"{phrase} ({technical})"
    return phrase


def business_relation_label_parts(relation: str) -> tuple[str, str]:
    """``(business phrase msgid, technical token)`` of a relation's client headline.

    The two halves :func:`format_business_relation_label` joins, kept apart so
    a record persisted by a scan (English) can be worded again in the report
    language: the phrase is translated with ``pgettext("technique", phrase)``
    and the token, when present, is appended as ``" (<token>)"``. The token is
    ``""`` for an ADscan-coined relation a client cannot look up. With no
    business phrase defined, the phrase is the technical label and the token
    ``""``.
    """
    technical = format_relation_label(relation)
    if not relation:
        return technical, ""
    business = _BUSINESS_HEADLINES_BY_KEY.get(_relation_key(relation))
    if not business:
        return technical, ""
    token = technical if _relation_key(relation) in _RECOGNISED_TECHNIQUE_KEYS else ""
    return business, token


def format_graph_relation_label(relation: str) -> str:
    """Short label for a relation drawn on a client attack graph (web chip).

    The graph speaks the technical register (``GenericAll``, ``DCSync``,
    ``ADCS ESC1``) because that is what an engineer verifies against. That holds
    for a RECOGNISED technique identifier only. An ADscan-coined token a client
    cannot look up (``BackupOperatorEscalation``, ``DumpLSA``) would be raw
    jargon on the chip, so it takes its business phrase instead, the same rule
    :func:`format_business_relation_label` applies to the parenthetical. Falls
    back to :func:`format_relation_label` when no business phrase is defined.
    """
    technical = format_relation_label(relation)
    if not relation or _relation_key(relation) in _RECOGNISED_TECHNIQUE_KEYS:
        return technical
    business = _BUSINESS_HEADLINES_BY_KEY.get(_relation_key(relation))
    if not business:
        return technical
    return pgettext(_TECHNIQUE_CONTEXT, business)


def business_relation_phrase(relation: str) -> str:
    """Plain-language phrase for a relation, with no parenthetical token.

    Like :func:`format_business_relation_label` but returns ONLY the business
    headline (``"Credentials in a Network Share"``) without the trailing
    ``"(<Token>)"``. Intended for flowing prose — a narrative sentence that
    lists several techniques reads cleanly without a CamelCase slug or a
    parenthetical on each item. When no business phrase is defined, falls back
    to the normalized technical label (``format_relation_label``), which is
    still title-cased and never a raw lowercase slug.
    """
    if not relation:
        return format_relation_label(relation)
    business = _BUSINESS_HEADLINES_BY_KEY.get(_relation_key(relation))
    if business:
        return pgettext(_TECHNIQUE_CONTEXT, business)
    return format_relation_label(relation)


#: A relation whose meaning CHANGES when its target is a domain controller. A
#: domain controller has no local accounts database: "local administrator" on
#: it is membership of the domain's built-in Administrators group, which
#: administers every domain controller of the domain. Naming that step "Local
#: Administrator Access" understates it to a reader who knows the difference.
_DOMAIN_CONTROLLER_HEADLINES: dict[str, str] = {
    "adminto": pgettext_noop("technique", "Built-in Administrators Membership"),
}


def business_relation_phrase_for_target(relation: str, *, target_is_domain_controller: bool) -> str:
    """:func:`business_relation_phrase`, worded for what the step lands on.

    Identical to it except for the relations in
    :data:`_DOMAIN_CONTROLLER_HEADLINES` when the target is a domain controller.
    """
    if target_is_domain_controller and relation:
        headline = _DOMAIN_CONTROLLER_HEADLINES.get(_relation_key(relation))
        if headline:
            return pgettext(_TECHNIQUE_CONTEXT, headline)
    return business_relation_phrase(relation)


__all__ = [
    "business_relation_label_parts",
    "business_relation_phrase",
    "business_relation_phrase_for_target",
    "format_business_relation_label",
    "format_relation_label",
    "relation_token_is_recognised",
]
