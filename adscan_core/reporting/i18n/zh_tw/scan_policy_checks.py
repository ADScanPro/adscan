"""Traditional Chinese: scan-policy check titles and the cleanup-account sentences.

Source: ``adscan_core/reporting/scan_policy_copy.py``. A technique's own name
(``CanRDP``, ``ADCS ESC1``) is not here: it stays as written. Awaiting native
review (``review.py``).
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

_TITLES: dict[str, Message] = {
    "Directory Graph & ACLs": "目錄圖與 ACL",
    "Port Scan": "連接埠掃描",
    "Sessions & Local Admins": "工作階段與本機系統管理員",
    "Shares & Share Permissions": "共用資料夾與共用權限",
    "MSSQL Authorization": "MSSQL 授權",
    "NTLM Auth-Type Sweep": "NTLM 驗證類型掃描",
    "Credential Reuse": "認證重複使用",
    "Local Credential Reuse Across Hosts": "跨主機的本機認證重複使用",
    "Month/Season + Year": "月份或季節 + 年份",
    "Account Context + Year": "帳戶脈絡 + 年份",
    "Found Default Password": "已找到的預設密碼",
    "Service Word + Year": "服務字詞 + 年份",
    "Common Password List": "常見密碼清單",
    "GPP Autologin Search": "GPP 自動登入搜尋",
    "Readable-Share Credential Hunt": "在可讀取共用資料夾中搜尋認證",
    "Unauthenticated Attack Surface": "未經驗證的攻擊面",
    "Broadcast Name Poisoning": "廣播名稱解析毒化",
    "Writable-Share Bait Files": "可寫入共用資料夾中的誘餌檔案",
    "Network Pivot Tunnel": "網路跳板通道",
    "Kerberos-Only Constrained Delegation": "僅限 Kerberos 的限制委派",
    "Password Rotation When the Domain Requires a New Password": "網域要求新密碼時的密碼變更",
    "ADCS ESC15 Confirmation Enrollment": "ADCS ESC15 確認註冊",
    "ADCS ESC9 / ESC10 Confirmation Enrollment": "ADCS ESC9 / ESC10 確認註冊",
    "LDAPS Availability Probe": "LDAPS 可用性探測",
    "StartTLS Availability Probe": "StartTLS 可用性探測",
    "LDAP Signing Probe": "LDAP 簽署探測",
    "LDAP Channel Binding Probe": "LDAP 通道繫結探測",
    "NTLM Availability Probe": "NTLM 可用性探測",
    "Kerberos RC4 and AES-only Probe": "Kerberos RC4 與僅限 AES 探測",
    "Kerberos Salt Probe": "Kerberos Salt 探測",
    "SMB Signing Probe": "SMB 簽署探測",
    "Host Access Check for Each Credential": "以每組認證檢查主機存取",
    "Share Access Mapping for Each Credential": "以每組認證對應共用資料夾存取",
    "Password Reuse Spray for Each Credential": "以每組認證測試密碼重複使用",
    "ForceChangePassword on a user account": "對使用者帳戶執行 ForceChangePassword",
    "Shadow credentials": "Shadow Credentials",
    "Targeted Kerberoast (write an SPN)": "目標式 Kerberoast（寫入 SPN）",
    "Add members to groups": "將成員加入群組",
    "Cross-Org TGT Delegation": "跨組織 TGT 委派",
    "SeImpersonate Privilege Abuse": "濫用 SeImpersonate 權限",
    "SQL Service Token Theft": "竊取 SQL 服務權杖",
    "Child Domain Escalation": "由子網域提升權限",
    "xp_cmdshell Command Execution": "透過 xp_cmdshell 執行命令",
    "Resource-based constrained delegation (RBCD)": "以資源為基礎的限制委派（RBCD）",
    "Grant replication rights on the domain (DCSync)": "授予網域複寫權限（DCSync）",
    "OU inheritance abuse": "濫用 OU 繼承",
    "Group Policy abuse": "濫用群組原則",
    "{label} on a computer account": "對電腦帳戶執行 {label}",
    "{label} on a krbtgt account": "對 krbtgt 帳戶執行 {label}",
    "{label} on a managed service account": "對受管理的服務帳戶執行 {label}",
    "{label} on an Entra ID sync account": "對 Entra ID 同步帳戶執行 {label}",
}

_ACCOUNT_SWITCHES: dict[str, Message] = {
    "Create a local administrator on a computer that is not a domain controller": (
        "在非網域控制站的電腦上建立本機系統管理員"
    ),
    "Create a temporary account with domain-level privilege": "建立具網域層級權限的暫時帳戶",
    "Add an existing account to a protected (Tier 0) group": "將現有帳戶加入受保護（Tier 0）群組",
    "Create computer accounts": "建立電腦帳戶",
    "the policy turns it off": "原則將其關閉",
    "this policy keeps it off": "此原則維持關閉",
    "no account known before the scan can undo the change": "掃描前已知的帳戶都無法復原該變更",
    "it is on by default only when the cleanup account you supply can undo it": (
        "只有在您提供的清理帳戶能復原時才會預設開啟"
    ),
    "removing the account from the group later would leave adminCount and the protected access list on it": (
        "日後將帳戶移出群組時，帳戶上仍會留下 adminCount 與受保護的存取清單"
    ),
    '"{setting}" is off, because {reason}.': "「{setting}」已關閉，因為{reason}。",
    '"{setting}" is on because the policy turns it on.': "「{setting}」已開啟，因為原則將其開啟。",
    "A change no account can undo is listed in the report with the steps to remove it.": (
        "任何帳戶都無法復原的變更會列在報告中，並附上移除步驟。"
    ),
}

_CLEANUP_LINES: dict[str, Message] = {
    (
        "{n} attack step is on by default because the cleanup account was confirmed before the "
        "scan, without changing anything, to be able to undo its change in every domain in scope "
        "({checks})."
    ): {
        "other": (
            "{n} 個攻擊步驟預設開啟，因為掃描前已在不做任何變更的情況下，確認清理帳戶能在範圍內的"
            "每個網域復原其變更（{checks}）。"
        ),
    },
    "ADscan undoes it with that account and re-reads to confirm.": {
        "other": "ADscan 會以該帳戶復原每項變更，並重新讀取以確認。",
    },
    (
        "{n} attack step runs because the policy turns it on, although no account known before "
        "the scan can undo its change ({checks})."
    ): {
        "other": "{n} 個攻擊步驟會執行，因為原則將其開啟，雖然掃描前已知的帳戶都無法復原其變更（{checks}）。",
    },
    "A change nobody undoes is listed in the report with the steps to remove it.": (
        "無人復原的變更會列在報告中，並附上移除步驟。"
    ),
    (
        "{n} attack step that requests a certificate from your certification authority runs "
        "because a cleanup account was supplied ({checks})."
    ): {
        "other": "{n} 個向您的憑證授權單位要求憑證的攻擊步驟會執行，因為已提供清理帳戶（{checks}）。",
    },
    (
        "Before requesting one, ADscan confirms on that CA, without changing anything, that the "
        "account can revoke it, then revokes it with that account and re-reads the CA database to "
        "confirm."
    ): (
        "要求憑證前，ADscan 會在不做任何變更的情況下，於該 CA 確認此帳戶能撤銷憑證，之後以該帳戶撤銷，"
        "並重新讀取 CA 資料庫以確認。"
    ),
    "Where it cannot confirm that, the step does not run.": {
        "other": "若無法確認，這些步驟就不會執行。",
    },
    (
        "Not executed, {check} later in this route is excluded by the scan policy, so this change "
        "would lead nowhere"
    ): "未執行。掃描原則排除了此路徑後段的 {check}，因此這項變更不會有任何結果",
    (
        "Not executed, a later step in this route is excluded by the scan policy, so this change "
        "would lead nowhere"
    ): "未執行。掃描原則排除了此路徑後段的一個步驟，因此這項變更不會有任何結果",
}

_CLEANUP_DEPENDENT: dict[str, Message] = {
    " under the scan policy '{name}'": "（掃描原則 '{name}'）",
    (
        "No cleanup account is supplied for this scan, so {subject} whose change only such an "
        "account can undo does not run{under}."
    ): {"other": "此次掃描未提供清理帳戶，因此只有此類帳戶才能復原其變更的 {subject} 不會執行{under}。"},
    (
        "The cleanup account supplied was not confirmed to hold the rights that undo the change "
        "of {subject}, so it does not run{under}."
    ): {"other": "未確認所提供的清理帳戶具備復原 {subject} 變更的權限，因此這些步驟不會執行{under}。"},
    (
        "{subject} waits for the cleanup account to be confirmed. Once the directory is read, "
        "ADscan checks, without changing anything, whether the account can undo each change and "
        "runs only the steps it can."
    ): {
        "other": (
            "{subject}正在等待確認清理帳戶。讀取目錄後，ADscan 會在不做任何變更的情況下，檢查該帳戶能否"
            "復原每項變更，並只執行能復原的步驟。"
        ),
    },
    "{subject} runs{under} only when the scan has a cleanup account confirmed to undo its change.": {
        "other": "{subject}只有在掃描具備已確認能復原其變更的清理帳戶時才會執行{under}。",
    },
    "{headline} It is {names}.": {"other": "{headline}包括：{names}。"},
}

_CLEANUP_REQUIREMENTS: dict[str, Message] = {
    # A change-ledger kind (cleanup_taxonomy.KIND_DISPLAY) that had no label.
    "Scheduled task that forces a Group Policy refresh": "強制重新整理群組原則的排程工作",
    # Moved from the PRO SAR table: the shared copy asks for it too.
    "{items} or {last}": "{items} 或 {last}",
    "the right to undo it": "復原它的權限",
    "the right to undo this change": "復原此變更的權限",
    'the "{name}" permission on the certification authority that issued the certificate (it does not need to be a domain administrator)': (
        "簽發該憑證之憑證授權單位上的「{name}」權限（不必是網域系統管理員）"
    ),
    "membership of {groups} of the forest root": "樹系根網域 {groups} 的成員資格",
    "membership of {groups} in the domain where the change is made": "進行變更之網域中 {groups} 的成員資格",
    "Undoing its change needs a cleanup account with {requirement}, and none was supplied for this scan.": (
        "復原其變更需要具備{requirement}的清理帳戶，而此次掃描未提供。"
    ),
    (
        "Undoing its change needs a cleanup account with {requirement}, and the cleanup account "
        "supplied was not confirmed to hold it in {where}."
    ): {"other": "復原其變更需要具備{requirement}的清理帳戶，而未確認所提供的清理帳戶在 {where} 具備此權限。"},
    (
        "Undoing its change needs a cleanup account with {requirement}, and the cleanup account "
        "supplied was not confirmed to hold it."
    ): {"other": "復原其變更需要具備{requirement}的清理帳戶，而未確認所提供的清理帳戶具備此權限。"},
    (
        "Undoing its change needs a cleanup account with {requirement}. Whether the account supplied "
        "holds it is confirmed, without changing anything, once the directory is read."
    ): (
        "復原其變更需要具備{requirement}的清理帳戶。讀取目錄後，會在不做任何變更的情況下確認所提供的帳戶是否具備。"
    ),
    "It runs only when the scan has a cleanup account with {requirement}.": (
        "只有在掃描具備擁有{requirement}的清理帳戶時才會執行。"
    ),
}

MESSAGES: dict[str, Message] = {
    **_TITLES,
    **_ACCOUNT_SWITCHES,
    **_CLEANUP_LINES,
    **_CLEANUP_DEPENDENT,
    **_CLEANUP_REQUIREMENTS,
}
