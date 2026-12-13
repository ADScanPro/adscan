"""Traditional Chinese (zh-TW) glossary: one product, one vocabulary, every term sourced.

Maps an English product term to the Traditional Chinese every translation
uses, the variants it must not use, and where the term comes from. Guard 7
(``tests/unit/i18n/test_glossary.py``) fails on a rejected variant anywhere in a
shipped zh-TW message or catalog overlay; ``tests/unit/i18n/test_zh_tw.py``
fails on a term without a source.

Who reads it
------------
A Taiwanese public-sector security team: the administrator who runs the fix
in a Traditional Chinese Windows console, and the manager who answers to the
Cyber Security Management Act. So the order of authority is:

1. **Microsoft's own Traditional Chinese** for every Windows and Active
   Directory concept (``MS-TERM``): what the administrator reads in the
   console and in Microsoft Learn. Checked against the Microsoft Terminology
   Collection export, Taiwan usage (``geographicalUsage`` TWN). Microsoft
   Learn pages are not used as the authority on their own: several are now
   machine translated and drift from the terminology (``群組政策`` for Group
   Policy, ``安全組`` for security group), and those drifts are rejected below.
2. **The wording of Taiwan's regulations** for the concepts the law names
   (``TW-CSMA``, ``TW-LEVEL``): 弱點 (vulnerability), 修補 and 緩解措施
   (remediation and mitigation), 滲透測試, 資通安全健診, 目錄服務系統 (the
   directory service, Active Directory, as the annexes call it), 政府組態基準.
   A client reads its obligations in these words, so a report uses them.
3. **Microsoft's security products in Traditional Chinese** for the attack
   vocabulary the terminology does not carry (``MS-XM``: 攻擊路徑, 瓶頸點;
   ``MS-MDI``: 橫向移動).
4. **ADscan's decision** (``ADSCAN``) where no authority above names the
   concept. Each such entry says why, and the review packet
   (``docs/superpowers/specs/2026-11-18-zh-tw-review-packet.md``) asks the
   native reviewer to confirm it.

What stays in English, exactly as in Spanish
--------------------------------------------
Active Directory object names as the client's directory returns them
(``Domain Admins``), commands, cmdlets, attribute names, LDAP filters, registry
paths, event IDs, file paths, placeholder tokens, product names (Active
Directory, Windows Hello 企業版 keeps "Windows Hello"), MITRE ATT&CK names and
ids, CVE ids, and the technique names the field uses untranslated
(Kerberoasting, AS-REP roasting, DCSync, Shadow Credentials, Golden Ticket,
ESC1 to ESC16, NTLM, LDAP, SMB). ``Tier 0``, ``Tier 1`` and ``Tier 2`` stay in
English as the model's name (Microsoft's own zh-TW writes 第 0 層; one report
says one or the other, never both, and ADscan's labels are "Tier 0").

Rules a mechanical check cannot see
-----------------------------------
* 認證 is a credential (MS-TERM) and 憑證 a certificate (MS-TERM). They are
  different things in every sentence; never 憑據 (mainland usage).
* 弱點 is an actual vulnerability; a finding (發現事項) is anything the
  assessment observed, a weakness or not.
* 修補 removes the weakness; 緩解措施 reduces the risk without removing it
  (both TW-LEVEL, annex 1: 「知悉資通安全弱點時，應適時修補或採行緩解措施」).
* 範圍 is the engagement scope; 可達範圍 is how far a compromise reaches.
* Register: formal written Chinese (書面語), 您 never 你, an instruction as
  「請...」 or a plain imperative, no exclamation, no rhetorical question.
* Spacing and punctuation follow MS-STYLE § 4.2.10 and are checked
  mechanically (``languages.TRADITIONAL_CHINESE.style``).
"""

from __future__ import annotations

from adscan_core.reporting.i18n.glossary import GlossaryTerm

#: Every source a term cites, by key.
SOURCES: dict[str, str] = {
    "MS-TERM": (
        "Microsoft Terminology Collection, Chinese (Traditional) export, entries marked for Taiwan "
        "(geographicalUsage TWN), file MicrosoftTermCollection.zip dated 2024-11-06, "
        "https://learn.microsoft.com/globalization/reference/microsoft-terminology"
    ),
    "MS-STYLE": (
        "Microsoft, Chinese (Traditional) Localization Style Guide, § 4.2.6 Punctuation and "
        "§ 4.2.10 Spacing, https://aka.ms/chinese-traditional-styleguide"
    ),
    "MS-XM": (
        "Microsoft Learn (zh-TW), 在 Microsoft 安全性 Exposure Management 中處理攻擊路徑, "
        "https://learn.microsoft.com/zh-tw/security-exposure-management/work-attack-paths-overview"
    ),
    "MS-MDI": (
        "Microsoft Learn (zh-TW), Microsoft Defender for Identity security alerts (橫向移動), "
        "https://learn.microsoft.com/zh-tw/defender-for-identity/lateral-movement-alerts"
    ),
    "MS-PAM": (
        "Microsoft Learn (zh-TW), 保護特權存取的企業存取模型 (控制平面, 管理平面, 第 0 層), "
        "https://learn.microsoft.com/zh-tw/security/privileged-access-workstations/privileged-access-access-model"
    ),
    "MS-LDAP": (
        "Microsoft Learn (zh-TW), 如何啟用 LDAP 簽署 (LDAP 通道繫結和 LDAP 簽署), "
        "https://learn.microsoft.com/zh-tw/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server"
    ),
    "MS-GMSA": (
        "Microsoft Learn (zh-TW), 群組受管理的服務帳戶概觀, "
        "https://learn.microsoft.com/zh-tw/windows-server/identity/ad-ds/manage/group-managed-service-accounts/"
        "group-managed-service-accounts/group-managed-service-accounts-overview"
    ),
    "TW-CSMA": "資通安全管理法 (全國法規資料庫 pcode A0030297), https://law.moj.gov.tw/LawClass/LawAll.aspx?pcode=A0030297",
    "TW-LEVEL": (
        "資通安全責任等級分級辦法, 第十一條附表一至附表十 (全國法規資料庫 pcode A0030304), "
        "https://law.moj.gov.tw/LawClass/LawAll.aspx?pcode=A0030304"
    ),
    "ADSCAN": "ADscan's decision where no authority above names the concept; confirmed by the native review",
}

TERMS: dict[str, GlossaryTerm] = {
    # ── ADscan vocabulary ────────────────────────────────────────────────────
    "attack path": GlossaryTerm("攻擊路徑", ("攻擊途徑", "attack path"), "MS-XM"),
    "route (of an attack)": GlossaryTerm("路徑", ("途徑",), "MS-XM; the same word as 攻擊路徑, its short form"),
    "avenue (of attack)": GlossaryTerm("攻擊管道", (), "ADSCAN: one way in, distinct from a route (路徑)"),
    "escalation-capable (Tier 0 group)": GlossaryTerm("具權限提升能力", (), "MS-TERM (privilege escalation: 權限提升)"),
    "step (of a route)": GlossaryTerm("步驟", (), "MS-TERM (step: 步驟)"),
    "finding": GlossaryTerm(
        "發現事項",
        ("發現項目", "finding", "findings"),
        "ADSCAN: the noun Taiwanese audit and health-check reports use for an observed item",
    ),
    "validated / proven": GlossaryTerm("已驗證", (), "MS-TERM (validate: 驗證)"),
    "domain compromise": GlossaryTerm(
        "網域入侵", ("網域淪陷", "攻陷網域", "失陷"), "MS-TERM (compromised: 遭入侵; domain: 網域)"
    ),
    "full domain compromise": GlossaryTerm("完整網域入侵", (), "MS-TERM (compromised: 遭入侵)"),
    "foothold": GlossaryTerm("立足點", ("據點",), "ADSCAN: the term Taiwanese red-team writing uses"),
    "stepping stone": GlossaryTerm("跳板", (), "ADSCAN: the term Taiwanese practitioners use"),
    "choke point": GlossaryTerm("瓶頸點", ("咽喉點", "阻塞點", "choke point"), "MS-XM"),
    "remediation / to remediate": GlossaryTerm("修補", ("修復", "補救"), "TW-LEVEL, annex 1 (修補或採行緩解措施)"),
    "mitigation": GlossaryTerm("緩解措施", ("減緩措施", "風險降低"), "TW-LEVEL, annex 1 (緩解措施)"),
    "hardening": GlossaryTerm(
        "強化", ("加固", "hardening"), "ADSCAN: 系統強化, the Taiwanese term; 加固 is mainland usage"
    ),
    "assessment / engagement": GlossaryTerm("評估", ("評量", "測評"), "ADSCAN: 資安評估, Taiwanese usage"),
    "scope (of the engagement)": GlossaryTerm("範圍", (), "MS-TERM (scope: 範圍)"),
    "compromise reach": GlossaryTerm("可達範圍", (), "ADSCAN: the second axis of the nomenclature standard"),
    "exposure": GlossaryTerm("暴露風險", ("曝露", "曝光"), "MS-TERM (exposure: 暴露風險)"),
    "rollback / revert": GlossaryTerm("復原", ("回滾", "回退"), "MS-TERM (rollback: 復原)"),
    "cleanup": GlossaryTerm("清理", (), "ADSCAN: the environment-change cleanup"),
    "telemetry": GlossaryTerm("遙測", ("錄製", "側錄"), "MS-TERM (telemetry: 遙測)"),
    "Tier 0": GlossaryTerm("Tier 0", ("第 0 層", "零層"), "ADSCAN: the model's name; MS-PAM writes 第 0 層"),
    "Tier 1": GlossaryTerm("Tier 1", ("第 1 層",), "ADSCAN: as Tier 0"),
    "Tier 2": GlossaryTerm("Tier 2", ("第 2 層",), "ADSCAN: as Tier 0"),
    "identity control plane": GlossaryTerm("身分識別控制平面", (), "MS-PAM (控制平面); MS-TERM (identity: 身分識別)"),
    "control plane / management plane / data plane": GlossaryTerm(
        "控制平面 / 管理平面 / 資料平面", ("數據平面",), "MS-TERM; MS-PAM"
    ),
    "severity": GlossaryTerm("嚴重性", ("嚴重程度",), "MS-TERM (severity: 嚴重性)"),
    "severity: Critical": GlossaryTerm("重大", ("危急", "「嚴重」"), "ADSCAN: the label Defender writes for its top band"),
    "severity: High": GlossaryTerm("高", (), "MS-TERM (high: 高)"),
    "severity: Medium": GlossaryTerm("中", (), "MS-TERM (medium: 中)"),
    "severity: Low": GlossaryTerm("低", (), "MS-TERM (low: 低)"),
    "severity: Informational": GlossaryTerm("資訊", (), "ADSCAN: Defender's informational band"),
    "executed (step)": GlossaryTerm("已執行", (), "MS-TERM (execute: 執行)"),
    "partially validated": GlossaryTerm("部分驗證", (), "ADSCAN: status vocabulary"),
    "attempted": GlossaryTerm("已嘗試", (), "ADSCAN: status vocabulary"),
    "mapped, not executed / theoretical": GlossaryTerm("已對應，未執行", (), "ADSCAN: status vocabulary"),
    "not executed for safety": GlossaryTerm("基於安全未執行", (), "ADSCAN: status vocabulary"),
    "closed by configuration": GlossaryTerm("已由設定關閉", (), "ADSCAN: status vocabulary; MS-TERM (configuration: 設定)"),
    "not assessed": GlossaryTerm("未評估", (), "ADSCAN: compliance state"),
    "conformant / non-conformant": GlossaryTerm("符合 / 不符合", (), "ADSCAN: compliance state"),
    "compliance": GlossaryTerm("合規性", ("法遵",), "MS-TERM (compliance: 合規性)"),
    "control (security)": GlossaryTerm("控制措施", (), "MS-TERM (control: 控制措施); TW-LEVEL annex 10"),
    "audit": GlossaryTerm("稽核", ("審計",), "MS-TERM (audit: 稽核); TW-CSMA"),
    "evidence": GlossaryTerm("證據", (), "MS-TERM (evidence: 證據)"),
    "recommendation": GlossaryTerm("建議", ("推薦",), "MS-TERM (recommendation: 建議)"),
    "report": GlossaryTerm("報告", (), "MS-TERM (report: 報告)"),
    "penetration test": GlossaryTerm("滲透測試", ("滲透測驗",), "TW-LEVEL, annex 1; MS-TERM"),
    "vulnerability": GlossaryTerm("弱點", ("漏洞",), "MS-TERM (vulnerability: 弱點); TW-LEVEL (弱點掃描, 弱點管理)"),
    "threat": GlossaryTerm("威脅", (), "MS-TERM"),
    "risk": GlossaryTerm("風險", (), "MS-TERM"),
    "attacker": GlossaryTerm("攻擊者", ("駭客",), "MS-TERM"),
    "attack surface": GlossaryTerm("受攻擊面", ("暴露面",), "MS-TERM (attack surface: 受攻擊面)"),
    "kill chain": GlossaryTerm("攻擊鏈", (), "MS-TERM"),
    "detection": GlossaryTerm("偵測", ("檢出",), "MS-TERM; TW-LEVEL (端點偵測及應變機制)"),
    "endpoint": GlossaryTerm("端點", (), "MS-TERM; TW-LEVEL (端點偵測及應變機制)"),
    "security baseline": GlossaryTerm("安全性基準", (), "MS-TERM; TW-LEVEL names the government one 政府組態基準"),
    "security posture": GlossaryTerm("安全性態勢", (), "MS-TERM"),
    "asset": GlossaryTerm("資產", (), "MS-TERM"),
    "Security Assessment Report": GlossaryTerm("安全評估報告", (), "ADSCAN: document title"),
    "Exposure Report (LITE)": GlossaryTerm("暴露風險報告", (), "ADSCAN: document title; MS-TERM (exposure)"),
    "Progress Report": GlossaryTerm("進度報告", (), "ADSCAN: document title; MS-TERM (progress: 進度)"),
    "AD Hardening Playbook": GlossaryTerm("AD 強化手冊", (), "ADSCAN: document title; MS-TERM (playbook: 劇本 is a game term)"),
    "AD Control Coverage Report": GlossaryTerm("AD 控制措施涵蓋範圍報告", (), "ADSCAN: document title; MS-TERM (control: 控制措施, coverage: 涵蓋範圍)"),
    # ── Windows and Active Directory (Microsoft's Traditional Chinese) ─────────
    "Active Directory Domain Services (AD DS)": GlossaryTerm("Active Directory 網域服務", (), "MS-TERM"),
    "Active Directory Certificate Services (AD CS)": GlossaryTerm("Active Directory 憑證服務", (), "MS-TERM"),
    "directory service (as the regulations name AD)": GlossaryTerm("目錄服務系統", (), "TW-LEVEL, annex 1"),
    "domain": GlossaryTerm("網域", (), "MS-TERM"),
    "domain controller": GlossaryTerm("網域控制站", ("網域控制器", "域控制器"), "MS-TERM"),
    "read-only domain controller (RODC)": GlossaryTerm("唯讀網域控制站", (), "MS-TERM"),
    "forest": GlossaryTerm("樹系", ("森林",), "MS-TERM"),
    "trust": GlossaryTerm("信任", (), "MS-TERM"),
    "organizational unit": GlossaryTerm("組織單位", ("組織單元",), "MS-TERM"),
    "Group Policy": GlossaryTerm("群組原則", ("群組政策", "組策略"), "MS-TERM"),
    "Group Policy Object (GPO)": GlossaryTerm("群組原則物件", (), "MS-TERM"),
    "Certification Authority (CA)": GlossaryTerm("憑證授權單位", ("憑證頒發機構", "證書頒發機構"), "MS-TERM"),
    "certificate": GlossaryTerm("憑證", ("證書",), "MS-TERM"),
    "certificate template": GlossaryTerm("憑證範本", ("憑證模板",), "MS-TERM"),
    "enrollment": GlossaryTerm("註冊", (), "MS-TERM (enrollment: 憑證註冊, 註冊)"),
    "certificate request": GlossaryTerm("憑證要求", ("憑證請求",), "MS-TERM"),
    "certificate revocation list (CRL)": GlossaryTerm("憑證撤銷清單", (), "MS-TERM"),
    "revoke": GlossaryTerm("撤銷", ("吊銷",), "MS-TERM"),
    "group Managed Service Account (gMSA)": GlossaryTerm("群組受管理的服務帳戶", (), "MS-GMSA"),
    "service account": GlossaryTerm("服務帳戶", (), "MS-TERM"),
    "user account": GlossaryTerm(
        "使用者帳戶",
        ("用戶",),
        "MS-TERM; the regulations write 帳號, Microsoft's console 帳戶",
        allowed_in=("用戶端", "租用戶"),
    ),
    "account": GlossaryTerm("帳戶", ("帳號", "賬戶", "賬號"), "MS-TERM (user account: 使用者帳戶)"),
    "computer account": GlossaryTerm("電腦帳戶", ("機器帳戶",), "MS-TERM"),
    "security group": GlossaryTerm("安全性群組", (), "MS-TERM"),
    "built-in group": GlossaryTerm("內建群組", (), "MS-TERM"),
    "group membership": GlossaryTerm("群組成員資格", (), "MS-TERM"),
    "security principal": GlossaryTerm("安全性主體", (), "MS-TERM"),
    "service principal name (SPN)": GlossaryTerm("服務主體名稱", (), "MS-TERM"),
    "user principal name (UPN)": GlossaryTerm("使用者主體名稱", (), "MS-TERM"),
    "access control entry (ACE)": GlossaryTerm("存取控制項目", (), "MS-TERM"),
    "access control list (ACL / DACL)": GlossaryTerm("存取控制清單", ("存取控制列表", "訪問控制"), "MS-TERM"),
    "security descriptor": GlossaryTerm("安全性描述元", (), "MS-TERM"),
    "owner (of an object)": GlossaryTerm("擁有者", ("所有者",), "MS-TERM"),
    "permission / privilege / right": GlossaryTerm("權限", (), "MS-TERM"),
    "least privilege": GlossaryTerm("最小權限", (), "TW-LEVEL, annex 10"),
    "object (directory)": GlossaryTerm("物件", ("對象",), "MS-TERM"),
    "attribute": GlossaryTerm("屬性", (), "MS-TERM"),
    "replication": GlossaryTerm("複寫", (), "MS-TERM"),
    "administrator": GlossaryTerm("系統管理員", (), "MS-TERM"),
    "workstation": GlossaryTerm("工作站", (), "MS-TERM"),
    "server": GlossaryTerm("伺服器", ("服務器",), "MS-TERM"),
    "host": GlossaryTerm("主機", (), "MS-TERM"),
    "file share": GlossaryTerm("共用資料夾", ("共享",), "MS-TERM (file share: 檔案共用)"),
    "user": GlossaryTerm("使用者", ("用戶",), "MS-TERM", allowed_in=("用戶端", "租用戶")),
    "client (computer)": GlossaryTerm("用戶端", (), "MS-TERM (client: 用戶端)"),
    "tenant (Microsoft Entra)": GlossaryTerm("租用戶", (), "MS-TERM (tenant: 租用戶)"),
    "network": GlossaryTerm("網路", ("網絡",), "MS-TERM"),
    "data": GlossaryTerm("資料", ("數據",), "MS-TERM"),
    "information": GlossaryTerm("資訊", ("信息",), "MS-TERM"),
    "default": GlossaryTerm("預設", ("默認",), "MS-TERM"),
    "key (cryptographic)": GlossaryTerm("金鑰", ("密鑰",), "MS-TERM (Key Distribution Center: 金鑰發佈中心)"),
    "Key Distribution Center (KDC)": GlossaryTerm("金鑰發佈中心", (), "MS-TERM"),
    "ticket (Kerberos)": GlossaryTerm("票證", ("票據",), "MS-TERM"),
    "ticket-granting ticket (TGT)": GlossaryTerm("票證授權票證", (), "MS-TERM"),
    "service ticket": GlossaryTerm("服務票證", (), "MS-TERM"),
    "delegation": GlossaryTerm("委派", ("委託",), "MS-TERM"),
    "constrained delegation": GlossaryTerm("限制委派", (), "MS-TERM"),
    "authentication": GlossaryTerm("驗證", ("認證機制",), "MS-TERM; TW-LEVEL writes 身分驗證"),
    "credential": GlossaryTerm("認證", ("憑據", "帳密"), "MS-TERM (credentials: 認證)"),
    "password": GlossaryTerm("密碼", (), "MS-TERM"),
    "password policy": GlossaryTerm("密碼原則", ("密碼策略",), "MS-TERM"),
    "account lockout": GlossaryTerm("帳戶鎖定", (), "MS-TERM"),
    "strong password": GlossaryTerm("強式密碼", (), "MS-TERM"),
    "hash": GlossaryTerm("雜湊", ("哈希",), "MS-TERM"),
    "cleartext": GlossaryTerm("純文字", ("明文",), "MS-TERM"),
    "sign in / logon": GlossaryTerm("登入", (), "MS-TERM"),
    "logon script": GlossaryTerm("登入指令檔", (), "MS-TERM"),
    "registry": GlossaryTerm("登錄", ("註冊表",), "MS-TERM (hive: 登錄區)"),
    "Windows Hello for Business": GlossaryTerm("Windows Hello 企業版", (), "MS-TERM"),
    "multifactor authentication": GlossaryTerm("多重要素驗證", ("雙因素",), "MS-TERM"),
    "privileged access": GlossaryTerm("特殊權限存取", ("特權訪問",), "MS-TERM"),
    "privilege escalation": GlossaryTerm("權限提升", ("提權",), "MS-TERM"),
    "lateral movement": GlossaryTerm("橫向移動", ("橫移",), "MS-MDI"),
    "credential theft": GlossaryTerm("認證竊取", (), "MS-TERM"),
    "password spray": GlossaryTerm("密碼噴灑", (), "MS-TERM"),
    "exploit (noun)": GlossaryTerm("惡意探索", (), "MS-TERM"),
    "relay (NTLM)": GlossaryTerm(
        "中繼", ("轉送",), "ADSCAN: NTLM 中繼, the Taiwanese security term; MS-TERM 轉送 is message forwarding"
    ),
    "authentication coercion": GlossaryTerm("強制驗證", (), "ADSCAN: the technique forces a host to authenticate"),
    "onboarding": GlossaryTerm("上線", (), "MS-TERM (onboarding: 上線)"),
    "regression": GlossaryTerm("迴歸", ("回歸", "退步"), "MS-TERM (regression: 迴歸)"),
    "command": GlossaryTerm("命令", (), "MS-TERM (command: 命令; command line: 命令列)"),
    "channel binding (LDAP)": GlossaryTerm("通道繫結", ("通道綁定",), "MS-LDAP"),
    "signing (LDAP, SMB)": GlossaryTerm("簽署", (), "MS-LDAP"),
    "bind (LDAP)": GlossaryTerm("繫結", ("綁定",), "MS-TERM"),
    "event log": GlossaryTerm("事件記錄檔", (), "MS-TERM"),
    "security log": GlossaryTerm("安全性記錄檔", (), "MS-TERM"),
    "misconfiguration": GlossaryTerm("設定錯誤", ("錯誤配置",), "MS-TERM"),
    "configuration": GlossaryTerm("設定", ("配置",), "MS-TERM"),
    "on-premises": GlossaryTerm("內部部署", ("本地部署",), "MS-TERM"),
    "legacy": GlossaryTerm("舊版", (), "MS-TERM"),
    "encryption": GlossaryTerm("加密", (), "MS-TERM"),
    "coverage": GlossaryTerm("涵蓋範圍", ("覆蓋",), "MS-TERM"),
    # ── Catalog vocabulary (phase 2: the finding and attack-step catalogs) ───
    "impersonate / impersonation": GlossaryTerm("模擬", ("冒充",), "MS-TERM (impersonation: 模擬)"),
    "offline (cracking)": GlossaryTerm("離線", (), "MS-TERM (offline: 離線)"),
    "crack (a password or hash)": GlossaryTerm("破解", ("爆破",), "MS-TERM (document cracking: 檔案破解)"),
    "brute force": GlossaryTerm("暴力密碼破解", (), "MS-TERM (brute force attack: 暴力密碼破解攻擊)"),
    "dictionary attack": GlossaryTerm("字典攻擊", (), "MS-TERM"),
    "pass-the-hash": GlossaryTerm("雜湊傳遞", (), "MS-TERM"),
    "man-in-the-middle": GlossaryTerm("中間人", (), "MS-TERM (man-in-the-middle attack: 中間人攻擊)"),
    "pre-authentication (Kerberos)": GlossaryTerm(
        "預先驗證", ("預驗證", "預認證"), "ADSCAN: the wording of the ADUC account option; no MS-TERM entry, confirm"
    ),
    "local administrator": GlossaryTerm(
        "本機系統管理員", ("本地管理員",), "MS-TERM (local administrators group: 本機系統管理員群組)"
    ),
    "privileged account": GlossaryTerm(
        "特殊權限帳戶", ("特權帳戶", "特權帳號"), "MS-TERM (privileged role: 特殊權限角色; privileged access: 特殊權限存取)"
    ),
    "domain administrator": GlossaryTerm("網域系統管理員", (), "MS-TERM"),
    "subject alternative name (SAN)": GlossaryTerm("主體別名", (), "MS-TERM"),
    "enrollment agent": GlossaryTerm("註冊代理", (), "MS-TERM"),
    "enterprise CA": GlossaryTerm("企業 CA", (), "MS-TERM (enterprise CA: 企業 CA, 企業憑證授權單位)"),
    "certificate manager (CA officer)": GlossaryTerm("憑證管理員", (), "MS-TERM"),
    "issuance policy": GlossaryTerm("憑證發行原則", (), "MS-TERM (certificate issuance policy)"),
    "Privilege Attribute Certificate (PAC)": GlossaryTerm("專用權屬性憑證", (), "MS-TERM"),
    "Local Security Authority (LSA)": GlossaryTerm("本機安全性授權", (), "MS-TERM"),
    "access token": GlossaryTerm("存取權杖", (), "MS-TERM"),
    "access mask": GlossaryTerm("存取遮罩", (), "MS-TERM"),
    "audit policy": GlossaryTerm("稽核原則", (), "MS-TERM"),
    "password settings object (PSO)": GlossaryTerm("密碼設定物件", (), "MS-TERM"),
    "lockout threshold": GlossaryTerm("鎖定閾值", (), "MS-TERM"),
    "forest trust": GlossaryTerm("樹系信任", (), "MS-TERM"),
    "interactive logon": GlossaryTerm("互動式登入", (), "MS-TERM"),
    "logon session": GlossaryTerm("登入工作階段", (), "MS-TERM"),
    "named pipe": GlossaryTerm("具名管道", (), "MS-TERM"),
    "print spooler": GlossaryTerm("列印多工緩衝處理器", (), "MS-TERM"),
    "registry key": GlossaryTerm("登錄機碼", (), "MS-TERM"),
    "linked server (SQL Server)": GlossaryTerm("連結的伺服器", (), "MS-TERM"),
    "stored procedure": GlossaryTerm("預存程序", (), "MS-TERM"),
    "schema (directory)": GlossaryTerm("結構描述", (), "MS-TERM"),
    "inheritance (permissions)": GlossaryTerm("繼承", (), "MS-TERM"),
    "SID history": GlossaryTerm("SID 歷程記錄", (), "MS-TERM (history: 歷程記錄)"),
    "stale (account, computer)": GlossaryTerm("過時", ("陳舊",), "MS-TERM (stale device: 過時裝置)"),
    "disable / enable": GlossaryTerm("停用 / 啟用", (), "MS-TERM"),
    "persistence (attacker)": GlossaryTerm("持續性", ("持久化",), "MS-TERM (persistence: 持續性)"),
    "remote desktop": GlossaryTerm("遠端桌面", (), "MS-TERM"),
    "Windows Remote Management (WinRM)": GlossaryTerm("Windows 遠端管理", (), "MS-TERM"),
    "Task Scheduler / scheduled task": GlossaryTerm("工作排程器 / 排程工作", (), "MS-TERM (Task Scheduler: 工作排程器)"),
    "firewall": GlossaryTerm("防火牆", (), "MS-TERM"),
    "port (network)": GlossaryTerm("連接埠", ("端口",), "MS-TERM"),
    "arbitrary code execution": GlossaryTerm("任意程式碼執行", (), "MS-TERM"),
    "domain join": GlossaryTerm("網域加入", (), "MS-TERM"),
    "strong certificate binding (KB5014754)": GlossaryTerm(
        "強式憑證繫結", ("強綁定",), "ADSCAN: MS-TERM binding (繫結); no MS-TERM entry for the KB5014754 term, confirm"
    ),
    "certificate mapping": GlossaryTerm("憑證對應", ("憑證映射",), "MS-TERM (SSL certificate mapping: SSL 憑證對應)"),
    "Full Enforcement mode": GlossaryTerm("完全強制模式", (), "MS-TERM"),
    "Compatibility mode": GlossaryTerm("相容性模式", (), "MS-TERM"),
    "Certification Authority Web Enrollment": GlossaryTerm("憑證授權單位網頁註冊", (), "MS-TERM"),
    "Extended Protection for Authentication (EPA)": GlossaryTerm("驗證擴充保護", (), "MS-TERM"),
    "extended key usage (EKU)": GlossaryTerm("擴充金鑰使用方法", (), "MS-TERM"),
    "smart card": GlossaryTerm("智慧卡", (), "MS-TERM"),
    "forward / forwardable (Kerberos ticket)": GlossaryTerm("轉寄", (), "MS-TERM (forward: 轉寄)"),
    "Privileged Access Workstation (PAW)": GlossaryTerm("特殊權限存取工作站", (), "MS-TERM"),
    "jump host": GlossaryTerm("跳板機", (), "MS-TERM"),
    "Credential Manager (Windows)": GlossaryTerm("認證管理員", (), "MS-TERM"),
    "Authentication Policy Silo": GlossaryTerm(
        "驗證原則定址接收器", (), "ADSCAN: the wording of Microsoft Learn (zh-TW); no MS-TERM entry, confirm"
    ),
    "protocol transition (Kerberos S4U2Self)": GlossaryTerm(
        "通訊協定轉換", (), "ADSCAN: MS-TERM protocol (通訊協定) and transition (轉換); no entry for the term"
    ),
    # ── Companion documents (Playbook, coverage, password hygiene, quick-start sheet) ──
    # Added with the zh-TW tables of those documents; keep this block contiguous.
    "AD Password Hygiene Report": GlossaryTerm("AD 密碼衛生報告", (), "ADSCAN: document title; 資安衛生 is the Taiwanese usage"),
    "Quick-Start Cheat Sheet": GlossaryTerm("快速入門速查表", (), "ADSCAN: document title"),
    "runbook (remediation)": GlossaryTerm(
        "修補程序", (), "ADSCAN: review packet decision 21; MS-TERM Runbook names an Azure Automation feature"
    ),
    "path-breaker (fix)": GlossaryTerm("路徑阻斷修補", (), "ADSCAN: the fix that breaks a validated attack path (攻擊路徑)"),
    "roadmap (30-day)": GlossaryTerm("藍圖", (), "ADSCAN: as 修補藍圖 in the Security Assessment Report"),
    "recover (a password)": GlossaryTerm("還原", (), "ADSCAN: 密碼還原, as the recovery-pass table writes it"),
    "recovery pass": GlossaryTerm("輪次", (), "ADSCAN: one pass of offline password recovery"),
    "held (a password that was not recovered)": GlossaryTerm("未被破解", (), "ADSCAN: credential-testing outcome"),
    "time budget (of a recovery pass)": GlossaryTerm("時間預算", (), "ADSCAN: the bound a pass stops at"),
    "lockout margin": GlossaryTerm("鎖定安全餘裕", (), "ADSCAN: attempts kept in reserve before the lockout threshold"),
    "banned-password list": GlossaryTerm(
        "禁用密碼清單", (), "ADSCAN: the wording of Microsoft Entra password protection (自訂禁用密碼清單); confirm"
    ),
    "fine-grained password policy": GlossaryTerm(
        "更細緻的密碼原則", (), "ADSCAN: the wording of Microsoft Learn (zh-TW); no MS-TERM entry, confirm"
    ),
    "verified clear (control)": GlossaryTerm("已驗證無異常", (), "ADSCAN: coverage state, a check that ran and found no weakness"),
    "positive assurance": GlossaryTerm("正面保證", (), "ADSCAN: what a verified-clear control gives an auditor"),
    "administrative tier": GlossaryTerm("管理層級", (), "ADSCAN: MS-PAM (管理平面); the accounts that administer the directory"),
    "dump (credentials, a registry hive)": GlossaryTerm("傾印", (), "MS-TERM (dump: 傾印)"),
    "enumeration": GlossaryTerm("列舉", (), "MS-TERM (enumerate: 列舉)"),
    "poisoning (LLMNR, NBT-NS, mDNS)": GlossaryTerm("毒化", (), "ADSCAN: as 廣播毒化 in the poisoning coverage table"),
    "workbench (the ADscan prompt)": GlossaryTerm("工作台", (), "ADSCAN: the interactive prompt adscan start opens"),
    "posture (hardening, authentication)": GlossaryTerm("態勢", (), "MS-TERM (security posture: 安全性態勢), short form"),
    # ── Security Assessment Report: template, context, compliance, diagrams, step copy (zh-sar block) ──
    "certification (ISO 27001, ENS, by a third party)": GlossaryTerm(
        "驗證",
        (),
        "TW-LEVEL, annex 1 (通過公正第三方驗證); 認證 is a credential in this glossary, so a certification is never 認證",
    ),
    "non-conformity (major / minor)": GlossaryTerm(
        "不符合事項", (), "ADSCAN: the noun Taiwanese ISMS audit reports use (重大 / 輕微不符合事項); confirm"
    ),
    "observation (audit)": GlossaryTerm("觀察事項", (), "ADSCAN: ISMS audit usage; confirm"),
    "corrective action request (CAR)": GlossaryTerm("矯正措施要求", (), "ADSCAN: ISMS audit usage (矯正措施); confirm"),
    "compensatory measure (ENS)": GlossaryTerm("補償性措施", (), "ADSCAN: no authority names the ENS term; confirm"),
    "exigible (ENS measure)": GlossaryTerm(
        "應適用", (), "ADSCAN: a measure the system is required to meet, against 不適用 (not applicable); confirm"
    ),
    "compliance profile (ENS)": GlossaryTerm("合規性設定檔", (), "ADSCAN: MS-TERM (profile: 設定檔; compliance: 合規性)"),
    "security dimension (ENS)": GlossaryTerm("安全面向", (), "ADSCAN: no authority names the ENS term; confirm"),
    "deviation (from a hardening benchmark)": GlossaryTerm("偏離", (), "ADSCAN: a setting that differs from the benchmark"),
    "competent authority": GlossaryTerm("主管機關", (), "TW-CSMA (主管機關)"),
    "supervisory review": GlossaryTerm("監理審查", (), "ADSCAN: financial-supervision usage in Taiwan (金融監理); confirm"),
    "threat-led penetration testing (DORA)": GlossaryTerm(
        "威脅導向滲透測試", (), "ADSCAN: TW-LEVEL (滲透測試) with the DORA qualifier; confirm"
    ),
    "cryptography": GlossaryTerm("密碼編譯", ("密碼學",), "MS-TERM (cryptography: 密碼編譯)"),
    "business continuity": GlossaryTerm("持續營運", (), "TW-LEVEL, annex 10 (營運持續計畫); confirm the word order"),
    "resource-based constrained delegation (RBCD)": GlossaryTerm(
        "以資源為基礎的限制委派", ("基於資源的約束委派",), "ADSCAN: the wording of Microsoft Learn (zh-TW); no MS-TERM entry, confirm"
    ),
    "unconstrained delegation": GlossaryTerm("非限制委派", ("無限制委派",), "MS-TERM (constrained delegation: 限制委派)"),
    "key credential (msDS-KeyCredentialLink)": GlossaryTerm(
        "金鑰認證", (), "ADSCAN: MS-TERM key (金鑰) and credential (認證); the catalog overlays use it"
    ),
    "endpoint detection and response (EDR)": GlossaryTerm("端點偵測及應變機制", (), "TW-LEVEL, annex 1 (端點偵測及應變機制)"),
    "antivirus": GlossaryTerm("防毒軟體", ("殺毒",), "MS-TERM (antivirus software: 防毒軟體)"),
    "endpoint protection": GlossaryTerm("端點防護", (), "MS-TERM (endpoint protection: 端點防護)"),
    "takeover (of an object or account)": GlossaryTerm("接管", (), "ADSCAN: the catalog overlays use it"),
    "blast radius": GlossaryTerm("影響範圍", ("爆炸半徑",), "ADSCAN: the objects exposed if one principal is compromised"),
    "remediation roadmap": GlossaryTerm("修補藍圖", (), "ADSCAN: section title; TW-LEVEL (修補)"),
    "custody action": GlossaryTerm("保管行動", (), "ADSCAN: what the client does about key material that left its control"),
    "tactic (MITRE ATT&CK)": GlossaryTerm("戰術", (), "ADSCAN: the ATT&CK term in Taiwanese security writing"),
    "containment": GlossaryTerm("圍堵", (), "ADSCAN: incident-response usage in Taiwan; confirm"),
    "null session / guest session (SMB)": GlossaryTerm(
        "null 工作階段 / guest 工作階段", (), "MS-TERM (session: 工作階段); the protocol word stays in English"
    ),
    "posture band (critical / elevated / acceptable / healthy / solid)": GlossaryTerm(
        "嚴峻 / 風險偏高 / 尚可 / 良好 / 穩固",
        (),
        "ADSCAN: the posture words of the executive verdict; 危急 is rejected for severity, so critical posture is 嚴峻",
    ),
    # ── end of the zh-sar block ──────────────────────────────────────────────
    # ── Phase 3 additions (shared copy C, engine copy, labels, technique labels) ─
    # One contiguous block; entries marked confirm were not checked against the MS-TERM export.
    "custody (of a copy of credential material)": GlossaryTerm(
        "保管", (), "ADSCAN: the noun behind 保管行動 (custody action); confirm"
    ),
    "key material": GlossaryTerm("金鑰資料", (), "ADSCAN: MS-TERM key (金鑰), material read as data (資料); confirm"),
    "rotate (a password, a key)": GlossaryTerm("輪替", (), "ADSCAN: 密碼輪替, the Taiwanese operations term; confirm"),
    "retire (a CA key or certificate)": GlossaryTerm("淘汰", (), "ADSCAN: the key leaves service for good; confirm"),
    "extract (credentials, hashes)": GlossaryTerm("擷取", (), "ADSCAN: MS-TERM extract (擷取); confirm"),
    "primitive (attack)": GlossaryTerm("基本能力", (), "ADSCAN: a capability that enables a chain; confirm"),
    "vantage point (network position)": GlossaryTerm("位置", (), "ADSCAN: 網路位置, where the assessment ran from; confirm"),
    "standing member (of a privileged group)": GlossaryTerm(
        "常設成員", (), "ADSCAN: a permanent, not just-in-time, member; confirm"
    ),
    "role separation (AD CS)": GlossaryTerm("角色區隔", (), "ADSCAN: the CA setting; confirm"),
    "guest (account, access)": GlossaryTerm(
        "來賓", (), "ADSCAN: the console's 來賓 account; the SMB session keeps guest; confirm"
    ),
    "Group Policy Preferences": GlossaryTerm("群組原則喜好設定", (), "ADSCAN: the GPMC wording; confirm"),
    "registry hive": GlossaryTerm("登錄區", (), "MS-TERM (hive: 登錄區)"),
    "volume snapshot": GlossaryTerm("磁碟區快照", (), "ADSCAN: MS-TERM volume (磁碟區) and snapshot (快照); confirm"),
    "unauthenticated": GlossaryTerm("未經驗證", (), "ADSCAN: 已驗證 stays validated/proven; confirm"),
    "weak / strong (certificate mapping)": GlossaryTerm(
        "弱式 / 強式", (), "ADSCAN: after MS-TERM strong password (強式密碼); confirm"
    ),
    "pace (of a scan)": GlossaryTerm("步調", (), "ADSCAN: how hard a scan works the network; confirm"),
    "production (environment)": GlossaryTerm("正式環境", (), "ADSCAN: Taiwanese IT usage; confirm"),
    # ── end of phase 3 additions ─────────────────────────────────────────────
}
