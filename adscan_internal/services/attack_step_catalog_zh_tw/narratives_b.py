"""Traditional Chinese (zh-TW) overlays of the attack-step catalog: the remaining relations.

The relations this module translates are the ones ``CHUNK_OF`` (``__init__.py``)
assigns to ``"narratives_b"``. Same contract as the Spanish chunk of the same name
(``attack_step_catalog_es/narratives_b.py``): ``NARRATIVES``, ``VERIFICATIONS`` and
``ENTRY_FIELDS`` keyed by relation, lists positional, a command never appears,
``{source}``-style placeholders and ``<TOKEN>`` fill-ins exactly as in English.

Written against ``adscan_core/reporting/i18n/glossary_zh_tw.py`` and pending
native review (``adscan_core/reporting/i18n/review.py``; every string is side
by side in ``docs/superpowers/specs/2026-11-18-zh-tw-review-packet.md``).
"""

from __future__ import annotations

from typing import Any

NARRATIVES: dict[str, dict[str, Any]] = {
    "poisoncapturentlmv2crack": {
        "_src": {
            "long": "61a1171d7b3d",
            "short": "96cad7d961d4",
            "remediation": "bfd7f163f59e",
        },
        "long": "網路區段上的一台主機透過 LLMNR、NBT-NS 或 mDNS "
        "要求區域網路解析名稱，而這些協定會接受任何裝置的回應。從同一個區段回應後，該主機以 {target} 的身分進行驗證，擷取到的 "
        "NetNTLMv2 回應可以離線破解，取得 {target} 的密碼。不需要任何帳戶或權限，只需要位於廣播該要求的區段上。",
        "short": "在網路區段上回應一個廣播的名稱查詢，即擷取了 {target} 的驗證，不需要任何帳戶。",
        "remediation": [
            "關閉 LLMNR (群組原則：Turn off multicast name resolution = "
            "Enabled)，並在每台電腦上停用 NetBIOS over TCP/IP 與 mDNS。",
            "變更 {target} 的密碼，並設定可抵抗離線破解的長複雜密碼片語。",
            "要求 SMB 簽署可以防止擷取到的驗證被用於中繼，但無法阻止擷取或離線破解。",
        ],
    },
    "gpppassword": {
        "_src": {
            "long": "36d0262d47da",
            "short": "744f4061a013",
            "remediation": "da59bc487c64",
        },
        "long": (
            "群組原則喜好設定讓系統管理員透過存放在 SYSVOL 中的 XML 檔案 (Groups.xml、"
            "Services.xml、ScheduledTasks.xml、DataSources.xml、Printers.xml、Drives.xml)，"
            "將本機帳戶密碼推送至網域電腦。密碼放在 cpassword 欄位中並以 AES-256 "
            "加密，但 Microsoft 已在其文件中公布了固定的加密金鑰，因此不需任何暴力破解即可解密該值。"
            "{gpp_access_clause} Microsoft 的 MS14-025 更新 (2014 年) 停止以 GPP "
            "設定「新」密碼，但並未移除修補前建立的檔案，也未使其失效，因此遺留在 "
            "SYSVOL 中的舊 Groups.xml 會無限期維持可被利用的狀態。"
        ),
        "short": (
            "{source} 可以讀取 SYSVOL 中的群組原則喜好設定 XML，其 cpassword 欄位是以 "
            "Microsoft 公布的金鑰加密，因此為 {target} 儲存的認證可在離線環境中解密。"
        ),
        "remediation": [
            (
                "找出並移除 SYSVOL 中每個帶有 cpassword 欄位的 GPP XML 檔案 (Groups.xml、"
                "Services.xml、ScheduledTasks.xml、DataSources.xml、Printers.xml、Drives.xml)。"
            ),
            "確認所有網域控制站都已安裝 MS14-025 (KB2962486)，使群組原則喜好設定無法再被用來設定新密碼。",
            (
                "輪替密碼曾儲存在 GPP 檔案中的每個帳戶：外洩的值必須視為永久遭入侵，"
                "而不只是從 SYSVOL 中移除即可。"
            ),
            (
                "稽核群組原則物件中是否仍有以 GPP 部署認證的情況 (排程工作、對應磁碟機、"
                "資料來源)，並將其移轉至群組受管理的服務帳戶或由 LAPS 管理的本機密碼。"
            ),
        ],
    },
    "hassession": {
        "_src": {
            "long": "b27d0f2ae333",
            "short": "6417d2eb0e61",
            "remediation": "f6a79d6867f9",
        },
        "long": (
            "當特殊權限帳戶登入信任度低於自身的主機時 (Tier 0 帳戶登入 Tier 1 伺服器或 "
            "Tier 2 工作站，或 Tier 1 伺服器系統管理員登入 Tier 2 工作站)，其登入工作階段與快取的認證會在"
            "工作階段存續期間留在該主機上。若攻擊者已在該主機上持有系統管理員權限，"
            "就能在完全不知道密碼的情況下模擬該帳戶：它註冊一個以該帳戶互動式登入工作階段為主體的排程工作"
            "，工作執行時就會以該帳戶身分執行。這會把對較低層級主機的入侵，轉變為對當時恰好登入其上之較高"
            "層級帳戶的控制，這正是向下跨越層級邊界的工作階段違反分層管理模型的原因。"
            "工作階段是透過列舉主機上已登入的使用者而發現；濫用則需要本機系統管理員權限，"
            "以及可連到目標上的工作排程器 RPC 介面。"
        ),
        "short": (
            "較高層級的帳戶在較低層級的主機上有作用中的登入工作階段，因此在該主機上具有系統管理員權限的攻"
            "擊者，可以在其工作階段下排定工作來模擬該帳戶，或從記憶體讀取其認證，"
            "進而繼承其較高層級的權限。"
        ),
        "remediation": [
            (
                "強制層級分離 (ESAE)：較高層級的帳戶絕不可以互動方式登入較低層級的主機 "
                "(Tier 0 帳戶登入 Tier 1/Tier 2 主機，或 Tier 1 系統管理員登入 Tier "
                "2 工作站)，使其工作階段與快取的認證絕不會暴露在較低層級遭入侵時可觸及的地方。"
            ),
            (
                "將暴露的較高層級帳戶加入 Protected Users 群組，這可防止這些帳戶在其接觸的主機上被快取認證或委"
                "派。"
            ),
            (
                "在較低層級主機上，為較高層級群組設定「Deny log on locally」與「Deny "
                "log on through Remote Desktop Services」使用者權限 GPO，並將特殊權限登入繫結至驗證原則定址接"
                "收器，使較高層級帳戶只能從同層級主機取得 Kerberos TGT。"
            ),
            (
                "監控較低層級主機上的事件識別碼 4698 (已建立排程工作) 與 4624/4672 "
                "(特殊權限登入)；在其他帳戶的工作階段下註冊的工作，或較高層級帳戶登入較低層級主機的情況，"
                "都應立即調查。"
            ),
        ],
    },
    "hasshadowcredentials": {
        "_src": {
            "long": "f6e47a1c93a7",
            "short": "de287ebb8184",
            "remediation": "13a711137393",
        },
        "long": (
            "msDS-KeyCredentialLink 屬性保存用於以憑證為基礎 (PKINIT) 之 Kerberos "
            "驗證的公開金鑰認證：這是 Windows Hello 企業版背後的機制。當 {target} "
            "上的物件已帶有 shadow credential 項目時，控制對應私密金鑰的人可以透過 "
            "PKINIT 以 {target} 的身分驗證，並透過 U2U / UnPAC-the-hash 技術取得 "
            "{target} 的 NT 雜湊，整個過程完全不需要知道或重設該帳戶的密碼，也不會留下密碼重設的痕跡。"
            "合法的 WHfB 項目是由網域控制站寫入；由任何非網域控制站主體新增的金鑰認證，"
            "或在未部署 WHfB 之處出現的金鑰認證，都是攻擊者植入 (或找到) shadow "
            "credential 以維持該帳戶存取權的特徵。由於它在密碼變更後仍然有效，它也是一種持續性手法："
            "一旦金鑰認證就位，在該屬性被清理之前，該帳戶都可被模擬。濫用的前提條件是持有與 "
            "{target} 上某個項目相符的私密金鑰。"
        ),
        "short": (
            "{target} 已帶有金鑰認證 (msDS-KeyCredentialLink)，因此控制對應私密金鑰的攻擊者可以 "
            "{target} 的身分進行 PKINIT，並在不需密碼的情況下取得其 NT 雜湊。"
        ),
        "remediation": [
            (
                "列舉每個帶有金鑰認證的物件，並將每個項目與貴單位的 Windows Hello 企業版推行情況比對稽核："
                "Get-ADObject -LDAPFilter '(msDS-KeyCredentialLink=*)' -Properties "
                "msDS-KeyCredentialLink。"
            ),
            (
                "移除非預期的項目，也就是由非網域控制站主體設定的項目，或在未部署 WHfB "
                "之處出現的項目：Set-ADObject -Identity <DN> -Clear msDS-KeyCredentialLink；"
                "接著重設受影響帳戶的密碼，因為 shadow credential 是一條替代的驗證路徑。"
            ),
            (
                "將使用者與電腦物件上 msDS-KeyCredentialLink 的寫入權限限制為網域控制站 "
                "/ WHfB 佈建服務，並移除非網域控制站主體在該屬性上持有的任何委派寫入 "
                "ACE。"
            ),
            (
                "在 Default Domain Controllers 原則中啟用 msDS-KeyCredentialLink 的 "
                "DS-Access 稽核 (事件識別碼 5136)，並對任何來自非網域控制站主體的寫入發出警示。"
            ),
        ],
    },
    "kerberoasting": {
        "_src": {
            "long": "6511f30a3cd0",
            "short": "09a142afce31",
            "remediation": "f852ccaa122e",
        },
        "long": (
            "Kerberoasting 讓{source_type} {source} 能為服務帳戶 {target} 要求 "
            "Kerberos 服務票證 (TGS-REP)。由於票證是以目標帳戶的 NTLM 雜湊加密，"
            "攻擊者可以將其取出，對弱式密碼發動離線暴力密碼破解。破解成功後，攻擊者就能完全模擬 "
            "{target}。"
        ),
        "short": (
            "{source} 可以為 {target} 要求服務票證，並在離線環境中破解 TGS-REP "
            "以取得服務帳戶密碼。"
        ),
        "remediation": [
            (
                "強制使用強式隨機密碼 (25 個字元以上)，或將帳戶移轉至群組受管理的服務帳戶 "
                "(gMSA)。"
            ),
            (
                "在服務帳戶上啟用僅限 AES 的加密 (msDS-SupportedEncryptionTypes)，並盡可能停用 "
                "RC4。"
            ),
            (
                "監控 ticket_encryption_type=0x17 (RC4) 的 Windows 事件識別碼 4769，"
                "以偵測 roasting 嘗試。"
            ),
        ],
    },
    "kerberoskeylist": {
        "_src": {
            "long": "653f2bad6e19",
            "short": "5e97471786b6",
            "remediation": "bd0353fabace",
        },
        "long": (
            "遭入侵的唯讀網域控制站 (或控制某個 RODC 專屬的 krbtgt 帳戶)，讓攻擊者能偽造限定於該 "
            "RODC 的 Golden Ticket。Kerberos Key List 攻擊接著濫用一項合法的通訊協定功能："
            "{source_type} {source} 出示該票證，向可寫入的網域控制站傳送 Key List "
            "要求 (KERB-KEY-LIST-REQ)，網域控制站便會傳回目標帳戶 {target} 的長期金鑰 "
            "(NT 雜湊)。這不需要目錄複寫 (DCSync) 要求就能取得認證資料，因此在未持有複寫權限時也能成功，"
            "且只有在被濫用的 RODC 專屬 krbtgt 帳戶存在 AES 金鑰資料時才可行。結果是可用於雜湊傳遞或離線破"
            "解的帳戶 NT 雜湊，若目標是特殊權限帳戶，就是直接的權限提升。前提條件是控制某個 "
            "RODC 的 krbtgt 秘密，並能連到可寫入的網域控制站。"
        ),
        "short": (
            "{source} 使用偽造的 RODC Golden Ticket，向可寫入的網域控制站發出 Kerberos "
            "Key List 要求，在不使用 DCSync 的情況下取得 {target} 的帳戶 NT 雜湊。"
        ),
        "remediation": [
            (
                "強化每部 RODC 的密碼複寫原則：讓 Allowed 清單維持最小，且絕不允許 "
                "RODC 快取 Tier 0 帳戶的秘密 (Get-ADDomainControllerPasswordReplicationPolicy "
                "-Identity <RODC> -Allowed / -Denied)。"
            ),
            (
                "將遭入侵的 RODC 視為其被允許快取秘密之每個帳戶都已遭入侵：任何 RODC "
                "遭入侵後，輪替這些帳戶的密碼與 RODC 專屬的 krbtgt 帳戶 (msDS-KrbTgtLink)。"
            ),
            (
                "以 RODC 所快取帳戶的標準，對其進行實體與邏輯保護；快取特殊權限帳戶的分支辦公室 "
                "RODC 就是 Tier 0 暴露。"
            ),
            (
                "在可寫入的網域控制站上監控 Key List 要求 (目標帳戶的事件識別碼 4769 "
                "搭配限定於 RODC 的票證)，並調查任何並非來自合法 RODC 的要求。"
            ),
        ],
    },
    "memberof": {
        "_src": {
            "long": "f1209bf1d80d",
            "short": "98603e7aab8a",
            "remediation": "68b39d8b8091",
        },
        "long": (
            "{source} 是 {target} 的直接或巢狀成員。{target} 持有的所有權限 (包括任何後續的攻擊路徑邊) "
            "都會由 {source} 繼承。"
        ),
        "short": "{source} 是 {target} 的成員，並繼承其權限。",
        "remediation": [
            (
                "若該成員資格並非絕對必要，請將 {source} 從 {target} 中移除：Remove-ADGroupMember "
                "-Identity '{target_identity}' -Members '{source_identity}'。"
            ),
            (
                "若該成員資格「確實」必要，請改為限縮 {target} 可觸及的範圍：檢查每個 "
                "DACL 授予 {target} 權限的物件，並將範圍過廣的授權收緊為具名且符合層級的群組，"
                "使繼承而來的攻擊邊不再存在。"
            ),
            "定期稽核群組成員資格 (事件識別碼 4728/4729/4756)，並強制層級邊界。",
        ],
    },
    "ms17-010": {
        "_src": {
            "long": "fb0499a7dc8a",
            "short": "9ca6aaac3601",
            "remediation": "51fbb7e7975e",
        },
        "long": (
            "MS17-010 (EternalBlue) 是 Microsoft SMBv1 伺服器中的一組遠端程式碼執行弱點。"
            "特製的 SMBv1 封包序列會在 srv.sys 中觸發集區記憶體損毀，讓網路上未經驗證的攻擊者能在目標 "
            "{target} 的核心環境 (SYSTEM) 中執行任意程式碼。{source_type} {source} "
            "只需要能透過網路連到已啟用 SMBv1 的 TCP 445；不需要任何認證。它正是 "
            "WannaCry 與 NotPetya 背後的惡意探索。由於此惡意探索會損毀核心記憶體，"
            "失敗時可能導致目標當機 (藍色畫面)，因此對生產系統具有破壞性。只要尚未移除舊版 "
            "SMBv1，它就仍然存在。"
        ),
        "short": (
            "{source} 可以利用 {target} 上的 SMBv1 記憶體損毀缺陷，在不需驗證的情況下以 "
            "SYSTEM 身分遠端執行程式碼。"
        ),
        "remediation": [
            (
                "在每部主機上停用並移除 SMBv1 (Disable-WindowsOptionalFeature -Online "
                "-FeatureName SMB1Protocol; Set-SmbServerConfiguration -EnableSMB1Protocol "
                "$false)：這會移除有弱點的通訊協定，而不只是加以修補。"
            ),
            (
                "在任何必須暫時保留 SMBv1 的系統上套用 MS17-010 安全性更新 (KB4013389 "
                "及其彙總套件)。"
            ),
            "在網路邊界以及網段之間限制 SMB (TCP 445)，使舊版主機無法從不受信任的網路觸及。",
            "清查並淘汰仍需要 SMBv1 的舊版系統，因為只要有一部未修補的主機，就仍是可被蠕蟲利用的入口。",
        ],
    },
    "mssql_linked_server_lateral": {
        "_src": {
            "long": "d6a3d4620b4e",
            "short": "df4c2b6d3901",
            "remediation": "9e0764945cda",
        },
        "long": (
            "已設定從 {source} 到 {target} 的 SQL Server 連結的伺服器，因此在 {source} "
            "上通過驗證的登入，可以透過連結的伺服器登入對應，在 {target} 上執行 "
            "Transact-SQL 陳述式。此對應會以 {execution_identity} 的身分在 {target} "
            "上執行這些陳述式：{target} 上的實際操作者是該帳戶，而不是觸及 {source} "
            "的使用者。若該帳戶在 {target} 上具有特殊權限，就提供了一條橫向移動到 "
            "{target} 的路徑；若已啟用輸出遠端程序呼叫，還能延伸為在遠端主機上執行原生命令。"
            "此能力已設定且可觸及，但尚未實際行使。"
        ),
        "short": (
            "來自 {source} 的連結的伺服器，讓 {source} 上的登入能在連結的伺服器登入對應下，"
            "於 {target} 上執行 Transact-SQL。"
        ),
        "remediation": [
            "稽核 {source} 上設定的連結的伺服器，並移除任何不再需要的項目。",
            (
                "若需要連結的伺服器，請將其登入對應至專用的低權限帳戶，而非共用或管理用的登入，"
                "並避免模擬呼叫者的安全性內容。"
            ),
            (
                "除非有業務流程依賴，否則在連結的伺服器上停用輸出遠端程序呼叫 (RPC "
                "Out)。"
            ),
        ],
    },
    "mssql_seimpersonate_escalation": {
        "_src": {
            "long": "3a61440977d0",
            "short": "ba5ec8964da2",
            "remediation": "41037e180637",
        },
        "long": (
            "SQL Server 服務帳戶預設具有 SeImpersonatePrivilege，可模擬交給它的權杖。"
            "一旦 {source} 在 {target} 的 MSSQL 執行個體上持有 sysadmin，就能以十六進位常值將 "
            "CLR (.NET) 組件直接載入 SQL Server 記憶體 (不會寫入任何檔案至磁碟，"
            "因此可避開寫入時的防毒掃描)，並用它執行「potato」強制驗證 (例如 RPCSS "
            "或 DCOM/BITS 本機強制驗證)，產生一個 SYSTEM 權杖，再藉由 SeImpersonate "
            "取得該權杖。結果是在資料庫伺服器上取得 NT AUTHORITY\\SYSTEM：完全控制主機、"
            "收集認證，並使用電腦帳戶執行網域動作。這是經典的 MSSQL 到 SYSTEM 路徑，"
            "前提是 SQL 服務帳戶仍持有 SeImpersonatePrivilege (權杖竊取的變體涵蓋已移除該權限的情況)。"
            "前提條件是在 SQL Server 執行個體上具有 sysadmin。"
        ),
        "short": (
            "{source} 濫用 SQL 服務帳戶的 SeImpersonatePrivilege，從 {target} 上的 MSSQL sysadmin "
            "提升至 NT AUTHORITY\\SYSTEM：載入 SQL Server 記憶體的程式碼取得 SYSTEM 權杖，"
            "服務帳戶隨後即可使用該權杖。"
        ),
        "remediation": [
            (
                "先關閉入口：將 SQL sysadmin 成員資格降到最低 (稽核 sys.server_role_members)，"
                "在 master 資料庫中撤銷所有不管理該伺服器之登入對 xp_cmdshell 的 EXECUTE 權限，"
                "並在不需要時移除 xp_cmdshell 的 proxy 認證 (EXEC sp_xp_cmdshell_proxy_account NULL;)。"
            ),
            (
                "除非明確需要，否則維持停用 xp_cmdshell 與 CLR 整合 (EXEC sp_configure "
                "'xp_cmdshell',0; EXEC sp_configure 'clr enabled',0; RECONFIGURE;)，"
                "使能連上伺服器的帳戶無法產生作業系統命令或載入記憶體內組件。"
            ),
            (
                "僅移除 SQL Server 服務帳戶的 SeImpersonatePrivilege 無法單獨關閉此路徑："
                "仍可復原服務已儲存的登入權杖以取得 SYSTEM。請以具隔離登入工作階段的低權限群組受管理的服務帳戶"
                "執行服務，並讓資料庫主機維持完整修補，以關閉本機強制驗證手法。"
            ),
            (
                "監控事件識別碼 4688 (以 SQL 服務帳戶建立處理程序) 與 7045，以及 SQL "
                "錯誤記錄中 CLR/xp_cmdshell 設定變更的項目，這些都表示權限提升正在準備中。"
            ),
        ],
    },
    "mssql_token_theft_escalation": {
        "_src": {
            "long": "15b10b0d7926",
            "short": "128d1b90b32e",
            "remediation": "8fcd86b11bb0",
        },
        "long": (
            "一旦 {source} 在 {target} 的 MSSQL 執行個體上持有 sysadmin，就能以 "
            "SQL Server 服務帳戶的身分執行作業系統命令。一般提升至 SYSTEM 的本機路徑依賴服務帳戶的 "
            "SeImpersonatePrivilege (「potato」技術)，但系統管理員有時會移除該權限作為強化措施。"
            "此技術仍然能提升權限：它不需要 SeImpersonate，而是從主機上共用的登入工作階段取回特殊權限權杖"
            " (Forshaw 2020 共用登入工作階段權杖手法)，並模擬它以取得 NT AUTHORITY\\SYSTEM。"
            "在資料庫伺服器上取得 SYSTEM，就代表完全控制該主機：讀取其 LSA 秘密、"
            "傾印快取的認證，並使用其電腦帳戶進行後續的網域動作。它之所以是一條獨立的權限提升路徑，"
            "正是因為它能撐過常見的「我們已移除 SQL 服務的 SeImpersonate」強化措施。"
            "前提條件是在 SQL Server 執行個體上具有 sysadmin (或同等的程式碼執行立足點)。"
        ),
        "short": (
            "即使已從 SQL Server 處理程序移除 SeImpersonatePrivilege，{source} "
            "仍可透過從共用登入工作階段取回權杖，在 {target} 上提升至 NT AUTHORITY\\SYSTEM。"
        ),
        "remediation": [
            (
                "以低權限的群組受管理的服務帳戶執行 SQL Server 服務，並維持停用 xp_cmdshell "
                "(EXEC sp_configure 'xp_cmdshell',0; RECONFIGURE;)，從源頭讓 sysadmin "
                "立足點無法以服務帳戶身分產生作業系統命令。"
            ),
            (
                "將 SQL sysadmin 伺服器角色的成員資格限制在最低：加以稽核 (SELECT p.name "
                "FROM sys.server_role_members r JOIN sys.server_principals p ON r.member_principal_id "
                "= p.principal_id)，並移除不需要它的應用程式/服務登入。"
            ),
            (
                "由於此路徑在移除 SeImpersonate 後仍然有效，也請隔離 SQL 主機：強制層級分離，"
                "使資料庫伺服器上不存在任何攻擊者可竊取權杖的特殊權限登入工作階段，"
                "並套用最新的作業系統修補程式。"
            ),
            (
                "監控 SQL 主機上的事件識別碼 4688 (以 SQL 服務帳戶建立處理程序)、7045 "
                "(安裝服務) 與 5145 (共用資料夾存取)，以及 SQL 錯誤記錄中 xp_cmdshell "
                "設定變更的項目。"
            ),
        ],
    },
    "mssql_trustworthy_db_escalation": {
        "_src": {
            "long": "86f63e20f95c",
            "short": "cff64e9c679d",
            "remediation": "70ad0036d6ea",
        },
        "long": (
            "當資料庫的 TRUSTWORTHY 屬性為 ON，且資料庫的擁有者是 sysadmin 伺服器角色成員的登入時，"
            "資料庫與執行個體之間的安全性邊界就會瓦解。在該資料庫中持有 db_owner "
            "權限 (或能執行 EXECUTE AS USER = 'dbo') 的 {source}，可以模擬 dbo "
            "使用者；由於 dbo 對應到擁有 sysadmin 的登入，而 TRUSTWORTHY 讓模擬內容能跨入伺服器範圍，"
            "因此被模擬的內容對整個執行個體具有實際的 sysadmin 權限。取得實際的 "
            "sysadmin 後，{source} 可以將自己加入 sysadmin 角色、啟用 xp_cmdshell，"
            "並在 {target} 上執行作業系統命令。實務上，在模擬內容中 IS_SRVROLEMEMBER('sysadmin') "
            "傳回 1 即可確認此權限提升。這是設定缺陷 (TRUSTWORTHY + sysadmin 擁有者)，"
            "而非通訊協定錯誤：修補方式是移除兩個條件之一。前提條件是在同時符合兩個條件的資料庫中具有 "
            "db_owner (或同等權限)。"
        ),
        "short": (
            "{target} 上由 sysadmin 擁有的 TRUSTWORTHY 資料庫，讓具有 db_owner "
            "權限的 {source} 能透過 EXECUTE AS 模擬 dbo，取得實際的 SQL sysadmin "
            "權限。"
        ),
        "remediation": [
            (
                "在每個並非絕對需要的資料庫上關閉 TRUSTWORTHY (ALTER DATABASE <db> "
                "SET TRUSTWORTHY OFF;)：光是這樣就能打斷權限提升，而且大多數資料庫從不需要它。"
            ),
            (
                "若確實需要 TRUSTWORTHY，請將資料庫擁有者變更為「不是」sysadmin 角色成員的低權限登入 "
                "(ALTER AUTHORIZATION ON DATABASE::<db> TO <low_priv_login>;)，使模擬 "
                "dbo 不會帶來任何伺服器層級的權限。"
            ),
            (
                "在整個執行個體中同時稽核這兩個條件：SELECT d.name, d.is_trustworthy_on, "
                "sp.name FROM sys.databases d JOIN sys.server_principals sp ON d.owner_sid "
                "= sp.sid WHERE d.is_trustworthy_on = 1；並修補每一筆結果。"
            ),
            (
                "維持停用 xp_cmdshell 並將 db_owner 授權降到最低；監控 SQL 錯誤記錄與擴充事件中的 "
                "ALTER SERVER ROLE / sp_addsrvrolemember 呼叫，這些都表示權限提升正被使用。"
            ),
        ],
    },
    "nopac": {
        "_src": {
            "long": "676440c92bb4",
            "short": "a9a8c68cd5a0",
            "remediation": "05ab20eb1cb3",
        },
        "long": (
            "noPac 串連兩個 Kerberos 缺陷：CVE-2021-42278 (sAMAccountName 偽冒) "
            "與 CVE-2021-42287 (KDC 票證混淆)。依預設，任何經過驗證的使用者都能建立電腦帳戶 "
            "(ms-DS-MachineAccountQuota 為 10)。{source_type} {source} 建立一個電腦帳戶，"
            "然後將其 sAMAccountName 重新命名為與網域控制站名稱相符、但不帶結尾的 "
            "'$'。它為該名稱要求 TGT，接著刪除或重新命名該帳戶。當它出示 TGT 要求 "
            "S4U2self 服務票證時，KDC 找不到完全相符的名稱，便退而加上 '$'，解析到真正的網域控制站，"
            "因此簽發一張 PAC 將呼叫者識別為網域控制站的服務票證。攻擊者使用該票證以網域控制站的權限對 "
            "{target} 行動，通常是複寫目錄秘密。由於此技術會操控並刪除網域帳戶，"
            "ADscan 只回報此暴露風險，並不執行它。"
        ),
        "short": (
            "{source} 建立電腦帳戶、將其重新命名以模擬網域控制站，並要求一張可對 "
            "{target} 取得網域系統管理員層級存取權的服務票證。"
        ),
        "remediation": [
            (
                "在所有網域控制站上套用 2021 年 11 月的累積更新 (KB5008102、KB5008380、"
                "KB5008602)，以修正 CVE-2021-42278 與 CVE-2021-42287。"
            ),
            (
                "將 ms-DS-MachineAccountQuota 設為 0，使一般使用者無法建立攻擊所依賴的電腦帳戶 "
                "(Set-ADDomain -Identity <domain> -Replace @{'ms-DS-MachineAccountQuota'=0})；"
                "改為將電腦建立權限委派給定義好的管理群組。"
            ),
            (
                "稽核電腦帳戶建立與 sAMAccountName 變更 (事件識別碼 4741 與 4781)，"
                "以偵測偽冒嘗試。"
            ),
            (
                "將特殊權限帳戶加入 Protected Users，並監控參照已重新命名之電腦帳戶的 "
                "Kerberos 票證異常 (事件識別碼 4768 / 4769)。"
            ),
        ],
    },
    "ntlmv1enabled": {
        "_src": {
            "remediation": "9abac5ab7f8d",
        },
        "remediation": [
            (
                "稽核整個環境中的 LmCompatibilityLevel (reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa "
                "/v LmCompatibilityLevel)。"
            ),
            (
                "透過 GPO 將「Network security: LAN Manager authentication level」設為「Send "
                "NTLMv2 response only. Refuse LM & NTLM」。"
            ),
            (
                "停用 NTLMv1 退回，並監控 Authentication Package = NTLM V1 的事件識別碼 "
                "4624。"
            ),
        ],
    },
    "owns": {
        "_src": {
            "long": "3c2e7a5d6588",
            "short": "ea60d6476c31",
            "remediation": "93b93f41f4d9",
        },
        "long": (
            "在 Active Directory 中，物件的擁有者無論物件的 DACL 為何，都持有隱含的 "
            "WRITE_DAC 與 READ_CONTROL 權限：擁有者永遠能讀取並改寫物件本身的權限。"
            "因此當{source_type} {source} 擁有 {target} 時，它可以編輯 DACL，授予自己任何想要的明確權限 "
            "(FullControl / GenericAll)，再執行該權限所能進行的任何技術：重設使用者的密碼、"
            "在電腦上設定 RBCD、為 PKINIT 新增金鑰認證，或者 (若目標是網域物件) "
            "授予自己 DCSync 所需的複寫權限。因此擁有權在功能上等同於 GenericAll，"
            "但它很容易被忽略，因為它不會以 ACE 的形式列在 DACL 中：它是安全性描述元的擁有者欄位。"
            "敏感物件 (特殊權限使用者、電腦、組織單位或網域根物件) 出現非預期的擁有權，"
            "就是直接的控制權發現事項。"
        ),
        "short": (
            "{source} 是 {target} 的「擁有者」，而物件的擁有者永遠能改寫其 DACL，"
            "因此擁有權就是對 {target} 的隱含完全控制。"
        ),
        "remediation": [
            (
                "讀取物件的擁有者，若不正確，請將其重設為正確的管理主體：以 $acl.SetOwner([System.Security.Pr"
                "incipal.NTAccount]'{netbios_domain}\\Domain Admins') 建立擁有者後對 "
                'AD 路徑執行 Set-Acl，或執行 dsacls "{target_dn}" /takeownership。'
            ),
            (
                "調查擁有權是如何取得的：由低權限帳戶建立的物件，預設由該帳戶擁有，"
                "而 Creator Owner ACE 或父組織單位上的委派建立權限通常就是來源；請修正委派，"
                "使新物件由管理群組擁有。"
            ),
            (
                "對於敏感容器，在父組織單位上設定預設擁有者並啟用繼承，使新建立的物件由預定的管理群組擁有，"
                "而非由執行精靈的人擁有。"
            ),
            (
                "定期稽核特殊權限使用者、電腦、組織單位與網域根物件的擁有權，並對 Tier "
                "0 物件擁有者欄位修改的事件識別碼 5136 發出警示。"
            ),
        ],
    },
    "passwordinshare": {
        "_src": {
            "long": "91b687a31dad",
            "short": "01a76bc0f906",
            "remediation": "98ddc30b2da8",
        },
        "long": (
            "放在網路共用資料夾上的檔案，例如設定匯出、部署指令碼、備份複本與舊文件，"
            "常帶有佈建或疑難排解時遺留的純文字認證、API 金鑰或連接字串。與受管理的秘密存放區不同，"
            "共用資料夾累積了什麼內容很少受到稽核，因此多年前留在那裡的認證，現在仍可能有效且可用。"
            "{share_secret_access_clause}"
        ),
        "short": "{actor} 從 SMB 共用資料夾上的檔案中取得已儲存的認證。{share_secret_access_clause}",
        "remediation": [
            "{share_secret_access_removal}",
            "{share_secret_account_hardening}",
            "{share_secret_file_removal}",
            "{share_secret_rotation}",
        ],
    },
    "passwordspray": {
        "_src": {
            "long": "42159ae2d763",
            "short": "966d5fe8eb90",
            "remediation": "2ca0e0d3c547",
        },
        "long": (
            "對單一帳戶進行暴力密碼破解，幾次嘗試就會觸發帳戶鎖定。密碼噴灑則反其道而行："
            "以一個候選密碼 (例如 Summer2024! 這類季節加年份、Welcome1 這類值、"
            "公司名稱，或空白或預設密碼) 測試整份使用者清單，每一輪中每個帳戶只嘗試一次。"
            "由於每一輪的間隔都會配合網域的 lockoutThreshold 與觀察期間，badPwdCount "
            "永遠不會升高到足以鎖定任何單一帳戶，因此從任何一個使用者的角度來看，"
            "攻擊都很安靜。大型目錄幾乎總是至少有一個帳戶的擁有者選擇了弱式或從未變更的預設密碼，"
            "這使密碼噴灑成為未經驗證或低權限攻擊者可靠的入口管道。唯一的前提條件是有效的使用者名稱清單，"
            "而這份清單很容易取得：對目錄進行匿名或經過驗證的 LDAP 列舉，就會傳回每一個 "
            "sAMAccountName。在此路徑中，{actor} 利用該立足點針對 {target}。"
        ),
        "short": (
            "密碼噴灑在「許多」帳戶上嘗試「一個」常見密碼，同時維持在鎖定閾值之下，"
            "因此網域中任何一處的弱式或預設密碼，都能在不鎖定任何人的情況下提供立足點。"
        ),
        "remediation": [
            (
                "強制實施強式密碼原則並禁止常見與季節性密碼：若可使用 Azure AD Password "
                "Protection (或內部部署的禁用密碼清單)，請部署它以拒絕 Welcome1 與 "
                "Summer2024! 等值，並以 Get-ADDefaultDomainPasswordPolicy 稽核目前的基準。"
            ),
            (
                "透過 GPO (Computer Configuration > Policies > Windows Settings > Security "
                "Settings > Account Policies > Account Lockout Policy) 設定合理的帳戶鎖定原則："
                "鎖定閾值搭配足以削弱噴灑的觀察期間，並針對鎖定型阻斷服務加以調整，"
                "使噴灑無法輕易鎖定整個目錄。"
            ),
            (
                "在每個可從外部觸及的服務 (VPN、網頁郵件、遠端存取、同盟端點) 上要求多重要素驗證，"
                "使單憑猜中的密碼無法取得存取權。"
            ),
            (
                "監控安全性事件 4625 (登入失敗) 與 4771 (Kerberos 預先驗證失敗) 中的噴灑特徵 "
                "(許多不同的目標帳戶、單一來源、一個密碼，全部在同一觀察期間內)，並針對該模式發出警示，"
                "而非依據個別帳戶的失敗次數。"
            ),
        ],
    },
    "petitpotam": {
        "_src": {
            "long": "00358b296746",
            "short": "ea687693fa0e",
            "remediation": "b566f43979f6",
        },
        "long": (
            "PetitPotam 濫用加密檔案系統遠端通訊協定 (MS-EFSRPC)。其 EfsRpcOpenFileRaw "
            "與相關方法接受一個檔案路徑，當該路徑指向攻擊者控制的 UNC (\\\\attacker\\share\\file) "
            "時，目標電腦 {target} 就會回連並以自己的電腦帳戶進行驗證。{source_type} "
            "{source} 對 {target} 呼叫強制驗證方法 (最初透過 \\PIPE\\lsarpc 具名管道，"
            "在早期未修補的主機上甚至不需驗證即可觸及)，並擷取傳入的驗證。該電腦帳戶驗證接著會被中繼："
            "傳統上是中繼至 ADCS 網頁註冊端點 (ESC8)，為受害者取得憑證，而受害者若是網域控制站則危害最大，"
            "將強制驗證手法轉變為網域入侵。"
        ),
        "short": (
            "{source} 可以透過 MS-EFSRPC 強制 {target} 向攻擊者選定的主機驗證，"
            "擷取或中繼受害電腦的認證。"
        ),
        "remediation": [
            (
                "套用處理 EFSRPC 強制驗證的最新 Windows 更新，並依照 Microsoft 在 KB5005413 "
                "中的指引防範 NTLM 中繼攻擊。"
            ),
            (
                "在所有地方啟用 SMB 簽署，並在網域控制站上強制 LDAP 簽署與通道繫結，"
                "使遭強制的驗證無法被中繼。"
            ),
            (
                "在不需要 EFS 遠端管理之處，部署 RPC 篩選器 (netsh rpc filter)，封鎖來自不受信任網路的 "
                "MS-EFSRPC 介面。"
            ),
            (
                "在可行時停用 NTLM 改用 Kerberos，使遭強制的驗證不會產生任何可被中繼的內容，"
                "並移除 ADCS HTTP 網頁註冊 (常見的中繼目標)。"
            ),
        ],
    },
    "printerbug": {
        "_src": {
            "long": "11947a69711c",
            "short": "2e7ebe26f080",
            "remediation": "de5fe49ff2e3",
        },
        "long": (
            "PrinterBug 濫用列印系統遠端通訊協定 (MS-RPRN)。其 RpcRemoteFindFirstPrinterChangeNotificatio"
            "nEx 方法讓用戶端要求列印伺服器在列印變更時通知某個 UNC 路徑；當該路徑由攻擊者控制 "
            "(\\\\attacker\\...) 時，列印伺服器 {target} 就會回連並以其電腦帳戶進行驗證。"
            "任何執行列印多工緩衝處理器服務的主機都可被利用，而許多伺服器 (包括網域控制站) "
            "預設都啟用了列印多工緩衝處理器。{source_type} {source} 透過 \\PIPE\\spoolss "
            "具名管道對 {target} 觸發回呼，並擷取電腦帳戶驗證，然後將其中繼 (例如中繼至 "
            "ADCS ESC8，或中繼至 LDAP 以設定以資源為基礎的限制委派)，朝 {target} "
            "提升權限。"
        ),
        "short": (
            "{source} 可以透過列印系統遠端通訊協定 (MS-RPRN) 強制 {target} 向攻擊者選定的主機驗證，"
            "擷取或中繼受害電腦的認證。"
        ),
        "remediation": [
            (
                "在每部不需要列印的伺服器上停用列印多工緩衝處理器服務，尤其是網域控制站："
                "Set-Service -Name Spooler -StartupType Disabled; Stop-Service Spooler。"
            ),
            (
                "在必須執行列印多工緩衝處理器之處，部署將「Allow Print Spooler to accept "
                "client connections」設為 Disabled 的 GPO，以封鎖遠端列印通知。"
            ),
            "啟用 SMB 簽署並強制 LDAP 簽署與通道繫結，使遭強制的電腦驗證無法被中繼。",
            "優先使用 Kerberos 而非 NTLM，並移除 ADCS HTTP 網頁註冊，使常見的中繼目標無法使用。",
        ],
    },
    "printnightmare": {
        "_src": {
            "long": "0e67ac814b39",
            "short": "58b3c8c29422",
            "remediation": "c99e5ffd2573",
        },
        "long": (
            "PrintNightmare (CVE-2021-34527，以及 CVE-2021-1675) 是 Windows 列印多工緩衝處理器服務中的缺陷"
            "。RpcAddPrinterDriverEx 方法未正確驗證新增印表機驅動程式的呼叫者是否具有必要權限，"
            "因此經過驗證的使用者可以指示列印多工緩衝處理器從本機或遠端路徑載入任意 "
            "DLL「驅動程式」。由於列印多工緩衝處理器以 SYSTEM 身分執行，載入的程式碼會以完整的本機權限執行"
            "：在主機上造成本機權限提升，而當有弱點的列印多工緩衝處理器透過網路被鎖定時，"
            "則會造成遠端程式碼執行。{source_type} {source} 利用 {target} 的列印多工緩衝處理器以 "
            "SYSTEM 身分執行程式碼；若目標是網域控制站，就是立即的網域入侵。將驅動程式載入執行中的 "
            "SYSTEM 服務具有破壞性，可能使主機不穩定，因此 ADscan 只回報此暴露風險，"
            "並不執行它。"
        ),
        "short": (
            "{source} 可以濫用 {target} 上的列印多工緩衝處理器載入攻擊者提供的驅動程式並以 "
            "SYSTEM 身分執行程式碼，或在遠端列印多工緩衝處理器上取得程式碼執行能力。"
        ),
        "remediation": [
            (
                "在每部不需要列印的伺服器上停用列印多工緩衝處理器服務，尤其是網域控制站 "
                "(Set-Service -Name Spooler -StartupType Disabled; Stop-Service Spooler)。"
            ),
            (
                "套用 CVE-2021-34527 安全性更新，並強制 Point and Print 限制 GPO，使只有系統管理員能安裝印表機"
                "驅動程式 (RestrictDriverInstallationToAdministrators = 1)。"
            ),
            (
                "在必須執行列印多工緩衝處理器之處，透過將「Allow Print Spooler to accept "
                "client connections」設為 Disabled 的 GPO 封鎖對它的遠端連線。"
            ),
            (
                "監控表示新增了非預期驅動程式的列印多工緩衝處理器驅動程式載入事件 (Microsoft-Windows-PrintSer"
                "vice 事件識別碼 316)。"
            ),
        ],
    },
    "privilegedgroupcontrol": {
        "_src": {
            "long": "8e79ed8f304d",
            "short": "92868de7cc83",
            "remediation": "4baa7d8e8e2b",
        },
        "long": (
            "有些群組成員資格「本身」就是入侵：一旦加入該群組，就不再需要任何利用步驟。"
            "當{source_type} {source} 屬於終端特殊權限控制群組 (Domain Admins、"
            "Enterprise Admins、BUILTIN\\Administrators，或其他權限能直接控制 {target} "
            "的群組) 時，成員資格本身就授予了控制權：Domain Admin 本來就能對網域中的任何物件採取行動，"
            "因此不需要另外執行任何攻擊。此邊存在於圖中，是為了讓這項控制權明確呈現而非隱含："
            "它記錄了路徑已到達一個群組成員資格就已擁有目標的主體。風險不在於要偵測的技術，"
            "而在於需要說明理由的成員資格：這類群組的每個成員，在該群組所控制的範圍內實際上都等同 "
            "Tier 0，因此這些群組中出現非預期或巢狀的成員資格，本身就是發現事項。"
            "修補方式是成員資格衛生，而非修補通訊協定。"
        ),
        "short": (
            "{source} 是直接控制 {target} 之終端特殊權限群組的成員，因此單憑成員資格就持有該控制權，"
            "不需要任何進一步的技術。"
        ),
        "remediation": [
            (
                "稽核每個終端特殊權限群組的遞迴成員資格，並移除不需要常設成員資格的帳戶："
                "Get-ADGroupMember -Identity 'Domain Admins' -Recursive (對 Enterprise "
                "Admins、Schema Admins 與 BUILTIN\\Administrators 重複執行)。"
            ),
            (
                "消除 Tier 0 群組中的巢狀群組，使單一較低層級的群組無法在不知不覺中授予 "
                "Domain Admin；特殊權限群組只應包含經個別審查的專用管理帳戶。"
            ),
            (
                "採用即時 / 有時限的特殊權限存取 (特殊權限存取管理)，使帳戶只在工作期間被加入 "
                "Tier 0 群組，讓常設成員資格接近於零。"
            ),
            (
                "以 AdminSDHolder / SDProp 機制保護這些群組，並對任何 Tier 0 群組的事件識別碼 "
                "4728/4756 (成員已加入啟用安全性的全域/萬用群組) 發出警示。"
            ),
        ],
    },
    "raisechild": {
        "_src": {
            "long": "c34637e94e04",
            "short": "fd02fddc41d1",
            "remediation": "26d2b5a2e0d1",
        },
        "long": (
            "在單一樹系內，子網域與其父網域共用跨領域信任金鑰，而樹系是單一的安全性邊界："
            "因此完整入侵子網域，就能取得接管樹系根網域所需的資料。{source} 在入侵子網域 "
            "(持有其 krbtgt 金鑰) 後，偽造一張跨領域票證授權票證，並且由於樹系內不套用 "
            "SID 篩選，將樹系根網域 Enterprise Admins 的 SID 注入票證的 SID 歷程記錄欄位。"
            "出示給父網域時，該票證會被視為 Enterprise Admins 的成員，進而取得樹系根網域、"
            "乃至整個樹系的控制權。這是典型的子網域到父網域 / SID 歷程記錄權限提升："
            "它屬於樹系信任模型的結構特性，沒有任何設定錯誤可供修補，這正是為什麼真正的安全性邊界是樹系而"
            "非網域，也是為什麼每個子網域都必須以與根網域相同的標準管理。前提條件是完整入侵子網域 "
            "(取得其 krbtgt 金鑰)。"
        ),
        "short": (
            "{source} 使用共用的樹系信任金鑰，偽造注入樹系根網域特殊權限 SID 歷程記錄的跨領域票證，"
            "從遭入侵的子網域提升至樹系根網域。"
        ),
        "remediation": [
            (
                "以與樹系根網域相同的 Tier 0 標準管理每個子網域：安全性邊界是樹系而非網域，"
                "因此子網域遭入侵就等於樹系遭入侵；沒有任何 ACL 或信任設定能將兩者分開。"
            ),
            (
                "任何疑似子網域遭入侵之後，將子網域的 krbtgt 密碼重設兩次，並將樹系根網域視為可能已遭入侵："
                "也輪替樹系根網域的 Tier 0 認證與根網域的 krbtgt。"
            ),
            (
                "將樹系中的網域數量降到最低；每多一個子網域，就多一條通往根網域的路徑。"
                "若不需要多網域模型，請考慮整併為單一網域。"
            ),
            (
                "監控樹系根網域網域控制站上帶有 Enterprise Admins SID 歷程記錄之跨領域票證的事件識別碼 "
                "4768/4769，以及來自子網域主體的複寫 (事件 4662)。"
            ),
        ],
    },
    "readgmsapassword": {
        "_src": {
            "long": "9ee067bb3bdb",
            "short": "9bacd7847be6",
            "remediation": "6ff4831f9047",
        },
        "long": (
            "ReadGMSAPassword 讓 {source} 能讀取群組受管理的服務帳戶 {target} 的 "
            "msDS-ManagedPassword 屬性，取得目前的密碼 blob。{source} 接著衍生出 "
            "NT 雜湊，並直接模擬 {target}。"
        ),
        "short": "{source} 可以取得 gMSA {target} 的受管理密碼。",
        "remediation": [
            "將 {source} 從 {target} 的 msDS-GroupMSAMembership 中移除。",
            "將 gMSA 密碼擷取主體縮減為實際需要它的服務主機。",
        ],
    },
    "readlapspassword": {
        "_src": {
            "long": "a6847dadf7eb",
            "short": "e5922cc030ea",
            "remediation": "469e6a425b0f",
        },
        "long": (
            "ReadLAPSPassword 邊表示 {source} 對 {target} 的 ms-Mcs-AdmPwd (或 "
            "ms-LAPS-Password) 屬性具有 Control Access 權限。{source} 只要透過 "
            "LDAP 查詢該屬性，就能取得純文字的本機 Administrator 密碼並轉向 {target}。"
        ),
        "short": "{source} 可以從 AD 讀取 {target} 的本機系統管理員密碼。",
        "remediation": [
            (
                "移除 {source} 在 {target} 上對 ms-Mcs-AdmPwd / ms-LAPS-Password 的 "
                "Control Access ACE。"
            ),
            (
                "透過帶有 LAPS GUID 的事件識別碼 4662，稽核對 ms-LAPS-Password 的 LDAP "
                "讀取。"
            ),
        ],
    },
    "scheduledtask": {
        "_src": {
            "long": "e904a4769b89",
            "short": "8cc49650c7b9",
            "remediation": "c33dbfe11a94",
        },
        "long": (
            "Windows 工作排程器可以註冊一個在既有互動式登入工作階段內容中執行的工作。"
            "在工作階段主機上持有系統管理員權限的攻擊者，會把它當作模擬手法：建立一個繫結至目前已登入使用"
            "者 (例如特殊權限操作人員) 之登入工作階段的工作，工作觸發時便以該使用者的權杖與權限執行，"
            "攻擊者完全不需要取得密碼或雜湊。這就是在主機上觀察到高價值工作階段背後的具體濫用方式："
            "本機系統管理員權限加上工作排程器 RPC 介面，就足以把「有特殊權限的人登入這裡」"
            "變成「我現在以那個人的身分行動」。一旦成員伺服器遭到控制，此技術就是標準的橫向移動 "
            "/ 權限繼承步驟。"
        ),
        "short": (
            "攻擊者在工作階段主機上具有系統管理員權限時，可註冊一個以已登入使用者之工作階段為主體的排程工"
            "作，使工作以該使用者身分執行並模擬他。"
        ),
        "remediation": [
            (
                "限制主機上的本機系統管理員權限 (前提條件)：Invoke-Command -ComputerName "
                "{target_hostname} -ScriptBlock { Get-LocalGroupMember -Group 'Administrators' "
                "}，並移除每個不需要該權限的主體。"
            ),
            (
                "強制層級分離，使特殊權限帳戶不會在成員伺服器上保有互動式工作階段，"
                "以免本機系統管理員遭入侵時被透過排程工作模擬。"
            ),
            (
                "啟用工作排程器作業記錄並稽核工作建立 (事件識別碼 4698)；對主體為已登入使用者工作階段、"
                "且並非由變更管理流程建立的工作發出警示。"
            ),
            (
                "將高價值帳戶加入 Protected Users，並在非 Tier 0 主機上為 Tier 0 群組套用「Deny "
                "log on locally」GPO，以縮小值得模擬的工作階段範圍。"
            ),
        ],
    },
    "spnjack": {
        "_src": {
            "long": "e7e67da6c9ac",
            "short": "4f1e934e9826",
            "remediation": "480777093b41",
        },
        "long": (
            "SPN 劫持 (SPN-jacking) 濫用帶有通訊協定轉換 (T2A4D / TrustedToAuthForDelegation "
            "旗標) 的限制委派，並搭配對服務主體名稱的寫入權限。{source_type} {source} "
            "持有 msDS-AllowedToDelegateTo 項目加上 TrustedToAuthForDelegation，"
            "這讓它能透過 S4U2Self 再 S4U2Proxy，為其委派清單中指名的特定服務要求票證，"
            "而且關鍵在於，它能以「任何」使用者的身分要求這些票證 (通訊協定轉換)。"
            "所謂「劫持」，是因為 SPN 並非永久繫結於某一部主機：只要將委派清單中出現的 "
            "SPN 從其合法擁有者移到 {target} 上，攻擊者既有的委派權限就會解析到 "
            "{target}。接著它執行 S4U，取得模擬特殊權限使用者 (例如網域系統管理員) "
            "存取 {target} 的服務票證，從而取得該主機的特殊權限存取。這將屬性操控 "
            "(移動 SPN) 與主體本來就合法持有的委派串連起來，因此既不需要受害者的密碼，"
            "也不需要新的委派授權。"
        ),
        "short": (
            "{source} 劫持一個被委派的 SPN：將它可委派的 SPN 移到 {target} 上，"
            "再濫用帶有通訊協定轉換的限制委派 (S4U)，對 {target} 模擬任何使用者。"
        ),
        "remediation": [
            (
                "列舉設定了帶有通訊協定轉換之限制委派的帳戶，並在不需要時移除該旗標："
                "Get-ADObject -LDAPFilter '(&(msDS-AllowedToDelegateTo=*)(userAccountControl:1.2.840.113556.1"
                ".4.803:=16777216))'，然後執行 Set-ADAccountControl -Identity <account> "
                "-TrustedToAuthForDelegation $false。"
            ),
            (
                "限制誰能寫入 servicePrincipalName，使攻擊者無法將 SPN 移到目標上："
                '(Get-Acl "AD:{target_dn}").Access | Where-Object { $_.ObjectType -eq '
                "'f3a64788-5306-11d1-a9c5-0000f80367c1' }；以 dsacls 撤銷非系統管理員的寫入 "
                "ACE。"
            ),
            (
                "將敏感帳戶加入 Protected Users 群組，並設定「Account is sensitive "
                "and cannot be delegated」(Set-ADAccountControl -AccountNotDelegated "
                "$true)，使它們永遠無法透過委派被模擬。"
            ),
            (
                "監控 servicePrincipalName 變更的事件識別碼 5136，以及 S4U2Proxy 票證要求的事件識別碼 "
                "4769；特殊權限使用者被委派服務帳戶模擬至某部主機，就是 SPN 劫持的特徵。"
            ),
        ],
    },
    "sqladmin": {
        "_src": {
            "long": "11734a37ba71",
            "short": "a42551e0ada3",
            "remediation": "1273bccc2c25",
        },
        "long": (
            "SQL Server sysadmin 是對資料庫執行個體的完全控制：讀寫每個資料庫、"
            "重新設定伺服器，以及 (對網域入侵而言具決定性的) 啟用並執行 xp_cmdshell，"
            "以 SQL Server 服務帳戶的身分在 {target} 上執行作業系統命令。當{source_type} "
            "{source} 是執行個體上的 sysadmin 時 (直接、透過對應至 sysadmin 登入的 "
            "Windows 群組，或透過連結的伺服器鏈)，它就能將資料庫控制轉為主機程式碼執行，"
            "並從那裡提升至 SYSTEM。sysadmin 經常被授予得過於廣泛 (應用程式帳戶、"
            "Windows 群組，或對應進來的 BUILTIN\\Administrators)，因此這項存取權經常在沒有人刻意讓可觸及網"
            "域的系統管理員持有的情況下存在。後續的權限提升 (SeImpersonate potato、"
            "權杖竊取、TRUSTWORTHY 資料庫濫用) 都是從這個立足點開始。前提條件是在 "
            "SQL Server 執行個體上具有 sysadmin 登入。"
        ),
        "short": (
            "{source} 對 {target} 上的 MSSQL 執行個體持有 sysadmin，因此能完全控制資料庫伺服器，"
            "並透過 xp_cmdshell 在主機上執行作業系統命令。"
        ),
        "remediation": [
            (
                "稽核 SQL sysadmin 伺服器角色，並移除每個不需要它的主體，特別是應用程式登入、"
                "Windows 群組，以及任何 BUILTIN\\Administrators 對應：SELECT p.name "
                "FROM sys.server_role_members r JOIN sys.server_principals p ON r.member_principal_id "
                "= p.principal_id WHERE r.role_principal_id = SUSER_ID('sysadmin');。"
            ),
            (
                "維持停用 xp_cmdshell (EXEC sp_configure 'xp_cmdshell',0; RECONFIGURE;)，"
                "使 sysadmin 立足點無法執行作業系統命令，並授予應用程式其所需的最低資料庫角色，"
                "而非 sysadmin。"
            ),
            (
                "以低權限的 gMSA 執行 SQL Server 服務，並在資料庫主機上強制層級分離，"
                "使即使以服務帳戶身分執行作業系統命令，也無法觸及特殊權限認證。"
            ),
            (
                "監控登入 sysadmin 角色的 SQL 登入，以及主機上 xp_cmdshell 子處理程序的事件識別碼 "
                "4688；對將登入加入 sysadmin 的 sp_addsrvrolemember 呼叫發出警示。"
            ),
        ],
    },
    "synclapspassword": {
        "_src": {
            "long": "d63ef31dcb24",
            "short": "8cd79dee22ea",
            "remediation": "fe548d0127d0",
        },
        "long": (
            "本機系統管理員密碼解決方案 (LAPS) 將每部已加入網域之電腦的隨機本機系統管理員密碼，"
            "儲存在電腦物件的目錄屬性中：舊版 LAPS 為 ms-Mcs-AdmPwd，Windows LAPS "
            "為 msLAPS-Password / msLAPS-EncryptedPassword 屬性。對該保密屬性的讀取權限本應限於一小群系統"
            "管理員，但設定錯誤的 ACL 可能將其授予範圍更廣的主體。當{source_type} "
            "{source} 能讀取 (或複寫) {target} 的 LAPS 屬性時，就能取得該主機目前的純文字本機系統管理員密"
            "碼，並以完整的本機管理權限登入，再從那裡傾印快取的認證並繼續轉移。"
            "由於密碼儲存在目錄中，不需要在目標上執行任何程式碼：只要一個過於寬鬆的讀取 "
            "ACE，就能把目錄存取轉變為主機入侵。"
        ),
        "short": (
            "{source} 可以讀取或複寫 {target} 受 LAPS 管理的本機系統管理員密碼，"
            "從目錄中取得純文字的本機系統管理員認證。"
        ),
        "remediation": [
            (
                "檢查電腦物件上 LAPS 密碼屬性的讀取 ACL，並移除每個非核准系統管理員的主體："
                "Find-AdmPwdExtendedRights -Identity <OU> (舊版 LAPS) 或 Find-LapsADExtendedRights "
                "-Identity <OU> (Windows LAPS)。"
            ),
            (
                "將舊版 Microsoft LAPS (ms-Mcs-AdmPwd，以純文字儲存在目錄中) 移轉至使用加密密碼儲存 "
                "(msLAPS-EncryptedPassword) 的 Windows LAPS，使該屬性即使遇到過於寬鬆的 "
                "ACE 也無法以純文字讀取。"
            ),
            (
                "依組織單位將 LAPS 讀取委派限定於負責這些主機的特定管理群組，絕不委派給 "
                "Authenticated Users 等範圍廣泛的群組；以 Set-AdmPwdReadPasswordPermission "
                "/ Set-LapsADReadPasswordPermission 重新套用委派。"
            ),
            (
                "立即輪替外洩的本機密碼 (Reset-AdmPwdPassword / Reset-LapsPassword)，"
                "並稽核非預期主體讀取 LAPS 屬性的事件識別碼 4662。"
            ),
        ],
    },
    "unconstraineddelegation": {
        "_src": {
            "long": "664494e74442",
            "short": "82ef4ffb85a2",
            "remediation": "527699998925",
        },
        "long": (
            "{source} 被標記為 TRUSTED_FOR_DELEGATION (非限制委派)。任何向 {source} "
            "驗證的使用者，包括透過 Printer Bug / PetitPotam 被強制驗證的 Domain "
            "Admins，都會在 {source} 的 LSASS 中留下可轉寄的 TGT。攻擊者傾印該 "
            "TGT，並以該使用者身分轉向 {target}。"
        ),
        "short": "{source} 可以擷取向其驗證之任何使用者的 TGT。",
        "remediation": [
            (
                "除非絕對必要，否則移除 {source} 上的 TRUSTED_FOR_DELEGATION；優先使用限制委派或以資源為基礎的"
                "委派。"
            ),
            (
                "將 Tier 0 帳戶加入 Protected Users，或標記為「Account is sensitive "
                "and cannot be delegated」。"
            ),
        ],
    },
    "useraspass": {
        "_src": {
            "long": "edb285255a70",
            "short": "6fd0cd51cf97",
            "remediation": "6b12d03506bf",
        },
        "long": (
            "一種常見的弱式認證類別，是密碼與使用者名稱相同或極為相近的帳戶。使用者名稱是公開的："
            "對目錄進行匿名或經過驗證的 LDAP 列舉，就會傳回每一個 sAMAccountName，"
            "因此密碼實際上早已為人所知，完全不需要破解。在網域的帳戶清單上逐一以帳戶名稱作為其密碼進行測"
            "試，就能取得立足點；若嘗試的間隔維持在鎖定觀察期間之下，連一個帳戶都不會被鎖定。"
            "這種模式往往殘留在匆忙建立且從未重新檢視的服務、測試與預設帳戶上，"
            "這也是為什麼它在大型或維護鬆散的目錄中，始終是可靠的入口管道。在此路徑中，"
            "{actor} 利用該立足點針對 {target}。"
        ),
        "short": (
            "帳戶 {target} 使用自己的使用者名稱作為密碼，因此只要猜一次 (就是 sAMAccountName "
            "本身) 就能以該帳戶身分驗證。"
        ),
        "remediation": [
            (
                "強制實施拒絕以使用者名稱或帳戶名稱作為密碼的密碼原則：若可使用 Azure "
                "AD Password Protection (或內部部署的禁用密碼清單)，請將帳戶名稱及其常見變體加入禁用清單，"
                "並以 Get-ADDefaultDomainPasswordPolicy 稽核目前的基準。"
            ),
            (
                "執行認證稽核，找出密碼與使用者名稱相同的帳戶，並以 Set-ADAccountPassword "
                "強制重設，再執行 Set-ADUser -ChangePasswordAtLogon $true，優先處理最常出現此模式的服務、"
                "測試與預設帳戶。"
            ),
            (
                "透過 GPO (Computer Configuration > Policies > Windows Settings > Security "
                "Settings > Account Policies > Account Lockout Policy) 設定帳戶鎖定原則："
                "鎖定閾值搭配足以削弱間隔式噴灑的觀察期間，並加以調整，使噴灑無法輕易鎖定整個目錄。"
            ),
            (
                "在每個可從外部觸及的服務 (VPN、網頁郵件、遠端存取、同盟端點) 上要求多重要素驗證，"
                "使猜中的「名稱即密碼」本身無法取得存取權。"
            ),
            (
                "監控安全性事件 4625 (登入失敗) 與 4771 (Kerberos 預先驗證失敗) 中的噴灑特徵 "
                "(同一觀察期間內，來自單一來源的許多不同目標帳戶)，並針對該模式發出警示，"
                "而非依據個別帳戶的失敗次數。"
            ),
        ],
    },
    "userdescription": {
        "_src": {
            "long": "babeb87bfb94",
            "short": "c81d11bdfcc4",
            "remediation": "539fc0a46509",
        },
        "long": (
            "系統管理員有時為了方便，會將密碼、臨時密碼或服務認證記錄在帳戶的 description "
            "或 info 屬性中。依預設，每個經過驗證的網域使用者都能讀取這些屬性，"
            "在某些網域中匿名繫結也能讀取，因此秘密會以純文字洩露給任何列舉目錄的人。"
            "ADscan 透過 LDAP 讀取這些屬性，並以網域驗證任何取得的值，以確認登入確實有效。"
            "不需要任何權限提升或破解：認證就這樣放在所有人可讀取的欄位中。在衛生鬆散的網域中，"
            "它始終是低成本的入口管道，而在此路徑中，{actor} 將以這種方式取得的值用於 "
            "{target}。"
        ),
        "short": (
            "純文字認證儲存在 {target} 的 LDAP description 或 info 屬性中，任何經過驗證 "
            "(且經常是任何匿名) 的目錄讀取都會傳回它，因此密碼不需破解就直接洩露。"
        ),
        "remediation": [
            (
                '以 Get-ADUser -Filter {Description -like "*"} -Properties Description, '
                "info | Select-Object SamAccountName, Description, info 稽核每個帳戶的 "
                "description 與 info 屬性中是否儲存了秘密，並逐一手動檢查每個結果中任何看似密碼的內容。"
            ),
            (
                "對於找到的每個認證，清除該屬性 (Set-ADUser -Identity <account> -Clear "
                "Description, info)，並立即以 Set-ADAccountPassword 輪替外洩的密碼："
                "該值必須視為已遭入侵，而不只是隱藏起來。"
            ),
            (
                "訓練系統管理員絕不將密碼儲存在目錄屬性中，並記錄一個核准的秘密存放區 "
                "(特殊權限存取或秘密管理系統)，作為服務認證唯一應存放的地方。"
            ),
            (
                "在可行時收緊敏感屬性的讀取權限：移除匿名 LDAP 讀取 (dsHeuristics)，"
                "並檢查帶有敏感描述資料之帳戶上預設的已驗證使用者讀取 ACL。"
            ),
            (
                "排定定期執行 description/info 稽核，以便迅速發現新加入的秘密，並在已啟用物件稽核之處，"
                "透過事件識別碼 4662 對這些屬性的目錄讀取發出警示。"
            ),
        ],
    },
    "writeaccountrestrictions": {
        "_src": {
            "long": "b058b3c7ced7",
            "short": "2d26e8c24547",
            "remediation": "241dcb102f6b",
        },
        "long": (
            "帳戶限制屬性集合 (Account Restrictions) 包含數個帳戶控制屬性，而對「電腦」"
            "物件上此屬性集合的寫入權限，包括對 msDS-AllowedToActOnBehalfOfOtherIdentity "
            "的寫入權限：這正是設定以資源為基礎之限制委派 (RBCD) 的屬性。當{source_type} "
            "{source} 能寫入 {target} 的帳戶限制時，就能將該屬性指向一個它已控制的電腦帳戶，"
            "授權該受控帳戶透過 S4U2Self + S4U2Proxy 對 {target} 上的服務模擬「任何」"
            "使用者。攻擊者接著以 (例如) 網域系統管理員的身分要求 {target} 上某項服務的服務票證，"
            "取得該主機的特殊權限存取。若攻擊者尚未擁有電腦帳戶，它會建立一個 (受 "
            "ms-DS-MachineAccountQuota 限制) 作為委派對方。這會將電腦上的屬性寫入 "
            "ACE 轉變為對該電腦的完整入侵。此濫用需要一個帶有 SPN 的受控帳戶作為委派對方；"
            "透過已擁有的電腦進行 RBCD，即使 MachineAccountQuota 已用盡也能成功。"
        ),
        "short": (
            "{source} 可以寫入 {target} 的帳戶限制屬性集合；在電腦物件上，這包括 "
            "msDS-AllowedToActOnBehalfOfOtherIdentity，可啟用以資源為基礎的限制委派。"
        ),
        "remediation": [
            (
                '列舉誰能寫入電腦上的帳戶限制屬性集合，並移除非管理主體：(Get-Acl "AD:{target_dn}").Access '
                "| Where-Object { $_.ObjectType -eq '4c164200-20c0-11d0-a768-00aa006e0529' "
                "}。"
            ),
            (
                "讀取 RBCD 屬性，若有非預期的值則加以清除：先執行 Get-ADComputer {target_hostname} "
                "-Properties msDS-AllowedToActOnBehalfOfOtherIdentity，再執行 Set-ADComputer "
                "{target_hostname} -Clear msDS-AllowedToActOnBehalfOfOtherIdentity。"
            ),
            (
                "將 ms-DS-MachineAccountQuota 設為 0 (Set-ADDomain -Identity <domain> "
                "-Replace @{'ms-DS-MachineAccountQuota'=0})，使攻擊者無法建立新的電腦帳戶作為委派對方。"
                "請注意，這無法阻止透過已擁有的電腦進行 RBCD，因此上述 ACE 修正才是主要的控制措施。"
            ),
            (
                "稽核 msDS-AllowedToActOnBehalfOfOtherIdentity 變更的事件識別碼 5136，"
                "以及 S4U2Proxy 票證要求的事件識別碼 4769，並對設定給非服務電腦帳戶的委派發出警示。"
            ),
        ],
    },
    "writedacl": {
        "_src": {
            "long": "895f448362e7",
            "short": "6d327a7b7823",
            "remediation": "d2efdf3fad57",
        },
        "long": (
            "WriteDACL 讓 {source} 能修改{target_type} {target} 的任意存取控制清單 "
            "(DACL)。攻擊者新增一個授予自己完全控制的 ACE，然後就像直接擁有該物件一樣進行權限提升。"
            "{acl_abuse_clause}"
        ),
        "short": "{source} 可以改寫{target_type} {target} 的 ACL，並授予自己完全控制。",
        "remediation": [
            (
                "移除 {source} 在 {target} (辨別名稱 `{target_dn}`) 上持有的 WriteDACL "
                'ACE。以 `(Get-Acl "AD:\\{target_dn}").Access | Where-Object IdentityReference '
                "-like '*{source_identity}*'` 列出 {source} 目前在其上持有的權限，再以 "
                '`dsacls "{target_dn}" /R "{netbios_domain}\\{source_identity}"` 刪除這些項目。'
                "變更前：該項目為 ActiveDirectoryRights=WriteDacl、AccessControlType=Allow。"
                "變更後：相同的查詢對該主體不傳回任何結果。"
            ),
            (
                "只授回該主體確實需要的委派，絕不授予對物件安全性描述元的寫入權限。"
                "WriteDACL 之所以等同接管，是因為持有者可以改寫 DACL 加入任何想要的權限："
                "授予自己完全控制的 GenericAll ACE，或者當 {target} 是網域 (或網域控制站) "
                "物件時，加入授權對目錄中每個秘密 (包括 krbtgt) 執行 DCSync 的兩項複寫權限 "
                "(DS-Replication-Get-Changes 與 DS-Replication-Get-Changes-All)。請使用委派控制精靈進行限定範"
                "圍的授權，而非範圍廣泛的 WriteDacl。"
            ),
            (
                "在移除 ACE 之前，先清除該主體已透過它寫入的任何內容，否則接管在修補後仍然有效。"
                '讀取物件的 ACL，找出該主體新增的 ACE：`(Get-Acl "AD:\\{target_dn}").Access '
                "| Where-Object { $_.ActiveDirectoryRights -match 'GenericAll|WriteDacl|WriteOwner' "
                "-or $_.ObjectType -in '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04f"
                "c2dcd2' }`。這兩個 GUID 是 Get-Changes 與 Get-Changes-All 複寫權限；"
                "傳回結果中 Domain Admins、Enterprise Admins、Domain Controllers 或 "
                'SYSTEM 以外的任何主體，都應以 `dsacls "{target_dn}" /R "{netbios_domain}\\<principal>"` '
                "移除。"
            ),
            (
                '確認沒有其他主體對同一物件持有同等的控制權：`(Get-Acl "AD:\\{target_dn}").Access '
                "| Where-Object { $_.ActiveDirectoryRights -match 'GenericAll|WriteDacl|WriteOwner' "
                "-and $_.AccessControlType -eq 'Allow' }`。傳回的結果中，Domain Admins、"
                "Enterprise Admins 或 SYSTEM 以外的任何主體，都是以不同主體呈現的相同發現事項。"
            ),
            (
                "稽核此變更：事件識別碼 5136 記錄物件上被修改的存取控制清單，事件識別碼 "
                "4662 記錄目錄複寫存取本身。兩者都需要在容器上啟用 DS Access 稽核。"
            ),
        ],
    },
    "writelogonscript": {
        "_src": {
            "long": "d9d6e83e1562",
            "short": "5db14ef1b075",
            "remediation": "f8ec760f9099",
        },
        "long": (
            "使用者物件的 scriptPath 屬性指定一個登入指令碼，工作站會在每次互動式登入時以該使用者的內容執"
            "行它。當{source_type} {source} 能寫入 {target} 的 scriptPath 時，就會將該屬性指向它所控制的指"
            "令碼 (放在經過驗證的使用者都能讀取的 NETLOGON 共用資料夾上，或可觸及的 "
            "UNC 路徑上)。{target} 下次登入時，該指令碼就會以 {target} 的權限執行，"
            "讓攻擊者在不知道受害者密碼的情況下，以受害者身分執行程式碼。這是一種等待登入的手法："
            "承載依使用者的時程觸發，而非攻擊者的時程，因此它需要耐心而非立即見效，"
            "而且取決於目標是否真的登入，以及攻擊者能否將所參照的指令碼內容寫入工作站會讀取的路徑。"
            "此暴露來自使用者物件上的寫入 ACE，加上對登入指令碼位置的寫入權限。"
        ),
        "short": (
            "{source} 可以將 {target} 的 scriptPath (登入指令碼) 設為攻擊者控制的內容，"
            "因此 {target} 下次登入時，就會以該使用者身分執行攻擊者的程式碼。"
        ),
        "remediation": [
            (
                "列出誰能寫入使用者物件的 scriptPath 屬性，並移除非管理主體：(Get-Acl "
                '"AD:{target_dn}").Access | Where-Object { $_.ActiveDirectoryRights '
                "-match 'WriteProperty' }。"
            ),
            (
                '以 dsacls 撤銷有問題的寫入 ACE (dsacls "{target_dn}" /R "{source_identity}")，'
                "使只有系統管理員能設定登入指令碼，並優先使用群組原則登入指令碼而非個別使用者的 "
                "scriptPath，使該屬性不再是個別物件的寫入目標。"
            ),
            (
                "鎖定登入指令碼的位置：將 NETLOGON 共用資料夾 (以及 scriptPath 參照的任何 "
                "UNC 路徑) 的寫入權限限制為系統管理員，並稽核其內容中是否有非預期的檔案。"
            ),
            (
                "稽核 scriptPath 屬性變更的事件識別碼 5136，並監控 NETLOGON 中新增/修改的指令碼檔案；"
                "對非管理主體設定的 scriptPath 發出警示。"
            ),
        ],
    },
    "writeowner": {
        "_src": {
            "long": "e7c239d1963b",
            "short": "73373e26a258",
            "remediation": "3bc00fdd2458",
        },
        "long": (
            "WriteOwner 讓 {source} 能取得{target_type} {target} 的擁有權。一旦奪取擁有權，"
            "攻擊者就能隨意改寫 DACL，授予對該物件的完全控制。{acl_abuse_clause}"
        ),
        "short": "{source} 可以取得{target_type} {target} 的擁有權，並授予自己完全控制。",
        "remediation": [
            (
                "將 {target} 的擁有者重設為管理群組，然後移除 {source} 持有的 WriteOwner "
                "ACE。擁有權本身就是濫用所在：擁有者可以隨意改寫 DACL，因此必須先重新取回擁有權："
                '`$acl = Get-Acl "AD:\\{target_dn}"; $acl.SetOwner([System.Security.Principal.NTAccount]\'{netb'
                'ios_domain}\\Domain Admins\'); Set-Acl "AD:\\{target_dn}" $acl`。接著以 '
                '`dsacls "{target_dn}" /R "{netbios_domain}\\{source_identity}"` 刪除該主體的 '
                'ACE。變更前：`(Get-Acl "AD:\\{target_dn}").Owner` 傳回 {source} (或其控制的群組)，'
                "且其 ACE 為 ActiveDirectoryRights=WriteOwner。變更後：擁有者為 Domain "
                "Admins，且查詢對該主體不傳回任何結果。"
            ),
            (
                "在移除權限之前，先清除該主體已透過擁有權做過的任何事，否則接管在修補後仍然有效。"
                "一旦它擁有 {target}，就可能已改寫 DACL，因此請讀取 ACL 並移除它新增的任何 "
                'ACE：`(Get-Acl "AD:\\{target_dn}").Access | Where-Object { $_.ActiveDirectoryRights '
                "-match 'GenericAll|WriteDacl|WriteOwner' -and $_.AccessControlType "
                "-eq 'Allow' }`。傳回結果中 Domain Admins、Enterprise Admins、Domain "
                'Controllers 或 SYSTEM 以外的任何主體，都應以 `dsacls "{target_dn}" '
                '/R "{netbios_domain}\\<principal>"` 移除。'
            ),
            (
                "只授回該主體確實需要的委派，絕不授予 WriteOwner (或完全控制)。請使用委派控制精靈，"
                '或限定範圍的屬性層級 ACE，例如 `dsacls "{target_dn}" /G "{netbios_domain}\\<group>:WP;descrip'
                'tion"`，使委派無法觸及物件的擁有權或其整個 DACL。'
            ),
            (
                "若 {target} 是帳戶，請將其加入 Protected Users，並讓 Tier 0 物件不在一般委派所套用的組織單位"
                "中，使日後範圍廣泛的授權無法透過繼承觸及它們。"
            ),
            (
                "稽核此變更：事件識別碼 5136 記錄物件上被修改的存取控制清單與擁有者變更。"
                "這需要在容器上啟用 DS Access 稽核。"
            ),
        ],
    },
    "writespn": {
        "_src": {
            "long": "af16ddc9d206",
            "short": "b5b4ae8c5d9a",
            "remediation": "366251f498fc",
        },
        "long": (
            "對目標帳戶 servicePrincipalName 屬性的寫入權限，是一種針對性 Kerberoasting "
            "手法。Kerberoasting 通常只對已有 SPN 的帳戶有效；但若{source_type} "
            "{source} 能「寫入」{target} 的 SPN 屬性，它就能為該帳戶「新增」任意 "
            "SPN，然後為其要求服務票證 (TGS-REP)。由於票證是以目標帳戶的密碼衍生金鑰加密，"
            "攻擊者可在離線環境中破解以取得密碼，之後再移除它新增的 SPN 以掩蓋痕跡。"
            "這會將看似無害的屬性寫入 ACE，轉變為對任何密碼可被破解之帳戶的認證竊取，"
            "包括服務帳戶甚至特殊權限帳戶。此寫入權限通常來自帳戶物件上範圍過廣的 "
            "WriteProperty ACE。它有時被稱為「針對性 Kerberoasting」，因為受害者是由攻擊者挑選，"
            "而不是依賴原本就有 SPN 的帳戶。"
        ),
        "short": (
            "{source} 可以在 {target} 上寫入 servicePrincipalName，讓該帳戶隨時可被 "
            "Kerberoasting，使其密碼雜湊能被要求並離線破解。"
        ),
        "remediation": [
            (
                "列舉誰能寫入帳戶的 servicePrincipalName 屬性，並移除非管理主體：(Get-Acl "
                '"AD:{target_dn}").Access | Where-Object { $_.ActiveDirectoryRights '
                "-match 'WriteProperty' -and $_.ObjectType -eq 'f3a64788-5306-11d1-a9c5-0000f80367c1' "
                "}。"
            ),
            (
                '以 dsacls 撤銷有問題的 ACE (dsacls "{target_dn}" /R "{source_identity}")，'
                "使只有預定的系統管理員能修改 SPN，以關閉針對性 Kerberoasting 的管道。"
            ),
            (
                "對任何可能被賦予 SPN 的帳戶強制使用強式密碼 (25 個字元以上)，或將服務身分識別移轉至 "
                "gMSA，使新增的 SPN 只會產生無法破解的票證。"
            ),
            (
                "稽核 servicePrincipalName 屬性變更的事件識別碼 5136，以及 roasting "
                "本身使用 RC4 加密的事件識別碼 4769，並對短時間內新增後又移除的 SPN "
                "發出警示。"
            ),
        ],
    },
    "xp_cmdshell": {
        "_src": {
            "long": "fbc821efd9d3",
            "short": "fffd7a56910e",
            "remediation": "14ad8bcfc9b7",
        },
        "long": (
            "當工作階段持有 sysadmin 時，{target} 上的 SQL Server 執行個體可以執行作業系統命令。"
            "在該執行個體上取得 sysadmin 後，攻擊者會以 {execution_identity} 的身分在 "
            "{target} 上執行命令：這是完整的主機程式碼執行能力。在此路徑中，{xp_cmdshell_plan}。"
            "若 sysadmin 工作階段是透過連結的伺服器登入對應取得，則 {target} 上的實際操作者是該帳戶，"
            "而非原始使用者。"
        ),
        "short": (
            "在 {target} 所裝載之 SQL Server 上的 sysadmin，可讓攻擊者以 SQL Server "
            "服務帳戶的身分在 {target} 上執行作業系統命令：{xp_cmdshell_plan}。"
        ),
        "remediation": [
            (
                "關閉入口：將 sysadmin 從所有不管理該伺服器的登入中移除 (稽核 sys.server_role_members)，"
                "對於連結的伺服器，將遠端登入對應至非 sysadmin 的帳戶。"
            ),
            (
                "在 master 資料庫中撤銷所有不管理該伺服器之登入對 xp_cmdshell 的 EXECUTE 權限，"
                "並在存在時移除 xp_cmdshell 的 proxy 認證 (EXEC sp_xp_cmdshell_proxy_account NULL;)。"
            ),
            (
                "停用 xp_cmdshell (EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;) 無法阻止 sysadmin，"
                "sysadmin 可隨時重新啟用，且無法拒絕其變更該設定。請將其維持停用作為縱深防禦，"
                "並針對其設定變更 (SQL Server 錯誤記錄訊息 15457) 發出警示，作為偵測訊號。"
            ),
            "以低權限帳戶執行 SQL Server 服務，使實際執行的命令能觸及的範圍盡可能小。",
        ],
    },
    "zerologon": {
        "_src": {
            "long": "779c2d43ec7e",
            "short": "394133251ba6",
            "remediation": "ae872ddcec50",
        },
        "long": (
            "Zerologon (CVE-2020-1472) 是 Netlogon 遠端通訊協定 (MS-NRPC) 中的密碼編譯缺陷。"
            "該通訊協定的 AES-CFB8 驗證使用全零的初始化向量，因此使用全零用戶端挑戰與認證時，"
            "大約每 256 次嘗試就有一次能在完全不知道電腦密碼的情況下驗證成功。因此，"
            "能透過網路連到網域控制站、未經驗證的攻擊者，在數百次嘗試後就能以網域控制站身分驗證，"
            "然後使用 Netlogon 將網域控制站本身的電腦帳戶密碼在 Active Directory "
            "中重設為空值。在實質接管網域控制站帳戶後，攻擊者會複寫目錄秘密 (包括 "
            "krbtgt 雜湊)，入侵 {target} 的整個網域。重設網域控制站的電腦密碼具有破壞性："
            "它會使網域控制站與 AD 失去同步，若未謹慎還原，可能中斷整個網域的驗證，"
            "因此 ADscan 只回報此暴露風險，並不執行重設。"
        ),
        "short": (
            "{source} 可以利用 Netlogon 密碼編譯缺陷，將網域控制站 {target} 的電腦帳戶密碼重設為空值並奪取"
            "網域。"
        ),
        "remediation": [
            (
                "在每部網域控制站上套用 2020 年 8 月 (及更新) 的累積更新以修正 CVE-2020-1472，"
                "然後確認其正在執行。"
            ),
            (
                "啟用 Netlogon 安全通道強制模式 (FullSecureChannelProtection = 1)，"
                "使有弱點的 Netlogon 連線直接遭拒。"
            ),
            (
                "檢查網域控制站電腦帳戶的密碼存在時間 (Get-ADComputer -Identity <dc> "
                "-Properties PwdLastSet)，若懷疑有 Zerologon 嘗試，請依照 Microsoft "
                "的指引刻意重設，以維持 AD 與本機秘密同步。"
            ),
            (
                "在網域控制站上監控 Netlogon 驗證異常及相關的電腦帳戶變更事件 (事件識別碼 "
                "4742)。"
            ),
        ],
    },
}

VERIFICATIONS: dict[str, dict[str, Any]] = {
    "poisoncapturentlmv2crack": {
        "_src": {
            "verify": "a24d8d8ed782",
            "exploit": "6b852f497c06",
            "references": "4765bd718770",
        },
        "verify": [
            {
                "intro": "檢查 {target} 登入所用的電腦是否已關閉 LLMNR。若沒有值或值為 1，表示該電腦仍會向區域網路查詢 "
                "DNS 無法解析的名稱。"
            },
            {
                "intro": "讀取每個網路介面卡的 NetBIOS over TCP/IP 設定。0 或 1 表示 NetBIOS "
                "名稱查詢仍會廣播；2 表示已停用。"
            },
            {
                "intro": "從同一區段上的一台電腦只監聽、不回應。它回報的每一個 LLMNR 或 NBT-NS "
                "要求，都是攻擊者可以回應的要求。"
            },
        ],
        "exploit": [
            {
                "intro": "回應區段上的名稱解析要求，並擷取進行驗證之主機的 NetNTLMv2 回應。"
            },
            {"intro": "使用 hashcat 模式 5600 離線破解擷取到的 NetNTLMv2 回應。"},
        ],
        "references": [{"title": "The Hacker Recipes：LLMNR、NBT-NS 與 mDNS 偽冒"}],
    },
    "gpppassword": {
        "_src": {
            "verify": "f959aa19b38c",
            "exploit": "00a51c6751af",
            "references": "8291f5ea32cc",
        },
        "verify": [
            {
                "intro": "列舉 SYSVOL 中殘留且帶有 cpassword 屬性的 GPP 檔案：任何相符結果都表示仍有認證外洩。",
            },
            {
                "intro": "確認已套用 MS14-025，使任何「新的」GPP 密碼都無法建立。",
            },
            {
                "intro": "唯讀掃描 SYSVOL 中帶有 cpassword 屬性的 GPP 檔案，不進行解密。",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "從 SYSVOL 找出並取回 GPP XML 檔案 (通常需要經過驗證的網域使用者；未經驗證的 "
                    "null/guest SMB 工作階段也可能暴露它)"
                ),
            },
            {
                "intro": (
                    "若要手動進行，請瀏覽 \\\\{domain}\\SYSVOL\\{domain}\\Policies 下的原則資料夾，"
                    "尋找 Groups.xml、Services.xml、ScheduledTasks.xml、DataSources.xml、"
                    "Printers.xml 與 Drives.xml，讀取 cpassword 屬性，再以公布的 GPP AES "
                    "金鑰解密。"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Group Policy Preferences",
            },
        ],
    },
    "hassession": {
        "_src": {
            "verify": "9368612dd02a",
            "exploit": "6752e5ed421e",
            "references": "2dedc003c7df",
            "gaps": "5b2790c7d0a4",
        },
        "verify": [
            {
                "intro": "列出主機上的互動式工作階段，確認有較高層級帳戶已登入。",
                "fixed_when": "沒有任何較高層級帳戶在該主機上具有互動式工作階段。",
            },
            {
                "intro": "或者，列舉登入工作階段及其主體。",
            },
            {
                "intro": "唯讀列舉目前登入該主機的使用者。",
                "fixed_when": "沒有任何較高層級帳戶登入該主機。",
            },
        ],
        "exploit": [
            {
                "intro": "列舉作用中的工作階段，找出哪個特殊權限使用者已登入。",
            },
            {
                "intro": "在主機上具有系統管理員權限時，在該使用者的工作階段下註冊工作以模擬其身分 (透過 SMB 使用工作排程器 RPC)",
                "fixed_when": "該主機上不存在可竊取或模擬的較高層級工作階段。",
            },
            {
                "intro": "在登入限制實施前，專用層級帳戶與跳板機仍允許較高層級工作階段落在此處並遭竊取。請檢查是否存在此類工作階段。",
            },
        ],
        "gaps": [
            {"reason": "沒有任何單次工作階段讀取能確認已使用專用層級帳戶與跳板機。請檢查層級模型與登入限制原則，以確認較高層級帳戶不再登入此處。"},
        ],
        "references": [{"title": "The Hacker Recipes: Impersonation"}],
    },
    "hasshadowcredentials": {
        "_src": {
            "verify": "cab1d6a41208",
            "exploit": "32212a8db584",
            "references": "523c2fbbe9b9",
        },
        "verify": [
            {
                "intro": (
                    "讀取 {target} 上儲存的金鑰認證。任何 Windows Hello 或裝置註冊都無法解釋的項目，"
                    "就是其他人可以用來登入的金鑰。"
                ),
            },
            {
                "intro": "列出網域中每個帶有金鑰認證的物件。",
            },
            {
                "intro": "以掃描帳戶列出 {target} 上的金鑰認證。這是唯讀作業。",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "持有已儲存認證之私密金鑰的人，可以使用 PKINIT 以 {target} 的身分登入並取得其 "
                    "NT 雜湊。"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Shadow Credentials",
            },
        ],
    },
    "kerberoasting": {
        "_src": {
            "verify": "8f90eeeb72ff",
            "exploit": "cf3897079e5a",
            "references": "30d62760e6b3",
        },
        "verify": [
            {
                "intro": "列出 {target} 上註冊的服務主體名稱及其接受的加密類型。servicePrincipalName"
                " 中有任何值，就表示每個網域使用者都能要求一張以此帳戶金鑰加密的票證。",
                "fixed_when": "該帳戶不暴露可供 Roasting 的服務票證，因為它沒有服務主體名稱，或僅接受搭配強式金鑰的 AES。",
            },
            {
                "intro": "從任何已加入網域的電腦要求該服務的票證，並讀取網域控制站選擇的加密類型。RC4-HMAC 最弱，在離線攻擊中也最快被破解。",
                "fixed_when": "網域控制站為該服務簽發 AES 票證，而非 RC4。",
            },
            {
                "intro": "以掃描帳戶要求 {target} 的服務票證。輸出內容就是攻擊者會帶到離線環境的雜湊，而要求它不會變更目錄中的任何內容。",
                "fixed_when": "要求服務票證不再產生可破解的 RC4 雜湊。",
            },
        ],
        "exploit": [
            {
                "intro": "將 {target} 的服務票證儲存至檔案。",
                "fixed_when": "沒有可供 Roasting 而儲存的服務票證。",
            },
            {
                "intro": "在離線環境中破解。模式 13100 為 RC4 票證 ($krb5tgs$23$)，19600 為 AES128 票證"
                " ($krb5tgs$17$)，19700 為 AES256 票證 ($krb5tgs$18$)。",
                "fixed_when": "還原的票證不再能破解，因為該帳戶使用強式或僅限 AES 的金鑰。",
            },
            {
                "intro": "從已加入網域的 Windows 主機要求 {target} 的服務票證，並將其印出為可破解的雜湊。",
                "fixed_when": "要求服務票證不再產生可破解的雜湊。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: Kerberoast"}],
    },
    "kerberoskeylist": {
        "_src": {
            "verify": "18b1e18fee96",
            "exploit": "41a0299326eb",
            "references": "b392c57ed2bf",
        },
        "verify": [
            {
                "intro": "檢查 RODC 的密碼複寫原則：RODC 被允許快取哪些帳戶的秘密，決定了此攻擊的範圍。",
            },
            {
                "intro": "確認 RODC 專屬的 krbtgt 帳戶及其金鑰資料。",
            },
            {
                "intro": "唯讀列舉 RODC krbtgt 帳戶 (不偽造任何票證)",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "在 ccache 中放入偽造的 RODC Golden Ticket 後，向可寫入的網域控制站要求目標帳戶的 "
                    "Key List 資料 (NT 雜湊)。(限定於 RODC 的票證必須已存在，例如已設定 "
                    "KRB5CCNAME)"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Kerberos Key List Attack",
            },
        ],
    },
    "ms17-010": {
        "_src": {
            "verify": "237750afd216",
            "exploit": "b9e4ba57a442",
            "references": "52d9f43b2103",
        },
        "verify": [
            {
                "intro": "確認已安裝 MS17-010 修補程式，以及更具決定性的，確認已停用 SMBv1 (完全移除有弱點的通訊協定)",
            },
            {
                "intro": "執行不具破壞性的 EternalBlue 檢查 (不進行利用)",
            },
        ],
        "exploit": [
            {
                "intro": "以不具破壞性的方式偵測 SMBv1 弱點。",
            },
            {
                "intro": (
                    "以 nmap 指令碼進行相同的偵測，它不會進行到利用的階段。武器化的利用有讓目標當機的風險 "
                    "(核心記憶體損毀)，因此執行任何惡意探索之前，請先與客戶協調。"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: SMB",
            },
        ],
    },
    "mssql_seimpersonate_escalation": {
        "_src": {
            "verify": "2086ba60173c",
            "exploit": "9c55f52f3971",
            "references": "ff0bfc1160c5",
        },
        "verify": [
            {
                "intro": (
                    "找出 SQL Server 服務執行時使用的帳戶。Windows 會授予服務帳戶 SeImpersonatePrivilege "
                    "(權限提升的前提條件)，在主機上以該帳戶執行 whoami /priv 即可確認。"
                ),
            },
            {
                "intro": "唯讀檢查該帳戶的 MSSQL sysadmin 成員資格 (不執行權限提升)",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "擁有 MSSQL sysadmin 時，確認能以 SQL 服務帳戶 (持有 SeImpersonatePrivilege) "
                    "執行命令，然後執行 potato 攻擊鏈。whoami 輸出會顯示 SeImpersonatePrivilege "
                    "為 Enabled。"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Mssql",
            },
        ],
    },
    "mssql_token_theft_escalation": {
        "_src": {
            "verify": "70a5045cf32c",
            "exploit": "0d866ce29dac",
            "references": "ff0bfc1160c5",
        },
        "verify": [
            {
                "intro": "找出 SQL Server 服務帳戶，並列出執行個體上 sysadmin 角色的成員 (權限提升的前提條件)。",
            },
            {
                "intro": "唯讀檢查該帳戶的 MSSQL 存取與權限 (不執行權限提升)",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "擁有 MSSQL sysadmin 時，啟用 xp_cmdshell 並確認能以服務帳戶身分執行命令，"
                    "然後執行權杖竊取權限提升至 SYSTEM。whoami 輸出會顯示 SQL 服務帳戶的名稱。"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Mssql",
            },
        ],
    },
    "mssql_trustworthy_db_escalation": {
        "_src": {
            "verify": "d5afc47692da",
            "exploit": "3d9b0883dc44",
            "references": "ff0bfc1160c5",
        },
        "verify": [
            {
                "intro": "找出同時為 TRUSTWORTHY 且由 sysadmin 登入擁有的資料庫：這就是造成權限提升的兩個條件。",
            },
            {
                "intro": "唯讀查詢由 sysadmin 擁有的 TRUSTWORTHY 資料庫 (不執行權限提升)",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "在由 sysadmin 擁有的 TRUSTWORTHY 資料庫中，模擬 dbo 以取得實際的伺服器 "
                    "sysadmin，然後將您自己的登入加入 sysadmin 角色。模擬生效後，IS_SRVROLEMEMBER "
                    "會傳回 1。"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Mssql",
            },
        ],
    },
    "nopac": {
        "_src": {
            "verify": "85377bf48e37",
            "exploit": "148c69ec1547",
            "references": "e9554adff702",
        },
        "verify": [
            {
                "intro": (
                    "確認已安裝修補程式，且電腦帳戶配額並未完全開放。檢查兩個 CVE 的修補程式與配額。"
                    "配額為 0 即移除了建立帳戶的前提條件。"
                ),
            },
            {
                "intro": "在不進行利用的情況下讀取電腦帳戶配額 (noPac 的前提條件)。",
            },
        ],
        "exploit": [
            {
                "intro": "偵測 MachineAccountQuota 與修補程式前提條件 (不具破壞性)",
            },
            {
                "intro": "武器化的利用 (會建立 + 重新命名 + 刪除電腦帳戶；請先與客戶協調)",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Samaccountname Spoofing",
            },
        ],
    },
    "owns": {
        "_src": {
            "verify": "06661ad4a6cf",
            "exploit": "79c4b59c2e57",
            "references": "969cb82d3fd6",
        },
        "verify": [
            {
                "intro": "讀取物件安全性描述元的擁有者：非預期的擁有者就是此發現事項。",
            },
            {
                "intro": "從物件的 nTSecurityDescriptor 屬性讀取相同的擁有者。",
            },
            {
                "intro": "透過物件的安全性描述元唯讀查詢其擁有者。",
            },
        ],
        "exploit": [
            {
                "intro": "授予自己對您所擁有之物件的完全控制，然後加以濫用。",
            },
            {
                "intro": "以 ACE 編輯工具進行相同的授權。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Dacl",
            },
        ],
    },
    "passwordinshare": {
        "_src": {
            "verify": "42abb7f2e16b",
            "exploit": "168bd6cc154d",
            "references": "f68cebca9d30",
        },
        "verify": [
            {
                "intro": (
                    "列出目前在共用資料夾與底層資料夾上持有讀取權限的主體，並確認 ADscan "
                    "回報的不需認證之受授權主體已移除。"
                ),
            },
            {
                "intro": "確認 null 工作階段原則已強化。",
            },
            {
                "intro": "唯讀確認該檔案已無法在不使用認證的情況下觸及。",
            },
        ],
        "exploit": [
            {
                "intro": "在共用資料夾中搜尋看似帶有認證的檔案。",
            },
            {
                "intro": "在允許未經驗證之 null 或 guest 工作階段之處，不使用認證列出共用資料夾。",
            },
            {
                "intro": "找到相符的檔案後直接讀取。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Dumping",
            },
        ],
    },
    "passwordspray": {
        "_src": {
            "verify": "e1ad9383a8ad",
            "exploit": "9e0211c47767",
            "references": "8ba2d1ad9972",
        },
        "verify": [
            {
                "intro": "讀取鎖定原則，以了解攻擊者必須維持在其下的噴灑期間。",
            },
            {
                "intro": "檢查是否有覆寫預設值的更細緻密碼原則。",
            },
            {
                "intro": (
                    "檢查登入失敗事件中的噴灑特徵 (許多不同的帳戶、一個來源、一個密碼、"
                    "短時間內)"
                ),
            },
            {
                "intro": "唯讀：在測試任何項目之前，先取得網域密碼與鎖定原則，以了解安全的噴灑期間。",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "在使用者名稱清單上噴灑「一個」密碼。每一輪的間隔都要低於網域鎖定閾值/觀察期間，"
                    "使任何帳戶都不會被鎖定。Kerberos 預先驗證噴灑 (較安靜、支援 AES，每個使用者只有一個 "
                    "AS-REQ)"
                ),
            },
            {
                "intro": "(或透過 SMB，在第一次命中後繼續)",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Spraying",
            },
        ],
    },
    "petitpotam": {
        "_src": {
            "verify": "32f308722ed1",
            "exploit": "7670c7c0b4af",
            "references": "e97955aef456",
        },
        "verify": [
            {
                "intro": (
                    "確認 EFS RPC 服務是否可觸及，以及強制驗證修補程式 (KB5005413 指引) "
                    "與 NTLM 中繼緩解措施是否到位。檢查 EFS 服務狀態，並確認已部署 RPC "
                    "篩選器。"
                ),
            },
            {
                "intro": "確認 SMB 簽署 / LDAP 通道繫結，使被中繼的驗證遭拒。",
            },
            {
                "intro": "列舉目標仍公開的強制驗證方法 (不會完成中繼的試執行)",
            },
        ],
        "exploit": [
            {
                "intro": "透過 MS-EFSRPC 強制目標向您的接聽程式驗證。",
            },
            {
                "intro": "使用獨立的概念驗證工具進行相同的強制驗證。",
            },
            {
                "intro": "搭配中繼至 ADCS 網頁註冊 (ESC8)，以受害電腦身分取得憑證。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Ms Efsr",
            },
        ],
    },
    "printerbug": {
        "_src": {
            "verify": "f5be7057f5cb",
            "exploit": "45d753a46682",
            "references": "081a62cff240",
        },
        "verify": [
            {
                "intro": (
                    "確認目標上是否正在執行列印多工緩衝處理器服務 (強制驗證的前提條件)。"
                    "在網域控制站與不進行列印的伺服器上，應停用列印多工緩衝處理器。"
                ),
            },
            {
                "intro": "列舉目標是否仍公開列印多工緩衝處理器強制驗證方法 (試執行，不進行中繼)",
            },
        ],
        "exploit": [
            {
                "intro": "強制目標的列印多工緩衝處理器向您的接聽程式驗證。",
            },
            {
                "intro": "使用獨立的概念驗證工具進行相同的強制驗證。",
            },
            {
                "intro": "搭配中繼使用 (例如中繼至 ADCS 網頁註冊，ESC8)",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Ms Rprn",
            },
        ],
    },
    "printnightmare": {
        "_src": {
            "verify": "4bafc51dbd60",
            "exploit": "cdd8d61aed9f",
            "references": "899c4f997c0c",
        },
        "verify": [
            {
                "intro": (
                    "確認已盡可能停用列印多工緩衝處理器、已套用 CVE-2021-34527 修補程式，"
                    "並已設定 Point and Print 強化。"
                ),
            },
            {
                "intro": "以不具破壞性的方式確認目標是否仍公開列印多工緩衝處理器介面 (不進行利用)",
            },
        ],
        "exploit": [
            {
                "intro": "以不具破壞性的方式確認列印多工緩衝處理器正在執行且可遠端觸及。",
            },
            {
                "intro": (
                    "確認目標上公開了列印系統 RPC 介面 (MS-RPRN)。武器化的利用會將驅動程式載入 "
                    "SYSTEM 服務，具有破壞性；執行任何惡意探索之前，請先與客戶協調。"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Print Spooler Service",
            },
        ],
    },
    "privilegedgroupcontrol": {
        "_src": {
            "verify": "bc20f8319349",
            "exploit": "6d84b866bd3f",
            "references": "e07271d6111a",
        },
        "verify": [
            {
                "intro": (
                    "列出終端特殊權限群組的有效 (遞迴) 成員資格，並確認每個成員都應屬於該群組。"
                    "對 Enterprise Admins 與 BUILTIN\\Administrators 重複執行。"
                ),
            },
            {
                "intro": "透過 LDAP 唯讀列舉特殊權限群組的成員資格。",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "成員資格「就是」控制權。確認之，並在必要時行使它。列出特殊權限群組的成員 "
                    "(包括巢狀成員)"
                ),
            },
            {
                "intro": "身為成員，對目標的控制權直接隨之而來 (例如重設密碼，或對網域執行 DCSync)",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Bloodhound",
            },
        ],
    },
    "raisechild": {
        "_src": {
            "verify": "888a526a7ecd",
            "exploit": "854e6fddcab0",
            "references": "de1320a8bba9",
        },
        "verify": [
            {
                "intro": "確認樹系拓撲，以及樹系內信任不會 (在結構上也無法) 進行 SID 篩選：每個子網域都在邊界之內。",
            },
            {
                "intro": "唯讀列舉樹系的網域與信任。",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "從遭入侵的子網域 (握有 krbtgt 金鑰)，偽造帶有樹系根網域 Enterprise "
                    "Admins SID 歷程記錄的跨領域票證，然後複寫樹系根網域。"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Trusts",
            },
        ],
    },
    "readgmsapassword": {
        "_src": {
            "verify": "a68626c0e5da",
            "exploit": "f523a3b831e3",
            "references": "c96b22cd1283",
        },
        "verify": [
            {
                "intro": "列出允許擷取 {target} 受管理密碼的主體。{source} 直接或透過群組出現在此處，就是此發現事項。",
                "fixed_when": "gMSA 上的 PrincipalsAllowedToRetrieveManagedPassword 僅列出執行該 gMSA 的服務主機。",
            },
            {
                "intro": "以掃描帳戶讀取相同的清單。這是唯讀作業，不會傳回任何密碼。",
                "fixed_when": "msDS-GroupMSAMembership 屬性不再解析為此主體。",
            },
        ],
        "exploit": [
            {
                "intro": "以 {source} 的身分取得 {target} 的受管理密碼。工具會衍生出其 NT 雜湊。",
            },
            {
                "intro": "對該主體可讀取的每個受管理帳戶進行相同的擷取。",
                "fixed_when": "此主體不再能擷取 gMSA 的受管理密碼。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: ReadGMSAPassword"}],
    },
    "readlapspassword": {
        "_src": {
            "verify": "19a92dc0850d",
            "exploit": "2c894bbfe571",
            "references": "b365a6f05e8b",
        },
        "verify": [
            {
                "intro": (
                    "確認 {target} 具有受 LAPS 管理的密碼，並列出 {source} 在該電腦物件上持有的項目。"
                    "對密碼屬性的讀取權限，或涵蓋它的延伸權限，就是此發現事項。"
                ),
            },
            {
                "intro": "以掃描帳戶讀取相同的項目。這是唯讀作業。",
            },
        ],
        "exploit": [
            {
                "intro": "以 {source} 的身分讀取 {target} 的本機系統管理員密碼。",
            },
            {
                "intro": "對該主體可看到的每台電腦進行相同的讀取。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: ReadLAPSPassword",
            },
        ],
    },
    "scheduledtask": {
        "_src": {
            "verify": "515f9f6de8e0",
            "exploit": "3d1fad36a1f7",
            "references": "2dedc003c7df",
        },
        "verify": [
            {
                "intro": (
                    "檢查主機上的排程工作及各自執行時的主體：繫結至使用者工作階段、卻非由任何系統管理員建立的工作"
                    "就很可疑。"
                ),
            },
            {
                "intro": "確認誰已登入 (模擬的目標)",
            },
            {
                "intro": "唯讀列舉主機上已登入的使用者 (模擬的目標)。",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "在目標主機上註冊並執行工作 (透過 SMB 使用工作排程器 RPC) (或者，在取得系統管理員權限後，"
                    "以特定已登入使用者的工作階段主體透過 schtasks 建立工作，以模擬該工作階段)"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Impersonation",
            },
        ],
    },
    "spnjack": {
        "_src": {
            "verify": "a5798a3936be",
            "exploit": "afc6b030a8fd",
            "references": "bfb30499b6aa",
        },
        "verify": [
            {
                "intro": "找出設定了帶有通訊協定轉換之限制委派的帳戶 (SPN 劫持的前提條件)",
            },
            {
                "intro": "確認 SPN 的唯一性：重複的 SPN 就是劫持所在。",
            },
            {
                "intro": "唯讀列舉帶有通訊協定轉換之限制委派的帳戶。",
            },
        ],
        "exploit": [
            {
                "intro": "將被委派的 SPN 移到目標上，然後以特殊權限使用者身分對其執行 S4U。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Delegations",
            },
        ],
    },
    "sqladmin": {
        "_src": {
            "verify": "2378a2ec1451",
            "exploit": "287267235f70",
            "references": "ff0bfc1160c5",
        },
        "verify": [
            {
                "intro": "列出 SQL sysadmin 伺服器角色的成員，以及對應至 sysadmin 登入的 Windows 主體。",
                "fixed_when": "跨層級主體不再位於 SQL sysadmin 角色中，且沒有 sysadmin 登入。",
            },
            {
                "intro": "確認 xp_cmdshell 的狀態。",
            },
            {
                "intro": "唯讀檢查該帳戶是否為 SQL sysadmin (不執行任何命令)",
                "fixed_when": "該主體不再是 SQL Server 的 sysadmin。",
            },
        ],
        "exploit": [
            {
                "intro": "確認 sysadmin 後，啟用並使用 xp_cmdshell 執行作業系統命令。對 sysadmin 而言，IS_SRVROLEMEMBER"
                " 會傳回 1。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: Mssql"}],
    },
    "synclapspassword": {
        "_src": {
            "verify": "7327da5be43b",
            "exploit": "abcb35629aff",
            "references": "478ee54cf936",
        },
        "verify": [
            {
                "intro": "列出哪些主體能「讀取」電腦物件上的 LAPS 密碼屬性：只有核准的系統管理員應該可以。",
            },
            {
                "intro": "確認電腦物件上的該屬性已填入值。",
            },
            {
                "intro": "唯讀列舉誰能讀取 LAPS 屬性 (不取得任何密碼)",
            },
        ],
        "exploit": [
            {
                "intro": "從電腦物件讀取 LAPS 本機系統管理員密碼 (舊版 LAPS)",
            },
            {
                "intro": "以直接查詢 ms-Mcs-AdmPwd 屬性的方式進行相同的讀取。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Read LAPS Password",
            },
        ],
    },
    "unconstraineddelegation": {
        "_src": {
            "verify": "1c41398a4408",
            "exploit": "57770af5b9f7",
            "references": "7e3deaf15d37",
        },
        "verify": [
            {
                "intro": "列出網域控制站以外、受信任可進行非限制委派的電腦。每個向其中之一驗證的帳戶，都會在其記憶體中留下可重複使用的票證。",
                "fixed_when": "除網域控制站外，沒有任何帳戶被信任可進行非限制委派。",
            },
            {
                "intro": "列出未受委派保護的特殊權限帳戶。Protected Users 的成員，或被標記為敏感的帳戶，永遠不會留下這種票證。",
            },
            {
                "intro": "以掃描帳戶列出相同的電腦。這是唯讀作業。",
                "fixed_when": "列舉不再將該帳戶列為受信任可進行非限制委派。",
            },
        ],
        "exploit": [
            {
                "intro": "在 {source} 上以本機系統管理員權限監看進入記憶體的票證。",
            },
            {
                "intro": "讓網域控制站向 {source} 驗證，使其在那裡留下票證，供監看工具擷取。",
                "fixed_when": "強制網域控制站驗證後，主機上不再留下可重複使用的票證。",
            },
            {
                "intro": "Protected Users、敏感帳戶標記與監控，在移轉期間並不會停用非限制委派旗標，因此來自未受保護帳戶的票證仍可能遭擷取。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: Unconstrained delegation"}],
    },
    "useraspass": {
        "_src": {
            "verify": "e1358b32a774",
            "exploit": "49e08d092024",
            "references": "8ba2d1ad9972",
        },
        "verify": [
            {
                "intro": "讀取鎖定原則，以了解噴灑必須維持在其下的期間。",
            },
            {
                "intro": "找出此模式往往隱藏其中的可能過時/服務帳戶，以進行針對性的認證稽核。",
            },
            {
                "intro": "檢查登入失敗事件中的噴灑特徵 (許多不同的帳戶、一個來源、一個觀察期間)",
            },
            {
                "intro": (
                    "唯讀確認每個帳戶的名稱「不會」被接受為其密碼 (--no-bruteforce 只測試 "
                    "user == pass)"
                ),
            },
        ],
        "exploit": [
            {
                "intro": (
                    "在整份使用者清單上，嘗試以每個帳戶自己的名稱作為其密碼 (user == pass)。"
                    "--no-bruteforce 會將 -u 的第 N 行與 -p 的第 N 行配對，因此每個帳戶只會以自己的名稱測試 "
                    "(每個帳戶一次嘗試)。每一輪的間隔都要低於網域鎖定閾值/觀察期間，使任何帳戶都不會被鎖定。"
                ),
            },
            {
                "intro": "(較安靜的 Kerberos 預先驗證變體，每個使用者只有一個 AS-REQ)",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Spraying",
            },
        ],
    },
    "userdescription": {
        "_src": {
            "verify": "f6300b34f7f8",
            "exploit": "b23ff6bf4464",
            "references": "b3b714532489",
        },
        "verify": [
            {
                "intro": "列舉帶有 description 或 info 值的帳戶，並逐一檢查是否有任何看似密碼的內容。",
            },
            {
                "intro": "唯讀讀取 description/info 屬性，不對取得的值進行任何驗證嘗試。",
            },
        ],
        "exploit": [
            {
                "intro": "透過 LDAP 讀取每個帳戶的 description/info 屬性，並尋找任何看似密碼的內容。",
            },
            {
                "intro": "(或以原始 LDAP 讀取相同的屬性)",
            },
            {
                "intro": "然後以任何取得的值進行驗證，確認其有效。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: LDAP",
            },
        ],
    },
    "writeaccountrestrictions": {
        "_src": {
            "verify": "10cafa71f5aa",
            "exploit": "89b120bdd942",
            "references": "c18152c085ef",
        },
        "verify": [
            {
                "intro": "列出誰能寫入電腦物件上的帳戶限制屬性集合，並讀取目前的 RBCD 屬性。",
            },
            {
                "intro": "唯讀分析 ACL，找出誰能寫入電腦上的帳戶限制。",
            },
        ],
        "exploit": [
            {
                "intro": "將目標電腦的 RBCD 屬性指向受控帳戶，然後對目標上的服務模擬特殊權限使用者。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: RBCD",
            },
        ],
    },
    "writedacl": {
        "_src": {
            "verify": "53281020e825",
            "exploit": "144cff02c288",
            "references": "8f7a3a9193ad",
        },
        "verify": [
            {
                "intro": (
                    "讀取 {target} 的 ACL，保留 {source} 持有的項目。帶有 WriteDacl 的 "
                    "Allow 項目讓它能授予自己任何權限。"
                ),
            },
            {
                "intro": "以掃描帳戶讀取相同的項目。這是唯讀作業。",
            },
        ],
        "exploit": [
            {
                "intro": "改寫 {target} 的 ACL，授予您控制的主體對它的完全控制。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Grant rights",
            },
        ],
    },
    "writelogonscript": {
        "_src": {
            "verify": "4f662127b927",
            "exploit": "2c284a21e8cc",
            "references": "969cb82d3fd6",
        },
        "verify": [
            {
                "intro": "讀取目標目前的登入指令碼，並列出誰能「寫入」scriptPath 屬性。",
            },
            {
                "intro": "唯讀查詢目標的登入指令碼與物件 ACL。",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "將目標的登入指令碼設為工作站會執行的承載。(將 evil.bat 放在 \\\\{domain}\\NETLOGON "
                    "上，然後等待 {target} 登入)"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Dacl",
            },
        ],
    },
    "writeowner": {
        "_src": {
            "verify": "20675a4b9aec",
            "exploit": "ff0d8d512dfb",
            "references": "2e82c4bbd9d3",
        },
        "verify": [
            {
                "intro": (
                    "讀取 {target} 的擁有者以及 {source} 在其上持有的項目。帶有 WriteOwner "
                    "的 Allow 項目讓它能取得擁有權，而擁有者可以改寫 ACL。"
                ),
            },
            {
                "intro": "以掃描帳戶讀取相同的項目。這是唯讀作業。",
            },
        ],
        "exploit": [
            {
                "intro": "讓您控制的主體成為 {target} 的擁有者。",
            },
            {
                "intro": "以擁有者身分，授予它對 {target} 的完全控制。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Grant ownership",
            },
        ],
    },
    "writespn": {
        "_src": {
            "verify": "31f12d8f03c3",
            "exploit": "68e2617a0014",
            "references": "8060884dd5c7",
        },
        "verify": [
            {
                "intro": "列出哪些主體能「寫入」目標帳戶的 servicePrincipalName 屬性。",
            },
            {
                "intro": "唯讀分析 ACL，找出誰能寫入目標帳戶的 SPN。",
            },
        ],
        "exploit": [
            {
                "intro": "為目標新增 SPN，然後進行 roasting，再加以清理。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Targeted Kerberoasting",
            },
        ],
    },
    "zerologon": {
        "_src": {
            "verify": "4a16118ee40f",
            "exploit": "2d849ccceca5",
            "references": "9d5964024767",
        },
        "verify": [
            {
                "intro": (
                    "確認網域控制站已安裝 CVE-2020-1472 修補程式並處於強制模式。檢查修補層級，"
                    "並確認 Netlogon 安全通道強制已開啟。"
                ),
            },
            {
                "intro": "執行不具破壞性的 Zerologon 檢查 (它「不會」變更電腦密碼)",
            },
        ],
        "exploit": [
            {
                "intro": "只進行不具破壞性的偵測 (「不會」重設密碼)",
            },
            {
                "intro": (
                    "以獨立的檢查工具進行相同的檢查。武器化的利用會重設網域控制站的電腦密碼，"
                    "具有破壞性；執行任何此類工具之前，請先與客戶協調。"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Zerologon",
            },
        ],
    },
}

ENTRY_FIELDS: dict[str, dict[str, Any]] = {
    "gplink": {
        "_src": {
            "description": "3100a00c588b",
            "remediation_effort": "c25ed37368b8",
        },
        "description": "群組原則連結：GPO 會套用到所連結容器下的物件",
        "remediation_effort": (
            "將 GPO 從容器解除連結，或移除原則管理員以外的主體對該 GPO 的寫入權限。"
        ),
    },
    "gpoimmediatetask": {
        "_src": {
            "description": "115c263cbf0d",
            "remediation_effort": "06ffed4bfdd9",
        },
        "description": "可寫入的群組原則物件所套用電腦上的本機系統管理員存取權",
        "remediation_effort": (
            "移除原則管理員以外的主體對該 GPO 的寫入權限，或將它從容器解除連結，"
            "使其不再套用到該電腦。"
        ),
    },
    "gpppassword": {
        "_src": {
            "description": "075679dddbb9",
            "remediation_effort": "47430248477c",
        },
        "description": "從群組原則喜好設定的殘留檔案中取得的認證",
        "remediation_effort": (
            "從 SYSVOL 移除含有 cpassword 欄位的 GPP XML 檔案。套用 MS14-025 (KB2962486) "
            "以防止建立新的 GPP 密碼。"
        ),
    },
    "guestsession": {
        "_src": {
            "description": "c83b2b7ea6c5",
            "remediation_effort": "66f5a8ed1cde",
        },
        "description": "接受 Guest SMB 工作階段，可在未經驗證的情況下存取共用資料夾",
        "remediation_effort": (
            "透過 GPO 停用 guest SMB 存取與 null 工作階段。要求經過驗證的 SMB 存取，"
            "並移除匿名的共用權限。"
        ),
    },
    "hassession": {
        "_src": {
            "description": "f309088ca0a2",
            "remediation_effort": "f755444bd35f",
        },
        "description": (
            "較高層級帳戶在較低層級主機上有登入工作階段 (違反分層管理)，一旦該主機遭本機入侵，"
            "其認證就會暴露於排程工作模擬或認證竊取之下"
        ),
        "remediation_effort": (
            "強制 ESAE 分層管理模型：拒絕較高層級帳戶在較低層級主機上的登入權限、"
            "要求 Tier 0 使用特殊權限存取工作站、將 Tier 0 帳戶放入 Protected Users，"
            "並將特殊權限登入繫結至驗證原則定址接收器。監控較低層級主機上的任何較高層級工作階段。"
        ),
    },
    "hasshadowcredentials": {
        "_src": {
            "description": "a5b90b0e632a",
            "remediation_effort": "039d4b8b6799",
        },
        "description": "既有的 shadow credential 允許 PKINIT 驗證並取得 NT 雜湊",
        "remediation_effort": (
            "透過 LDAP 稽核所有 msDS-KeyCredentialLink 值。移除非預期的項目。在 "
            "msDS-KeyCredentialLink 屬性上啟用事件識別碼 5136 稽核。只透過核准的群組原則部署 "
            "Windows Hello 企業版。"
        ),
    },
    "kerberoasting": {
        "_src": {
            "description": "157fc4aaacb6",
            "remediation_effort": "b91060e6d956",
        },
        "description": "離線破解服務票證資料以還原認證",
        "remediation_effort": (
            "將帶有 SPN 的服務帳戶移轉至群組受管理的服務帳戶 (gMSA)。無法移轉時："
            "使用 25 個字元以上的隨機密碼、強制 AES 加密，並將帶有 SPN 的帳戶限制為最小權限。"
        ),
    },
    "kerberoskeylist": {
        "_src": {
            "description": "6214489ada1d",
            "remediation_effort": "6d68958ab134",
        },
        "description": "使用偽造的 RODC Golden Ticket，向可寫入的網域控制站要求 Key List 資料",
        "remediation_effort": (
            "檢查並重設被複寫的目標認證，輪替 RODC 專屬的 krbtgt 資料，並調查 Key "
            "List 濫用活動。"
        ),
    },
    "ldapanonymousbind": {
        "_src": {
            "description": "c314fa71de99",
            "remediation_effort": "326d4d3c4d26",
        },
        "description": "匿名 LDAP 繫結入口管道",
        "remediation_effort": "停用匿名 LDAP 繫結，並限制 Anonymous Logon 對目錄物件與屬性的讀取權限。",
    },
    "localadminpassreuse": {
        "_src": {
            "description": "8c3cca369e3d",
            "remediation_effort": "d31dda4f6a43",
        },
        "description": "在共用本機系統管理員認證的主機之間重複使用認證的轉移路徑",
        "remediation_effort": (
            "部署 LAPS，確保每台電腦都有唯一的本機系統管理員密碼。立即輪替所有受影響主機上的本機系統管理員"
            "認證。"
        ),
    },
    "localcredreusesource": {
        "_src": {
            "description": "774c2c44a234",
            "remediation_effort": "54849521d2c6",
        },
        "description": "用於 SAM 重複使用關聯分析的主機與認證叢集情境邊",
        "remediation_effort": (
            "強化本機系統管理員的使用方式、部署 EDR 防護並減少本機系統管理員權限，"
            "以防止從端點擷取認證。"
        ),
    },
    "localcredtodomainreuse": {
        "_src": {
            "description": "e0bcfbd2b7f3",
            "remediation_effort": "b922291a12bd",
        },
        "description": "從本機認證資料重複使用到網域身分識別的轉移路徑",
        "remediation_effort": (
            "消除本機帳戶與網域帳戶之間共用認證的模式。強制使用唯一的強式密碼，"
            "並輪替外洩的認證。"
        ),
    },
    "managerodcprp": {
        "_src": {
            "description": "ea0d3540b7bf",
            "remediation_effort": "da71773a45b9",
        },
        "description": "修改 RODC 電腦物件上的 RODC 密碼複寫原則",
        "remediation_effort": (
            "移除非特殊權限主體對 msDS-RevealOnDemandGroup 與 msDS-NeverRevealGroup "
            "的委派寫入權限。檢查 RODC 委派群組中是否有不必要的成員資格。"
        ),
    },
    "memberof": {
        "_src": {
            "description": "68804c8daa68",
            "remediation_effort": "7a4c3d6f7242",
        },
        "description": "用於路徑擴展的群組成員資格轉移",
        "remediation_effort": "將使用者/群組從權限過大的群組中移除。",
    },
    "ms17-010": {
        "_src": {
            "description": "ef2597f73a73",
            "remediation_effort": "6d147f60b65a",
        },
        "description": "EternalBlue SMBv1 遠端程式碼執行路徑",
        "remediation_effort": (
            "套用 MS17-010 修補程式 (KB4012212 或更新版本)。透過 GPO 在所有系統上停用 "
            "SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false)。"
        ),
    },
    "mseven": {
        "_src": {
            "description": "2147577ffc72",
            "remediation_effort": "1fb5c7ec5f9b",
        },
        "description": "MS-EVEN (EventLog 遠端) 強制驗證路徑，經過驗證的使用者可讓主機向其選擇的伺服器驗證",
        "remediation_effort": (
            "強化中繼目標：在 AD CS 網頁註冊上啟用驗證擴充保護、在網域控制站上啟用 "
            "LDAP 簽署與通道繫結，並在伺服器上啟用 SMB 簽署。在沒有任何程式透過舊版 "
            "MS-EVEN 介面遠端讀取事件記錄之處，以 RPC 篩選器將其封鎖。"
        ),
    },
    "mssql_impersonate_login": {
        "_src": {
            "description": "b2b8796d2992",
            "remediation_effort": "874abedb1894",
        },
        "description": (
            "被授予對較高權限登入 (例如「sa」) 之 IMPERSONATE 權限的低權限 SQL "
            "登入，可以在 SQL Server 工作階段中使用 EXECUTE AS LOGIN 取得該身分。"
            "這實際上等於授予 sysadmin 存取權，可執行 xp_cmdshell、載入 CLR 組件及其他所有 "
            "sysadmin 功能，而不需知道目標登入的密碼。"
        ),
        "remediation_effort": (
            "撤銷 IMPERSONATE 授權：REVOKE IMPERSONATE ON LOGIN::[target] FROM "
            "[grantee]。以下列查詢稽核所有 IMPERSONATE 授權：SELECT grantee_principal_name, "
            "entity_name FROM sys.server_permissions WHERE permission_name = 'IMPERSONATE'。"
        ),
    },
    "mssql_linked_server_lateral": {
        "_src": {
            "description": "d50e82644c70",
            "remediation_effort": "5f7b89716d91",
        },
        "description": (
            "SQL Server 連結的伺服器關係，讓在來源執行個體上具有 sysadmin 存取權的攻擊者，"
            "能在第二個 SQL Server 執行個體 (連結的目標) 上執行任意 SQL。這實際上擴大了受攻擊面："
            "每一個連結的伺服器跳點，都可以串連本機權限提升 (SeImpersonate 或權杖竊取)，"
            "在更多主機上取得 SYSTEM。"
        ),
        "remediation_effort": (
            "稽核並移除不必要的連結的伺服器關係 (sp_droplinkedsrvlogin / sp_dropserver)。"
            "若需要連結的伺服器，請將連結的伺服器登入限制為最低必要權限 (避免對應至 "
            "sysadmin)。使用 Windows 驗證搭配專用的低權限服務帳戶，而非「Be Made "
            "Using the Login's Current Security Context」。"
        ),
    },
    "mssql_ntlmv2_theft": {
        "_src": {
            "description": "a118d878480c",
            "remediation_effort": "ace5791564b0",
        },
        "description": (
            "SQL sysadmin (或任何對 xp_dirtree / xp_fileexist 具有 EXECUTE 權限的使用者) "
            "可以強制 SQL Server 服務帳戶向攻擊者控制的 SMB 共用資料夾驗證，擷取其 "
            "NTLMv2 回應雜湊。若服務帳戶是網域使用者，該雜湊可被離線破解，或被中繼以該帳戶身分在其他網路資"
            "源上驗證。"
        ),
        "remediation_effort": (
            "透過防火牆規則限制 SQL Server 主機的輸出 SMB (封鎖輸出 TCP 445)。撤銷非 "
            "sysadmin 角色對 xp_dirtree、xp_fileexist、xp_subdirs 的 EXECUTE 權限。"
            "以密碼無法被破解的受管理的服務帳戶 (MSA) 或 gMSA 執行 SQL Server。"
            "在 IIS/SMB 上啟用驗證擴充保護以阻擋中繼。"
        ),
    },
    "mssql_openrowset_bulk_read": {
        "_src": {
            "description": "cd3a8c17dfb0",
            "remediation_effort": "044dbee9ce6c",
        },
        "description": (
            "SQL Server 可以讀取 SQL Server 服務帳戶在其主機上可存取之任何檔案的原始內容，"
            "而不需執行任何作業系統命令。任何持有 ADMINISTER BULK OPERATIONS 的主體 "
            "(sysadmin、bulkadmin 固定伺服器角色、明確的授權，或遠端落在相同權限上的連結的伺服器登入對應)"
            "，都能從主機取出設定檔、備份檔與指令碼，並取得其中儲存的任何認證或連接字串。"
        ),
        "remediation_effort": (
            "從不需要該權限的登入撤銷它：REVOKE ADMINISTER BULK OPERATIONS FROM "
            "[login]；並從 bulkadmin 固定伺服器角色移除不必要的成員資格：ALTER "
            "SERVER ROLE bulkadmin DROP MEMBER [login]。將 sysadmin 成員資格限制為最少的帳戶集合，"
            "並以低權限帳戶執行 SQL Server 服務，使透過此管道讀取檔案時暴露的內容盡可能少。"
            "對於連結的伺服器，請將遠端登入對應至最小權限帳戶，而非具有 ADMINISTER "
            "BULK OPERATIONS 或 sysadmin 的帳戶。"
        ),
    },
    "mssql_seimpersonate_escalation": {
        "_src": {
            "description": "af9cda672c61",
            "remediation_effort": "1f7d5e84acc5",
        },
        "description": (
            "SQL Server 服務帳戶的 SeImpersonatePrivilege，可透過 CLR 預存程序在資料庫伺服器上提升至 "
            "NT AUTHORITY\\SYSTEM。不會寫入任何檔案至磁碟：惡意探索組件以十六進位常值直接載入 "
            "SQL Server 記憶體，避開防毒的寫入時掃描。"
        ),
        "remediation_effort": (
            "移除透過 SQL Server 執行作業系統命令的能力：將 sysadmin 成員資格降到最低、"
            "撤銷 xp_cmdshell 及其 proxy 帳戶的 EXECUTE 權限，並維持停用 xp_cmdshell 與 CLR 整合。"
            "僅移除服務帳戶的 SeImpersonatePrivilege 並不足夠：權杖竊取技術仍可取得 SYSTEM。"
        ),
    },
    "mssql_token_theft_escalation": {
        "_src": {
            "description": "8fa6142ffca3",
            "remediation_effort": "11d1d52bb95c",
        },
        "description": (
            "即使已從 SQL Server 處理程序權杖移除 SeImpersonatePrivilege (常見的強化措施)，"
            "儲存在 LSASS 中的原始服務啟動權杖仍保有該權限。CLR 預存程序透過 SMB "
            "回送具名管道驗證 (Forshaw 共用登入工作階段技術) 取回此權杖，並提升至 "
            "NT AUTHORITY\\SYSTEM。此略過方式源於架構本身。只從處理程序權杖移除該權限是不夠的。"
        ),
        "remediation_effort": (
            "以專用的具名服務帳戶 (而非 NETWORK SERVICE 或 LocalSystem) 執行 SQL "
            "Server 服務，並使用全新且隔離的登入工作階段。確保該帳戶只有最低必要權限，"
            "且不與其他服務共用。此外，考慮使用 Windows Defender Credential Guard "
            "保護已儲存的權杖，並稽核 SMB 回送連線 (\\\\localhost\\pipe\\*) 中的異常驗證。"
        ),
    },
    "mssql_trustworthy_db_escalation": {
        "_src": {
            "description": "4153a2eef85f",
            "remediation_effort": "3f6d32036665",
        },
        "description": (
            "由 sysadmin 帳戶擁有的 TRUSTWORTHY 資料庫，讓任何具有 db_owner 權限 "
            "(或 EXECUTE AS USER='dbo') 的使用者都能提升為全伺服器的實際 sysadmin。"
            "當 EXECUTE AS USER 在 TRUSTWORTHY 資料庫中模擬資料庫擁有者內容時，"
            "SQL Server 會授予等同資料庫擁有者伺服器角色的伺服器層級權限，讓該資料庫中的任何 "
            "db_owner 都能取得 sysadmin 存取權。"
        ),
        "remediation_effort": (
            "在所有非系統資料庫上停用 TRUSTWORTHY：ALTER DATABASE [dbname] SET "
            "TRUSTWORTHY OFF。對於 msdb，請確保沒有任何不受信任的使用者具有 db_owner "
            "權限。以下列查詢稽核：SELECT name, is_trustworthy_on FROM sys.databases "
            "WHERE is_trustworthy_on = 1 AND name NOT IN ('msdb','model','tempdb','master')。"
        ),
    },
    "nopac": {
        "_src": {
            "description": "5b60d9a03ca6",
            "remediation_effort": "1262b34935b9",
        },
        "description": "NoPac 網域接管路徑",
        "remediation_effort": (
            "套用 2021 年 11 月 Patch Tuesday 更新 (KB5008380 / KB5008602)。設定 "
            "ms-DS-MachineAccountQuota=0，防止網域使用者建立電腦帳戶。"
        ),
    },
    "ntlmv1enabled": {
        "_src": {
            "description": "25c1ad755ff9",
            "remediation_effort": "4a547ec237cb",
        },
        "description": (
            "主機已啟用 NTLMv1 驗證 (LmCompatibilityLevel < 3)。主機的 NTLMv1 回應可被強制取得，"
            "並被中繼或破解為電腦 NT 雜湊。"
        ),
        "remediation_effort": (
            "透過 GPO 將 LmCompatibilityLevel 設為 3 或更高以停用 NTLMv1 (Network "
            "security: LAN Manager authentication level →「Send NTLMv2 response "
            "only. Refuse LM & NTLM」)。"
        ),
    },
    "ntlmv1relayrbcd": {
        "_src": {
            "description": "e3779318b3b1",
            "remediation_effort": "7a1b25fa94d9",
        },
        "description": (
            "NTLMv1 強制驗證並中繼至 RBCD：網域使用者強制受害電腦進行驗證，將其 "
            "NTLMv1 驗證中繼至網域控制站，設定以資源為基礎的限制委派，並透過 S4U "
            "取得受害電腦的本機系統管理員存取權。"
        ),
        "remediation_effort": (
            "透過 GPO 停用 NTLMv1 (LmCompatibilityLevel ≥ 3)；強制 LDAP 簽署與通道繫結 "
            "(強制簽署時可阻擋 drop-the-MIC)；移除強制驗證管道 (停用有弱點的 RPC "
            "服務)。其中任何一項都能關閉此攻擊管道。"
        ),
    },
    "ntlmv1relayshadowcreds": {
        "_src": {
            "description": "b11565252507",
            "remediation_effort": "5947b224ceec",
        },
        "description": (
            "NTLMv1 強制驗證並中繼至 Shadow Credentials：網域使用者強制受害電腦進行驗證，"
            "將其 NTLMv1 驗證中繼至網域控制站，寫入一個金鑰認證，並透過 PKINIT "
            "取得受害者的電腦 NT 雜湊。"
        ),
        "remediation_effort": (
            "停用 NTLMv1 (LmCompatibilityLevel ≥ 3)；強制 LDAP 簽署與通道繫結；"
            "強化 ADCS/PKINIT (此攻擊管道會寫入金鑰認證，且需要 PKI)。其中任何一項都能關閉此攻擊管道。"
        ),
    },
    "owns": {
        "_src": {
            "description": "319f54fac584",
            "remediation_effort": "278dd90769a5",
        },
        "description": "物件擁有權授予等同 GenericAll 的隱含權限",
        "remediation_effort": (
            "將物件擁有權轉移給 Domain Admins 或 SYSTEM。稽核高價值物件 (GPO、組織單位、"
            "使用者/電腦帳戶) 的擁有權。"
        ),
    },
    "passwordinfile": {
        "_src": {
            "description": "9557a73111cf",
            "remediation_effort": "e3cd24a0196f",
        },
        "description": "取得服務存取後，在主機檔案系統殘留檔案中發現的認證",
        "remediation_effort": "掃描主機檔案系統的殘留檔案與備份中的認證、移除內嵌的秘密，並立即輪替任何外洩的帳戶。",
    },
    "passwordinshare": {
        "_src": {
            "description": "ae4d3cd90695",
            "remediation_effort": "89ad3238678d",
        },
        "description": "在 SMB 共用資料夾內容中發現的認證",
        "remediation_effort": "掃描 SMB 共用資料夾中的認證並將其移除。立即輪替任何發現的認證。",
    },
    "passwordspray": {
        "_src": {
            "description": "b090789d77c1",
            "remediation_effort": "8bf3db9bcb43",
        },
        "description": "密碼噴灑入口管道",
        "remediation_effort": (
            "強制實施強式密碼原則與帳戶鎖定閾值。在所有可從外部存取的服務上啟用 "
            "MFA。監控噴灑模式。"
        ),
    },
    "petitpotam": {
        "_src": {
            "description": "73b77dfcf784",
            "remediation_effort": "cdcb902caffd",
        },
        "description": "MS-EFSRPC 強制驗證路徑 (PetitPotam)",
        "remediation_effort": (
            "套用 CVE-2021-36942 修補程式。在 AD CS HTTP 端點上啟用 EPA。在不需要之處停用網域控制站上的 "
            "EFS RPC。啟用 LDAP 簽署與通道繫結。"
        ),
    },
    "poisoncapturentlmv2crack": {
        "_src": {
            "description": "0f1e6266a535",
            "remediation_effort": "a3a935ab303d",
        },
        "description": (
            "廣播名稱解析毒化、擷取 NetNTLMv2 並離線破解：與受害者位於同一區域網路網段、"
            "未經驗證的攻擊者，以惡意位址回應 LLMNR、NBT-NS 與 mDNS 名稱解析要求，"
            "使受害者向攻擊者驗證。擷取到的 NetNTLMv2 挑戰/回應接著會被離線破解，"
            "還原使用者的純文字密碼，在不需任何事前存取的情況下，將網路擷取轉變為可用的網域認證。"
        ),
        "remediation_effort": (
            "停用多點傳送與廣播名稱解析，使其沒有可被毒化的目標：關閉 LLMNR (GPO："
            "Computer Configuration → Administrative Templates → Network → DNS "
            "Client →「Turn off multicast name resolution」= Enabled)，並透過 DHCP "
            "選項 001 或個別介面卡設定，在所有介面上停用 NetBIOS over TCP/IP (NBT-NS)。"
            "強制實施強式密碼原則，使任何擷取到的回應都無法被離線破解。"
        ),
    },
    "preparerodccredentialcaching": {
        "_src": {
            "description": "7b57dbb347e6",
            "remediation_effort": "8725ba2caf5e",
        },
        "description": "修改 RODC 密碼複寫原則，為 RODC 認證快取做準備",
        "remediation_effort": "移除不必要的 RODC PRP 委派，並檢查所有被允許修改 RODC 密碼複寫原則的主體。",
    },
    "printerbug": {
        "_src": {
            "description": "e5e38317f084",
            "remediation_effort": "7d7bdc42d431",
        },
        "description": "列印多工緩衝處理器強制驗證路徑 (PrinterBug)",
        "remediation_effort": (
            "在所有不需要的網域控制站與伺服器上停用列印多工緩衝處理器服務。可能會中斷從網域控制站進行的網"
            "路列印。套用前請先評估影響。"
        ),
    },
    "printnightmare": {
        "_src": {
            "description": "0a86698a9c03",
            "remediation_effort": "27a62889178f",
        },
        "description": "PrintNightmare 特殊權限程式碼執行路徑",
        "remediation_effort": (
            "套用 CVE-2021-34527 修補程式。在所有網域控制站上停用列印多工緩衝處理器服務。"
            "若網域控制站需要列印，請透過 GPO 強制 Point and Print 限制。"
        ),
    },
    "printoperatorabuse": {
        "_src": {
            "description": "32b7ad989390",
            "remediation_effort": "1106e21ea638",
        },
        "description": "Print Operators 成員資格所開啟的潛在權限提升路徑",
        "remediation_effort": "移除 Print Operators 中不必要的成員資格，並限制網域控制站上的本機執行路徑。",
    },
    "privilegedgroupcontrol": {
        "_src": {
            "description": "5e0d8bc325be",
            "remediation_effort": "82953ca44ef9",
        },
        "description": "透過終端特殊權限群組的成員資格達成的直接控制",
        "remediation_effort": "將該主體從特殊權限控制群組中移除。",
    },
    "raisechild": {
        "_src": {
            "description": "bba471f897d0",
            "remediation_effort": "20faeb6ba721",
        },
        "description": (
            "使用共用的樹系信任金鑰，偽造帶有樹系根網域特殊權限 SID 歷程記錄的跨領域票證，"
            "從遭入侵的子網域提升至樹系根網域"
        ),
        "remediation_effort": (
            "將樹系中的每個網域視為同一個 Tier 0 安全性邊界：子網域遭入侵就等於樹系遭入侵，"
            "因此無法以個別網域的控制措施修正。只在「外部」信任上啟用 SID 篩選 "
            "/ 隔離 (它無法套用於樹系內信任)，使用 RSAT ActiveDirectory 模組 (Get-ADTrust) "
            "確認信任狀態，並以與樹系根網域相同的標準限制誰能管理每個子網域。若網域確實有不同的安全性需求"
            "，請將它們放在「不同的」樹系，而非子網域。"
        ),
    },
    "readgmsapassword": {
        "_src": {
            "description": "55a37d5fc19b",
            "remediation_effort": "b123414a08f2",
        },
        "description": "讀取 gMSA 受管理密碼資料",
        "remediation_effort": (
            "將 PrincipalsAllowedToRetrieveManagedPassword 限制為只有需要 gMSA "
            "密碼的特定服務主機。"
        ),
    },
    "readlapspassword": {
        "_src": {
            "description": "eb9db337edbb",
            "remediation_effort": "70964fb9cc1d",
        },
        "description": "讀取 LAPS 本機系統管理員密碼",
        "remediation_effort": (
            "透過 AD ACL，將 ms-Mcs-AdmPwd (舊版 LAPS) 或 msLAPS-Password (Windows "
            "LAPS) 的讀取權限只限於經授權的 IT 管理群組。"
        ),
    },
    "readshare": {
        "_src": {
            "description": "0389b5113307",
            "remediation_effort": "d3fea28e06c6",
        },
        "description": "主體對網路 SMB 共用資料夾具有讀取權限",
        "remediation_effort": (
            "檢查共用權限，並將讀取權限限制為必要的帳戶。從共用 ACL 中移除 Everyone "
            "或 Authenticated Users 等範圍廣泛的群組。"
        ),
    },
    "scheduledtask": {
        "_src": {
            "description": "d1f2f044a2be",
            "remediation_effort": "d8dca3b0986d",
        },
        "description": "註冊以已登入使用者互動式登入工作階段為主體的排程工作，以模擬該使用者",
        "remediation_effort": (
            "將 Domain Admin 的登入只限於 Tier 0 資產 (PAW/ESAE)。禁止在成員伺服器/工作站上進行特殊權限登"
            "入，並監控鄰近 Tier 0 之主機上的工作排程器工作註冊 (事件識別碼 4698)。"
        ),
    },
    "spnjack": {
        "_src": {
            "description": "9e2c65467587",
            "remediation_effort": "11e2bfdf5a70",
        },
        "description": (
            "劫持被委派的 SPN 以入侵電腦：將主體可委派的 SPN 移到目標電腦上，再濫用帶有通訊協定轉換的限制"
            "委派 (S4U)，以特殊權限使用者身分簽發針對目標的服務票證"
        ),
        "remediation_effort": (
            "移除非特殊權限主體在電腦物件上對 servicePrincipalName 的寫入權限 (WriteSPN "
            "/ GenericWrite / GenericAll / WriteDacl / Owns)。從來源主體移除不必要的限制委派 "
            "(msDS-AllowedToDelegateTo) 與 TrustedToAuthForDelegation，或將其加入 "
            "Protected Users。其中任何一項都能關閉此攻擊管道。"
        ),
    },
    "sqlaccess": {
        "_src": {
            "description": "ea855e835042",
            "remediation_effort": "c499d57dd939",
        },
        "description": "透過 MSSQL 經過驗證的存取，但未確認具有 sysadmin 層級的控制權",
        "remediation_effort": (
            "移除所識別主體不必要的 SQL 登入存取。稽核 Windows 整合式 SQL 登入，"
            "並限制誰能連線至 SQL Server 執行個體。"
        ),
    },
    "sqladmin": {
        "_src": {
            "description": "902e377711fd",
            "remediation_effort": "868f33515348",
        },
        "description": "對 MSSQL 控制面的管理存取",
        "remediation_effort": (
            "移除所識別 SQL 登入的 sysadmin 或 db_owner 權限。稽核 SQL Server 登入與 "
            "Windows 整合式驗證主體。"
        ),
    },
    "synclapspassword": {
        "_src": {
            "description": "dcd0cf595bfd",
            "remediation_effort": "44fcabeebae2",
        },
        "description": "讀取/複寫 LAPS 密碼資料",
        "remediation_effort": "將 SyncLAPSPassword (DS-Sync-LAPS-Password) 權限只限於 LAPS 管理群組。",
    },
    "timeroasting": {
        "_src": {
            "description": "c2f957f32669",
            "remediation_effort": "93fbe3ba7322",
        },
        "description": "離線破解電腦帳戶的 MS-SNTP 挑戰資料",
        "remediation_effort": (
            "維持啟用電腦帳戶密碼自動輪替。重設手動指定弱式密碼的電腦帳戶或將其重新加入網域，"
            "並調查 30 天內未輪替的過時電腦密碼。"
        ),
    },
    "unconstraineddelegation": {
        "_src": {
            "description": "4b112bad1c23",
            "remediation_effort": "53ed98eb11f4",
        },
        "description": "非網域控制站帳戶受信任可進行非限制 Kerberos 委派，因此會快取每個向其驗證之使用者的可轉寄票證",
        "remediation_effort": (
            "除非作業上確有需要，否則移除主機上的 TRUSTED_FOR_DELEGATION 旗標，"
            "並將服務移轉至限定於其所需特定後端服務的限制委派或以資源為基礎的限制委派。"
        ),
    },
    "useraspass": {
        "_src": {
            "description": "2856f53193ac",
            "remediation_effort": "90022678f13d",
        },
        "description": "以使用者名稱作為密碼的入口管道",
        "remediation_effort": (
            "防止與使用者名稱或帳戶名稱相同的可預測密碼選擇。強制實施強式密碼原則、"
            "MFA，並監控噴灑模式。"
        ),
    },
    "userdescription": {
        "_src": {
            "description": "108a211fc08c",
            "remediation_effort": "b39137da508c",
        },
        "description": "從 LDAP 使用者 description 欄位中取得的認證",
        "remediation_effort": "稽核並清除 AD 中儲存在使用者 Description 或 info 屬性中的認證。立即輪替任何發現的認證。",
    },
    "writeaccountrestrictions": {
        "_src": {
            "description": "37f5b9df18d5",
            "remediation_effort": "dc0cba2e5496",
        },
        "description": "修改目標使用者/電腦物件上的帳戶限制屬性集合",
        "remediation_effort": (
            "移除非特殊權限主體在目標物件上的 WriteAccountRestrictions。限制特殊權限使用者與電腦物件上委派"
            "的屬性集合寫入。"
        ),
    },
    "writedacl": {
        "_src": {
            "description": "5c0b199452ca",
            "remediation_effort": "24e92792a3c8",
        },
        "description": "改寫 ACL 以授予進一步的權限",
        "remediation_effort": (
            "對於各路徑修補步驟與受影響資產附錄中列出的每個受影響物件，移除權限過大的 "
            "WriteDACL 權限。以 `Get-Acl` 或 `dsacls` 讀取物件的 ACL，找出有問題的主體，"
            "並移除其寫入 DACL 項目。網域物件上的 WriteDACL 尤其危險：該主體可以改寫網域 "
            "ACL，授予自己可對網域進行完整認證複寫的目錄複寫權限 (DS-Replication-Get-Changes "
            "與 DS-Replication-Get-Changes-All)，因此請將持有它的任何非 Tier 0 "
            "主體視為通往網域入侵的路徑。在特殊權限帳戶上啟用 AdminSDHolder (SDProp) "
            "保護，使其 ACL 會自動還原。各發現事項確切的物件辨別名稱與要移除的主體，"
            "載於各路徑的修補步驟中。"
        ),
    },
    "writelogonscript": {
        "_src": {
            "description": "06157130715c",
            "remediation_effort": "8cab5c94816e",
        },
        "description": "將使用者的登入指令碼路徑寫成攻擊者控制的內容",
        "remediation_effort": (
            "移除非特殊權限主體對 scriptPath 屬性的寫入權限。稽核使用者物件中是否有非預期的登入指令碼，"
            "並限制可存放惡意指令碼內容的可寫入 SMB 共用資料夾。"
        ),
    },
    "writeowner": {
        "_src": {
            "description": "c36b06c98e5f",
            "remediation_effort": "fcdf17c08b56",
        },
        "description": "取得擁有權以解鎖權限提升",
        "remediation_effort": (
            "對於各路徑修補步驟與受影響資產附錄中列出的每個受影響物件，移除權限過大的 "
            "WriteOwner 權限。以 `Get-Acl` 或 `dsacls` 讀取物件的 ACL，並移除有問題主體的寫入擁有者項目。"
            "WriteOwner 讓主體能將自己設為物件的擁有者，而擁有者可以改寫物件的 "
            "DACL 授予自己完全控制，因此這項權限是兩步驟即可完全接管物件的路徑。"
            "確認每個受影響物件的擁有者為 Domain Admins 或 SYSTEM，若不是，請以 "
            "`Set-Acl` 重設。各發現事項確切的物件辨別名稱與要移除的主體，載於各路徑的修補步驟中。"
        ),
    },
    "writeshare": {
        "_src": {
            "description": "9da818d06ea3",
            "remediation_effort": "fa6f8466b02c",
        },
        "description": "主體對網路 SMB 共用資料夾具有寫入權限",
        "remediation_effort": (
            "將共用資料夾的寫入權限限制為確實需要的帳戶。啟用共用資料夾稽核 (事件識別碼 "
            "5145) 以監控寫入。"
        ),
    },
    "writesmbpath": {
        "_src": {
            "description": "f1ba29667f28",
            "remediation_effort": "174ca514e163",
        },
        "description": "對可存放攻擊承載之 SMB 共用資料夾/路徑的理論寫入權限",
        "remediation_effort": (
            "移除非特殊權限主體對 NETLOGON 與 SYSVOL 等敏感 SMB 路徑的寫入權限。"
            "將承載暫存位置限制為受嚴格控管的系統管理員。"
        ),
    },
    "writespn": {
        "_src": {
            "description": "92c6db742f65",
            "remediation_effort": "c1419ffbd094",
        },
        "description": "設定 SPN 以強制產生可被 Kerberoasting 的票證",
        "remediation_effort": (
            "移除非特殊權限主體對 servicePrincipalName 屬性的寫入權限。可防止透過注入 "
            "SPN 進行的針對性 Kerberoasting。"
        ),
    },
    "xp_cmdshell": {
        "_src": {
            "description": "16e06a3fbdab",
            "remediation_effort": "e824be1e2f77",
        },
        "description": (
            "當工作階段持有 sysadmin 時，SQL Server 服務可以在其主機上執行作業系統命令。"
            "因此，任何在執行個體上取得 sysadmin 的主體 (直接的 sysadmin 登入，"
            "或在遠端執行個體上落為 sysadmin 登入的連結的伺服器登入對應)，都能以 "
            "SQL Server 服務帳戶的身分在主機上執行命令，這是完整的主機程式碼執行能力。"
        ),
        "remediation_effort": (
            "先關閉入口：將 sysadmin 從所有不管理該伺服器的登入中移除、將連結的伺服器之遠端登入"
            "對應至非 sysadmin 的帳戶、在 master 資料庫中撤銷 xp_cmdshell 的 EXECUTE 權限，"
            "並在存在時移除 xp_cmdshell 的 proxy 認證。停用 xp_cmdshell (EXEC sp_configure "
            "'xp_cmdshell', 0; RECONFIGURE) 無法阻止可隨時重新啟用它的 sysadmin；請將其維持停用"
            "作為縱深防禦並對變更發出警示。以低權限帳戶執行 SQL Server 服務，以限制命令能觸及的範圍。"
        ),
    },
    "zerologon": {
        "_src": {
            "description": "6bca7cb70d7c",
            "remediation_effort": "3823aed2a198",
        },
        "description": "Netlogon 密碼編譯缺陷利用路徑",
        "remediation_effort": (
            "套用 CVE-2020-1472 修補程式，並強制完整的安全通道強制 (在所有網域控制站上設定 "
            "FullSecureChannelProtection=1 登錄機碼)。"
        ),
    },
}
