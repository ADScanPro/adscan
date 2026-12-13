"""Traditional Chinese (zh-TW) overlays of the attack-step catalog: relations ``adcsesc1`` to ``getchangesinfilteredset``.

The relations this module translates are the ones ``CHUNK_OF`` (``__init__.py``)
assigns to ``"narratives_a"``. Same contract as the Spanish chunk of the same name
(``attack_step_catalog_es/narratives_a.py``): ``NARRATIVES``, ``VERIFICATIONS`` and
``ENTRY_FIELDS`` keyed by relation, lists positional, a command never appears,
``{source}``-style placeholders and ``<TOKEN>`` fill-ins exactly as in English.

Written against ``adscan_core/reporting/i18n/glossary_zh_tw.py`` and pending
native review (``adscan_core/reporting/i18n/review.py``; every string is side
by side in ``docs/superpowers/specs/2026-11-18-zh-tw-review-packet.md``).
"""

from __future__ import annotations

from typing import Any

NARRATIVES: dict[str, dict[str, Any]] = {
    "adcsesc1": {
        "_src": {
            "long": "6573950ffc46",
            "short": "4598bceec0f9",
            "remediation": "678135e88015",
        },
        "long": (
            "ADCS ESC1：憑證範本 {template} 允許{source_type} {source} 要求由要求者提供主體別名 "
            "(SAN) 的憑證。只要在 SAN 中指定特殊權限使用者 (例如 Domain Admin)，"
            "攻擊者就能取得一張透過 PKINIT 以該使用者身分驗證的憑證，完全入侵 {target}。"
        ),
        "short": "{source} 可以註冊設定錯誤的憑證範本 {template}，並模擬任何網域使用者。",
        "remediation": [
            "停用範本 {template} 上的「Enrollee supplies subject」，或要求註冊須經管理員核准。",
            "將 {template} 的註冊權限只限於經授權的身分識別。",
            (
                "不要指望強式憑證繫結能關閉此問題。KB5014754 完全強制模式是網域控制站的設定，"
                "而自行提供主體的要求也可以攜帶其所模擬帳戶的 SID，因此仍符合強式繫結。"
                "請在網域控制站上維持完全強制模式作為深度防禦，但只有上述的範本變更能移除 "
                "ESC1。"
            ),
        ],
    },
    "adcsesc10": {
        "_src": {
            "long": "cc0305c25a46",
            "short": "fe947e5f2f09",
            "remediation": "dd9580d752c6",
        },
        "long": (
            "ADCS ESC10 濫用網域控制站上設定的弱式憑證與帳戶對應：可能是 UPN 對應登錄值 "
            "(CertificateMappingMethods 包含 UPN 位元)，或 StrongCertificateBindingEnforcement "
            "低於完全強制。對應薄弱時，網域控制站會比對名稱欄位而非強式 SID 繫結來驗證憑證。"
            "{source_type} {source} 能註冊用戶端驗證範本 {template}，並能控制或設定受害者的 "
            "userPrincipalName (或將其設為特殊權限帳戶的 UPN)，因此可取得一張網域控制站會對應至該受害者的"
            "憑證，以其身分驗證並入侵 {target}。ESC10 是 ESC9 範本端旗標在網域控制站端對應上的類比。"
        ),
        "short": (
            "網域控制站使用弱式憑證對應，因此 {source} 從範本 {template} 註冊的憑證可透過 "
            "UPN 對應至特殊權限帳戶。"
        ),
        "remediation": [
            (
                "依 KB5014754 在所有網域控制站上將 StrongCertificateBindingEnforcement "
                "設為 2 (完全強制)，使憑證驗證需要強式 SID 繫結。"
            ),
            (
                "從 SCHANNEL CertificateMappingMethods 登錄值中移除弱式對應方法，使憑證無法僅憑 "
                "UPN 或電子郵件對應。"
            ),
            (
                "限制誰能修改使用者物件上的 userPrincipalName (稽核 GenericWrite / "
                "GenericAll)，使攻擊者無法將受害者的 UPN 指向特殊權限帳戶。"
            ),
            "將 {template} 的註冊限制為經授權的身分識別，並在可行時要求管理員核准。",
        ],
    },
    "adcsesc11": {
        "_src": {
            "long": "067a25fa4573",
            "short": "82ea70039e9c",
            "remediation": "4a0d640964d9",
        },
        "long": (
            "ADCS ESC11 是 ESC8 在 RPC 介面上的對應版本。CA 透過 RPC 公開 ICertPassage "
            "遠端通訊協定 (MS-ICPR)，而當 CA 不要求 IF_ENFORCEENCRYPTICERTREQUEST "
            "(封包隱私) 時，要求者的驗證可被中繼至 RPC 端點，以受害者的名義註冊憑證。"
            "與 ESC8 一樣，強制網域控制站進行驗證並將其中繼至 CA，就能取得網域控制站電腦帳戶的憑證，"
            "接著以其驗證並複寫目錄：完整入侵 {target}。中繼只需要任何有效的網域認證，"
            "因此可以跨樹系進行。"
        ),
        "short": (
            "CA 的 ICertPassage RPC 介面未強制封包加密，因此可將遭強制之電腦的驗證中繼至該介面，"
            "以該電腦身分取得憑證。"
        ),
        "remediation": [
            (
                "在 CA 上啟用 RPC 要求加密：設定 IF_ENFORCEENCRYPTICERTREQUEST 介面旗標 "
                "(certutil -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST)，"
                "並重新啟動憑證服務，使被中繼的未加密要求遭拒。"
            ),
            "強制 SMB 簽署並優先使用 Kerberos 而非 NTLM，使強制驗證再中繼的攻擊鏈沒有可擷取的驗證。",
            (
                "強化網域控制站上的強制驗證觸發 (Print Spooler、EFSRPC、DFS)，使電腦帳戶無法被強制向攻擊者驗證"
                "。"
            ),
            "監控 CA 上來自非預期主機的憑證要求，特別是簽發給電腦帳戶的憑證。",
        ],
    },
    "adcsesc12": {
        "_src": {
            "long": "6709ce85ebd4",
            "short": "78185e5a038f",
            "remediation": "023c24586040",
        },
        "long": (
            "ADCS ESC12 涉及透過 YubiHSM 金鑰儲存提供者將私密金鑰存放在 Yubico "
            "YubiHSM2 中的憑證授權單位。該提供者使用以純文字儲存在 CA 主機登錄中的驗證金鑰密碼 "
            "(HKLM\\SOFTWARE\\Yubico\\YubiHSM，值 AuthKeysetPassword) 向 HSM 驗證，"
            "而且不會檢查呼叫它的是哪個帳戶。因此，{source} 的系統管理員，或任何能讀取該登錄值的帳戶，"
            "都能在完全不匯出金鑰的情況下使用 CA 簽署金鑰：只要將 CA 憑證重新關聯至 "
            "HSM 金鑰，就能簽署一張指名任何主體的憑證。每部網域控制站都會信任這種憑證並用於登入，"
            "因此此路徑可觸及 {target} 並造成完整網域入侵。HSM 仍能防止金鑰被複製，"
            "但無法阻止控制 CA 主機的任何人使用它。ADscan 是由 CA 主機已證實的系統管理員進行兩次唯讀登錄讀"
            "取而回報此項目，從未讀取已儲存的密碼本身。"
        ),
        "short": (
            "ADCS ESC12。憑證授權單位將其私密金鑰存放在 YubiHSM2 中，但金鑰儲存提供者用來連到 "
            "HSM 的密碼以純文字儲存在 {source} 上，因此管理該主機的人就能以 CA "
            "金鑰簽署憑證。"
        ),
        "remediation": [
            (
                "將 CA 主機上 HKLM\\SOFTWARE\\Yubico\\YubiHSM (以及 Wow6432Node 的複本) "
                "的讀取權限限制為 SYSTEM，移除 Administrators 與其他所有主體，使互動式或遠端工作階段無法讀取已"
                "儲存的密碼。"
            ),
            (
                "將 CA 主機視為 Tier 0。將本機系統管理員與互動式或遠端登入限制為 PKI "
                "系統管理員，並移除本次評估中發現的任何通往該主機的本機系統管理員路徑。"
            ),
            "縮減存取權後，輪替提供者使用的 YubiHSM 驗證金鑰並更新已儲存的值，使已被讀取的密碼失效。",
            (
                "稽核對 YubiHSM 登錄機碼的讀取存取 (觸發事件 4663 的 SACL)，以及針對 "
                "CA 主機的遠端登錄使用 (winreg 管道上的事件 5145)。"
            ),
        ],
    },
    "adcsesc13": {
        "_src": {
            "long": "83aeb2846a7d",
            "short": "d24a7714144c",
            "remediation": "ee3aa47502da",
        },
        "long": (
            "ADCS ESC13 濫用透過 msDS-OIDToGroupLink 屬性連結至 Active Directory "
            "群組的憑證發行原則。當憑證範本帶有這類發行原則 OID 時，以其簽發的憑證會讓驗證帳戶在該次登入期"
            "間成為所連結群組的成員：即使該帳戶並非真正的成員，群組 SID 仍會被注入 "
            "Kerberos PAC。{source_type} {source} 對 {template} 持有註冊權限且不需管理員核准，"
            "可以註冊並透過 PKINIT 驗證，取得 PAC 中帶有所連結群組 SID 的 TGT。"
            "若該群組具有特殊權限，攻擊者就會取得其權限並可觸及 {target}。這項提升只存在於該票證中，"
            "因此必須直接使用該票證，而不是以帳戶密碼重新驗證。"
        ),
        "short": (
            "憑證範本 {template} 帶有連結至群組的發行原則 OID，因此 {source} 註冊的憑證會產生一張 "
            "PAC 中帶有該群組權限的登入票證。"
        ),
        "remediation": [
            (
                "除非是刻意需要透過憑證取得群組成員資格的行為，否則從發行原則 OID 物件移除 "
                "msDS-OIDToGroupLink 值，且絕不要將發行原則連結至特殊權限群組。"
            ),
            (
                "將 {template} 的註冊限制為經授權的身分識別並要求管理員核准，使低權限主體無法簽發帶有群組的憑"
                "證。"
            ),
            (
                "稽核每個發行原則是否有群組連結 (對 OID 容器執行 Get-ADObject)，並將任何連結至 "
                "Tier 0 群組的情況視為重大發現事項。"
            ),
            "啟用 ADCS 簽發稽核 (事件識別碼 4886 / 4887)，使受影響範本的註冊會被記錄。",
        ],
    },
    "adcsesc14": {
        "_src": {
            "long": "d6975c571a03",
            "short": "4bf347cab0a9",
            "remediation": "e74eca1ca189",
        },
        "long": (
            "ADCS ESC14 濫用透過 altSecurityIdentities 屬性設定的弱式明確憑證對應，"
            "並搭配要求以 SAN (UPN 或電子郵件) 為主體的範本。當受害帳戶具有弱式的 "
            "altSecurityIdentities 對應時 (或能寫入該屬性的攻擊者新增一個指向其可取得之憑證的對應時)，"
            "憑證就會在沒有強式 SID 繫結的情況下對應至該帳戶。{source_type} {source} "
            "能註冊 {template} (要求以 SAN 為基礎的對應、不需管理員核准，且非 Tier "
            "0 主體即可註冊)，可取得一張網域控制站會對應至特殊權限受害者的憑證，"
            "以其身分驗證並觸及 {target}。"
        ),
        "short": (
            "憑證範本 {template} 依賴以 SAN 為基礎的弱式對應 (altSecurityIdentities)，"
            "因此 {source} 註冊的憑證可對應至特殊權限帳戶。"
        ),
        "remediation": [
            (
                "以強式格式 (X509:<SKI> 或簽發者 + 序號的組合) 取代弱式的 altSecurityIdentities "
                "對應，並從每個帳戶移除只有主體、簽發者加主體或以電子郵件為基礎的對應。"
            ),
            (
                "依 KB5014754 在網域控制站上強制 StrongCertificateBindingEnforcement "
                "= 2，使弱式明確對應遭拒。"
            ),
            (
                "限制 altSecurityIdentities 屬性的寫入權限 (稽核使用者物件上的 GenericWrite "
                "/ WriteProperty)，使攻擊者無法新增對自己有利的對應。"
            ),
            "限制 {template} 的註冊，並在可行時要求管理員核准。",
        ],
    },
    "adcsesc15": {
        "_src": {
            "long": "b3132330264e",
            "short": "b3543e5624cc",
            "remediation": "18f8d262512c",
        },
        "long": (
            "ADCS ESC15 (又稱 EKUwu，CVE-2024-49019) 濫用允許註冊者提供主體 (ENROLLEE_SUPPLIES_SUBJECT) "
            "的結構描述版本 1 憑證範本。在 V1 範本上，憑證授權單位會接受要求者注入要求中的應用程式原則，"
            "覆寫範本設定的 EKU。{source_type} {source} 對 {template} 持有註冊權限且不需管理員核准，"
            "可透過兩種有文件記錄的方式之一加以濫用。方法 A (Schannel / Pass-the-Certificate)："
            "注入 Client Authentication 應用程式原則並將主體別名設為受害者，然後在 "
            "LDAPS 繫結 (SASL EXTERNAL) 上以受害者身分出示簽發的憑證。這是相依性較少的路徑 "
            "(一張憑證、一個範本、不需註冊代理)；由於憑證的 EKU 仍為 Server Authentication，"
            "它無法使用 PKINIT，因此身分是透過 Schannel 宣告。方法 B (代表他人)："
            "注入 Certificate Request Agent 應用程式原則，將簽發的憑證作為註冊代理，"
            "從用戶端驗證範本代表受害者要求第二張憑證，再透過 PKINIT 以第二張憑證驗證。"
            "任一路徑都能入侵 {target}。"
        ),
        "short": (
            "結構描述 V1 範本 {template} 讓 {source} 能提供主體「並且」注入應用程式原則，"
            "因此可要求一張可用於用戶端驗證的憑證並模擬任何使用者。"
        ),
        "remediation": [
            (
                "在 CA 上套用 Microsoft 針對 CVE-2024-49019 的更新，使 CA 忽略要求中由攻擊者提供的應用程式原則"
                "。"
            ),
            (
                "將 {template} 從結構描述版本 1 移轉至版本 2 或 3 的範本，或停用由註冊者提供主體的旗標，"
                "使主體無法由攻擊者控制。"
            ),
            "將 {template} 的註冊限制為經授權的身分識別，並在可行時要求管理員核准。",
            "依 KB5014754 在網域控制站上強制強式憑證對應，使誤發的憑證無法對應至特殊權限帳戶。",
        ],
    },
    "adcsesc16": {
        "_src": {
            "long": "4ef7407b5a5a",
            "short": "0db5f7dadc4c",
            "remediation": "4bf1cfec4e33",
        },
        "long": (
            "ADCS ESC16 是 CA 層級的弱點：憑證授權單位被設定為在其簽發的每張憑證中都省略 "
            "szOID_NTDS_CA_SECURITY_EXT SID 安全性延伸 (延伸 OID 1.3.6.1.4.1.311.25.2 "
            "出現在 CA 的 DisableExtensionList 中)。少了該延伸，網域控制站就無法依 "
            "SID 將憑證繫結至帳戶，只能退回較弱的名稱型對應：而且是整個 CA，而非單一範本。"
            "{source_type} {source} 接著可以 (從任何可註冊的驗證範本) 取得憑證，"
            "並在搭配可控制的名稱屬性或弱式網域控制站對應時，將其對應至特殊權限受害者，"
            "以其身分驗證並入侵 {target}。ESC16 就是將 ESC9 從範本範圍提升到 CA "
            "範圍。"
        ),
        "short": (
            "CA 在其簽發的每張憑證中都省略 SID 安全性延伸，因此 {source} 取得的憑證可透過弱式名稱型對應，"
            "對應至特殊權限帳戶。"
        ),
        "remediation": [
            (
                "從停用清單中移除 OID 1.3.6.1.4.1.311.25.2，以在 CA 上重新啟用 SID "
                "安全性延伸 (certutil -setreg CA\\DisableExtensionList -1.3.6.1.4.1.311.25.2)，"
                "並重新啟動憑證服務，使新憑證帶有強式 SID 繫結。"
            ),
            (
                "重新簽發憑證期間，依 KB5014754 在網域控制站上將 StrongCertificateBindingEnforcement "
                "設為 2 (完全強制)。"
            ),
            "重新簽發在延伸被隱藏期間簽發的憑證，因為它們無法進行強式對應。",
            (
                "以 certutil -getreg CA\\DisableExtensionList 確認修正，並傾印一張新簽發的憑證，"
                "確認其中包含 SID 延伸。"
            ),
        ],
    },
    "adcsesc17": {
        "_src": {
            "long": "25a787f369af",
            "short": "fc0fbd321d83",
            "remediation": "b6020b5a8776",
        },
        "long": (
            "ADCS ESC17 涵蓋的是讓攻擊者能以有助於後續模擬、中繼或 TLS 濫用的方式，"
            "簽發可用於伺服器驗證之憑證的範本。實務上，範本結合了危險的註冊權限與主體控制，"
            "因此{source_type} {source} 可以要求一張用戶端信任為伺服器身分的憑證。"
            "該憑證接著可用於模擬用戶端會向其驗證的基礎設施、架設惡意的 TLS 或 "
            "LDAPS 端點以取得中間人位置，或支援中繼攻擊鏈，擷取或重送驗證資料並轉向 "
            "{target}。與用戶端驗證類的 ESC 不同，這是對伺服器身分的濫用，因此其影響是電腦模擬與認證攔截，"
            "而非直接的 PKINIT 登入。"
        ),
        "short": (
            "{source} 可以從範本 {template} 取得伺服器驗證憑證，並用它模擬受信任的服務、"
            "架設惡意的 TLS 端點，或支援中繼攻擊鏈。"
        ),
        "remediation": [
            (
                "將 {template} 等伺服器驗證範本的註冊限制為必須要求它們的特定服務帳戶與系統管理員；"
                "移除範圍廣泛之群組的註冊權限。"
            ),
            "在非絕對必要的伺服器驗證範本上停用由註冊者提供主體的旗標，使主體無法由攻擊者控制。",
            "在伺服器驗證範本上要求 CA 憑證管理員核准，使憑證絕不會自動簽發給一般主體。",
            (
                "強制 LDAP 通道繫結與 SMB 簽署，並優先使用 Kerberos 而非 NTLM，使惡意的伺服器驗證憑證無法被用"
                "來取得中繼或攔截位置。"
            ),
        ],
    },
    "adcsesc2": {
        "_src": {
            "long": "0948ca2a0378",
            "short": "68b7bb633aeb",
            "remediation": "8f993d57d53d",
        },
        "long": (
            "ADCS ESC2 濫用擴充金鑰使用方法為 Any Purpose OID (2.5.29.37.0) 或為空白的憑證範本。"
            "沒有用途限制的憑證可被出示用於用戶端驗證，因此{source_type} {source} "
            "(對 {template} 持有註冊權限，不需管理員核准，也不需註冊代理簽章) 可以要求一張憑證，"
            "再用它以另一個身分登入。與 ESC1 不同，主體並非由要求者提供；權限提升取決於憑證之後如何對應至"
            "帳戶 (例如搭配弱式的憑證與帳戶對應)，讓攻擊者得以轉向 {target}。"
        ),
        "short": (
            "{source} 可以註冊憑證範本 {template}，該範本授予 Any Purpose EKU (或完全沒有 "
            "EKU)，因此簽發的憑證可用來以任何使用者身分驗證。"
        ),
        "remediation": [
            (
                "從 {template} 移除 Any Purpose EKU，只指派範本確實需要的特定擴充金鑰使用方法；"
                "用於驗證的範本應帶有受限的 EKU 集合，絕不使用 Any Purpose 或空白的 "
                "EKU 清單。"
            ),
            (
                "要求 CA 憑證管理員核准 (設定 CT_FLAG_PEND_ALL_REQUESTS 註冊旗標)，"
                "使此範本絕不會自動簽發憑證。"
            ),
            (
                "將 {template} 的註冊權限只限於必須要求它的身分識別，並移除 Domain "
                "Users 與 Authenticated Users 等範圍廣泛之群組的註冊權限。"
            ),
            "在網域控制站上套用 KB5014754 強式憑證對應強制，使憑證無法在不知不覺中對應至權限較高的帳戶。",
        ],
    },
    "adcsesc3": {
        "_src": {
            "long": "59592083122f",
            "short": "24f3b770173a",
            "remediation": "0a2bdcb10e51",
        },
        "long": (
            "ADCS ESC3 濫用帶有 Certificate Request Agent EKU (1.3.6.1.4.1.311.20.2.1) "
            "的憑證範本。此攻擊分為兩部分。首先，{source_type} {source} 註冊代理範本 "
            "(它具有註冊權限、不需管理員核准，也不需註冊代理簽章)，取得註冊代理憑證。"
            "接著，攻擊者使用該代理憑證，在允許代表他人註冊的第二個範本上共同簽署要求，"
            "為特殊權限目標簽發一張用戶端驗證憑證。之後透過 PKINIT 以該憑證驗證，"
            "就能模擬目標並入侵 {target}。"
        ),
        "short": (
            "{source} 可以註冊註冊代理範本 {template}，取得 Certificate Request "
            "Agent 憑證，然後代表任何其他使用者要求憑證。"
        ),
        "remediation": [
            (
                "將註冊代理範本 {template} 的註冊限制為一小群經明確核准的憑證管理操作人員；"
                "移除 Domain Users 與 Authenticated Users 的註冊權限。"
            ),
            "在 {template} 上要求 CA 憑證管理員核准，使註冊代理憑證絕不會自動簽發。",
            (
                "在 CA 上設定註冊代理限制 (CA 內容中「Enrollment Agents」索引標籤上的 "
                "Restricted Enrollment Agents)，使代理憑證只能為定義好的範本與目標主體集合進行註冊。"
            ),
            "稽核每個接受註冊代理簽章的範本，並在不需要時移除代表他人註冊的能力。",
        ],
    },
    "adcsesc4": {
        "_src": {
            "long": "29fa28103e84",
            "short": "892179bc2619",
            "remediation": "5e36db936624",
        },
        "long": (
            "ADCS ESC4 是控制平面的弱點：{source_type} {source} 對憑證範本物件 "
            "{template} 持有等同寫入的權限 (GenericAll、GenericWrite、WriteDacl、"
            "WriteOwner 或 Owns)。其中任何一項都能讓攻擊者修改範本的屬性 (例如啟用 "
            "ENROLLEE_SUPPLIES_SUBJECT、新增用戶端驗證 EKU、授予自己註冊權限，以及清除管理員核准旗標)，"
            "將範本變成 ESC1 的狀態。攻擊者接著進行註冊、提供特殊權限主體，並以簽發的憑證驗證以入侵 "
            "{target}。只要對範本有寫入權限就足夠；不需要任何預先存在的範本旗標。"
        ),
        "short": (
            "{source} 對憑證範本 {template} 持有寫入權限，因此可以將範本設定改寫成 "
            "ESC1 式的設定錯誤，再進行註冊以模擬特殊權限使用者。"
        ),
        "remediation": [
            (
                "移除 {template} 上的過度寫入權限：在範本物件上使用 dsacls 或 Set-Acl，"
                "撤銷任何非 Tier 0 主體的 GenericAll / GenericWrite / WriteDacl / WriteOwner，"
                "使只有 PKI 系統管理員能修改它。"
            ),
            "將範本擁有者設為 Tier 0 PKI 管理群組，而非一般使用者或範圍過廣的群組。",
            (
                "移除權限後，檢查 {template} 是否有攻擊者可能已套用的 ESC1 式變更 (由註冊者提供主體、"
                "新增的用戶端驗證 EKU、放寬的核准)，並還原預定的安全設定。"
            ),
            (
                "使用 Get-Acl / dsacls 稽核每個憑證範本與 PKI 容器的 ACL，並將範本寫入權限視為 "
                "Tier 0 權限。"
            ),
        ],
    },
    "adcsesc5": {
        "_src": {
            "long": "babd66d188fb",
            "short": "04bdcf860313",
            "remediation": "77ac4eaacdb3",
        },
        "long": (
            "ADCS ESC5 涵蓋對支撐憑證信任之高價值 PKI 物件的寫入層級控制 (GenericAll、"
            "GenericWrite、WriteDacl、WriteOwner 或 Owns)：NTAuthStore (列出受信任可進行網域用戶端驗證的 "
            "CA)、根 CA 與 AIA CA 物件，以及企業 CA 物件本身。對 {target} 擁有此類權限的{source_type} "
            "{source}，例如可以將攻擊者控制的 CA 發佈至 NTAuth，使其簽發的憑證被信任用於登入，"
            "或以其他方式重新設定 CA，為特殊權限身分簽發驗證憑證。由於這些物件掌管整個 "
            "PKI 信任鏈，入侵其中一個就等同於控制整個網域的憑證型驗證。"
        ),
        "short": (
            "{source} 對 PKI 基礎設施物件 ({target}) 持有寫入權限，可竄改 CA 信任設定，"
            "並偽造或信任攻擊者控制的憑證。"
        ),
        "remediation": [
            (
                "限制受影響 PKI 物件 ({target}) 上的 ACL，使只有 Tier 0 PKI 系統管理員持有寫入權限；"
                "使用 dsacls / Set-Acl 撤銷其他所有主體的 GenericAll / GenericWrite "
                "/ WriteDacl / WriteOwner。"
            ),
            (
                "檢查樹系設定分割區中的 NTAuthCertificates 物件，從該物件移除任何不應被信任用於網域驗證的 "
                "CA 憑證，然後在每部網域控制站上執行 certutil -pulse：僅從伺服器的本機 NTAuth "
                "複本刪除憑證不會變更該物件，而在網域控制站自己的複本重新整理之前，它仍會信任該憑證。"
            ),
            (
                "將每個 PKI 容器 (NTAuthStore、根 CA、AIA、企業 CA) 的擁有者設為 Tier "
                "0 群組，並將這些物件視為身分識別控制平面的一部分。"
            ),
            "在 PKI 容器上啟用稽核，使日後對其 ACL 或內容的任何變更都會被記錄並發出警示。",
        ],
    },
    "adcsesc6": {
        "_src": {
            "long": "aa730ee44cfe",
            "short": "32758827247e",
            "remediation": "57f04d73fe26",
        },
        "long": (
            "ADCS ESC6 是 CA 層級的設定錯誤：憑證授權單位在其原則旗標中啟用了 EDITF_ATTRIBUTESUBJECTALTNA"
            "ME2，讓要求者無論範本設定為何，都能以要求屬性指定任意的主體別名 (SAN)。"
            "這使 ESC6 實際上成為適用於 CA 所簽發之「每一個」驗證範本的 ESC1，而不只是某個設定錯誤的範本。"
            "{source_type} {source} 對任何不需管理員核准的用戶端驗證範本持有註冊權限，"
            "可在 SAN 屬性中提供特殊權限 UPN 要求憑證，再透過 PKINIT 以其驗證以入侵 "
            "{target}。"
        ),
        "short": (
            "CA 設定了 EDITF_ATTRIBUTESUBJECTALTNAME2 旗標，因此 {source} 可以從驗證範本要求憑證，"
            "並注入任意的主體別名以模擬任何使用者。"
        ),
        "remediation": [
            (
                "停用 CA 上的 EDITF_ATTRIBUTESUBJECTALTNAME2 旗標並重新啟動憑證服務："
                "執行 certutil -config '<ca_host>\\<ca_name>' -setreg policy\\EditFlags "
                "-EDITF_ATTRIBUTESUBJECTALTNAME2，然後執行 Restart-Service certsvc。"
            ),
            (
                "之後以 certutil -getreg policy\\EditFlags 確認旗標已清除，並確認新的要求已無法提供任意的 "
                "SAN。"
            ),
            (
                "在推行 KB5014754 的過程中，於網域控制站上強制強式憑證對應，使即使簽發了對應錯誤的憑證也會遭拒"
                "。"
            ),
            "檢查旗標啟用期間已簽發的憑證，並撤銷任何帶有非預期主體別名的憑證。",
        ],
    },
    "adcsesc7": {
        "_src": {
            "long": "3ee4816beb42",
            "short": "3f4c1f9868f2",
            "remediation": "44948720742a",
        },
        "long": (
            "ADCS ESC7 涵蓋在企業 CA 物件上擁有 CA 管理權限的主體。{source_type} "
            "{source} 對 {target} 持有 ManageCA 和/或 ManageCertificates。擁有 "
            "ManageCA 的攻擊者可以變更 CA 原則：例如啟用 EDITF_ATTRIBUTESUBJECTALTNAME2 "
            "(讓整個 CA 變成 ESC6)，或重新加入有弱點的範本。擁有 ManageCertificates "
            "(憑證管理員) 的攻擊者可以核准擱置中的要求，因此能在需要核准的範本上為特殊權限身分提交要求，"
            "再自行核准。任一路徑都能取得特殊權限帳戶的驗證憑證，並入侵網域。"
        ),
        "short": (
            "{source} 對企業 CA {target} 持有 CA 管理權限 (ManageCA / ManageCertificates)，"
            "可重新設定 CA 或核准自己的要求，以取得特殊權限憑證。"
        ),
        "remediation": [
            (
                "從 {target} 上每個非 Tier 0 主體移除「Manage CA」與「Issue and Manage "
                "Certificates」權限：在 certsrv.msc 的 CA「Security」索引標籤中設定 "
                "(或使用 certutil -setreg CA\\Security)，使只有 PKI 系統管理員保有這些權限。"
            ),
            "將憑證管理員角色與一般使用者分開，並將其限制為專用且受監控的群組。",
            (
                "作為替代的防護措施，在兩個角色分別由不同帳戶持有後，在 {target} 上啟用角色分離 "
                "(RoleSeparationEnabled CA 設定，於憑證服務重新啟動時套用)。CA 接著會拒絕任何同時持有 "
                "CA 系統管理員與憑證管理員角色的帳戶，因此同一個帳戶無法將 ManageCA "
                "轉為簽發憑證。從不應持有 ManageCA 的人身上移除該權限，仍是主要的修補方式。"
            ),
            (
                "檢查 CA 原則旗標 (certutil -getreg policy\\EditFlags)，找出擁有 ManageCA "
                "的攻擊者可能做出的任何變更，特別是 EDITF_ATTRIBUTESUBJECTALTNAME2，"
                "並加以還原。"
            ),
            (
                "啟用 CA 稽核記錄 (certutil -setreg CA\\AuditFilter 127; Restart-Service "
                "certsvc)，使日後的 CA 設定與要求核准事件都會被記錄。"
            ),
        ],
    },
    "adcsesc8": {
        "_src": {
            "long": "543e89590070",
            "short": "f7826efbc299",
            "remediation": "c6aedb352ded",
        },
        "long": (
            "ADCS ESC8 濫用 CA 的 HTTP 網頁註冊介面 (certsrv / 憑證註冊 Web 服務)，"
            "此介面預設接受 NTLM 驗證且沒有通道繫結。任何能擷取或強制受害者進行 "
            "NTLM 驗證的主體 (常見的是透過 printer-bug / EFSRPC 觸發強制網域控制站驗證)，"
            "都能將該驗證中繼至網頁註冊端點，並以受害者身分要求用戶端驗證憑證。"
            "網域控制站電腦帳戶的憑證接著可用於驗證並複寫目錄，因此 ESC8 會直接提升為 "
            "{target} 的網域入侵。中繼只需要受害者持有任何有效的網域認證，因此可以跨樹系進行。"
        ),
        "short": (
            "CA 公開了 HTTP 網頁註冊端點，因此可將遭強制之電腦的驗證中繼至該端點，"
            "為該電腦 (包括網域控制站) 取得憑證。"
        ),
        "remediation": [
            "強制 SMB 簽署，並盡可能停用 NTLM 改用 Kerberos，使強制驗證再中繼的攻擊鏈沒有可擷取的驗證。",
            "在網域控制站上強制 LDAP 簽署與通道繫結，使遭強制的驗證也無法被中繼至目錄。",
            (
                "強化網域控制站與伺服器上的強制驗證觸發 (Print Spooler、EFSRPC、DFS)，"
                "以減少可被強制驗證的帳戶。"
            ),
            (
                "對網頁註冊端點本身，依此發現事項「Web Enrollment Transport」詳細資料中針對此路徑所中繼之確切"
                "傳輸所列的修補方式處理。"
            ),
        ],
    },
    "adcsesc9": {
        "_src": {
            "long": "10fa1b6dc514",
            "short": "f1be768c0edd",
            "remediation": "2864ca549cba",
        },
        "long": (
            "ADCS ESC9 濫用 msPKI-Enrollment-Flag 包含 CT_FLAG_NO_SECURITY_EXTENSION "
            "的憑證範本，該旗標會指示 CA「不要」在簽發的憑證中內嵌 szOID_NTDS_CA_SECURITY_EXT "
            "SID 安全性延伸。少了該延伸，網域控制站就會退回薄弱的名稱型憑證與帳戶對應。"
            "{source_type} {source} 對用戶端驗證範本 {template} 持有註冊權限且不需管理員核准，"
            "可以 (通常是在修改某個可控制帳戶的 UPN 之後，或搭配 shadow credential "
            "/ 密碼重設手法) 註冊一張網域控制站會對應至特殊權限受害者的憑證，以其身分驗證並入侵 "
            "{target}。"
        ),
        "short": (
            "憑證範本 {template} 帶有 CT_FLAG_NO_SECURITY_EXTENSION 旗標，因此 "
            "{source} 註冊的憑證會省略 SID 繫結，並可被對應至特殊權限帳戶。"
        ),
        "remediation": [
            (
                "清除 {template} 上的 CT_FLAG_NO_SECURITY_EXTENSION 旗標，使簽發的憑證帶有 "
                "szOID_NTDS_CA_SECURITY_EXT SID 延伸，並與註冊帳戶強式繫結。"
            ),
            (
                "依 KB5014754 在網域控制站上將 StrongCertificateBindingEnforcement "
                "設為 2 (完全強制)，使沒有 SID 延伸的憑證無法用於驗證。"
            ),
            "限制 {template} 的註冊，並將其從範圍廣泛的群組中移除，使低權限主體無法要求它。",
            (
                "稽核使用者物件上的 GenericWrite / GenericAll，保護讓攻擊者能變更受害者 "
                "UPN 或新增金鑰認證的寫入路徑 (ESC9 所依賴的搭配條件)。"
            ),
        ],
    },
    "addkeycredentiallink": {
        "_src": {
            "long": "1f75e3220fe8",
            "short": "9c5230cd4ee7",
            "remediation": "e2ede09bab83",
        },
        "long": (
            "AddKeyCredentialLink 讓 {source} 能在 {target} 上寫入新的 msDS-KeyCredentialLink "
            "項目。{source} 接著使用攻擊者控制的憑證透過 PKINIT 以 {target} 的身分驗證，"
            "在不接觸密碼的情況下取得 {target} 的 TGT 與 NT 雜湊。"
        ),
        "short": "{source} 可以將憑證支援的金鑰附加至 {target}，並透過 PKINIT 以其身分驗證。",
        "remediation": [
            "移除 {source} 在 {target} 上對 msDS-KeyCredentialLink 的寫入權限。",
            (
                "部署 KeyCredentialLink 稽核規則，並對屬性為 msDS-KeyCredentialLink "
                "的事件識別碼 5136 發出警示。"
            ),
        ],
    },
    "addmember": {
        "_src": {
            "long": "1442e4613ea7",
            "short": "1a1a5191e9cd",
            "remediation": "4de007fd2fe4",
        },
        "long": (
            "對 {target} 群組的 AddMember 權限，讓 {source} 能將任意主體 (包括自己) "
            "新增為成員。授予 {target} 的任何權限 (通常透過巢狀群組鏈) 都會立即由攻擊者繼承。"
        ),
        "short": "{source} 可以將自己加入 {target}，繼承該群組的所有權限。",
        "remediation": [
            "移除 {source} 在 {target} 上的 AddMember 延伸權限。",
            "透過事件識別碼 4728/4732/4756 稽核近期的群組成員資格變更。",
        ],
    },
    "addself": {
        "_src": {
            "long": "7c505b6cdd22",
            "short": "60889e1d2cde",
            "remediation": "0b2325d95af2",
        },
        "long": (
            "AddSelf 讓 {source} 能將自己 (但不能將他人) 加入 {target} 群組。自行加入後，"
            "{source} 會繼承 {target} 持有的每一項權限，這通常是透過巢狀群組鏈快速通往 "
            "Tier 0 的路徑。"
        ),
        "short": "{source} 可以直接加入 {target} 群組。",
        "remediation": [
            "移除 {source} 在 {target} 上的 AddSelf 延伸權限。",
        ],
    },
    "adminto": {
        "_src": {
            "long": "44a0efbecd61",
            "short": "f591836e5b0c",
            "remediation": "c3697173f6fa",
        },
        "long": (
            "主機上的本機系統管理員成員資格，讓帳戶能以 SYSTEM 身分在該電腦上執行程式碼。"
            "身為 {target} 本機系統管理員的{source_type} {source}，可以透過 SMB "
            "向 ADMIN$/C$ 共用資料夾驗證、安裝並啟動服務、排定工作，或叫用 WMI/DCOM "
            "以 NT AUTHORITY\\SYSTEM 身分執行命令。取得 SYSTEM 後，它可以讀取 SAM "
            "與 LSA 秘密、傾印快取在 LSASS 中的認證，並竊取目前登入之其他任何使用者的權杖，"
            "將一項管理關係變成在網域中橫向移動的立足點。此權限是透過明確加入主機的本機 "
            "Administrators 群組，或透過巢狀加入其中的網域群組 (通常是透過範圍廣泛、"
            "由 GPO 推送的「workstation admins」群組) 所授予，這正是為什麼單一範圍過廣的群組就能一次暴露數"
            "百台電腦。"
        ),
        "short": (
            "{source} 在 {target} 上持有本機系統管理員權限，因此可以登入、以 SYSTEM "
            "身分執行程式碼，並取得該主機上快取的所有認證。"
        ),
        "remediation": [
            (
                "列舉主機上有效的本機系統管理員，並移除每個不需要該權限的主體：Invoke-Command "
                "-ComputerName {target_hostname} -ScriptBlock { Get-LocalGroupMember "
                "-Group 'Administrators' }。"
            ),
            (
                "以範圍狹窄、依層級劃分的群組，取代由 GPO 推送、範圍廣泛的「all workstation "
                "admins」群組，使單一群組無法讓一個帳戶成為數百台電腦的系統管理員；"
                "使用 Get-ADGroupMember -Recursive 稽核巢狀結構。"
            ),
            (
                "部署 LAPS，讓每部主機都有唯一且會輪替的本機 Administrator 密碼，移除共用本機系統管理員的橫向"
                "移動路徑。"
            ),
            (
                "強制層級分離 (ESAE)：Tier 0 系統管理員絕不可登入 Tier 1/Tier 2 主機，"
                "使其認證絕不會快取在成員伺服器遭入侵時可被觸及的地方。監控事件識別碼 "
                "4624/4672，找出特殊權限帳戶登入非預期主機的情況。"
            ),
        ],
    },
    "allextendedrights": {
        "_src": {
            "long": "ebf5f0c637b3",
            "short": "b81f56b1395f",
            "remediation": "54123c3a9b6b",
        },
        "long": (
            "延伸權限是 AD 在一般讀取/寫入之外定義的特殊控制存取權限，各以一個權限 "
            "GUID 識別：Reset Password、構成 DCSync 的 DS-Replication-Get-Changes(-All) "
            "權限、ms-Mcs-AdmPwd (LAPS) 讀取權限等。AllExtendedRights 會一次授予「整組」"
            "權限。因此當{source_type} {source} 對 {target} 持有 AllExtendedRights "
            "時，就同時持有其中每一項權限：它可以重設目標使用者的密碼、讀取目標電腦的 "
            "LAPS 密碼，或 (若目標是網域物件) 執行 DCSync。這是在敏感物件上最強大的 "
            "ACE 之一，因為它將許多不同的權限提升技術壓縮成單一授權，而且通常是由範圍過廣的委派 "
            "(例如在過高範圍套用的技術支援委派) 所引入。具體的後續行動取決於目標的類型，"
            "但在任何情況下，對特殊權限物件的 AllExtendedRights 都是控制該物件的直接路徑。"
        ),
        "short": (
            "{source} 對 {target} 持有 All-Extended-Rights，這是包含密碼重設、LAPS "
            "讀取與 DCSync 的控制存取權限超集：因此它可以完全控制 {target}。"
        ),
        "remediation": [
            (
                "列舉授予該物件 All-Extended-Rights 的 ACE，並移除任何不屬於必要系統管理員的項目："
                '(Get-Acl "AD:{target_dn}").Access | Where-Object { $_.ActiveDirectoryRights '
                "-match 'ExtendedRight' -and $_.ObjectType -eq '00000000-0000-0000-0000-000000000000' "
                "}。"
            ),
            (
                '以 dsacls 撤銷範圍過廣的 ACE (dsacls "{target_dn}" /R "{source_identity}")，'
                "若確實需要委派，請改為只授予所需的單一特定延伸權限 (例如只有 Reset "
                "Password)，而非整組權限。"
            ),
            (
                "找出委派的來源 (套用在組織單位或網域根目錄的 AllExtendedRights ACE，"
                "通常來自在過高範圍執行的委派精靈)，並將其重新限定於最窄的組織單位與最小權限。"
            ),
            (
                "稽核 Tier 0 物件上 ACL 變更的事件識別碼 5136，並對任何授予非管理主體的新 "
                "AllExtendedRights 發出警示。"
            ),
        ],
    },
    "allowedtoact": {
        "_src": {
            "long": "0d1b1834a6bf",
            "short": "a7082b2a0850",
            "remediation": "fbaeed8a00ea",
        },
        "long": (
            "{target} 上的以資源為基礎的限制委派 (RBCD) 在 msDS-AllowedToActOnBehalfOfOtherIdentity "
            "中列出了 {source}。控制 {source} 的攻擊者可以要求 S4U2Self + S4U2Proxy "
            "票證，對 {target} 模擬任何使用者 (包括 Domain Admins)，完全入侵該主機。"
        ),
        "short": "{source} 可以對 {target} 模擬任何使用者。",
        "remediation": [
            "清除 {target} 上的 msDS-AllowedToActOnBehalfOfOtherIdentity (或移除有問題的項目)。",
            "將對 msDS-AllowedToActOnBehalfOfOtherIdentity 的寫入 (事件 5136) 視為高嚴重性加以稽核。",
        ],
    },
    "allowedtodelegate": {
        "_src": {
            "long": "889a3c6a17cf",
            "short": "dbec8ac63599",
            "remediation": "352b866b4af5",
        },
        "long": (
            "{source} 設定了對 {target} 上服務的 Kerberos 限制委派 (msDS-AllowedToDelegateTo)。"
            "控制 {source} 的攻擊者可以網域中任何使用者 (包括 Tier 0 系統管理員) "
            "的身分，要求 {target} 上服務的票證，完全入侵該主機。"
        ),
        "short": "{source} 可以對 {target} 模擬任何使用者 (包括 Domain Admins)。",
        "remediation": [
            "從 {source} 上的 msDS-AllowedToDelegateTo 移除服務，或改用以資源為基礎的限制委派。",
            (
                "將敏感帳戶加入 Protected Users 群組，或將其標記為「Account is sensitive "
                "and cannot be delegated」。"
            ),
        ],
    },
    "asreproasting": {
        "_src": {
            "long": "4824038bf2f5",
            "short": "f509c2c18e72",
            "remediation": "f906eb42659f",
        },
        "long": (
            "ASREPRoasting 鎖定停用 Kerberos 預先驗證 (DONT_REQ_PREAUTH 旗標) 的帳戶，"
            "在此路徑中為 {target}。任何未經驗證的攻擊者 (包括 {source}) 都能要求一個以該帳戶密碼衍生金鑰"
            "加密的 AS-REP 訊息，並在離線環境中破解。破解成功即取得 {target} 的完整認證。"
        ),
        "short": "{target} 停用了預先驗證，因此 {source} 可以要求 AS-REP 並在離線環境中破解。",
        "remediation": [
            "為 {target} 啟用 Kerberos 預先驗證 (清除 userAccountControl 中的 DONT_REQ_PREAUTH)。",
            "對必須維持停用預先驗證的帳戶強制使用強式密碼。",
            "監控預先驗證類型為 0 的事件識別碼 4768，找出異常的要求。",
        ],
    },
    "backupoperatorescalation": {
        "_src": {
            "long": "74552f13b8fc",
            "short": "776db1921f18",
            "remediation": "6ccb85433986",
        },
        "long": (
            "Backup Operators 群組被授予 SeBackupPrivilege，讓其成員能不受 ACL "
            "限制地備份任何檔案，依設計包括網域控制站上的登錄區與 ntds.dit 資料庫。"
            "在此路徑中，該權限屬於 {actor}，而該帳戶可透過兩種方式將其轉為認證竊取。"
            "它可以遠端讀取 SECURITY、SYSTEM 與 SAM 登錄區，取得本機 SAM 帳戶與 "
            "LSA 秘密，包括網域控制站本身的電腦帳戶金鑰。它也可以建立系統磁碟區的陰影複製，"
            "從該複本中讀取 ntds.dit 與 SYSTEM 登錄區，並在離線環境中擷取每一個網域認證雜湊。"
            "此權限刻意略過檔案 ACL，因此除了群組成員資格本身之外，不需要任何其他設定錯誤。"
            "這正是 Backup Operators 被視為具權限提升能力之 Tier 0 群組的原因："
            "持有它，距離掌控網域只差一個廣為人知的步驟。"
        ),
        "short": (
            "Backup Operators 成員資格授予 {actor} SeBackupPrivilege，讓該帳戶能讀取網域控制站的登錄區 "
            "(SAM、SECURITY、SYSTEM) 與 NTDS 資料庫，取得直到網域控制站電腦帳戶與網域秘密的認證資料。"
        ),
        "remediation": [
            (
                "以 Get-ADGroupMember -Identity 'Backup Operators' -Recursive 稽核 "
                "Backup Operators 成員資格，然後移除每個不是專用且受監控之備份服務身分識別的帳戶："
                "互動式系統管理員與使用者帳戶不應屬於此群組。"
            ),
            (
                "若備份軟體確實需要 SeBackupPrivilege，請將其限定於只在備份主機上執行的單一專用服務帳戶，"
                "絕不授予共用或互動式系統管理員，並將該帳戶記錄為等同 Tier 0。"
            ),
            (
                "透過群組原則 (Computer Configuration > Policies > Windows Settings "
                "> Security Settings > Local Policies > User Rights Assignment) 限制「Back "
                "up files and directories」使用者權限，使網域控制站上只有預定的服務主體被授予 "
                "SeBackupPrivilege。"
            ),
            (
                "對此權限的特殊權限使用發出警示：監控 Backup Operators 身分的事件識別碼 "
                "4672 (登入時指派的特殊權限)，以及存取 NTDS 目錄與 SAM/SECURITY/SYSTEM "
                "登錄區的事件識別碼 4663，使排定備份時段以外的任何登錄區或 ntds.dit "
                "讀取都會受到調查。"
            ),
        ],
    },
    "canpsremote": {
        "_src": {
            "long": "fa30ac7a1b9a",
            "short": "9f8ef610635d",
            "remediation": "f779f2c4cac2",
        },
        "long": (
            "Windows 遠端管理 (WinRM/PowerShell 遠端處理) 讓{source_type} {source} "
            "能在 {target} 上開啟遠端 PowerShell 工作階段並執行命令。存取權是透過 "
            "Remote Management Users 群組的成員資格或本機系統管理員權限授予，程式碼以連線帳戶的權限執行："
            "若該帳戶是本機系統管理員，即擁有可取得 SYSTEM 的完整控制。由於 WinRM "
            "是核准的遠端管理通訊協定 (連接埠 5985/5986)，這些活動看起來就像一般作業，"
            "這正是它成為受青睞之橫向移動管道的原因：取得遠端工作階段的攻擊者，"
            "可以在記憶體中載入工具、取得快取的認證，並轉向下一部主機，而不必像較吵雜的技術那樣留下服務或"
            "二進位檔。"
        ),
        "short": (
            "{source} 可以透過 WinRM 在 {target} 上遠端執行 PowerShell，經由合法的管理通道以其取得的權限執"
            "行程式碼。"
        ),
        "remediation": [
            (
                "稽核主機上的 Remote Management Users 群組，並移除不需要遠端 PowerShell "
                "的主體：Invoke-Command -ComputerName {target_hostname} -ScriptBlock "
                "{ Get-LocalGroupMember -Group 'Remote Management Users' }。"
            ),
            (
                "將 PowerShell 端點權限 (Get-PSSessionConfiguration | Set-PSSessionConfiguration) "
                "限制為特定的管理群組，並優先使用只公開角色所需 cmdlet 的受限 (JEA) "
                "工作階段設定。"
            ),
            (
                "透過主機防火牆限制哪些來源主機能連到 TCP 5985/5986，並要求 HTTPS (5986)，"
                "使遠端處理的認證與流量全程加密。"
            ),
            (
                "啟用 PowerShell 指令碼區塊與模組記錄 (事件識別碼 4104) 以及 WinRM "
                "作業記錄，使遠端執行都會被記錄，並強制層級分離，使 Tier 0 帳戶絕不遠端登入成員伺服器。"
            ),
        ],
    },
    "canrdp": {
        "_src": {
            "long": "e85fd92efa32",
            "short": "24dbe32a15ba",
            "remediation": "41c82d2fa2f6",
        },
        "long": (
            "Remote Desktop Users 群組的成員資格 (或本機系統管理員權限) 讓{source_type} "
            "{source} 能在 {target} 上建立互動式 RDP 工作階段。互動式登入比網路登入更強大："
            "帳戶會取得完整的桌面，其認證在工作階段存續期間快取在 LSASS 中，而任何已以互動方式登入的其他使"
            "用者，其權杖與快取的秘密也會暴露給在該主機上取得 SYSTEM 的任何人。"
            "RDP 是核准的管理通道，因此流量本身不顯眼：風險在於誰能連到它，以及其登入後具有什麼權限。"
            "若未強制 Restricted Admin 模式，互動式認證就能被取得，使單一 RDP 立足點成為認證竊取與後續橫向"
            "移動的跳板。"
        ),
        "short": (
            "{source} 可以在 {target} 上開啟互動式遠端桌面工作階段，取得可用來執行工具並深入網路的即時桌面"
            "。"
        ),
        "remediation": [
            (
                "檢查主機上的 Remote Desktop Users 群組，並移除不需要互動式存取的主體："
                "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { Get-LocalGroupMember "
                "-Group 'Remote Desktop Users' }。"
            ),
            (
                "要求網路層級驗證，並為管理用 RDP 啟用 Restricted Admin 模式 (Set-ItemProperty "
                "'HKLM:\\System\\CurrentControlSet\\Control\\Lsa' -Name DisableRestrictedAdmin "
                "-Value 0)，使認證不會在工作階段中留下而可被取得。"
            ),
            (
                "以主機防火牆 / 網路區隔規則限制哪些來源主機能連到 TCP 3389，使 RDP "
                "不會在整個環境中被廣泛暴露。"
            ),
            (
                "將高價值帳戶加入 Protected Users 群組，並強制層級分離，使 Tier 0 認證絕不透過 "
                "RDP 登入成員伺服器。監控事件識別碼 4624 (登入類型 10) 與 4778，找出互動式 "
                "RDP 工作階段。"
            ),
        ],
    },
    "certighost": {
        "_src": {
            "long": "a223f9dd06a7",
            "short": "0326bf02f4d9",
            "remediation": "f1439eedacea",
        },
        "long": (
            "Certighost (CVE-2026-54121) 濫用憑證授權單位的網域控制站 chase fallback "
            "機制。當憑證要求無法對應到已知的電腦時，未修補的憑證授權單位會讀取要求者提供的 "
            "cdc (用戶端網域控制站) 與 rmd (遠端電腦物件) 要求屬性，並將所提供的主機當作真正的網域控制站與"
            "其聯繫，卻不驗證它是否確實是網域控制站。只持有一般網域認證的{source_type} "
            "{source}，將憑證授權單位 {target} 指向一部由攻擊者控制、出示偽造網域控制站身分的主機，"
            "並取得一張以網域控制站身分驗證的憑證。透過 Kerberos PKINIT 以該憑證驗證，"
            "會取得網域控制站電腦帳戶的票證，該票證帶有目錄複寫權限，可導致整個網域的認證被擷取。"
            "只有在憑證授權單位啟用了 chase fallback (EDITF_ENABLECHASECLIENTDC)，"
            "且其主機未安裝加入網域控制站驗證的 2026 年 7 月更新時，才能利用此攻擊管道。"
            "ADscan 依據唯讀的設定與修補層級分析回報此暴露風險，並未要求憑證，也未變更環境。"
        ),
        "short": (
            "憑證授權單位 {target} 信任由要求者提供的網域控制站，因此 {source} "
            "可以取得以網域控制站身分驗證的憑證並接管網域。"
        ),
        "remediation": [
            (
                "在憑證授權單位主機上套用 2026 年 7 月的 Microsoft 安全性更新，使 chase "
                "路徑在信任所提供的主機之前，先驗證它是真正的網域控制站。"
            ),
            (
                "除非作業上確有相依性需要，否則清除 EDITF_ENABLECHASECLIENTDC 原則旗標並重新啟動 "
                "CA 服務 (certutil -setreg policy\\EditFlags -EDITF_ENABLECHASECLIENTDC，"
                "接著執行 net stop certsvc 與 net start certsvc)，以停用憑證授權單位上的 "
                "chase fallback，並以 certutil -getreg policy\\EditFlags 確認變更。"
            ),
            (
                "在網域控制站上強制強式憑證對應 (依 KB5014754 設定 StrongCertificateBindingEnforcement)，"
                "使誤發的憑證無法對應至網域控制站帳戶。"
            ),
            (
                "監控非網域控制站主體要求網域控制站憑證的憑證簽發 (CA 上的事件識別碼 "
                "4886 與 4887)，並檢查電腦帳戶與 Kerberos 活動 (4741、4768、4769) 是否有模擬行為。"
            ),
        ],
    },
    "coerceandrelayntlmtoadcs": {
        "_src": {
            "long": "dcd13ba8ab5c",
            "short": "4fc58bcb0c97",
            "remediation": "42d534e76799",
        },
        "long": (
            "這是針對 Active Directory 憑證服務的完整「強制驗證加中繼」攻擊鏈。"
            "{source_type} {source} 首先使用任何強制驗證手法 (MS-EFSRPC / PetitPotam、"
            "MS-RPRN / PrinterBug 或 MS-DFSNM / DFSCoerce)，強制 {target} 向攻擊者控制的接聽程式驗證。"
            "受害者以其電腦帳戶進行驗證，而由於 CA 的網頁註冊 (ESC8) 或 ICPR RPC "
            "(ESC11) 端點接受沒有通道繫結的 NTLM，該驗證就會被直接中繼至 CA，用來以受害者身分要求用戶端驗"
            "證憑證。當遭強制的受害者是網域控制站時，取得的憑證可驗證網域控制站電腦帳戶並允許目錄複寫："
            "這是一條直接入侵 {target} 的路徑。中繼只需要有效的網域身分，因此可以跨樹系進行。"
        ),
        "short": (
            "{source} 強制 {target} 進行驗證，將該驗證中繼至 CA 的註冊端點，並為受害者 "
            "(最高可至網域控制站) 取得憑證。"
        ),
        "remediation": [
            (
                "關閉中繼目標：移除 ADCS HTTP 網頁註冊、在任何註冊網站上要求 HTTPS "
                "並啟用驗證擴充保護，並在 CA 上啟用 RPC 要求加密 (ESC8 / ESC11 強化)。"
            ),
            (
                "在所有地方強制 SMB 簽署，並在網域控制站上強制 LDAP 簽署與通道繫結，"
                "使被中繼的驗證遭拒。"
            ),
            (
                "縮小強制驗證受攻擊面：在不進行列印的伺服器上停用列印多工緩衝處理器，"
                "並套用 Microsoft 的 EFSRPC 強制驗證指引 (KB5005413)。"
            ),
            "優先使用 Kerberos 而非 NTLM，並在可行時停用 NTLM，使遭強制的驗證不會產生任何可被中繼的內容。",
        ],
    },
    "crossorgtgtdelegation": {
        "_src": {
            "long": "25a20a4a69b6",
            "short": "f8b45e1c2c6b",
            "remediation": "ee657ffdd5f0",
        },
        "long": (
            "設定了跨組織 TGT 委派 (CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION 旗標) "
            "的樹系信任，會讓從受信任樹系驗證的主體留下一張可跨越信任邊界的「可轉寄」"
            "票證授權票證。{source} 從已遭入侵的受信任樹系濫用此設定：它強制「信任」"
            "樹系中的網域控制站向一個其持有金鑰的服務驗證，擷取遭強制之驗證所攜帶的轉寄 "
            "TGT，然後使用該票證以信任樹系網域控制站的身分行動，包括複寫其目錄 "
            "(DCSync)。其結果會瓦解兩個樹系之間的邊界：原本侷限於一個樹系的入侵，"
            "變成對另一個樹系的控制。由於樹系信任普遍被視為安全性邊界，而跨越它們的 "
            "TGT 委派推翻了這個前提，因此這是嚴重性很高的跨樹系權限提升。前提條件是控制受信任樹系、"
            "信任上設定了委派旗標，以及能強制信任樹系的網域控制站回傳驗證。"
        ),
        "short": (
            "{source} 濫用跨組織 TGT 委派跨越樹系信任提升權限：它擷取一張跨越信任邊界的可轉寄票證授權票證"
            "，並以網域控制站身分複寫信任樹系。"
        ),
        "remediation": [
            (
                "稽核每個樹系信任，並在設定了 TGT 委派之處將其停用：先執行 Get-ADTrust "
                "-Filter * | Select-Object Name, TGTDelegation，再執行 Set-ADTrust "
                "-Identity <trust> -TGTDelegation $false，使可轉寄的票證不再跨越信任邊界。"
            ),
            (
                "除非有特定業務需求另有記錄，否則在信任上啟用 SID 篩選 (隔離)，使來自受信任樹系的注入 "
                "SID 被移除：netdom trust <trusting> /domain:<trusted> /quarantine:yes。"
            ),
            (
                "將高價值帳戶加入 Protected Users，並設定「Account is sensitive and "
                "cannot be delegated」，使其票證永遠無法跨越信任轉寄。"
            ),
            (
                "在網域控制站上監控涉及其他樹系網域控制站帳戶的事件識別碼 4768/4769，"
                "以及跨信任驗證之主體所要求的複寫 (事件 4662)。"
            ),
        ],
    },
    "dcsync": {
        "_src": {
            "long": "7be50d6e4a45",
            "short": "d6046e7060fb",
            "remediation": "7a3370582da7",
        },
        "long": (
            "{source} 在網域上持有 Replicating Directory Changes 與 Replicating "
            "Directory Changes All 延伸權限，也就是說它可以透過 DRSUAPI 通訊協定取得任何帳戶的密碼雜湊 "
            "(DCSync)。擷取 krbtgt 雜湊即可取得持續性的 Golden Ticket 能力，並完整入侵網域。"
        ),
        "short": "{source} 可以從網域複寫秘密並擷取 krbtgt 雜湊。",
        "remediation": [
            (
                "移除 {source} 在網域上的 DS-Replication-Get-Changes 與 DS-Replication-Get-Changes-All "
                "延伸權限。"
            ),
            "將這些權限只限於網域控制站與經核准的複寫服務帳戶。",
            (
                "對來自非網域控制站來源、帶有複寫 GUID 的事件識別碼 4662 發出 DCSync "
                "警示。"
            ),
        ],
    },
    "dfscoerce": {
        "_src": {
            "long": "f0e671d284b1",
            "short": "071b36d9d91a",
            "remediation": "bf8e7f81ae12",
        },
        "long": (
            "DFSCoerce 濫用分散式檔案系統命名空間管理通訊協定 (MS-DFSNM)，該通訊協定由網域控制站上的 "
            "DFS Namespace 服務透過 \\PIPE\\netdfs 具名管道公開。其 NetrDfsAddStdRoot "
            "與 NetrDfsRemoveStdRoot 方法接受一個伺服器名稱；當它被設為攻擊者控制的主機時，"
            "{target} 就會回連並以其電腦帳戶進行驗證。{source_type} {source} 對 "
            "{target} 呼叫此方法並擷取該驗證，然後將其中繼 (傳統上中繼至 ADCS ESC8，"
            "或中繼至 LDAP 以進行 RBCD)，朝 {target} 提升權限。DFSCoerce 之所以有價值，"
            "是因為 DFSNM 服務預設在網域控制站上執行，而且與列印多工緩衝處理器不同，"
            "無法在不破壞 DFS 的情況下直接停用。"
        ),
        "short": (
            "{source} 可以透過 DFS 命名空間管理通訊協定 (MS-DFSNM) 強制 {target} "
            "向攻擊者選定的主機驗證，擷取或中繼受害電腦的認證。"
        ),
        "remediation": [
            (
                "由於無法在不破壞 DFS 的情況下停用網域控制站上的 DFS Namespace 服務，"
                "請將重點放在阻擋中繼：在所有地方啟用 SMB 簽署，並在網域控制站上強制 "
                "LDAP 簽署與通道繫結。"
            ),
            "優先使用 Kerberos 而非 NTLM，並在可能時停用 NTLM，使遭強制的電腦驗證沒有可被中繼的內容。",
            (
                "移除 ADCS HTTP 網頁註冊，並在其餘的任何註冊端點上啟用驗證擴充保護，"
                "以關閉常見的中繼目標。"
            ),
            "在可行時部署 RPC 篩選器，將對 MS-DFSNM 介面的存取限制為經授權的管理主機。",
        ],
    },
    "dumpdpapi": {
        "_src": {
            "long": "77330ed31e4f",
            "short": "46eb338e386d",
            "remediation": "a8c17318d24f",
        },
        "long": (
            "資料保護 API (DPAPI) 是 Windows 用來加密靜態個別使用者秘密的機制："
            "瀏覽器中儲存的密碼、RDP 連線認證、Wi-Fi 金鑰，以及透過認證管理員儲存的任何內容。"
            "每個使用者的秘密都受到一把 DPAPI 主要金鑰保護，該金鑰本身衍生自使用者的密碼 "
            "(網域帳戶則可透過網域控制站上保存的網域 DPAPI 備份金鑰還原)。在 {target} "
            "上具有管理存取權的攻擊者，可以從使用者設定檔中取得加密的主要金鑰與認證 "
            "blob 並加以解密：可能是知道使用者的密碼、在使用者登入時從 LSASS 擷取主要金鑰，"
            "或者最強大的方式，使用網域 DPAPI 備份金鑰解密「任何」網域使用者的 "
            "DPAPI 秘密。這會產生以雜湊為基礎之防禦措施看不到的純文字應用程式與服務認證。"
            "前提條件是對存放該設定檔的主機具有系統管理員權限 (若走全網域路徑，"
            "則需要網域備份金鑰)。"
        ),
        "short": (
            "攻擊者在 {target} 上具有系統管理員權限時，可取得 DPAPI 主要金鑰，並解密 "
            "DPAPI 保護的使用者秘密：儲存的瀏覽器與 RDP 密碼、認證管理員中的認證等。"
        ),
        "remediation": [
            (
                "保護網域 DPAPI 備份金鑰：它儲存在網域控制站上，可解密每個網域使用者的 "
                "DPAPI 秘密，因此應將其外洩視為全網域的認證遭入侵，並限制對網域控制站的 "
                "DA 層級存取。"
            ),
            (
                "盡可能避免將可還原的秘密儲存在受 DPAPI 保護的存放區：透過原則停用瀏覽器密碼儲存，"
                "並優先使用企業秘密管理工具保存服務認證。"
            ),
            (
                "強制層級分離與 Protected Users，使特殊權限使用者的 DPAPI 主要金鑰不會出現在本機系統管理員遭入"
                "侵時可觸及之成員伺服器的 LSASS 中。"
            ),
            (
                "監控讀取網域 DPAPI 備份金鑰物件 (BCKUPKEY) 的事件識別碼 4662，以及存取 "
                "Protect\\ 設定檔資料夾的事件 4663；對變更時段以外的備份金鑰匯出發出警示。"
            ),
        ],
    },
    "dumplsa": {
        "_src": {
            "long": "b336d06ad3e2",
            "short": "fe34f5a2646c",
            "remediation": "b0b1f48f6389",
        },
        "long": (
            "本機安全性授權會在 SECURITY 登錄區中儲存一組持續性的秘密：設定為以網域帳戶執行之服務的純文字"
            "密碼、DPAPI 電腦金鑰、自動登入認證，以及電腦本身的電腦帳戶金鑰。在 "
            "{target} 上取得 SYSTEM 的攻擊者，可以讀取 SECURITY 與 SYSTEM 登錄區，"
            "並在離線環境中解密這些 LSA 秘密。這與 LSASS 處理程序記憶體是不同的來源："
            "LSA 秘密位於磁碟上的登錄中，重新開機後仍然存在，因此即使目前沒有任何值得注意的使用者登入，"
            "也能取得持續有效的服務帳戶與電腦帳戶認證。取得的服務帳戶密碼經常是網域認證，"
            "可進一步解鎖橫向移動，而電腦帳戶金鑰則能以該主機身分執行 Kerberos "
            "動作。前提條件是對目標具有管理 (SYSTEM) 存取權。"
        ),
        "short": (
            "攻擊者在 {target} 上取得 SYSTEM 時，可從 SECURITY 登錄區讀取 LSA 秘密，"
            "取得服務帳戶密碼、快取的認證，以及該主機本身的電腦帳戶金鑰。"
        ),
        "remediation": [
            (
                "清查主機上以網域帳戶執行的服務 (Get-CimInstance Win32_Service | Where-Object "
                "{ $_.StartName -like '*\\*' })，並將其移轉至群組受管理的服務帳戶 (gMSA)，"
                "其密碼由網域管理，絕不會以可還原的 LSA 秘密形式儲存。"
            ),
            "輪替曾在攻擊者可觸及之主機上設定過的每個服務帳戶密碼，並將外洩的值視為已遭入侵。",
            (
                "限制成員伺服器上的本機系統管理員權限並強制層級分離，從源頭讓攻擊者無法取得 "
                "SYSTEM 以讀取 SECURITY 登錄區。"
            ),
            (
                "監控對 SECURITY 與 SYSTEM 登錄區之控制代碼/存取要求的事件識別碼 4656/4663，"
                "以及讀取它們之工具的事件 4688，並對變更時段以外的遠端登錄存取發出警示。"
            ),
        ],
    },
    "dumplsass": {
        "_src": {
            "long": "fda60c04bfae",
            "short": "e3c610be85ef",
            "remediation": "3a53a931dd03",
        },
        "long": (
            "本機安全性授權子系統服務 (lsass.exe) 在記憶體中保存主機上每個工作階段的認證資料："
            "NTLM 雜湊、Kerberos TGT 與金鑰，以及 (視設定而定) 純文字密碼。在 {target} "
            "上取得 SYSTEM 的攻擊者，可以讀取該處理程序記憶體並擷取這些認證，立即取得曾在該處登入之任何特"
            "殊權限使用者的秘密。這是將一部主機變成多部主機的經典跳板手法：在網域系統管理員最近驗證過的成"
            "員伺服器上傾印 LSASS，就能取得該系統管理員的認證。處於封鎖模式的現代 "
            "EDR 會攔截對 LSASS 的直接讀取，因此在受監控的主機上，這個步驟可能被阻擋或觸發明顯的警示；"
            "不需接觸 LSASS 的較安全替代方式包括從登錄讀取 LSA 秘密、離線處理 DPAPI，"
            "或透過目錄取得 gMSA/LAPS 資料。前提條件是對目標具有管理 (SYSTEM) 存取權。"
        ),
        "short": (
            "攻擊者在 {target} 上取得 SYSTEM 時，可讀取 LSASS 處理程序記憶體，取得目前登入之每個帳戶的純文"
            "字密碼、NTLM 雜湊與 Kerberos 票證。"
        ),
        "remediation": [
            (
                "透過 GPO (Computer Configuration > Policies > Administrative Templates "
                "> System > Local Security Authority) 啟用 LSA 保護 (RunAsPPL)，使 "
                "LSASS 以受保護處理程序執行，其記憶體無法被一般的管理工具讀取。"
            ),
            (
                "在支援的主機上部署 Credential Guard (以 Get-CimInstance Win32_DeviceGuard "
                "確認)，使 NTLM 雜湊與 Kerberos 金鑰被隔離在 LSASS 之外的虛擬化安全環境中。"
            ),
            (
                "強制層級分離，並將 Tier 0 帳戶加入 Protected Users，使特殊權限認證絕不會快取在本機系統管理員"
                "遭入侵時可被讀取之成員伺服器的 LSASS 中。"
            ),
            (
                "限制本機系統管理員權限，並監控以讀取權限存取 lsass.exe 處理程序控制代碼的事件識別碼 "
                "4656/4663，這就是認證傾印的特徵。"
            ),
        ],
    },
    "dumpsam": {
        "_src": {
            "long": "231e2d362962",
            "short": "4b2440515103",
            "remediation": "63746e5a8b48",
        },
        "long": (
            "安全性帳戶管理員資料庫保存主機「本機」帳戶的密碼雜湊，它位於 SAM 登錄區中，"
            "並以從 SYSTEM 登錄區組合出的金鑰加密。在 {target} 上取得 SYSTEM 的攻擊者，"
            "可以讀取這兩個登錄區，並在離線環境中取得這些雜湊。這些雜湊不是網域認證，"
            "因此不是直達目錄的路徑。它的價值在於重複使用：若本機系統管理員密碼是從單一映像或指令碼設定的"
            "，相同的雜湊就能在以相同方式建置的每部主機上通過驗證，而且由於 NTLM "
            "直接接受雜湊，根本不需要先破解。這會把一部遭入侵的工作站變成對整批電腦的管理存取權，"
            "這正是從單一立足點擴大到廣泛觸及的常見路徑。Windows LAPS 透過讓每台電腦使用不同且會輪替的密碼"
            "，消除這種重複使用。前提條件是對目標具有管理 (SYSTEM) 存取權。"
        ),
        "short": (
            "攻擊者在 {target} 上取得 SYSTEM 時，可讀取 SAM 資料庫，取得該主機上每個「本機」"
            "帳戶 (包括內建 Administrator) 的密碼雜湊。"
        ),
        "remediation": [
            (
                "部署 Windows LAPS，讓每台電腦持有不同且會自動輪替的本機系統管理員密碼，"
                "並以 Get-LapsADPassword -Identity <computer> 逐台確認涵蓋範圍；如此一來，"
                "取得的雜湊只能開啟一台電腦，而非整批電腦。"
            ),
            (
                "稽核主機上存在的本機帳戶 (Get-LocalUser | Select-Object Name, Enabled, "
                "PasswordLastSet)，停用沒有人使用的帳戶，並在不需要時讓內建 Administrator "
                "維持停用。"
            ),
            (
                "讓 LocalAccountTokenFilterPolicy 維持預設值，使本機帳戶無法遠端驗證，"
                "即使有共用的本機雜湊，也能消除其重複使用的價值。"
            ),
            (
                "限制成員伺服器與工作站上的本機系統管理員權限、在不需要之處停用 Remote "
                "Registry，並稽核針對 SAM 與 SYSTEM 登錄區之控制代碼與存取要求的事件識別碼 "
                "4656/4663。"
            ),
        ],
    },
    "executedcom": {
        "_src": {
            "long": "87b57d6fe428",
            "short": "0e91284fd41d",
            "remediation": "a8cfbaf03cd5",
        },
        "long": (
            "分散式 COM 讓一部主機能在另一部主機上建立並操作 COM 物件。數個內建物件 "
            "(例如 MMC20.Application 類別或 ShellWindows/ShellBrowserWindow 物件) "
            "公開了最終會產生處理程序的方法，因此在 {target} 上具有本機系統管理員權限的帳戶 "
            "(此處為 {source})，可以透過 DCE/RPC 端點呼叫其中一個方法，讓它代為啟動命令。"
            "DCOM 執行不會安裝服務 (不同於傳統的 PsExec 路徑)，其 RPC 特徵也較少被普遍警示，"
            "因此在執行以服務建立為基準之 EDR 的主機上，是較安靜的橫向移動手法。"
            "前提條件與大多數成員伺服器程式碼執行相同：對目標具有管理存取權，且可透過 "
            "RPC (TCP 135 加上動態連接埠範圍) 觸及。"
        ),
        "short": (
            "{source} 可以透過 DCOM 物件在 {target} 上觸發遠端程式碼執行，經由 "
            "RPC 通道執行命令，其足跡比安裝服務更輕。"
        ),
        "remediation": [
            (
                "移除主機上不必要的本機系統管理員權限 (DCOM 執行的前提條件)：Invoke-Command "
                "-ComputerName {target_hostname} -ScriptBlock { Get-LocalGroupMember "
                "-Group 'Administrators' }。"
            ),
            (
                "透過 dcomcnfg (Component Services > DCOM Config) 收緊 DCOM 啟動與啟用權限，"
                "使只有必要的身分識別能遠端啟用 COM 物件，並在存在時從 Remote Launch/Remote "
                "Activation 移除 Everyone/Authenticated Users。"
            ),
            (
                "限制 RPC 暴露：透過主機防火牆規則與網路區隔，限制哪些來源主機能連到 "
                "TCP 135 與動態 RPC 範圍。"
            ),
            (
                "監控伺服器上 dllhost.exe / mmc.exe / explorer.exe 異常子處理程序的事件識別碼 "
                "4688 (處理程序建立)，這是 DCOM 驅動執行的特徵，並與事件 4624 網路登入相互比對。"
            ),
        ],
    },
    "forcechangepassword": {
        "_src": {
            "long": "a07a3f3dc6cc",
            "short": "57a499ac03e8",
            "remediation": "fd013eb15d3b",
        },
        "long": (
            "User-Force-Change-Password 延伸權限讓 {source} 能在不知道目前密碼的情況下，"
            "為 {target} 設定新密碼。攻擊者重設密碼後，就能直接以 {target} 的身分驗證，"
            "完全接管該帳戶。"
        ),
        "short": "{source} 可以在不知道舊密碼的情況下重設 {target} 的密碼。",
        "remediation": [
            "移除 {source} 在 {target} 上的 User-Force-Change-Password 延伸權限。",
            "檢查委派的密碼重設權限。這些權限只應授予技術支援 / 符合層級的人員。",
        ],
    },
    "genericall": {
        "_src": {
            "long": "6743fde9464f",
            "short": "42b77df5f852",
            "remediation": "c498f1432981",
        },
        "long": (
            "GenericAll 授予{source_type} {source} 對{target_type} {target} 的完整讀取與寫入控制。"
            "{acl_abuse_clause}"
        ),
        "short": "{source_type} {source} 對{target_type} {target} 擁有完全控制。",
        "remediation": [
            (
                "移除 {source} 對 {target} (辨別名稱 `{target_dn}`) 持有的 GenericAll ACE。"
                '以 `(Get-Acl "AD:\\{target_dn}").Access | Where-Object IdentityReference '
                "-like '*{source_identity}*'` 列出 {source} 目前在其上持有的權限，再以 "
                '`dsacls "{target_dn}" /R "{netbios_domain}\\{source_identity}"` 刪除這些項目。'
                "變更前：該項目為 ActiveDirectoryRights=GenericAll、AccessControlType=Allow。"
                "變更後：相同的查詢對該主體不傳回任何結果。"
            ),
            (
                "只授回委派實際需要的權限，絕不授予完全控制。{acl_full_control_rationale} "
                "{acl_scoped_grant_example}"
            ),
            (
                '確認沒有其他主體對同一物件持有同等的控制權：`(Get-Acl "AD:\\{target_dn}").Access '
                "| Where-Object { $_.ActiveDirectoryRights -match 'GenericAll|WriteDacl|WriteOwner' "
                "-and $_.AccessControlType -eq 'Allow' }`。傳回的結果中，Domain Admins、"
                "Enterprise Admins 或 SYSTEM 以外的任何主體，都是以不同主體呈現的相同發現事項。"
            ),
            "{acl_inheritance_hardening}",
            (
                "稽核此變更：事件識別碼 5136 記錄物件上被修改的存取控制清單，事件識別碼 "
                "4662 記錄物件存取本身。兩者都需要在容器上啟用 DS Access 稽核。"
            ),
        ],
    },
    "genericwrite": {
        "_src": {
            "long": "03fed2e2a4a0",
            "short": "f5c8bca8822c",
            "remediation": "22b719bedc02",
        },
        "long": (
            "GenericWrite 讓{source_type} {source} 能修改{target_type} {target} "
            "的大部分屬性。{acl_abuse_clause}"
        ),
        "short": "{source} 可以修改{target_type} {target} 的屬性，{acl_abuse_short}。",
        "remediation": [
            (
                "移除 {source} 在 {target} (辨別名稱 `{target_dn}`) 上持有的 GenericWrite ACE。"
                '以 `(Get-Acl "AD:\\{target_dn}").Access | Where-Object IdentityReference '
                "-like '*{source_identity}*'` 列出 {source} 目前在其上持有的權限，再以 "
                '`dsacls "{target_dn}" /R "{netbios_domain}\\{source_identity}"` 刪除這些項目。'
                "變更前：該項目為 ActiveDirectoryRights=GenericWrite (或涵蓋所有屬性的 "
                "WriteProperty)。變更後：相同的查詢對該主體不傳回任何結果。"
            ),
            "只授回委派所需的特定屬性，而非對物件的寫入權限。{genericwrite_attr_rationale}",
            "{genericwrite_written_check}",
            "{genericwrite_residue_sweep}",
            "{genericwrite_audit}",
        ],
    },
    "getchanges": {
        "_src": {
            "long": "3171dc70ce3f",
            "short": "7e7a922dcc61",
            "remediation": "70aa68797e3f",
        },
        "long": (
            "DCSync 濫用網域控制站彼此同步所使用的目錄複寫通訊協定 (MS-DRSR)：持有複寫控制存取權限的主體，"
            "可以要求網域控制站像對另一部網域控制站一樣複寫帳戶資料，在不直接接觸 "
            "ntds.dit 檔案的情況下取得認證資料。DS-Replication-Get-Changes 是組合起來才能做到這一點的兩項"
            "權限中的「第一項」：單獨存在時，它授權複寫一般物件屬性，但不包括秘密屬性。"
            "當{source_type} {source}「同時」對 {target} (網域物件) 持有 DS-Replication-Get-Changes-All "
            "時，它就變得危險：兩者合在一起，複寫要求就能取得密碼雜湊等秘密屬性。"
            "此權限通常只由網域控制站、Domain Admins 與 Enterprise Admins 持有，"
            "因此在網域根物件上發現它被授予任何其他主體，是嚴重的設定錯誤。"
        ),
        "short": (
            "{source} 在 {target} 上持有 DS-Replication-Get-Changes 權限；單獨存在時只是部分權限，"
            "但與 Get-Changes-All 結合後，即可執行 DCSync 複寫秘密。"
        ),
        "remediation": [
            (
                "列出在網域物件上持有複寫權限的每個主體，並移除任何不是網域控制站的主體："
                '(Get-Acl "AD:$((Get-ADDomain).DistinguishedName)").Access | Where-Object '
                "{ $_.ObjectType -in '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2"
                "dcd2' }。"
            ),
            (
                '以 dsacls 撤銷網域根物件上的委派 ACE (dsacls "{target_dn}" /R "{source_identity}")，'
                "使只有內建的 Domain Controllers 群組、Domain Admins 與 Enterprise "
                "Admins 保有 Get-Changes / Get-Changes-All。"
            ),
            (
                "調查此權限是如何被委派的 (設定錯誤的 GPO、範圍過廣的委派精靈執行，"
                "或舊版同步帳戶)，並修正來源，避免再次被套用。"
            ),
            (
                "啟用目錄服務存取稽核，並對任何非網域控制站主體發出、帶有複寫存取遮罩的事件識別碼 "
                "4662 發出警示：這就是 DCSync 的特徵。"
            ),
        ],
    },
    "getchangesall": {
        "_src": {
            "long": "cf474b4102f7",
            "short": "220897caa336",
            "remediation": "c0c462269929",
        },
        "long": (
            "DS-Replication-Get-Changes-All 是 DCSync 組合中「第二項」且具決定性的複寫控制存取權限。"
            "一般的 Get-Changes 授權複寫一般屬性，而 Get-Changes-All 授權的是網域中任何帳戶 "
            "(包括 krbtgt) 的「秘密」屬性的複寫：unicodePwd、NTLM 與 Kerberos 金鑰、"
            "補充認證。當{source_type} {source} 對 {target} (網域物件) 同時持有此權限與 "
            "Get-Changes 時，就能透過 MS-DRSR 發出複寫要求，在不於磁碟上傾印 ntds.dit "
            "的情況下，取得目錄中的每一個認證雜湊。從這些資料中擷取 krbtgt 金鑰，"
            "就是完整且持續性的網域入侵 (Golden Ticket)。此權限只應存在於網域控制站、"
            "Domain Admins 與 Enterprise Admins，因此它出現在任何其他主體上，是網域根物件上嚴重性最高的 "
            "ACL 發現事項。"
        ),
        "short": (
            "{source} 在 {target} 上持有 DS-Replication-Get-Changes-All：這是在複寫中解鎖「秘密」"
            "屬性的權限，與 Get-Changes 搭配即可對密碼雜湊執行完整的 DCSync。"
        ),
        "remediation": [
            (
                "列舉在網域物件上持有 Get-Changes-All 的每個主體，並移除任何不是網域控制站的主體："
                '(Get-Acl "AD:$((Get-ADDomain).DistinguishedName)").Access | Where-Object '
                "{ $_.ObjectType -eq '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' }。"
            ),
            (
                '以 dsacls 撤銷有問題的 ACE (dsacls "{target_dn}" /R "{source_identity}")，'
                "使秘密屬性的複寫只限於網域控制站、Domain Admins 與 Enterprise Admins。"
            ),
            (
                "由於此權限允許擷取 krbtgt，請將任何過去的暴露視為完整網域入侵：移除 "
                "ACE 後，將 krbtgt 帳戶密碼輪替兩次 (兩次重設之間保留複寫間隔)，使任何偽造的 "
                "Golden Ticket 失效。"
            ),
            (
                "對任何非網域控制站主體發出、帶有複寫存取遮罩的事件識別碼 4662 發出警示，"
                "並修正授予此權限的委派來源 (GPO / 委派精靈 / 舊版帳戶)。"
            ),
        ],
    },
    "getchangesinfilteredset": {
        "_src": {
            "long": "860c177e9ba6",
            "short": "6436ec72a889",
            "remediation": "cf7909fcc5ba",
        },
        "long": (
            "篩選屬性集 (FAS) 是一組網域控制站「不會」複寫到唯讀網域控制站的保密屬性，"
            "一般的 DCSync (Get-Changes + Get-Changes-All) 也不一定會傳回這些屬性。"
            "DS-Replication-Get-Changes-In-Filtered-Set 是授權複寫這個篩選集的額外控制存取權限。"
            "這很重要，因為保密的秘密 (特別是 LAPS 本機系統管理員密碼屬性與其他敏感的自訂屬性) "
            "可能存放在 FAS 中。當{source_type} {source} 除了標準複寫權限之外，"
            "還對 {target} 持有此權限時，其 DCSync 也能取得篩選屬性，使秘密暴露範圍超出一般的帳戶雜湊。"
            "與其他兩項複寫權限一樣，它只應授予網域控制站，因此將其委派給任何其他主體都是需要修正的設定錯"
            "誤。"
        ),
        "short": (
            "{source} 在 {target} 上持有 DS-Replication-Get-Changes-In-Filtered-Set，"
            "這是一項補充的複寫權限，會暴露部分目錄保護、一般 DCSync 取不到的篩選屬性集資料 "
            "(例如 LAPS)。"
        ),
        "remediation": [
            (
                "列舉在網域物件上被授予 DS-Replication-Get-Changes-In-Filtered-Set "
                '的每個主體，並移除任何非網域控制站的主體：(Get-Acl "AD:$((Get-ADDomain).DistinguishedName)")'
                ".Access | Where-Object { $_.ObjectType -eq '89e95b76-444d-4c62-991a-0facbeda640c' "
                "}。"
            ),
            (
                "以 dsacls 撤銷網域根物件上的委派 ACE，使篩選集複寫權限與其他兩項複寫權限一樣，"
                "只限於網域控制站。"
            ),
            (
                "由於篩選集可能帶有 LAPS 與其他保密屬性，請輪替權限設定錯誤期間外洩的任何受 "
                "LAPS 管理的本機密碼 (Reset-AdmPwdPassword / Reset-LapsPassword)。"
            ),
            "稽核來自非網域控制站主體之複寫存取的事件識別碼 4662，並修正授予此權限的委派來源。",
        ],
    },
}

VERIFICATIONS: dict[str, dict[str, Any]] = {
    "adcsesc1": {
        "_src": {
            "verify": "ac5835fb6dc1",
            "exploit": "3f74efd2ff44",
            "references": "8c5bc5eb7431",
        },
        "verify": [
            {
                "intro": "讀取 {template} 的名稱旗標與金鑰使用方法。CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT 搭配 Client"
                " Authentication，表示由要求者選擇憑證所承載的身分。",
                "fixed_when": "範本不再同時允許要求者提供主體與用戶端驗證。",
            },
            {
                "intro": "列出可以註冊 {template} 的主體。該 GUID 是 Certificate-Enrollment 延伸權限，因此每個 Allow"
                " 項目都是能要求此憑證的主體。",
                "fixed_when": "只有經授權的主體對範本具有註冊權限。",
            },
            {
                "intro": "以掃描帳戶列出有弱點的範本與授權單位。這是唯讀作業，不會要求任何憑證。",
                "fixed_when": "該範本不再列為有弱點。",
            },
        ],
        "exploit": [
            {
                "intro": "從 {template} 要求一張以 {impersonated_user} 為主體的憑證。其中內嵌了"
                " SID，因此強制強式憑證對應的網域控制站也會接受。",
                "fixed_when": "以其他主體作為主體的憑證要求會遭到拒絕。",
            },
            {
                "intro": "以簽發的憑證進行驗證。網域控制站會傳回 {impersonated_user} 的票證，工具再從中取得其 NT 雜湊。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: Certificate templates"}],
    },
    "adcsesc10": {
        "_src": {
            "verify": "a018ad528991",
            "exploit": "ae6ba0f03578",
            "references": "a79c797c00fe",
        },
        "verify": [
            {
                "intro": (
                    "確認網域控制站使用弱式憑證對應：已啟用 UPN 對應方法且未強制強式繫結。"
                    "StrongCertificateBindingEnforcement 應為 2 (完全強制)；CertificateMappingMethods "
                    "不應啟用弱式的 UPN/電子郵件對應。"
                ),
            },
            {
                "intro": "唯讀的 ADCS 列舉會回報網域控制站的對應弱點 (未變更任何設定)",
            },
        ],
        "exploit": [
            {
                "intro": "列舉 ADCS 與網域控制站的對應設定。",
            },
            {
                "intro": "設定受害者的 UPN 後，註冊並以受害者身分驗證。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Certificate Templates",
            },
        ],
    },
    "adcsesc11": {
        "_src": {
            "verify": "4dee8e3a5eed",
            "exploit": "05df4ac1edbe",
            "references": "c80cdf90de8f",
            "gaps": "4855c9cebe64",
        },
        "verify": [
            {
                "intro": "確認 CA 對註冊要求強制 RPC 加密：應設定 IF_ENFORCEENCRYPTICERTREQUEST 介面旗標。若沒有此旗標，ICPR"
                " 端點會接受被中繼的未加密要求。",
                "fixed_when": "CA 介面旗標強制 RPC 要求加密，因此 ICPR 端點會拒絕未加密的要求。",
            },
            {
                "intro": "唯讀的 ADCS 列舉會在 CA 下回報 ICPR 加密狀態 (未執行任何中繼)",
                "fixed_when": "ADCS 列舉不再回報 ICPR 端點接受未加密的要求。",
            },
        ],
        "exploit": [
            {
                "intro": "確認 CA RPC 端點接受未加密的要求 (ESC11)",
            },
            {
                "intro": "將遭強制的驗證中繼至 CA RPC (ICPR) 端點。",
                "fixed_when": "經中繼的驗證不再能連線至 ICPR 端點以取得憑證。",
            },
            {
                "intro": "由於介面旗標仍未設定，ICPR 端點仍接受未加密的要求，因此從任何未遭封鎖的網路位置，中繼攻擊仍然有效。",
            },
        ],
        "gaps": [
            {"reason": "網路層的中繼封鎖沒有可讀取的 CA 設定，請透過其他管道確認防火牆或網路分段規則。"},
        ],
        "references": [{"title": "The Hacker Recipes: Unsigned Endpoints"}],
    },
    "adcsesc12": {
        "_src": {
            "verify": "14554f7eb9c2",
            "exploit": "3e6e6999483a",
            "references": "cb172c80c19d",
        },
        "verify": [
            {
                "intro": (
                    "在 CA 主機上，讀取哪個金鑰儲存提供者保存 {ca_name} 的金鑰。名為 YubiHSM "
                    "Key Storage Provider 的提供者，表示 CA 金鑰存放在 YubiHSM2 中。"
                ),
            },
            {
                "intro": "在 CA 主機上，確認提供者密碼儲存在登錄中，並查看誰能讀取它，但不印出密碼。",
            },
            {
                "intro": "以 CA 主機系統管理員的身分遠端讀取 {ca_name} 的金鑰儲存提供者。這只會讀取設定。",
            },
        ],
        "exploit": [
            {
                "intro": "以 CA 主機系統管理員的身分，讀取已儲存的 HSM 密碼。",
            },
            {
                "intro": (
                    "將 CA 憑證匯入您自己的憑證存放區，並將其繫結至 HSM 內的金鑰。之後 "
                    "CA 金鑰就會為任何主體簽署您要求的任何憑證。"
                ),
            },
        ],
        "references": [
            {
                "title": "ESC12：取得具 YubiHSM 之 AD CS CA 的殼層存取",
            },
            {
                "title": "The Hacker Recipes: Certificate authority",
            },
        ],
    },
    "adcsesc13": {
        "_src": {
            "verify": "d794eaab2050",
            "exploit": "4772574e9c41",
            "references": "a79c797c00fe",
        },
        "verify": [
            {
                "intro": "找出連結至群組的發行原則 OID，然後確認 {template} 參照了其中之一。接著確認 {template} 的"
                " msPKI-Certificate-Policy 參照了該 OID。",
                "fixed_when": "範本不再參照連結至群組的憑證發行原則 OID。",
            },
            {
                "intro": "唯讀的 ADCS 列舉；確認 {template} 上的 OID 對群組連結 (未要求任何憑證)",
                "fixed_when": "該範本不再被標記為 ESC13。",
            },
        ],
        "exploit": [
            {
                "intro": "列舉 ADCS，並確認範本上的 OID 對群組連結。",
            },
            {
                "intro": "從 ESC13 範本註冊，然後進行 PKINIT 以取得帶有所連結群組 SID 的 TGT。",
                "fixed_when": "已註冊的憑證不再產生包含所連結群組 SID 的票證。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: Certificate Templates"}],
    },
    "adcsesc14": {
        "_src": {
            "verify": "6bbf50ee05d0",
            "exploit": "588db71cc1bc",
            "references": "a79c797c00fe",
        },
        "verify": [
            {
                "intro": "列出帶有明確憑證對應的帳戶，並檢查每個值是否為弱式格式。弱式格式 (只有主體、簽發者加主體、電子郵件) 可被利用；只有 X509:<SKI> 或"
                " SID 延伸是強式的。",
                "fixed_when": "沒有帳戶帶有弱式的明確憑證對應，僅保留強式的 Subject Key Identifier 或 SID 擴充對應。",
            },
            {
                "intro": "唯讀的 ADCS 列舉，在不要求憑證的情況下列出 ESC14 暴露風險。",
                "fixed_when": "ADCS 列舉不再回報 ESC14 弱式對應暴露風險。",
            },
            {
                "intro": "請檢查誰能註冊來源範本；將註冊限制為合法的系統管理員，可封堵取得符合弱式對應之憑證的一條路徑。",
            },
        ],
        "exploit": [
            {
                "intro": "列舉 ADCS，並確認 SAN 對應範本與弱式 altSecurityIdentities。",
            },
            {
                "intro": "若受害者具有 (或可被賦予) 弱式的 altSecurityIdentities 對應，註冊並以受害者身分驗證。",
                "fixed_when": "憑證不再能透過弱式的明確對應比對到受害者帳戶。",
            },
            {
                "intro": "弱式對應仍然存在，因此即使來源範本的註冊已受限，任何相符的憑證仍可驗證為受害者。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: Certificate Templates"}],
    },
    "adcsesc15": {
        "_src": {
            "verify": "3d021abca268",
            "exploit": "e759932a8de1",
            "references": "a79c797c00fe",
        },
        "verify": [
            {
                "intro": "確認 {template} 為結構描述版本 1，且允許註冊者提供主體。Schema-Version 1 加上"
                " ENROLLEE_SUPPLIES_SUBJECT 位元 (0x1) 就是 EKUwu 的條件。",
                "fixed_when": "範本不再是結構描述版本 1 且啟用註冊者提供主體旗標。",
            },
            {
                "intro": "唯讀的 ADCS 列舉；確認 {template} 被標記為 ESC15 (未要求任何憑證)",
                "fixed_when": "該範本不再被標記為 ESC15。",
            },
        ],
        "exploit": [
            {
                "intro": "列舉 ADCS，並確認由註冊者提供主體的 V1 範本。",
            },
            {
                "intro": "方法 A (Schannel / Pass-the-Certificate)。要求一張注入 Client Authentication"
                " 應用程式原則與受害者 UPN 的憑證，然後以其繫結至 LDAPS，並執行 LDAP 接管 (例如授予 DCSync)。",
            },
            {
                "intro": "方法 B (代表他人的註冊代理)。要求註冊代理憑證，用它代表受害者註冊，然後進行 PKINIT。",
                "fixed_when": "來自此範本的代理註冊不再產生受害者的票證。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: Certificate Templates"}],
    },
    "adcsesc16": {
        "_src": {
            "verify": "0f53f1ce4bde",
            "exploit": "e753a108adb4",
            "references": "a8c3c7354eea",
        },
        "verify": [
            {
                "intro": (
                    "確認 CA 是否隱藏 SID 安全性延伸，DisableExtensionList 中的 OID 1.3.6.1.4.1.311.25.2 "
                    "就會造成這種情況。對 CA 執行此命令。若有相符結果，表示每張簽發的憑證都缺少強式 "
                    "SID 繫結。"
                ),
            },
            {
                "intro": "唯讀的 ADCS 列舉會回報 CA 層級缺少 SID 延伸 (未要求任何憑證)",
            },
        ],
        "exploit": [
            {
                "intro": "列舉 ADCS；ESC16 會被回報為 CA 層級缺少 SID 延伸。",
            },
            {
                "intro": "對於可控制或使用弱式對應的受害者，註冊並以其身分驗證。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Certificate Authorities",
            },
        ],
    },
    "adcsesc17": {
        "_src": {
            "verify": "f2ba912ca2ea",
            "exploit": "6068cb19b733",
            "references": "a79c797c00fe",
        },
        "verify": [
            {
                "intro": (
                    "確認 {template} 授予伺服器驗證，且非 Tier 0 主體能以主體控制方式註冊。"
                    "接著檢查範本註冊 ACL 中是否有範圍過廣的權限。"
                ),
            },
            {
                "intro": "唯讀的 ADCS 列舉；確認 {template} 暴露了伺服器驗證註冊受攻擊面 (未要求任何憑證)",
            },
        ],
        "exploit": [
            {
                "intro": "列舉 ADCS，並確認伺服器驗證範本可被註冊。",
            },
            {
                "intro": (
                    "為目標服務身分要求伺服器驗證憑證。簽發的憑證接著會被用來模擬該服務 "
                    "/ 架設惡意的 TLS 端點 (在頻外進行)。"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Certificate Templates",
            },
        ],
    },
    "adcsesc2": {
        "_src": {
            "verify": "8619c04dc5a9",
            "exploit": "cecc313ed2e6",
            "references": "8c5bc5eb7431",
        },
        "verify": [
            {
                "intro": "讀取 {template} 的金鑰使用方法。Any Purpose 用途 (2.5.29.37.0)"
                " 或完全沒有用途，會讓憑證可用於用戶端驗證，也可用於代表他人要求憑證。",
                "fixed_when": "範本不再允許 Any Purpose 或空白用途，因此無法用於驗證或代表他人提出要求。",
            },
            {
                "intro": "列出可以註冊 {template} 的主體。該 GUID 是 Certificate-Enrollment 延伸權限，因此每個 Allow"
                " 項目都是能要求此憑證的主體。",
                "fixed_when": "只有經授權的主體對範本具有註冊權限。",
            },
            {
                "intro": "以掃描帳戶列出有弱點的範本與授權單位。這是唯讀作業，不會要求任何憑證。",
                "fixed_when": "該範本不再列為有弱點。",
            },
        ],
        "exploit": [
            {
                "intro": "從 {template} 要求憑證。",
            },
            {
                "intro": "將它作為註冊代理，代表 {impersonated_user} 要求 User 憑證。",
            },
            {
                "intro": "以簽發的憑證進行驗證。網域控制站會傳回 {impersonated_user} 的票證，工具再從中取得其 NT 雜湊。",
                "fixed_when": "使用來自此範本的憑證進行驗證，不再傳回其他主體的票證。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: Certificate templates"}],
    },
    "adcsesc3": {
        "_src": {
            "verify": "0732921708ee",
            "exploit": "422ffe1f1492",
            "references": "8c5bc5eb7431",
        },
        "verify": [
            {
                "intro": "讀取 {template} 的金鑰使用方法。Certificate Request Agent 用途"
                " (1.3.6.1.4.1.311.20.2.1) 若不需管理員核准，任何註冊者都能代表其他使用者要求憑證。",
                "fixed_when": "範本不再包含未經管理員核准的 Certificate Request Agent 用途。",
            },
            {
                "intro": "列出可以註冊 {template} 的主體。該 GUID 是 Certificate-Enrollment 延伸權限，因此每個 Allow"
                " 項目都是能要求此憑證的主體。",
                "fixed_when": "只有經授權的主體對範本具有註冊權限。",
            },
            {
                "intro": "以掃描帳戶列出有弱點的範本與授權單位。這是唯讀作業，不會要求任何憑證。",
                "fixed_when": "該範本不再列為有弱點。",
            },
        ],
        "exploit": [
            {
                "intro": "從 {template} 要求註冊代理憑證。",
            },
            {
                "intro": "用它代表 {impersonated_user} 要求 User 憑證。",
            },
            {
                "intro": "以簽發的憑證進行驗證。網域控制站會傳回 {impersonated_user} 的票證，工具再從中取得其 NT 雜湊。",
                "fixed_when": "使用來自此範本的憑證進行驗證，不再傳回其他主體的票證。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: Certificate templates"}],
    },
    "adcsesc4": {
        "_src": {
            "verify": "dddec2569840",
            "exploit": "e2b14164505b",
            "references": "896959dc4a0f",
        },
        "verify": [
            {
                "intro": "列出 {template} 上的寫入權限。非管理主體若具有完全控制、寫入、WriteDacl 或 WriteOwner"
                " 項目，就能將範本重新設定為可被利用的狀態。",
                "fixed_when": "沒有任何非系統管理員主體對範本具有寫入、WriteDacl 或 WriteOwner 權限。",
            },
            {
                "intro": "以掃描帳戶列出有弱點的範本與授權單位。這是唯讀作業，不會要求任何憑證。",
                "fixed_when": "該範本不再列為有弱點。",
            },
        ],
        "exploit": [
            {
                "intro": "將 {template} 改寫為有弱點的設定，並先將原始設定儲存至檔案。",
            },
            {
                "intro": "從 {template} 要求一張以 {impersonated_user} 為主體的憑證。其中內嵌了"
                " SID，因此強制強式憑證對應的網域控制站也會接受。",
            },
            {
                "intro": "以簽發的憑證進行驗證。網域控制站會傳回 {impersonated_user} 的票證，工具再從中取得其 NT 雜湊。",
                "fixed_when": "使用來自此範本的憑證進行驗證，不再傳回其他主體的票證。",
            },
            {
                "intro": "還原範本的原始設定。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: Access controls"}],
    },
    "adcsesc5": {
        "_src": {
            "verify": "98234acf6192",
            "exploit": "95d3f087d6ae",
            "references": "896959dc4a0f",
            "gaps": "3b4f55775494",
        },
        "verify": [
            {
                "intro": "列出 NTAuthCertificates 物件上的寫入權限。非管理主體若具有寫入權限，就能讓網域信任其所控制的憑證授權單位。",
                "fixed_when": "已移除非系統管理員對 NTAuthCertificates 物件的寫入權限。",
            },
            {
                "intro": "列出網域目前信任用於登入的憑證授權單位。",
                "fixed_when": "NTAuth 存放區僅包含組織刻意信任的憑證授權單位。",
            },
            {
                "intro": "以掃描帳戶列出有弱點的範本與授權單位。這是唯讀作業，不會要求任何憑證。",
                "fixed_when": "ADCS 列舉不再回報 ESC5 寫入暴露風險。",
            },
        ],
        "exploit": [
            {
                "intro": "將您控制的憑證授權單位發佈至 NTAuth 存放區，使其簽署的憑證被接受用於網域登入。之後再將其移除。",
            },
            {
                "intro": "以該授權單位簽署，為 {impersonated_user} 偽造一張憑證。",
            },
            {
                "intro": "以簽發的憑證進行驗證。網域控制站會傳回 {impersonated_user} 的票證，工具再從中取得其 NT 雜湊。",
                "fixed_when": "網域登入不再接受由未經授權的憑證授權單位偽造的憑證。",
            },
            {
                "intro": "稽核僅記錄 ACL 變更，而強化主機控管並不會移除未經授權之憑證授權單位的寫入權限。在該寫入權限移除前，攻擊仍然有效。",
            },
            {
                "intro": "以已發佈至 NTAuth 的惡意憑證授權單位簽署，偽造一張特殊權限使用者憑證並以其進行驗證。僅強化主機控管與稽核，並不會消除這項持續性入侵。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Access controls",
            },
        ],
        "gaps": [
            {
                "reason": "目錄讀取無法確認 CA 主機已強化控管或已啟用稽核，請直接在 CA 主機與稽核原則中驗證兩者。",
            },
        ],
    },
    "adcsesc6": {
        "_src": {
            "verify": "e52fd9fbfe1b",
            "exploit": "6a6c2c99a9d1",
            "references": "06fad64003a4",
        },
        "verify": [
            {
                "intro": "在授權單位的伺服器上讀取 {ca_name} 的原則旗標。EDITF_ATTRIBUTESUBJECTALTNAME2"
                " 讓任何註冊者都能在其要求的任何憑證中加入任意身分。",
                "fixed_when": "CA 原則旗標不再包含 EDITF_ATTRIBUTESUBJECTALTNAME2，因此要求者無法指定任意主體別名。",
            },
            {
                "intro": "以掃描帳戶列出有弱點的範本與授權單位。這是唯讀作業，不會要求任何憑證。",
                "fixed_when": "ADCS 列舉不再回報該憑證授權單位上的 ESC6 旗標。",
            },
            {
                "intro": "請確認每部網域控制站皆以完全強制模式實施強式憑證繫結，使主體別名不符的憑證遭到拒絕。",
            },
        ],
        "exploit": [
            {
                "intro": "從任何用戶端驗證範本要求憑證，並將 {impersonated_user} 加入為主體別名。",
            },
            {
                "intro": "以簽發的憑證進行驗證。網域控制站會傳回 {impersonated_user} 的票證，工具再從中取得其 NT 雜湊。",
                "fixed_when": "指定任意主體別名的要求不再產生可驗證為其他身分的憑證。",
            },
            {
                "intro": "該憑證授權單位仍接受所提供的主體別名，並簽發內嵌 SID 而可能符合強式繫結的憑證。請測試網域登入是否仍接受被模擬的身分。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: Certificate authority"}],
    },
    "adcsesc7": {
        "_src": {
            "verify": "f81d409b1b93",
            "exploit": "e5d5004faec9",
            "references": "06fad64003a4",
            "gaps": "f9dde09bf459",
        },
        "verify": [
            {
                "intro": "在授權單位的伺服器上讀取 {ca_name} 的安全性設定。非管理主體若持有「Manage CA」或「Manage"
                " Certificates」，就能核准自己的要求。",
                "fixed_when": "CA 安全性設定不再將 Manage CA 或 Manage Certificates 授與該非系統管理員主體。",
            },
            {
                "intro": "以掃描帳戶列出有弱點的範本與授權單位。這是唯讀作業，不會要求任何憑證。",
                "fixed_when": "ADCS 列舉不再回報 ESC7 管理權限。",
            },
        ],
        "exploit": [
            {
                "intro": "以「Manage CA」權限，將您控制的主體設為憑證管理員。",
            },
            {
                "intro": "在授權單位上啟用 SubCA 範本。",
            },
            {
                "intro": "要求一張指名 {impersonated_user} 的 SubCA 憑證。授權單位會拒絕此要求並印出要求識別碼，下一個命令將核准它。",
            },
            {
                "intro": "以憑證管理員身分核准被拒絕的要求，然後取回簽發的憑證。",
            },
            {
                "intro": "以簽發的憑證進行驗證。網域控制站會傳回 {impersonated_user} 的票證，工具再從中取得其 NT 雜湊。",
                "fixed_when": "憑證管理員與 SubCA 自我核准的鏈結不再簽發可用的憑證，即使角色區隔將這兩個角色分開亦然。",
            },
            {
                "intro": "該主體仍具有管理權限，並可在允許的限制範圍內核准要求。若有憑證簽發，攻擊仍然有效。",
            },
        ],
        "gaps": [
            {"reason": "Certificate Manager Restrictions 無法從憑證授權單位外部讀取，請直接在 CA 主控台中確認。"},
        ],
        "references": [{"title": "The Hacker Recipes: Certificate authority"}],
    },
    "adcsesc8": {
        "_src": {
            "verify": "7192cd72bf11",
            "exploit": "1e4de3186ee3",
            "references": "da3b30f34d31",
            "gaps": "08b07196bce2",
        },
        "verify": [
            {
                "intro": "在憑證授權單位的伺服器上，確認是否已安裝網頁註冊並透過純 HTTP 提供服務。該端點會接受被中繼的驗證，無論是 NTLM，或在停用 NTLM"
                " 時使用 Kerberos。",
                "fixed_when": "CA 主機已移除網頁註冊，或不再透過純 HTTP 提供。",
            },
            {
                "intro": "以掃描帳戶列出有弱點的範本與授權單位。這是唯讀作業，不會要求任何憑證。",
                "fixed_when": "ADCS 列舉不再回報可遭中繼的網頁註冊端點。",
            },
        ],
        "exploit": [
            {
                "intro": "接聽傳入的驗證，並將其中繼至 {ca_name} 的網頁註冊端點，要求網域控制站憑證。",
            },
            {
                "intro": "在另一個殼層中，讓網域控制站向您的接聽程式驗證。",
            },
            {
                "intro": "以中繼取得的憑證，用網域控制站電腦帳戶的身分驗證。",
                "fixed_when": "經中繼的驗證不再能連線至網頁註冊以取得網域控制站憑證。",
            },
            {
                "intro": "驗證擴充保護可阻擋此路徑上的 NTLM 中繼，但網頁註冊端點仍然啟用。請測試是否仍可透過受保護的繫結簽發憑證。",
            },
        ],
        "gaps": [
            {"reason": "沒有可靠的外部檢查能確認註冊端點已啟用驗證擴充保護，請在 CA 主機的 IIS 中驗證。"},
        ],
        "references": [{"title": "The Hacker Recipes: Unsigned endpoints"}],
    },
    "adcsesc9": {
        "_src": {
            "verify": "bf087d5ce85d",
            "exploit": "b6e1927282e3",
            "references": "a79c797c00fe",
            "gaps": "658d8b4a73a1",
        },
        "verify": [
            {
                "intro": "確認 {template} 設定了 CT_FLAG_NO_SECURITY_EXTENSION (msPKI-Enrollment-Flag"
                " 中的 0x80000)，並授予用戶端驗證。",
                "fixed_when": "範本不再設定 CT_FLAG_NO_SECURITY_EXTENSION，因此簽發的憑證帶有 SID 安全性擴充。",
            },
            {
                "intro": "確認網域控制站已強制 StrongCertificateBindingEnforcement (KB5014754)",
            },
            {
                "intro": "唯讀的 ADCS 列舉；確認 {template} 被標記為 ESC9 (未要求任何憑證)",
                "fixed_when": "ADCS 列舉不再將該範本標記為 ESC9。",
            },
        ],
        "exploit": [
            {
                "intro": "列舉 ADCS，並確認 NO_SECURITY_EXTENSION 範本。",
            },
            {
                "intro": "在控制受害者 UPN 的情況下，註冊並以受害者身分驗證。",
                "fixed_when": "來自此範本的憑證不再能透過 UPN 偽造驗證為其他帳戶。",
            },
            {
                "intro": "範本旗標仍然設定。除非每部網域控制站都實施完全強式繫結，否則任何能寫入目標 UPN 並註冊的主體仍可加以濫用。",
            },
        ],
        "gaps": [
            {"reason": "旗標仍然設定，因此範本讀取無法確認此圍堵措施，請驗證註冊已受限，且受害者 UPN 的寫入已被鎖定。"},
        ],
        "references": [{"title": "The Hacker Recipes: Certificate Templates"}],
    },
    "addkeycredentiallink": {
        "_src": {
            "verify": "dde13cbfbf55",
            "exploit": "357892a800b1",
            "references": "523c2fbbe9b9",
        },
        "verify": [
            {
                "intro": (
                    "讀取 {target} 的 ACL，保留 {source} 持有的寫入項目。對 msDS-KeyCredentialLink "
                    "的寫入權限或完全控制，能讓它新增自己擁有的金鑰並以該帳戶身分登入。"
                ),
            },
            {
                "intro": "以掃描帳戶讀取相同的項目。這是唯讀作業。",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "將金鑰認證新增至 {target}，以 PKINIT 用其身分驗證並取得其 NT 雜湊。"
                    "工具之後會移除它新增的金鑰。"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Shadow Credentials",
            },
        ],
    },
    "addmember": {
        "_src": {
            "verify": "ad31a789570f",
            "exploit": "4631586b7e1a",
            "references": "a573c994d128",
        },
        "verify": [
            {
                "intro": (
                    "讀取 {target} 的 ACL，保留授予其 member 屬性寫入權限的項目。{source} "
                    "若有 Allow 項目，就表示它能將任何人加入該群組。"
                ),
            },
            {
                "intro": "以掃描帳戶讀取相同的項目。這是唯讀作業。",
            },
        ],
        "exploit": [
            {
                "intro": "將您控制的主體加入 {target}，然後要求新的票證，使該成員資格包含在票證中。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: AddMember",
            },
        ],
    },
    "addself": {
        "_src": {
            "verify": "e64a75b1b3f9",
            "exploit": "4488bb5baad1",
            "references": "a573c994d128",
        },
        "verify": [
            {
                "intro": (
                    "讀取 {target} 的 ACL，保留其 member 屬性上的驗證寫入項目。{source} "
                    "若有 Allow 項目，就表示它能將自己加入該群組。"
                ),
            },
            {
                "intro": "以掃描帳戶讀取相同的項目。這是唯讀作業。",
            },
        ],
        "exploit": [
            {
                "intro": "將 {source} 加入 {target}，然後要求新的票證，使該成員資格包含在票證中。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: AddMember",
            },
        ],
    },
    "adminto": {
        "_src": {
            "verify": "8b9a6ca101ce",
            "exploit": "3c5a6ecd5681",
            "references": "2557b7e234a8",
            "gaps": "b9d8593e384f",
        },
        "verify": [
            {
                "intro": "列出 {target} 上的本機 Administrators 群組，並展開巢狀的網域群組，查看實際上誰是系統管理員。",
                "fixed_when": "跨層級主體不再位於該主機的本機 Administrators 群組中。",
            },
            {
                "intro": "追蹤透過 GPO 巢狀加入本機 Administrators 的網域群組。",
            },
            {
                "intro": "在不傾印任何內容的情況下確認管理關係：只有當帳戶是本機系統管理員時，才會印出「Pwn3d!」標記。",
                "fixed_when": "該主體不再具有該主機的本機系統管理員存取權。",
            },
        ],
        "exploit": [
            {
                "intro": "透過 WMI 執行命令以證明具有本機系統管理員權限，這是較安靜的傳輸方式 (會記錄事件 4688)。",
            },
            {
                "intro": "透過 SCM 服務進行相同的證明，它以 SYSTEM 身分執行，動靜較大 (會記錄事件 7045)。",
            },
            {
                "intro": "以低雜訊的探測確認系統管理員權限並取得秘密。「Pwn3d!」標記 == 本機系統管理員。",
                "fixed_when": "該主體不再能以本機系統管理員身分向該主機驗證。",
            },
            {
                "intro": "若跨層級主體仍在群組中，縮減本機 Administrators 並不會移除本機系統管理員存取權。請驗證其是否仍可驗證為系統管理員。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: Lateral Movement"}],
        "gaps": [
            {
                "reason": "沒有任何單次讀取能確認本機 Administrators 成員已縮減。請對照核准清單檢視整個群組，並確認跨層級主體已移除。",
            },
        ],
    },
    "allextendedrights": {
        "_src": {
            "verify": "120990d40d10",
            "exploit": "871f74502f76",
            "references": "969cb82d3fd6",
        },
        "verify": [
            {
                "intro": (
                    "列出授予該物件 All-Extended-Rights 的 ACE (ObjectType 為全零 GUID "
                    "且帶有 ExtendedRight 位元)。"
                ),
            },
            {
                "intro": "唯讀分析 ACL，找出誰對該物件持有延伸權限。",
            },
        ],
        "exploit": [
            {
                "intro": "目標為「使用者」。使用延伸權限重設密碼。",
            },
            {
                "intro": "目標為「電腦」。讀取其 LAPS 本機系統管理員密碼。",
            },
            {
                "intro": "目標為「網域」物件。整組權限包含複寫權限 (DCSync)",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Dacl",
            },
        ],
    },
    "allowedtoact": {
        "_src": {
            "verify": "4ca6d4e12d1f",
            "exploit": "afa26e81b7a4",
            "references": "b558e190cd87",
        },
        "verify": [
            {
                "intro": "讀取 {target} 的以資源為基礎委派清單。{source} 的項目讓它能對該主機模擬任何使用者。",
            },
            {
                "intro": "以掃描帳戶讀取相同的清單。這是唯讀作業。",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "透過 {source} 持有的委派，以 {impersonated_user} 的身分要求 {target} "
                    "的服務票證。"
                ),
            },
            {
                "intro": "使用上一個命令儲存的票證，以 {impersonated_user} 的身分開啟主機的檔案共用資料夾。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Resource-based constrained delegation",
            },
        ],
    },
    "allowedtodelegate": {
        "_src": {
            "verify": "55787f9a3181",
            "exploit": "ea8468ddbd39",
            "references": "335104939e57",
        },
        "verify": [
            {
                "intro": (
                    "列出 {source} 可委派的服務。msDS-AllowedToDelegateTo 中指名 {target} "
                    "的值就是此發現事項，而 userAccountControl 中的 0x1000000 位元 (通訊協定轉換) "
                    "讓它不需該使用者的票證就能模擬任何使用者。"
                ),
            },
            {
                "intro": "以掃描帳戶列出網域中的每個委派。這是唯讀作業。",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "在有通訊協定轉換 (TrustedToAuthForDelegation 旗標) 時，直接以 {impersonated_user} "
                    "的身分要求 {target} 的服務票證。請使用 msDS-AllowedToDelegateTo 中列出的服務之一；"
                    "此處以檔案共用服務為例。"
                ),
            },
            {
                "intro": "使用上一個命令儲存的票證，以 {impersonated_user} 的身分開啟主機的檔案共用資料夾。",
            },
            {
                "intro": (
                    "沒有通訊協定轉換 (僅限 Kerberos) 時，直接的連鎖會被拒絕，因此先取得一個你控制的"
                    "電腦帳戶 (電腦帳戶配額)。"
                ),
            },
            {
                "intro": (
                    "對委派帳戶本身授予以資源為基礎的委派，寫入其 "
                    "msDS-AllowedToActOnBehalfOfOtherIdentity 屬性。"
                ),
            },
            {
                "intro": (
                    "第一跳，以該帳戶身分取得 {impersonated_user} 對委派帳戶自身服務的可轉寄票證。"
                ),
            },
            {
                "intro": (
                    "第二跳，以委派帳戶身分，將該可轉寄票證作為附加票證，以到達 {target_hostname} "
                    "上的委派服務。"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Constrained delegation",
            },
        ],
    },
    "asreproasting": {
        "_src": {
            "verify": "d5df940eb88b",
            "exploit": "82d6e4fa1216",
            "references": "46f34b294fb9",
        },
        "verify": [
            {
                "intro": (
                    "確認 {target} 是否停用了 Kerberos 預先驗證。True 表示網域控制站會將以該帳戶金鑰加密的資料交給"
                    "任何提出要求的人。"
                ),
            },
            {
                "intro": "列出網域中每個停用預先驗證的帳戶。",
            },
            {
                "intro": (
                    "在不提供任何認證的情況下，向網域控制站要求 {target} 的驗證回應。傳回雜湊即證明預先驗證已關閉"
                    "，且不會變更任何設定。"
                ),
            },
        ],
        "exploit": [
            {
                "intro": "將每個停用預先驗證之帳戶的回應收集到檔案中。",
            },
            {
                "intro": "以 hashcat 模式 18200 離線破解這些回應。",
            },
            {
                "intro": "從已加入網域的 Windows 主機，將 {target} 的驗證回應收集為可破解的雜湊。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: AS-REP roasting",
            },
        ],
    },
    "backupoperatorescalation": {
        "_src": {
            "verify": "d76a645abbd3",
            "exploit": "b00a399a6f22",
            "references": "845c800967b8",
        },
        "verify": [
            {
                "intro": (
                    "列出誰持有 Backup Operators (遞迴展開以找出巢狀群組)，並確認該主體在網域控制站上確實帶有 "
                    "SeBackupPrivilege。"
                ),
            },
            {
                "intro": "在網域控制站上，檢查有效的權限權杖。",
            },
            {
                "intro": "必要時直接檢查群組物件。",
            },
            {
                "intro": "透過 LDAP 唯讀列舉 Backup Operators 成員資格，不行使任何權限。",
            },
        ],
        "exploit": [
            {
                "intro": "路徑 1 - 遠端傾印登錄區 (取得本機 SAM + LSA 秘密，包括網域控制站電腦帳戶金鑰)",
            },
            {
                "intro": "相同的遠端傾印，只使用 Kerberos 驗證。",
            },
            {
                "intro": (
                    "路徑 2 透過陰影複製讀取 ntds.dit。在網域控制站上，SeBackupPrivilege "
                    "讓該帳戶能略過 ACL 複製檔案。diskshadow 指令碼檔案會建立系統磁碟區的陰影複製，"
                    "並將其公開為磁碟機代號。"
                ),
            },
            {
                "intro": "從複製出的檔案中離線擷取每一個網域雜湊。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: NTDS",
            },
        ],
    },
    "canpsremote": {
        "_src": {
            "verify": "25fe8f94938f",
            "exploit": "3866f446887a",
            "references": "2557b7e234a8",
        },
        "verify": [
            {
                "intro": (
                    "列出誰可以透過 WinRM 連線：本機 Remote Management Users 群組加上本機 "
                    "Administrators。"
                ),
            },
            {
                "intro": "確認 WinRM 服務正在接聽，並檢查端點 ACL。",
            },
            {
                "intro": "以不具破壞性的方式確認該帳戶被允許建立 WinRM 工作階段 (不執行任何命令)",
            },
        ],
        "exploit": [
            {
                "intro": "確認 WinRM 存取與命令執行。「Pwn3d!」== 允許遠端執行。",
            },
            {
                "intro": "改為開啟互動式遠端殼層。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Lateral Movement",
            },
        ],
    },
    "canrdp": {
        "_src": {
            "verify": "8910045f0670",
            "exploit": "bade429d8fc0",
            "references": "2557b7e234a8",
        },
        "verify": [
            {
                "intro": (
                    "列出誰可以透過 RDP 登入：本機 Remote Desktop Users 群組加上本機 Administrators "
                    "中的任何人。"
                ),
            },
            {
                "intro": "確認 RDP 服務已啟用，並檢查是否要求 NLA。",
            },
            {
                "intro": "以不具破壞性的方式確認該帳戶被允許互動式 RDP 登入 (不開啟工作階段)",
            },
        ],
        "exploit": [
            {
                "intro": "確認 RDP 可連線且該帳戶能以互動方式登入。「Pwn3d!」== 允許互動式登入。",
            },
            {
                "intro": "從 Linux 位置開啟工作階段。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Lateral Movement",
            },
        ],
    },
    "certighost": {
        "_src": {
            "verify": "f9cf2598cba9",
            "exploit": "358c590797e2",
            "references": "8e6ed56c383b",
        },
        "verify": [
            {
                "intro": (
                    "確認憑證授權單位已啟用 chase fallback，以及其主機是否已安裝 2026 年 "
                    "7 月的更新。在 CA 主機上或針對 CA 主機執行。若存在 EDITF_ENABLECHASECLIENTDC，"
                    "表示 fallback 已開啟。"
                ),
            },
            {
                "intro": "唯讀的 ADCS 列舉，讀取 CA 的 EditFlags (未要求任何憑證)",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "在 CA 主機上進行唯讀確認，不要求任何憑證。原則旗標中出現 EDITF_ENABLECHASECLIENTDC，"
                    "表示 chase fallback 已開啟。惡意探索 (保留供實驗室使用) 會注入 cdc "
                    "與 rmd 要求屬性，讓 CA 去聯繫一部假扮網域控制站的攻擊者主機，再使用 "
                    "PKINIT 達成 DCSync。公開的概念驗證已列於參考資料中。"
                ),
            },
        ],
        "references": [
            {
                "title": "Certighost",
            },
        ],
    },
    "coerceandrelayntlmtoadcs": {
        "_src": {
            "verify": "e9e93dd8c311",
            "exploit": "e0e4035a4d07",
            "references": "c80cdf90de8f",
        },
        "verify": [
            {
                "intro": (
                    "確認攻擊的兩個部分：CA 上可被中繼的註冊端點，以及可觸及的強制驗證受攻擊面。"
                    "在 CA 上，確認是否透過純 HTTP 提供網頁註冊。"
                ),
            },
            {
                "intro": "針對中繼防禦，確認已強制 SMB 簽署與 LDAP 通道繫結。",
            },
            {
                "intro": "列舉 CA 註冊端點與目標的強制驗證方法 (唯讀，未完成任何中繼)",
            },
        ],
        "exploit": [
            {
                "intro": "1) 啟動對 CA 註冊端點的中繼，要求網域控制站範本。",
            },
            {
                "intro": "2) 強制目標 (EFSRPC / RPRN / DFSNM 任一) 向中繼進行驗證。",
            },
            {
                "intro": "3) 以簽發的憑證進行驗證，取得 TGT / NT 雜湊。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Unsigned Endpoints",
            },
        ],
    },
    "crossorgtgtdelegation": {
        "_src": {
            "verify": "df4590b19c07",
            "exploit": "421138f75f3c",
            "references": "de1320a8bba9",
        },
        "verify": [
            {
                "intro": (
                    "檢查樹系信任的 TGT 委派 (啟用委派的信任即為暴露所在)。輸入或雙向樹系信任上的 "
                    "TGTDelegation = True 就是該旗標。"
                ),
            },
            {
                "intro": "唯讀列舉樹系信任及其屬性。",
            },
        ],
        "exploit": [
            {
                "intro": "強制信任樹系的網域控制站進行驗證，擷取其可轉寄的 TGT，然後用它複寫信任樹系。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Trusts",
            },
        ],
    },
    "dcsync": {
        "_src": {
            "verify": "4abe9e96d900",
            "exploit": "23486f990692",
            "references": "cc4eca558d44",
        },
        "verify": [
            {
                "intro": "列出在網域物件上持有兩項複寫權限 (Get-Changes 與 Get-Changes-All) 的每個主體。網域控制站、Domain"
                " Admins、Enterprise Admins 與 Administrators 以外的任何主體，都能複製網域中的每一個密碼雜湊。",
                "fixed_when": "僅有網域控制站與核准的複寫帳戶，在網域根物件上擁有 Get-Changes 與 Get-Changes-All 擴充權限。",
            },
            {
                "intro": "以掃描帳戶讀取網域物件上的複寫權限。這是唯讀作業。",
                "fixed_when": "讀取網域 DACL 不再顯示此主體具有 DCSync 權限。",
            },
        ],
        "exploit": [
            {
                "intro": "透過目錄複寫服務，以 {source} 的身分複寫 krbtgt 秘密。相同的要求可傳回任何帳戶的雜湊。",
            },
            {
                "intro": "從以 {source} 身分執行的 Windows 主機進行相同的複寫。",
                "fixed_when": "來自此主體的目錄複寫要求會遭到拒絕，因此無法傾印帳戶雜湊。",
            },
            {
                "intro": "輪替 krbtgt 兩次並加以監控，並不會移除複寫權限，因此此主體仍可傾印所有密碼雜湊。請確認複寫要求是否仍會成功。",
            },
        ],
        "references": [{"title": "The Hacker Recipes: DCSync"}],
    },
    "dfscoerce": {
        "_src": {
            "verify": "077f16a4d3f2",
            "exploit": "39a9eb464423",
            "references": "3d00314942ae",
        },
        "verify": [
            {
                "intro": (
                    "確認目標上存在 DFS Namespace 服務 (強制驗證受攻擊面)，且已強制中繼緩解措施。"
                    "網域控制站上的 DFSNM 介面無法直接停用，因此防禦方式是阻擋中繼，而非阻擋強制驗證。"
                ),
            },
            {
                "intro": "列舉目標是否仍公開 DFSNM 強制驗證方法 (試執行，不進行中繼)",
            },
        ],
        "exploit": [
            {
                "intro": "透過 MS-DFSNM 強制目標向您的接聽程式驗證。",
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
                "title": "The Hacker Recipes: Ms Dfsnm",
            },
        ],
    },
    "dumpdpapi": {
        "_src": {
            "verify": "4c23a872caa8",
            "exploit": "15c70a04ab52",
            "references": "74ba50b2fe9f",
        },
        "verify": [
            {
                "intro": (
                    "確認該帳戶是本機系統管理員 (前提條件)，並在使用者設定檔中找出 DPAPI "
                    "主要金鑰與認證 blob。網域 DPAPI 備份金鑰位於網域控制站上，並受 DA "
                    "保護。"
                ),
            },
            {
                "intro": (
                    "確認對存放設定檔之主機的管理可及性 (唯讀標記，不進行解密)「Pwn3d!」"
                    "== 可觸及 DPAPI。"
                ),
            },
        ],
        "exploit": [
            {
                "intro": "還原網域 DPAPI 備份金鑰 (需要網域控制站上的 DA 層級權限)",
            },
            {
                "intro": "解密使用者的主要金鑰，再解密認證/保存庫 blob。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Dpapi",
            },
        ],
    },
    "dumplsa": {
        "_src": {
            "verify": "cf8b827fe928",
            "exploit": "0371d6edb849",
            "references": "419234086e56",
        },
        "verify": [
            {
                "intro": (
                    "確認該帳戶是本機系統管理員 (前提條件)，並檢查哪些服務以網域帳戶執行 "
                    "(其密碼以 LSA 秘密形式儲存)"
                ),
            },
            {
                "intro": "確認對主機的管理可及性 (唯讀標記，不進行傾印)「Pwn3d!」== 可傾印 LSA。",
            },
        ],
        "exploit": [
            {
                "intro": "遠端讀取 LSA 秘密 (取得服務帳戶 + 電腦帳戶金鑰)",
            },
            {
                "intro": "相同的遠端讀取，只使用 Kerberos 驗證。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: SAM And LSA Secrets",
            },
        ],
    },
    "dumplsass": {
        "_src": {
            "verify": "d9a174937c21",
            "exploit": "a1191e04e5d1",
            "references": "f3466142e627",
        },
        "verify": [
            {
                "intro": (
                    "確認該帳戶是本機系統管理員 (前提條件)，並確認 LSASS 是否受到保護 (RunAsPPL) "
                    "以及是否已啟用 Credential Guard：兩者都能強化此路徑。"
                ),
            },
            {
                "intro": "確認對主機的管理可及性 (唯讀標記，不進行傾印)「Pwn3d!」== 可傾印 LSASS。",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "遠端傾印 LSASS 並剖析認證 (需要 SYSTEM) (或者，取得傾印檔後以 LSASS "
                    "剖析工具離線剖析)"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Lsass",
            },
        ],
    },
    "dumpsam": {
        "_src": {
            "verify": "c54b80f637c5",
            "exploit": "c16000f63855",
            "references": "419234086e56",
        },
        "verify": [
            {
                "intro": "確認該帳戶是本機系統管理員 (前提條件)，並確認主機的本機系統管理員密碼是否受管理且唯一。",
            },
            {
                "intro": "確認對主機的管理可及性 (唯讀標記，不進行傾印)「Pwn3d!」== 可傾印 SAM。",
            },
        ],
        "exploit": [
            {
                "intro": "遠端讀取 SAM + SYSTEM 登錄區並剖析本機雜湊。",
            },
            {
                "intro": "相同的遠端讀取，只使用 Kerberos 驗證。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: SAM And LSA Secrets",
            },
        ],
    },
    "executedcom": {
        "_src": {
            "verify": "5c8b91409483",
            "exploit": "cb5153521bfb",
            "references": "fc35d1e981ea",
        },
        "verify": [
            {
                "intro": (
                    "確認該帳戶是本機系統管理員 (前提條件)，並檢查目標上的 DCOM 啟動/啟用 "
                    "ACL。"
                ),
            },
            {
                "intro": (
                    "使用 DCOM Config UI 檢查 DCOM 預設值與個別 AppID 權限。Component Services "
                    "> Computers > My Computer > COM Security。"
                ),
            },
            {
                "intro": (
                    "以唯讀方式確認對目標的遠端程式碼執行可及性 (系統管理員標記)。「Pwn3d!」"
                    "== 可執行。"
                ),
            },
        ],
        "exploit": [
            {
                "intro": "透過目標上的 DCOM 物件執行命令 (需要系統管理員)",
            },
            {
                "intro": "透過 ShellWindows 物件進行相同的執行，並以 Kerberos 驗證。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: DCOM",
            },
        ],
    },
    "forcechangepassword": {
        "_src": {
            "verify": "34fe02e1ad93",
            "exploit": "9e28c48eac15",
            "references": "53971ac4e8f7",
        },
        "verify": [
            {
                "intro": (
                    "讀取 {target} 的 ACL，保留 User-Force-Change-Password 項目。{source} "
                    "若有 Allow 項目，就表示它能在不知道目前密碼的情況下設定新密碼。此檢查不會變更任何設定。"
                ),
            },
            {
                "intro": "以掃描帳戶讀取相同的項目。這是唯讀作業。",
            },
        ],
        "exploit": [
            {
                "intro": "為 {target} 設定新密碼。這會變更帳戶的實際密碼，因此請先與帳戶擁有者議定。",
            },
            {
                "intro": "透過 SAMR 進行相同的重設。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: ForceChangePassword",
            },
        ],
    },
    "genericall": {
        "_src": {
            "verify": "58556bbde54f",
            "references": "52bfad405ce3",
        },
        "verify": [
            {
                "intro": (
                    "讀取 {target} 的 ACL，保留 {source} 持有的項目。帶有 GenericAll 的 "
                    "Allow 項目就是此發現事項。"
                ),
            },
            {
                "intro": "以掃描帳戶讀取相同的項目。這是唯讀作業。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: DACL abuse",
            },
        ],
    },
    "genericwrite": {
        "_src": {
            "verify": "f0521eb3d5dd",
            "references": "52bfad405ce3",
        },
        "verify": [
            {
                "intro": (
                    "讀取 {target} 的 ACL，保留 {source} 持有的項目。帶有 GenericWrite，"
                    "或涵蓋所有屬性之 WriteProperty 的 Allow 項目，就是此發現事項。"
                ),
            },
            {
                "intro": "以掃描帳戶讀取相同的項目。這是唯讀作業。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: DACL abuse",
            },
        ],
    },
    "getchanges": {
        "_src": {
            "verify": "d3537aa33adb",
            "exploit": "5ab8c2c08226",
            "references": "05e911cfb376",
        },
        "verify": [
            {
                "intro": (
                    "讀取網域根物件的 ACL，列出每個被授予 Get-Changes 複寫權限的主體：只應出現網域控制站/DA/EA。"
                    "(GUID 1131f6aa-... = DS-Replication-Get-Changes)"
                ),
            },
            {
                "intro": "列舉誰對網域物件持有複寫權限 (唯讀 ACL 分析)",
            },
        ],
        "exploit": [
            {
                "intro": "以複寫權限複寫特定帳戶的秘密。",
            },
            {
                "intro": "改為複寫整個目錄，而非單一帳戶。",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Dcsync",
            },
        ],
    },
    "getchangesall": {
        "_src": {
            "verify": "84a1fad839aa",
            "exploit": "c234b99e1f0a",
            "references": "05e911cfb376",
        },
        "verify": [
            {
                "intro": (
                    "列出在網域根物件上被授予 Get-Changes-All 複寫權限的主體：只應出現網域控制站/DA/EA。"
                    "(GUID 1131f6ad-... = DS-Replication-Get-Changes-All)"
                ),
            },
            {
                "intro": "列舉誰對網域物件持有 Get-Changes-All 權限 (唯讀 ACL 分析)",
            },
        ],
        "exploit": [
            {
                "intro": "對目錄執行完整的 DCSync (兩項權限都存在)",
            },
            {
                "intro": "(只針對 krbtgt，取得 Golden Ticket 金鑰)",
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Dcsync",
            },
        ],
    },
    "getchangesinfilteredset": {
        "_src": {
            "verify": "762c2c95ef65",
            "exploit": "adb76841c751",
            "references": "05e911cfb376",
        },
        "verify": [
            {
                "intro": (
                    "列出誰在網域根物件上持有 Get-Changes-In-Filtered-Set 權限：只有網域控制站應該持有。"
                    "(GUID 89e95b76-... = DS-Replication-Get-Changes-In-Filtered-Set)"
                ),
            },
            {
                "intro": "唯讀分析 ACL，找出誰對網域物件持有篩選集複寫權限。",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "擁有所有複寫權限時，目錄傾印也能連同帳戶雜湊一起傳回篩選集屬性 (例如 "
                    "LAPS)。(LAPS 密碼屬性同樣暴露於這項複寫能力之下)"
                ),
            },
        ],
        "references": [
            {
                "title": "The Hacker Recipes: Dcsync",
            },
        ],
    },
}

ENTRY_FIELDS: dict[str, dict[str, Any]] = {
    "adcsesc1": {
        "_src": {
            "description": "642c7cca865f",
            "remediation_effort": "168d3d121f33",
        },
        "description": "註冊可被利用的範本，並以目標身分驗證",
        "remediation_effort": "在憑證範本上停用 CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT，或將註冊限制為特定的特殊權限安全性群組。",
    },
    "adcsesc10": {
        "_src": {
            "description": "55f69fa8b9ce",
            "remediation_effort": "ac83b3769bcd",
        },
        "description": "ADCS ESC10 權限提升路徑",
        "remediation_effort": (
            "在所有網域控制站上設定 StrongCertificateBindingEnforcement=2。移除登錄相容模式。"
            "可能會中斷舊版的憑證型驗證。"
        ),
    },
    "adcsesc11": {
        "_src": {
            "description": "3ea9544af36d",
            "remediation_effort": "9c8f93bfa418",
        },
        "description": "ADCS ESC11 權限提升路徑",
        "remediation_effort": (
            "在 CA 上設定 IF_ENFORCEENCRYPTICERTREQUEST 旗標，使其 RPC (ICPR) 註冊介面只接受加密的要求，"
            "然後重新啟動憑證服務。"
        ),
    },
    "adcsesc12": {
        "_src": {
            "description": "274218e3f3fe",
            "remediation_effort": "e46b39fe8bec",
        },
        "description": (
            "ADCS ESC12，CA 私密金鑰存放於 YubiHSM2，且其金鑰儲存提供者密碼以純文字儲存在 "
            "CA 主機上"
        ),
        "remediation_effort": (
            "將 CA 主機上 YubiHSM 登錄機碼的讀取權限限制為 SYSTEM，將 CA 主機的本機管理與互動式登入限制為"
            " PKI 系統管理員，並在縮減存取權後輪替 HSM 驗證金鑰。"
        ),
    },
    "adcsesc13": {
        "_src": {
            "description": "327d855d352d",
            "remediation_effort": "74ea4370e427",
        },
        "description": "ADCS ESC13 有效連結群組成員資格路徑",
        "remediation_effort": "從範本的發行原則移除 OID 群組連結，或限制註冊權限，以防止未經授權取得群組成員資格。",
    },
    "adcsesc14": {
        "_src": {
            "description": "4bc2c1c21527",
            "remediation_effort": "ce3f5e2fbd6d",
        },
        "description": "ADCS ESC14 權限提升路徑",
        "remediation_effort": "從 altSecurityIdentities 移除弱式明確憑證對應，並強制強式憑證繫結。",
    },
    "adcsesc15": {
        "_src": {
            "description": "32da892d300c",
            "remediation_effort": "d1b848bfa853",
        },
        "description": "ADCS ESC15 權限提升路徑",
        "remediation_effort": (
            "將憑證範本的結構描述版本升級為 v2 或更高，這會要求明確指定 EKU，並防止濫用結構描述 "
            "v1 進行驗證。"
        ),
    },
    "adcsesc16": {
        "_src": {
            "description": "2981f1b5de25",
            "remediation_effort": "ca3ade25c405",
        },
        "description": "ADCS ESC16 權限提升路徑",
        "remediation_effort": "在 CA 上重新啟用 szOID_NTDS_CA_SECURITY_EXT，並在網域控制站上強制強式憑證繫結。",
    },
    "adcsesc17": {
        "_src": {
            "description": "754442fb5c7a",
            "remediation_effort": "bfb98a8aada9",
        },
        "description": "ADCS ESC17 權限提升路徑",
        "remediation_effort": "限制伺服器驗證範本的註冊，並在非絕對必要時停用由註冊者提供的主體名稱。",
    },
    "adcsesc2": {
        "_src": {
            "description": "d15801f11558",
            "remediation_effort": "d4c6575f4bca",
        },
        "description": "ADCS ESC2 權限提升路徑",
        "remediation_effort": "從範本移除 Any Purpose EKU 或 CA 簽發權限。啟用 CA 憑證管理員簽發核准。",
    },
    "adcsesc3": {
        "_src": {
            "description": "ee2e57be2c1d",
            "remediation_effort": "f39ab76127b4",
        },
        "description": "使用註冊代理憑證要求模擬用的憑證",
        "remediation_effort": "從範本移除註冊代理權限，或將其限制為具備稽核與核准流程的專用註冊代理帳戶。",
    },
    "adcsesc4": {
        "_src": {
            "description": "756b12460c07",
            "remediation_effort": "0ed52fa36ce1",
        },
        "description": "修改範本權限/設定以加以濫用",
        "remediation_effort": (
            "從憑證範本 AD 物件上移除非特殊權限主體的 GenericWrite/WriteDACL/WriteOwner "
            "權限。"
        ),
    },
    "adcsesc5": {
        "_src": {
            "description": "e9e7447f9b34",
            "remediation_effort": "d76f16515d76",
        },
        "description": "ADCS ESC5 權限提升路徑",
        "remediation_effort": (
            "限制 AD 中 CA 物件與 PKI 容器的 ACL 權限。移除非特殊權限主體對 CA "
            "設定物件的寫入權限。"
        ),
    },
    "adcsesc6": {
        "_src": {
            "description": "426bfc6d6962",
            "remediation_effort": "a4428b0ac793",
        },
        "description": "ADCS ESC6 權限提升路徑",
        "remediation_effort": (
            "透過 certutil 從 CA 移除 EDITF_ATTRIBUTESUBJECTALTNAME2 旗標。需要重新啟動 "
            "CA 服務並進行測試。可能會中斷使用此旗標的應用程式。"
        ),
    },
    "adcsesc7": {
        "_src": {
            "description": "2cda513f57e7",
            "remediation_effort": "d6d0d146dfe9",
        },
        "description": "ADCS ESC7 權限提升路徑",
        "remediation_effort": (
            "從非特殊權限主體移除 ManageCA 或 ManageCertificates 權限。稽核 CA "
            "憑證管理員與管理員角色的指派。"
        ),
    },
    "adcsesc8": {
        "_src": {
            "description": "4e7d94da8e8a",
            "remediation_effort": "57d5e4850338",
        },
        "description": "ADCS ESC8 權限提升路徑",
        "remediation_effort": (
            "在所有 CA 網頁註冊端點上強制 HTTPS。在 IIS 上啟用驗證擴充保護 (EPA)。"
            "停用 HTTP 註冊。可能需要重新設定 IIS 與 CA。"
        ),
    },
    "adcsesc9": {
        "_src": {
            "description": "d58890109c0d",
            "remediation_effort": "98865ab83609",
        },
        "description": "ADCS ESC9 權限提升路徑",
        "remediation_effort": (
            "部署 KB5014754，並在所有網域控制站上設定 StrongCertificateBindingEnforcement=2。"
            "限制 UPN 屬性的寫入權限。在完全強制之前需要徹底測試。"
        ),
    },
    "addkeycredentiallink": {
        "_src": {
            "description": "d36d6258446d",
            "remediation_effort": "06e49f6b4269",
        },
        "description": "寫入 msDS-KeyCredentialLink 以新增 Shadow Credentials",
        "remediation_effort": (
            "移除非特殊權限主體對 msDS-KeyCredentialLink 屬性的寫入權限。可防止 "
            "Shadow Credentials / PKINIT 濫用。"
        ),
    },
    "addmember": {
        "_src": {
            "description": "2c28bace19b0",
            "remediation_effort": "c0c8f08d4e85",
        },
        "description": "將任意成員加入目標群組",
        "remediation_effort": "移除非特殊權限主體在目標群組上的 AddMember 權限。監控特殊權限群組的成員資格變更。",
    },
    "addself": {
        "_src": {
            "description": "f2822e2b32d0",
            "remediation_effort": "2b7ed3a69aad",
        },
        "description": "在寬鬆的 ACL 下自行加入受控制的群組",
        "remediation_effort": "移除非特殊權限主體在目標群組上的 Self-Membership 權限。",
    },
    "adminto": {
        "_src": {
            "description": "a510a02bba56",
            "remediation_effort": "3727c09c8543",
        },
        "description": "從某個主體到主機的管理存取",
        "remediation_effort": (
            "移除非特殊權限帳戶在目標電腦上的本機系統管理員權限。部署 LAPS 管理本機系統管理員密碼。"
            "實施分層存取模型 (以 PAW 執行管理工作)。"
        ),
    },
    "allextendedrights": {
        "_src": {
            "description": "14d458cec66c",
            "remediation_effort": "6cc437690701",
        },
        "description": "對目錄物件的廣泛延伸權限",
        "remediation_effort": "稽核並移除非特殊權限主體的 AllExtendedRights 授權。只改以特定的延伸權限委派取代。",
    },
    "allowedtoact": {
        "_src": {
            "description": "ece5aecb1e2f",
            "remediation_effort": "0f656a915110",
        },
        "description": "以資源為基礎的限制委派攻擊路徑",
        "remediation_effort": (
            "移除或清除目標電腦物件上的 msDS-AllowedToActOnBehalfOfOtherIdentity "
            "屬性。限制此屬性的寫入權限。"
        ),
    },
    "allowedtodelegate": {
        "_src": {
            "description": "89ab70e94319",
            "remediation_effort": "2cbd872347bd",
        },
        "description": "濫用 AllowedToDelegate 路徑，對委派的服務模擬使用者",
        "remediation_effort": (
            "稽核 msDS-AllowedToDelegateTo 並移除不必要的委派 SPN。將通訊協定轉換 "
            "(TrustedToAuthForDelegation) 限制於需要它的服務。將特殊權限與敏感帳戶標記為「Account "
            "is sensitive and cannot be delegated」。"
        ),
    },
    "asreproasting": {
        "_src": {
            "description": "bfa8da742d2b",
            "remediation_effort": "9f1ef6ad1395",
        },
        "description": "離線破解未啟用預先驗證之使用者的 AS-REP 資料",
        "remediation_effort": "在所有帳戶上啟用 Kerberos 預先驗證 (不得設定 UF_DONT_REQUIRE_PREAUTH)。",
    },
    "backupoperatorescalation": {
        "_src": {
            "description": "93b002ecd178",
            "remediation_effort": "90b61b024afa",
        },
        "description": "透過 Backup Operators 入侵網域：遠端擷取登錄區 → 網域控制站電腦帳戶雜湊",
        "remediation_effort": "移除 Backup Operators 中不必要的成員資格，並限制備份權限。",
    },
    "blankpassword": {
        "_src": {
            "description": "2cad95c1c101",
            "remediation_effort": "abb6fef50dba",
        },
        "description": "空白密碼入口管道",
        "remediation_effort": "停用所有網域帳戶的空白密碼，並在佈建與帳戶檢查期間強制驗證密碼原則。",
    },
    "canpsremote": {
        "_src": {
            "description": "3fd0f9ff1dca",
            "remediation_effort": "7755e32cccc0",
        },
        "description": "透過 WinRM/PowerShell 遠端執行命令的能力",
        "remediation_effort": (
            "從目標主機的 Remote Management Users 群組中移除該主體。透過 GPO 與防火牆規則限制 "
            "WinRM 存取。"
        ),
    },
    "canrdp": {
        "_src": {
            "description": "416f6739955e",
            "remediation_effort": "1582d181d737",
        },
        "description": "透過 RDP 互動式登入的能力",
        "remediation_effort": (
            "從目標主機的 Remote Desktop Users 群組中移除該主體。透過 GPO 與防火牆規則限制 "
            "RDP 存取。"
        ),
    },
    "certighost": {
        "_src": {
            "description": "ea425a92871f",
            "remediation_effort": "57debd0d08ba",
        },
        "description": (
            "Certighost (CVE-2026-54121)：憑證授權單位的 chase fallback 信任由要求者提供的網域控制站，"
            "讓一般使用者能取得以網域控制站身分驗證的憑證"
        ),
        "remediation_effort": (
            "在憑證授權單位主機上套用 2026 年 7 月的更新，並清除 EDITF_ENABLECHASECLIENTDC "
            "原則旗標以停用 chase fallback，然後重新啟動 CA 服務。"
        ),
    },
    "coerceandrelayntlmtoadcs": {
        "_src": {
            "description": "569c371fd8c0",
            "remediation_effort": "41581f01090a",
        },
        "description": "強制 NTLM 驗證並將其中繼至 ADCS 端點",
        "remediation_effort": (
            "在所有 ADCS HTTP 端點上啟用 EPA。強制 HTTPS。在防火牆上封鎖強制驗證技術 "
            "(停用網域控制站上有弱點的 RPC 服務)。"
        ),
    },
    "computerpre2k": {
        "_src": {
            "description": "d925529aa5b0",
            "remediation_effort": "194c73ca6856",
        },
        "description": "Pre2k 電腦帳戶密碼入口管道",
        "remediation_effort": (
            "輪替電腦帳戶密碼、移除舊版 Windows 2000 之前樣式的秘密，並檢查電腦帳戶佈建流程中是否有以主機"
            "名稱為基礎的可預測密碼。"
        ),
    },
    "crackntlmv1": {
        "_src": {
            "description": "866b35d5dd7e",
            "remediation_effort": "9f96ce59edcf",
        },
        "description": (
            "NTLMv1 離線破解：網域使用者強制受害電腦進行驗證，擷取其 NTLMv1 回應，"
            "並在離線環境中破解以取得受害者的電腦帳戶 NT 雜湊。這是最普遍適用的 "
            "NTLMv1 攻擊管道，不受中繼可行性、LDAP 簽署、通道繫結、ADCS 或網域控制站數量影響。"
        ),
        "remediation_effort": (
            "透過 GPO 停用 NTLMv1 (LmCompatibilityLevel ≥ 3)，並移除強制驗證管道。"
            "與中繼攻擊管道不同，LDAP 簽署與通道繫結「無法」緩解此問題。只有停用 "
            "NTLMv1 本身才能關閉它 (破解是在離線環境進行)。"
        ),
    },
    "crossorgtgtdelegation": {
        "_src": {
            "description": "efaae783723e",
            "remediation_effort": "99989eb76ff0",
        },
        "description": (
            "濫用跨組織 Kerberos TGT 委派，跨越樹系信任提升權限至信任樹系：來自信任樹系的可轉寄票證授權票"
            "證被委派跨越信任邊界，可從已遭入侵的受信任樹系加以擷取"
        ),
        "remediation_effort": (
            "除非有文件記錄的應用程式明確需要跨樹系委派，否則停用樹系信任上的 TGT "
            "委派，使票證授權票證不再跨樹系邊界轉寄。使用 RSAT ActiveDirectory "
            "模組 (Get-ADTrust) 確認信任的委派狀態；若確實需要跨邊界委派，請移轉至限定於特定服務的限制委派"
            "或以資源為基礎的限制委派。將兩個樹系的網域控制站與 Tier 0 帳戶加入 "
            "Protected Users 群組，使其票證無論信任設定為何都無法轉寄。"
        ),
    },
    "dcsync": {
        "_src": {
            "description": "71d90ec98662",
            "remediation_effort": "c149145be8d6",
        },
        "description": "從網域控制站遠端複寫 AD 秘密",
        "remediation_effort": (
            "從網域控制站以及內建的 Administrators、Domain Admins 與 Enterprise "
            "Admins 群組以外的每個主體，移除網域命名內容物件上的 GetChanges (DS-Replication-Get-Changes) "
            "與 GetChangesAll (DS-Replication-Get-Changes-All) 權限。"
        ),
    },
    "dfscoerce": {
        "_src": {
            "description": "ff082957a4ac",
            "remediation_effort": "0582979d19b0",
        },
        "description": "透過 DFS 端點行為強制電腦驗證",
        "remediation_effort": (
            "透過防火牆封鎖對網域控制站的 MS-DFSNM RPC 呼叫。在目標服務 (LDAP、"
            "ADCS) 上啟用 EPA 以防止中繼。套用可用的 DFS-R 強制驗證修補程式。"
        ),
    },
    "dnsadminabuse": {
        "_src": {
            "description": "d5608dd85a2f",
            "remediation_effort": "e71cfd906b2c",
        },
        "description": "透過濫用 DNSAdmins 可能造成網域入侵的路徑",
        "remediation_effort": "移除不必要的 DNSAdmins 成員資格，並強化 DNS 管理工作流程。",
    },
    "domainpassreuse": {
        "_src": {
            "description": "ba89f7e60959",
            "remediation_effort": "b3abbb4f1ef3",
        },
        "description": "透過叢集化的共用秘密資料重複使用網域帳戶認證的轉移路徑",
        "remediation_effort": "強制每個網域使用者使用唯一的隨機密碼，並輪替重複使用叢集中的所有帳戶。",
    },
    "domainpassreusesource": {
        "_src": {
            "description": "d91c3443209c",
            "remediation_effort": "7fbd333a4344",
        },
        "description": "網域使用者之間重複使用密碼/雜湊的來源主體",
        "remediation_effort": "消除網域帳戶之間的密碼重複使用，並強制每個身分識別使用唯一的秘密。",
    },
    "dumpdpapi": {
        "_src": {
            "description": "3f3854d79c39",
            "remediation_effort": "5ffa768ac078",
        },
        "description": "從受 DPAPI 保護的資料中擷取認證",
        "remediation_effort": (
            "移除不必要的本機系統管理員存取。盡量減少在伺服器上使用受 DPAPI 保護的認證。"
            "啟用以 EDR 為基礎的 DPAPI 濫用偵測。"
        ),
    },
    "dumplsa": {
        "_src": {
            "description": "e9500824c8aa",
            "remediation_effort": "53e808e80492",
        },
        "description": "從 LSA 秘密中擷取認證",
        "remediation_effort": (
            "限制對主機的本機系統管理員 / SYSTEM 存取：LSA 秘密位於 HKLM\\SECURITY "
            "登錄區中，因此任何 SYSTEM 層級的主體都能讀取，而 RunAsPPL/LSA 保護在此「不」"
            "適用 (它保護的是 LSASS 處理程序記憶體，而非登錄)。降低所儲存內容的價值："
            "以 gMSA 取代特殊權限服務帳戶、降低快取登入數 (CachedLogonsCount)，"
            "並在懷疑遭入侵後輪替電腦/服務/krbtgt 秘密；在不需要之處停用 Remote "
            "Registry。讀取本身無法完全防止，因此偵測至關緊要：稽核 HKLM\\SECURITY "
            "的 reg save/export，以及對 HKLM\\SECURITY\\Policy\\Secrets 的物件存取，"
            "並部署 EDR 認證傾印偵測。"
        ),
    },
    "dumplsass": {
        "_src": {
            "description": "0caaa0b97c18",
            "remediation_effort": "6cf652bb5460",
        },
        "description": "從 LSASS 記憶體擷取認證",
        "remediation_effort": (
            "啟用 Credential Guard。啟用 LSA 保護 (RunAsPPL)。部署具備 LSASS 傾印偵測與封鎖能力的 "
            "EDR。"
        ),
    },
    "dumpsam": {
        "_src": {
            "description": "424ca9b625e1",
            "remediation_effort": "096047c65c85",
        },
        "description": "從 SAM 資料庫擷取本機帳戶雜湊",
        "remediation_effort": (
            "防止本機帳戶雜湊在主機之間被重複使用：以 Windows LAPS 強制使用唯一的本機系統管理員密碼，"
            "使取得的雜湊只能開啟一台電腦，並設定 UAC 遠端限制原則 (LocalAccountTokenFilterPolicy "
            "維持預設值)，使本機帳戶完全無法遠端驗證。停用或重新命名未使用的本機帳戶，"
            "並在不需要時讓內建 Administrator 維持停用。讀取本身無法在 SYSTEM 工作階段中完全防止，"
            "因此請限制本機系統管理員權限、在不需要之處停用 Remote Registry，並稽核對 "
            "SAM 與 SYSTEM 登錄區的物件存取。"
        ),
    },
    "executedcom": {
        "_src": {
            "description": "d567307f4d0c",
            "remediation_effort": "5e207527b690",
        },
        "description": "透過 DCOM 遠端執行命令的能力",
        "remediation_effort": (
            "透過 DCOMCNFG 或目標主機上的登錄 ACL 強化，移除非特殊權限主體的 DCOM "
            "權限。"
        ),
    },
    "extractrodckrbtgtsecret": {
        "_src": {
            "description": "f0fd16c90279",
            "remediation_effort": "1fa735163bc1",
        },
        "description": "從遭入侵的 RODC 擷取該 RODC 專屬的 krbtgt 秘密",
        "remediation_effort": "防止未經授權存取 RODC 主機，並密切監控 RODC 記憶體/LSA 擷取活動。",
    },
    "forcechangepassword": {
        "_src": {
            "description": "81470941db57",
            "remediation_effort": "f324c9aed3b8",
        },
        "description": "在不需目前密碼的情況下重設目標帳戶密碼",
        "remediation_effort": (
            "從目標使用者的 ACL 中移除非特殊權限主體的 ForceChangePassword (User-Force-Change-Password "
            "延伸權限)。"
        ),
    },
    "forgerodcgoldenticket": {
        "_src": {
            "description": "3c9f03aff5cc",
            "remediation_effort": "d4f73b25d2a3",
        },
        "description": "以取得的 RODC 專屬 krbtgt 資料偽造可重複使用的 RODC Golden Ticket",
        "remediation_effort": "輪替受影響的 RODC 專屬 krbtgt 資料，並調查未經授權的 Kerberos 票證建立。",
    },
    "fullcontrolshare": {
        "_src": {
            "description": "194ab82418d5",
            "remediation_effort": "7c0a63139504",
        },
        "description": "主體對網路 SMB 共用資料夾擁有完全控制",
        "remediation_effort": (
            "移除非系統管理員帳戶的 FullControl 共用權限。套用最小權限的共用 ACL，"
            "並以事件識別碼 5140/5145 加以稽核。"
        ),
    },
    "genericall": {
        "_src": {
            "description": "87a9997591d7",
            "remediation_effort": "d1c6da9b9e39",
        },
        "description": "對目標主體/物件的完整物件控制",
        "remediation_effort": (
            "對於各路徑修補步驟與受影響資產附錄中列出的每個受影響物件，移除權限過大的 "
            "GenericAll ACE。以 `Get-Acl` 或 `dsacls` 讀取物件的 ACL，找出有問題主體的完全控制項目並將其移"
            "除。若該主體確實需要委派權限，請透過委派控制精靈或範圍狹窄的 ACE，"
            "只授回委派所需的特定且限定範圍的權限，絕不授予完全控制。定期稽核高價值物件的 "
            "ACL，避免不必要的完全控制授權再次出現。各發現事項確切的物件辨別名稱與要移除的主體，"
            "載於各路徑的修補步驟中。"
        ),
    },
    "genericwrite": {
        "_src": {
            "description": "7d0f7d1fff9e",
            "remediation_effort": "5deaaeb7b442",
        },
        "description": "對目標物件屬性的寫入權限",
        "remediation_effort": (
            "對於各路徑修補步驟與受影響資產附錄中列出的每個受影響物件，移除權限過大的 "
            "GenericWrite ACE。以 `Get-Acl` 或 `dsacls` 讀取物件的 ACL，找出有問題主體的寫入項目並將其移除"
            "。若該主體確實需要寫入，請以限定範圍的屬性寫入 ACE，只授回委派所需的特定屬性，"
            "而非對整個物件的寫入權限。有三個屬性各自就能交出帳戶：msDS-KeyCredentialLink、"
            "servicePrincipalName 與 msDS-AllowedToActOnBehalfOfOtherIdentity。"
            "請在移除 ACE 之前清除這三個屬性中已寫入的任何值，否則接管在修補後仍然有效。"
            "各發現事項確切的物件辨別名稱與要移除的主體，載於各路徑的修補步驟中。"
        ),
    },
    "getchanges": {
        "_src": {
            "description": "5e820c028d88",
            "remediation_effort": "3be3e29143f6",
        },
        "description": "部分的複寫權限；與 GetChangesAll 結合後即可執行 DCSync",
        "remediation_effort": "從網域物件上的非網域控制站帳戶移除 DS-Replication-Get-Changes 權限。",
    },
    "getchangesall": {
        "_src": {
            "description": "796e79783207",
            "remediation_effort": "85f663aec47f",
        },
        "description": "延伸的複寫權限；與 GetChanges 結合後即可執行 DCSync",
        "remediation_effort": (
            "從網域物件上的非網域控制站帳戶移除 DS-Replication-Get-Changes-All 權限。"
        ),
    },
    "getchangesinfilteredset": {
        "_src": {
            "description": "3b7d89fbbe00",
            "remediation_effort": "f54a3986520f",
        },
        "description": "對篩選屬性集資料的複寫權限",
        "remediation_effort": (
            "從網域物件上的非網域控制站帳戶移除 DS-Replication-Get-Changes-In-Filtered-Set "
            "權限。"
        ),
    },
}
