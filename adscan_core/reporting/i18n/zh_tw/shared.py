"""Traditional Chinese (zh-TW) messages: shared report copy: labels and sentences more than one document prints (adscan_core and the label SSOTs).

Keys are the English source text (``adscan_core.reporting.i18n.runtime``). Written
against ``glossary_zh_tw`` and the zh-TW style rules; pending native review until
``adscan_core.reporting.i18n.review`` records the sign-off. Chinese has one plural
form, so a plural entry carries ``other`` only.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    # ── adscan_core/reporting/gpo_reach_presentation.py ───────────────────────
    "%(gpo)s applies to %(n)s computer": {"other": "%(gpo)s 套用於 %(n)s 台電腦"},
    "%(n)s domain controller": {"other": "%(n)s 台網域控制站"},
    "%(n)s server": {"other": "%(n)s 台伺服器"},
    "%(n)s workstation": {"other": "%(n)s 台工作站"},
    "%(first)s and %(n)s more": "%(first)s 及另外 %(n)s 處",
    "an unknown location": "未知位置",
    "%(head)s (%(breakdown)s), linked at %(som)s; this route shows one of "
    "them, %(target)s.": "%(head)s（%(breakdown)s），連結於 %(som)s；此路徑顯示其中一台，即 %(target)s。",
    "%(gpo)s applies to one computer, %(target)s, linked at %(som)s.": (
        "%(gpo)s 僅套用於一台電腦，即 %(target)s，連結於 %(som)s。"
    ),
    "The Group Policy object applies to %(n)s computer": {
        "other": "此群組原則物件套用於 %(n)s 台電腦"
    },
    "%(head)s (%(breakdown)s), linked at %(som)s.": "%(head)s（%(breakdown)s），連結於 %(som)s。",
    # ── adscan_core/reporting/arrival_class.py ────────────────────────────────
    "Membership of the domain's built-in Administrators group, through a "
    "writable Group Policy object that applies to a domain controller": (
        "透過套用於網域控制站的可寫入群組原則物件，取得網域內建 Administrators 群組的成員資格"
    ),
    "Relay of a domain controller's NTLMv1 authentication into "
    "resource-based delegation, which yields a service ticket as that "
    "domain controller's own account": (
        "將網域控制站的 NTLMv1 驗證中繼為以資源為基礎的委派，進而以該網域控制站本身的帳戶取得服務票證"
    ),
    # ── adscan_core/reporting/route_step_actor.py ─────────────────────────────
    "Run as {principal}, the account the operator chose to impersonate "
    "(the default for this target was {default}).": (
        "以 {principal} 執行，此為操作人員選擇模擬的帳戶（此目標的預設帳戶為 {default}）。"
    ),
    "Run as {principal}, the account the step impersonated.": "以 {principal} 執行，此為該步驟所模擬的帳戶。",
    "Run as {principal}, an account ADscan created for this step and "
    "removed at the end of the route.": (
        "以 {principal} 執行，此為 ADscan 為該步驟建立、並於路徑結束時移除的帳戶。"
    ),
    "Run as {principal}.": "以 {principal} 執行。",
    "ADscan first ran this step as {first}; that sign-in was refused.": "ADscan 先以 {first} 執行此步驟，該次登入遭拒。",
    "ADscan ran this step as {first}, whose sign-in was refused, and then as {second}, a credential it obtained through another route. Neither attempt completed.": (
        "ADscan 先以 {first} 執行此步驟，該次登入遭拒，接著以 {second}（透過另一條路徑取得的認證）再執行一次。兩次嘗試均未完成。"
    ),
    "Run as {principal}, a credential ADscan obtained through another route (from {origin_source} to {origin_target}).": (
        "以 {principal} 執行，此為 ADscan 透過另一條路徑（從 {origin_source} 到 {origin_target}）取得的認證。"
    ),
    "Run as {principal}, a credential ADscan obtained through another route.": "以 {principal} 執行，此為 ADscan 透過另一條路徑取得的認證。",
    "Proven on another route (from {origin_source} to {origin_target}); not run again on this route.": (
        "已在另一條路徑（從 {origin_source} 到 {origin_target}）證實，本路徑未再次執行。"
    ),
    "Proven on another route; not run again on this route.": "已在另一條路徑證實，本路徑未再次執行。",
    "Proven on Path {path} (from {origin_source} to {origin_target}); not run again on this route.": (
        "已在路徑 {path}（從 {origin_source} 到 {origin_target}）證實，本路徑未再次執行。"
    ),
    "Proven on Path {path}; not run again on this route.": "已在路徑 {path} 證實，本路徑未再次執行。",
    # ── adscan_core/reporting/attack_step_reason_codes.py ─────────────────────
    "The delegation is in place, but no account could be impersonated "
    "through it in this run. The target's own account and every Domain "
    "Admin are protected, marked as sensitive, or were refused a logon there.": (
        "委派設定確實存在，但本次執行無法透過它模擬任何帳戶。目標本身的帳戶與所有 Domain Admins "
        "成員皆受保護、標示為敏感帳戶，或在該處遭拒絕登入。"
    ),
    # ── adscan_core/reporting/affected_asset_roles.py ─────────────────────────
    "A built-in identity that covers many accounts": "涵蓋大量帳戶的內建身分識別",
    "Accounts and groups that can carry out this attack step today.": "目前可執行此攻擊步驟的帳戶與群組。",
    "Affected assets": "受影響資產",
    "Any account that can sign in to the domain": "任何可登入網域的帳戶",
    "Every account in the domain": "網域中的所有帳戶",
    "Every computer account in the domain": "網域中的所有電腦帳戶",
    "Every identity the domain recognises": "網域可辨識的所有身分識別",
    "Every user account in the domain": "網域中的所有使用者帳戶",
    "No credential needed": "不需要任何認證",
    "The misconfigured object the fix is applied to.": "需套用修補的設定錯誤物件。",
    "What an attacker controls or impersonates once the step succeeds.": "步驟成功後，攻擊者所控制或冒用的身分或物件。",
    "What it exposes": "暴露的內容",
    "Where the weakness lives": "弱點所在位置",
    "Who can exploit it": "可利用者",
    "affected account status\x04attempted": "已嘗試",
    "affected account status\x04authenticated": "已驗證身分",
    "affected account status\x04cracked": "已破解",
    "affected account status\x04exposed": "已暴露",
    "affected account status\x04not cracked": "未破解",
    "affected account status\x04recovered another way": "已透過其他方式還原",
    "affected account status\x04tested in part": "僅部分測試",
    "affected account status\x04unproven": "未證實",
    "asset role\x04AS-REP roastable account": "可遭 AS-REP roasting 的帳戶",
    "asset role\x04Affected domain": "受影響網域",
    "asset role\x04Allowed to impersonate": "可冒用的身分",
    "asset role\x04At risk": "有風險",
    "asset role\x04CA host": "CA 主機",
    "asset role\x04Can enroll": "可註冊",
    "asset role\x04Certification authority": "憑證授權單位",
    "asset role\x04Child domain": "子網域",
    "asset role\x04Coercible host": "可遭強制驗證的主機",
    "asset role\x04Controlled object": "受控制的物件",
    "asset role\x04Cracked machine account": "已破解的電腦帳戶",
    "asset role\x04Authentication captured": "已擷取驗證",
    "asset role\x04Decommissioned CA": "已停用的 CA",
    "asset role\x04Delegating account": "委派帳戶",
    "asset role\x04Delegating host": "委派主機",
    "asset role\x04Forest root domain": "樹系根網域",
    "asset role\x04Holds the right": "持有權限者",
    "asset role\x04Relay target": "中繼目標",
    "asset role\x04Roastable account": "可遭 roasting 的帳戶",
    "asset role\x04Session host": "工作階段主機",
    "asset role\x04Host or instance reached": "可存取的主機或執行個體",
    "asset role\x04Signed-in account": "已登入的帳戶",
    "asset role\x04Target service": "目標服務",
    "asset role\x04Vulnerable host": "有弱點的主機",
    "asset role\x04Vulnerable template": "有弱點的範本",
    # ── adscan_core/reporting/route_execution_gap.py ──────────────────────────
    "Step {n} ran and did not complete.": "步驟 {n} 已執行但未完成。",
    "Step {n} did not run.": "步驟 {n} 未執行。",
    "Every step of this route ran, but its last step was confirmed with a credential ADscan obtained through another route, so the route is not counted as validated end to end.": (
        "此路徑的每個步驟都已執行，但最後一個步驟是以 ADscan 透過另一條路徑取得的認證確認的，因此此路徑不計為已完整驗證。"
    ),
    "Every step of this route ran, but step {n} was confirmed with a credential ADscan obtained through another route, so the route is not counted as validated end to end.": (
        "此路徑的每個步驟都已執行，但步驟 {n} 是以 ADscan 透過另一條路徑取得的認證確認的，因此此路徑不計為已完整驗證。"
    ),
    "ADscan continued the route from there with the credential it already held.": "ADscan 以其已持有的認證，從該處繼續此路徑。",
    "The proven steps after it used access ADscan obtained through another route.": "其後已證實的步驟，使用的是 ADscan 透過另一條路徑取得的存取權。",
    # ── adscan_core/reporting/attack_path_execution_events.py ─────────────────
    "Not executed: your scan policy excludes it.": "未執行：您的掃描原則將其排除。",
    "Not needed, the account's credential was already held": "不需要，已持有該帳戶的認證",
    # ── adscan_core/reporting/assessment_progress.py ──────────────────────────
    "progress bucket\x04Accepted or dismissed by your team": "已由貴單位接受或排除",
    "progress bucket\x04Closed and verified": "已關閉並經驗證",
    "progress bucket\x04New": "新增",
    "progress bucket\x04Not re-checked in this assessment": "本次評估未重新檢查",
    "progress bucket\x04Still open": "仍開啟",
    "route evidence\x04attempted, not completed": "已嘗試，未完成",
    "route evidence\x04closed by configuration": "已由設定關閉",
    "route evidence\x04executed end to end": "已完整執行",
    "route evidence\x04mapped, not executed": "已對應，未執行",
    "route evidence\x04not executed for safety": "基於安全未執行",
    "route evidence\x04proven in part": "部分證實",
    # ── adscan_core/reporting/command_principal.py ────────────────────────────
    "A Domain Admin account": "Domain Admin 帳戶",
    "An account that holds the right this finding describes": "持有此發現事項所述權限的帳戶",
    "An account with local administrator rights on the target host": "在目標主機上具有本機系統管理員權限的帳戶",
    "An account with local administrator rights on {host}": "在 {host} 上具有本機系統管理員權限的帳戶",
    "Any domain account": "任何網域帳戶",
    # ── adscan_internal/services/report_design/terminal.py ────────────────────
    "ADscan keeps secrets out of these commands on purpose, so type {secrets} yourself.": "ADscan 刻意不在這些命令中放入機密資訊，請自行輸入 {secrets}。",
    "Fill in {tokens} before running it.": "執行前請先填入 {tokens}。",
    "SQL Server query": "SQL Server 查詢",
    "list conjunction\x04and": "及",
    "{platform} command": "{platform} 命令",
    # ── adscan_core/reporting/constrained_delegation.py (variant labels) ──────
    "Delegation variant": "委派類型",
    "With protocol transition": "具備通訊協定轉換",
    "Kerberos only, no protocol transition": "僅限 Kerberos，無通訊協定轉換",
    "Protocol transition not recorded": "未記錄通訊協定轉換",
    "And %(n)s more computer, counted above and not listed.": {"other": "另有 %(n)s 台電腦已計入上方數字，但未列出。"},
}
