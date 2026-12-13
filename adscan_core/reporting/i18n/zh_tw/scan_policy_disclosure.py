"""Traditional Chinese (zh-TW) messages: the scan-policy disclosure, the not-run step chips and the
stopped-step labels.

Keys are the English source text (``adscan_core.reporting.i18n.runtime``). Translated by hand
from the English (the writer does not draft zh-TW), against ``glossary_zh_tw`` and the zh-TW
style rules; pending native review until ``adscan_core.reporting.i18n.review`` records the
sign-off. Chinese has one plural form, so a plural entry carries ``other`` only.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    # ── The decisions an operator took about attack steps ──
    "Attack steps an operator decision kept from running": "因操作人員的決定而未執行的攻擊步驟",
    "{n} attack step was not executed because the operator chose to run no further route.": {
        "other": "{n} 個攻擊步驟未執行，因為操作人員選擇不再執行任何路徑。"
    },
    "{n} attack step was not executed because the operator declined it.": {
        "other": "{n} 個攻擊步驟未執行，因為操作人員拒絕執行。"
    },
    "{n} attack step was not executed and awaits approval: its question got no answer.": {
        "other": "{n} 個攻擊步驟未執行，正在等待核准：其詢問未獲回覆。"
    },
    "Attack step": "攻擊步驟",
    "From": "來源",
    "To": "目標",
    "Why it did not run": "未執行原因",
    # ── Not-run step chips and the route unlock sentences ──
    "Mapped, awaiting approval: no operator was present to decide.": "已對應，待核准：沒有操作人員可以決定。",
    "Not executed: the operator chose not to run it.": "未執行：操作人員選擇不執行。",
    "Not executed: the operator chose not to run it ({detail}).": "未執行：操作人員選擇不執行（{detail}）。",
    "by {who}": "由 {who}",
    "Not executed: depends on a step awaiting approval.": "未執行：取決於一個待核准的步驟。",
    "Not executed: depends on a step the operator chose not to run.": "未執行：取決於一個操作人員選擇不執行的步驟。",
    "Not executed: depends on a step your scan policy excludes.": "未執行：取決於一個您的掃描原則排除的步驟。",
    "Not executed: depends on an earlier step that did not complete.": "未執行：取決於一個未完成的先前步驟。",
    "Mapped, awaiting approval: it was not put to an operator in this run.": "已對應，待核准：此次執行未提交給操作人員。",
    "Mapped, not executed in this assessment.": "已對應，此次評估未執行。",
    "Mapped, awaiting approval: {cause}.": "已對應，待核准：{cause}。",
    "Enabling {checks} in the scan policy would let ADscan prove this route.": (
        "在掃描原則中啟用 {checks}，ADscan 即可證實此路徑。"
    ),
    (
        "A cleanup account able to undo the change of {checks}, or a scan policy that lists such "
        "changes for manual cleanup, would let ADscan prove this route."
    ): (
        "若有可復原 {checks} 所做變更的清理帳戶，或有將此類變更列為手動清理的掃描原則，ADscan 即可證實此路徑。"
    ),
    # ── The scan-policy coverage block ──
    "The policy leaves each attack step to an operator, and this run had none, so ADscan mapped the attack steps and executed none of them.": (
        "此原則將每個攻擊步驟交由操作人員決定，而此次執行沒有操作人員，因此 ADscan 僅對應攻擊步驟，未執行任何步驟。"
    ),
    "The policy ran unattended, so ADscan executed the enabled attack steps it reached without asking.": (
        "此原則以無人值守方式執行，因此 ADscan 未經詢問即執行了所到達的已啟用攻擊步驟。"
    ),
    "An operator decided each attack step during the scan.": "掃描期間由操作人員決定每個攻擊步驟。",
    "Not assessed, excluded by the policy": "未評估，已由原則排除",
    "Not checked, excluded by the policy": "未檢查，已由原則排除",
    "Not collected, excluded by the policy": "未收集，已由原則排除",
    "excluded check reason\x04Excluded by the policy": "已由原則排除",
    "Not run because {check} is excluded": "因 {check} 已排除而未執行",
    "set in the scan configuration": "於掃描設定中設定",
    "set by the operator for this workspace": "由操作人員為此工作區設定",
    "saved with this workspace": "隨此工作區儲存",
    "applied because the saved policy file could not be read": "因無法讀取已儲存的原則檔案而套用",
    "Attack steps": "攻擊步驟",
    "Vulnerabilities": "弱點",
    "Discovery & Collection": "探索與收集",
    "Unauthenticated Access": "未經驗證的存取",
    "Exposed Credentials": "暴露的認證",
    "Password Guessing & Reuse": "密碼猜測與重複使用",
    "Kerberos Roasting": "Kerberos Roasting",
    "ACL & Object Control": "ACL 與物件控制",
    "Password Changes": "密碼變更",
    "Delegation & Trusts": "委派與信任",
    "AD Certificate Services": "AD 憑證服務",
    "Coercion, Poisoning & NTLM Relay": "強制驗證、毒化與 NTLM 中繼",
    "Lateral Movement & Remote Execution": "橫向移動與遠端執行",
    "Credential Dumping & Secret Reads": "認證傾印與機密讀取",
    "Privileged Groups & Tier 0": "特殊權限群組與 Tier 0",
    "SQL Server": "SQL Server",
    "Known Vulnerabilities": "已知弱點",
    "Authentication & Protocol Hardening": "驗證與通訊協定強化",
    "Account & Asset Hygiene": "帳戶與資產衛生",
    "Connection Posture Probes": "連線態勢探測",
    "Checks Run With Each Credential Obtained": "以每個取得的認證執行的檢查",
    "Full validation, the default policy. Every check ADscan can run was enabled.": (
        "Full validation，預設原則。ADscan 可執行的所有檢查皆已啟用。"
    ),
    "This assessment ran under the default policy, Full validation, which enables every check ADscan can run.": (
        "此次評估以預設原則 Full validation 執行，該原則會啟用 ADscan 可執行的所有檢查。"
    ),
    "The automatic detection of authentication hardening was turned off for this run, so ADscan relied on what each connection reported.": (
        "此次執行已關閉驗證強化的自動偵測，因此 ADscan 依各連線回報的內容判斷。"
    ),
    "the scan policy '{name}'": "掃描原則「{name}」",
    "revision {n}": "修訂版 {n}",
    "based on {policy}": "以 {policy} 為基礎",
    "{policy} ({detail})": "{policy}（{detail}）",
    "{n} attack step": {"other": "{n} 個攻擊步驟"},
    "{n} vulnerability check": {"other": "{n} 項弱點檢查"},
    "{n} collection step": {"other": "{n} 個收集步驟"},
    "{n} other check": {"other": "其他 {n} 項檢查"},
    "{n} technique": {"other": "{n} 項技術"},
    "{n} detection": {"other": "{n} 項偵測"},
    "This assessment ran under {policy}, which excluded no check.": "此次評估以{policy}執行，未排除任何檢查。",
    (
        "This assessment ran under {policy}. It excluded {excluded}. Excluded attack steps stay on "
        "the attack paths as not executed, and every other excluded check is listed as not assessed."
    ): (
        "此次評估以{policy}執行，排除了 {excluded}。被排除的攻擊步驟仍保留在攻擊路徑上並標示為未執行，其他被排除的檢查則列為未評估。"
    ),
    (
        "1 attack path includes a step the policy excluded. It is shown with its own status and the "
        "excluded step is marked as not executed."
    ): {
        "other": "{n} 條攻擊路徑包含原則排除的步驟。這些路徑以各自的狀態顯示，被排除的步驟標示為未執行。",
    },
    "{n} attack path includes a step the policy excluded.": {"other": "{n} 條攻擊路徑包含原則排除的步驟。"},
    (
        "This document prints {n} of them with its own status and the excluded step marked as not "
        "executed."
    ): {"other": "本文件列出其中 {n} 條，各以自身狀態顯示，被排除的步驟標示為未執行。"},
    "{names} and {others}": "{names}及{others}",
    "{n} time": {"other": "{n} 次"},
    (
        "During the run ADscan reached an excluded technique {times} and stopped each time without "
        "running it ({named})."
    ): "執行期間 ADscan 到達被排除的技術 {times}，每次皆停止而未執行（{named}）。",
    "The scan policy '{name}' was removed by the operator on {date}": "操作人員已於 {date} 移除掃描原則「{name}」",
    "The scan policy '{name}' was removed by the operator": "操作人員已移除掃描原則「{name}」",
    "The previous scan policy was removed by the operator on {date}": "操作人員已於 {date} 移除先前的掃描原則",
    "The previous scan policy was removed by the operator": "操作人員已移除先前的掃描原則",
    "{lead}, before this run. This run used the default policy instead.": "{lead}，時間在此次執行之前。此次執行改用預設原則。",
    (
        "ADscan never runs {n} further technique under any policy, because it treats them as unsafe "
        "for a live directory."
    ): {"other": "另有 {n} 項技術，ADscan 在任何原則下皆不執行，因其對運作中的目錄並不安全。"},
    "The policy names {n} check this version of ADscan does not know, so they had no effect.": {
        "other": "此原則列出 {n} 項此版本 ADscan 不認得的檢查，因此這些檢查沒有作用。",
    },
    (
        "During the run the operator turned on a check that the scan policy kept off by default, "
        "when a route reached it: {checks}."
    ): {
        "other": "執行期間，當路徑到達時，操作人員開啟了 {n} 項掃描原則預設關閉的檢查：{checks}。",
    },
    # ── The policy safety summary ──
    "{n} roll back automatically when possible": {"other": "{n} 個在可行時自動復原"},
    "{n} roll back at exit when possible": {"other": "{n} 個在可行時於結束時復原"},
    "{n} roll back with the cleanup account": {"other": "{n} 個以清理帳戶復原"},
    "{n} need a manual cleanup step": {"other": "{n} 個需要手動清理步驟"},
    "{n} cannot be undone": {"other": "{n} 個無法復原"},
    "This policy runs {steps} and {checks}.": "此原則執行 {steps}，以及 {checks}。",
    "{on} of {n} attack step": {"other": "{n} 個攻擊步驟中的 {on} 個"},
    "{on} of {n} vulnerability check": {"other": "{n} 項弱點檢查中的 {on} 項"},
    "{n} of those attack steps writes to your environment, of which {how}.": {
        "other": "其中 {n} 個攻擊步驟會寫入您的環境，其中{how}。",
    },
    "Nothing it runs writes to your environment.": "其執行的項目皆不會寫入您的環境。",
    "{subject} sends password attempts limited by a lockout guard.": {
        "other": "{subject}會傳送受鎖定防護限制的密碼嘗試。",
    },
    "{subject} sends password attempts that can count toward account lockout.": {
        "other": "{subject}會傳送可能計入帳戶鎖定的密碼嘗試。",
    },
    "Nothing it runs sends password attempts that count toward lockout.": "其執行的項目皆不會傳送計入鎖定的密碼嘗試。",
    "{subject} makes other systems authenticate to the scanner while it runs.": {
        "other": "{subject}在執行時會使其他系統向掃描器進行驗證。",
    },
    "{n} enabled check has safety details not declared yet.": {"other": "{n} 項已啟用的檢查尚未宣告其安全細節。"},
    # ── The password-attempt rule ──
    (
        "The scan policy is for a lab and ignores the account lockout threshold, so a "
        "password-guessing check, if you turn one on, may lock accounts."
    ): "此掃描原則適用於實驗室並忽略帳戶鎖定閾值，因此若您開啟密碼猜測檢查，可能會鎖定帳戶。",
    (
        "The scan policy is for a lab and ignores the account lockout threshold, so password "
        "guessing may lock accounts."
    ): "此掃描原則適用於實驗室並忽略帳戶鎖定閾值，因此密碼猜測可能會鎖定帳戶。",
    (
        "If you turn on a password-guessing check, it stops {n} attempt short of each account's "
        "lockout threshold."
    ): {"other": "若您開啟密碼猜測檢查，該檢查會在距離每個帳戶的鎖定閾值尚差 {n} 次嘗試時停止。"},
    "Password guessing stops {n} attempt short of each account's lockout threshold.": {
        "other": "密碼猜測會在距離每個帳戶的鎖定閾值尚差 {n} 次嘗試時停止。",
    },
    (
        "If you turn on a password-guessing check, it may reach each account's lockout threshold, "
        "which the scan policy allows because it is for a lab."
    ): "若您開啟密碼猜測檢查，可能會達到每個帳戶的鎖定閾值；此掃描原則適用於實驗室，因此允許這種情況。",
    (
        "Password guessing may reach each account's lockout threshold, which the scan policy allows "
        "because it is for a lab."
    ): "密碼猜測可能會達到每個帳戶的鎖定閾值；此掃描原則適用於實驗室，因此允許這種情況。",
    (
        "Where the threshold cannot be read, the lab policy lets guessing go ahead without the "
        "one-attempt-per-hour limit."
    ): "無法讀取閾值時，實驗室原則允許猜測繼續進行，不受每小時一次嘗試的限制。",
    (
        "Where the threshold cannot be read, ADscan assumes a threshold of {n} and makes one attempt "
        "per account per hour."
    ): "無法讀取閾值時，ADscan 假設閾值為 {n}，並對每個帳戶每小時嘗試一次。",
    # ── What the run established about the cleanup account ──
    "this domain": "此網域",
    "the cleanup account {account}": "清理帳戶 {account}",
    (
        "In {domain}, {who} was confirmed as an administrator, so the steps whose change only it can "
        "undo were allowed to run there."
    ): "在 {domain} 中，已確認{who}為系統管理員，因此允許在該處執行只有它能復原其變更的步驟。",
    (
        "In {domain}, {who} was confirmed as an administrator, so the steps whose change only it can "
        "undo were allowed to run there, but none of them made a change in this scan."
    ): "在 {domain} 中，已確認{who}為系統管理員，因此允許在該處執行只有它能復原其變更的步驟，但此次掃描中這些步驟皆未造成變更。",
    (
        "In {domain}, {who} was confirmed as an administrator, so the steps whose change only it can "
        "undo were allowed to run there. They ran there and were reverted with it."
    ): "在 {domain} 中，已確認{who}為系統管理員，因此允許在該處執行只有它能復原其變更的步驟。這些步驟已在該處執行，並以該帳戶復原。",
    (
        "In {domain}, {who} was confirmed as an administrator, so the steps whose change only it can "
        "undo were allowed to run there. They ran there and made {changes}, of which {reverted}. The "
        "change ledger records the status of each."
    ): "在 {domain} 中，已確認{who}為系統管理員，因此允許在該處執行只有它能復原其變更的步驟。這些步驟已在該處執行並造成 {changes}，其中{reverted}。變更記錄載有每項變更的狀態。",
    "{n} change": {"other": "{n} 項變更"},
    "{n} is confirmed reverted": {"other": "{n} 項已確認復原"},
    (
        "In {domain}, no cleanup account was supplied, so the steps whose change only such an account "
        "can undo did not run there."
    ): "在 {domain} 中未提供清理帳戶，因此只有此類帳戶能復原其變更的步驟未在該處執行。",
    (
        "In {domain}, {who} belongs to another forest, and an administrator of one forest holds "
        "nothing across a forest trust, so the steps whose change only such an account can undo did "
        "not run there."
    ): "在 {domain} 中，{who}屬於另一個樹系，而一個樹系的系統管理員無法跨樹系信任持有任何權限，因此只有此類帳戶能復原其變更的步驟未在該處執行。",
    (
        "In {domain}, {who} is not an administrator of the domain, so the steps whose change only "
        "such an account can undo did not run there."
    ): "在 {domain} 中，{who}不是該網域的系統管理員，因此只有此類帳戶能復原其變更的步驟未在該處執行。",
    (
        "In {domain}, ADscan could not confirm that {who} is an administrator of the domain, so the "
        "steps whose change only such an account can undo did not run there."
    ): "在 {domain} 中，ADscan 無法確認{who}為該網域的系統管理員，因此只有此類帳戶能復原其變更的步驟未在該處執行。",
    "a password reset": "密碼重設",
    "a copy of a CA's private key": "CA 私密金鑰的複本",
    # ── Long-step labels, units and phase titles a stop names ──
    "Audit wordlist download": "稽核字典檔下載",
    "Cracking protected documents": "破解受保護文件",
    "Credential cracking": "認證破解",
    "DC candidate discovery": "候選網域控制站探索",
    "DPAPI bulk dump": "DPAPI 批次傾印",
    "Generating the remediation plan": "產生修補計畫",
    "Important port scan": "重要連接埠掃描",
    "LSA bulk dump": "LSA 批次傾印",
    "LSASS bulk dump": "LSASS 批次傾印",
    "Local admin reuse check": "本機系統管理員重複使用檢查",
    "Local credential reuse check": "本機認證重複使用檢查",
    "Measuring remediation impact": "衡量修補影響",
    "Owned account privilege check": "已取得帳戶的權限檢查",
    "Password recovery": "密碼還原",
    "Password recovery after the assessment": "評估後的密碼還原",
    "Preparing the remediation choices": "準備修補選項",
    "SAM bulk dump": "SAM 批次傾印",
    "Simulating the selected remediation": "模擬所選修補",
    "Waiting for a user to browse a baited folder": "等待使用者瀏覽誘餌資料夾",
    "Waiting for background password cracks": "等待背景密碼破解",
    "Waiting for the domain controller to finish starting": "等待網域控制站完成啟動",
    "Waiting for the target user to log on": "等待目標使用者登入",
    "Waiting for Group Policy to apply on the target": "等待群組原則套用至目標",
    "Validating attack routes": "驗證攻擊路徑",
    "Validating remaining routes": "驗證其餘路徑",
    "Attack route": "攻擊路徑",
    "{label}, route {done} of {total}": "{label}，第 {done} 條路徑（共 {total} 條）",
    "minutes": "分鐘",
    "steps": "個步驟",
    "actions": "項動作",
    "builds": "次重建",
    "cracking passes": "輪破解",
    "hash groups": "組雜湊",
    "MB": "MB",
    "Exposure Validation": "暴露風險驗證",
    "CVE Verification": "CVE 驗證",
    "Network Preflight": "網路預檢",
    "Unauthenticated Attack Surface": "未經驗證的攻擊面",
}
