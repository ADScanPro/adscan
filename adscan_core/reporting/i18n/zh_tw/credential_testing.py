"""Traditional Chinese (zh-TW) messages: credential-testing coverage (what was tried against account passwords, and the result).

Keys are the English source text (``adscan_core.reporting.i18n.runtime``). Written
against ``glossary_zh_tw`` and the zh-TW style rules; pending native review until
``adscan_core.reporting.i18n.review`` records the sign-off. Chinese has one plural
form, so a plural entry carries ``other`` only.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "{n} account still had the password an earlier scan of this environment tested (last on {date}), so those tests were not repeated; its result is listed with that date.": {
        "other": "有 {n} 個帳戶的密碼仍與此環境先前掃描所測試者相同 (最近一次為 {date})，因此未重複這些測試；其結果連同該日期一併列出。"
    },
    "{n} account still had the password an earlier scan of this environment tested, so those tests were not repeated.": {
        "other": "有 {n} 個帳戶的密碼仍與此環境先前掃描所測試者相同，因此未重複這些測試。"
    },
    "In an earlier scan: {methods}": "先前掃描：{methods}",
    "A password that held was not recovered with the passes and guesses listed. That is not proof of strength, and the remediation of the finding still applies.": "未被破解的密碼，僅表示所列輪次與猜測未能將其還原。這不足以證明密碼強度，該發現事項的修補措施仍然適用。",
    "Already locked out when spraying ran": "執行密碼噴灑時已遭鎖定",
    "Credential already held by the assessment": "評估已持有該認證",
    "For {n} account the time budget ended a pass before it finished, so that password is not shown to be strong.": {
        "other": "有 {n} 個帳戶的某一輪次在完成前即因時間預算用盡而結束，因此無法證明其密碼強度足夠。"
    },
    "Held back to stay clear of the lockout threshold": "為避開鎖定閾值而保留未送",
    "Managed service account, password set by the system": "受管理的服務帳戶，密碼由系統設定",
    "No account was sent a guess that would leave it with fewer than {n} attempt before its lockout threshold.": {
        "other": "送出的猜測皆未使任何帳戶距其鎖定閾值的剩餘嘗試次數少於 {n} 次。"
    },
    "Of the {n} account listed here, {clauses}.": {
        "other": "此處所列的 {n} 個帳戶中，{clauses}。"
    },
    "Offline": "離線",
    "Offline password recovery ran against the hash of {n} account": {
        "other": "已針對 {n} 個帳戶的雜湊執行離線密碼還原"
    },
    "Offline, {kinds}": "離線，{kinds}",
    "{detail}; {source}": "{detail}；{source}",
    "Outside the engagement scope": "不在評估範圍內",
    "Password spraying sent guesses to {n} account and recovered {recovered}.": {
        "other": "密碼噴灑已對 {n} 個帳戶送出猜測，並還原 {recovered} 組。"
    },
    "Spraying": "密碼噴灑",
    "Spraying stopped at its attempt budget for this run. These candidates were not sent and remain untested.": "密碼噴灑已達本次執行的嘗試次數上限而停止。這些候選密碼未送出，仍未經測試。",
    "Tested offline instead, from a hash already held": "改以已持有的雜湊進行離線測試",
    "The account supplied to undo the assessment's changes": "為復原評估所做變更而提供的帳戶",
    "The domain enforces no account lockout threshold, so no lockout margin applied.": "此網域未強制執行帳戶鎖定閾值，因此不適用鎖定安全餘裕。",
    "The passes covered {passes}.": "各輪次涵蓋{passes}。",
    "The scan policy for this run did not apply the lockout margin, as set for a lab environment.": "本次執行的掃描原則依實驗室環境的設定，未套用鎖定安全餘裕。",
    "a pass ended at its time budget": "某一輪次因時間預算用盡而結束",
    "credential testing outcome\u0004Held": "未被破解",
    "credential testing outcome\u0004Not tested": "未測試",
    "credential testing outcome\u0004Recovered": "已還原",
    "credential testing outcome\u0004Recovered another way": "以其他方式還原",
    "credential testing outcome\u0004Tested in part": "部分測試",
    "already recovered route\u0004by another route": "經由另一條路徑",
    "already recovered route\u0004by cracking a different hash": "經由破解另一個雜湊",
    "already recovered route\u0004by password spraying": "經由密碼噴灑",
    "already recovered route\u0004because the assessment reset it": "因評估過程重設了該密碼而",
    "already recovered route\u0004from a value found in the environment": "經由環境中找到的值",
    "{names} already had its password recovered {route}, so its {kind} was not attacked": {
        "other": "{names} 的密碼已{route}還原，因此未攻擊其{kind}"
    },
    "{names} had its password recovered {route}, although its {kind} was not cracked": {
        "other": "{names} 的密碼已{route}還原，但其{kind}未被破解"
    },
    "The password of the account listed here was recovered {route}, although its {kind} was not cracked.": "此處所列帳戶的密碼已{route}還原，但其{kind}未被破解。",
    "The account listed here already had its password recovered {route}, so its {kind} was not attacked.": "此處所列帳戶的密碼已{route}還原，因此未攻擊其{kind}。",
    "from {label}": "來自{label}",
    "guessed, {label}": "猜中，{label}",
    "offline hash kind\u0004captured hash": "擷取的雜湊",
    "offline hash kind\u0004captured network challenge": "擷取的網路挑戰",
    "offline hash kind\u0004password hash": "密碼雜湊",
    "offline hash kind\u0004pre-authentication reply": "預先驗證回覆",
    "offline hash kind\u0004service ticket": "服務票證",
    "spray tried\u0004a blank password": "空白密碼",
    "spray tried\u0004a default or leaked password": "預設或已外洩的密碼",
    "spray tried\u0004a password chosen for this assessment": "為本次評估選定的密碼",
    "spray tried\u0004an account or organisation word with a year": "帳戶或組織相關字詞加上年份",
    "spray tried\u0004common passwords": "常見密碼",
    "spray tried\u0004month and year of the last change": "上次變更的月份與年份",
    "spray tried\u0004season and year of the last change": "上次變更的季節與年份",
    "spray tried\u0004the pattern of a recovered password": "已還原密碼的模式",
    "spray tried\u0004the pre-Windows 2000 computer default": "Windows 2000 之前版本的電腦預設密碼",
    "spray tried\u0004the service name with a year": "服務名稱加上年份",
    "spray tried\u0004the username as password": "以使用者名稱作為密碼",
    "And {n} more account whose {kind} was cracked: {names}.": {
        "other": "另有 {n} 個帳戶的{kind}已被破解：{names}。"
    },
    "{n} account whose {kind} was cracked: {names}.": {
        "other": "有 {n} 個帳戶的{kind}已被破解：{names}。"
    },
    "{clause} (from {passes})": "{clause} (來自{passes})",
    "{clause} ({passes})": "{clause} ({passes})",
    "{lead} An account whose password held is not safe. Its {kind} can still be requested and attacked with more time, so the remediation applies to every account listed.": "{lead}密碼未被破解的帳戶並不安全。其{kind}仍可被要求取得，並以更多時間攻擊，因此修補措施適用於所列的每個帳戶。",
    "{lead}.": "{lead}。",
    "{method} ({passes})": "{method} ({passes})",
    "{names} held against every pass that ran": {
        "other": "{names} 未被任何已執行的輪次破解"
    },
    "{n} more account was tested and is counted by result rather than named.": {
        "other": "另有 {n} 個帳戶已接受測試，僅依結果計數而未逐一列名。"
    },
    "{n} was guessed by password spraying ({categories})": {
        "other": "{n} 組經由密碼噴灑猜中 ({categories})"
    },
    "{names} was not tested offline in this assessment": {
        "other": "{names} 在本次評估中未接受離線測試"
    },
    "{n} was found in the environment (a description, a share or a policy file) and proven by a sign-in": {
        "other": "{n} 組在環境中找到 (描述欄位、共用資料夾或原則檔案)，並經登入證實"
    },
    "The password of the account listed here was found in the environment (a description, a share or a policy file) and a sign-in with it succeeded.": "此處所列帳戶的密碼在環境中找到 (描述欄位、共用資料夾或原則檔案)，且以其登入成功。",
    "{n} was recovered by an earlier scan of this environment": {"other": "{n} 組由先前對此環境的掃描還原"},
    "The password of the account listed here was recovered by an earlier scan of this environment.": "此處所列帳戶的密碼已由先前對此環境的掃描還原。",
    "{n} was obtained another way, stated beside the account in the list below": {
        "other": "{n} 組以其他方式取得，方式標示於下方清單中各帳戶旁"
    },
    "{names} was recovered offline": {"other": "{names} 已以離線方式還原"},
    "{n} was recovered offline (from {passes})": {
        "other": "{n} 組已以離線方式還原 (來自{passes})"
    },
    "{names} was tested only in part, because the time budget ended a pass first": {
        "other": "{names} 僅接受部分測試，因為某一輪次先因時間預算用盡而結束"
    },
    "Hash captured; no password recovery pass has finished against it yet, so nothing is known about the password.": "已擷取雜湊；尚無任何密碼還原輪次對其執行完畢，因此對該密碼仍一無所知。",
    "Hash captured; the password recovery pass stopped at its time budget before trying every candidate, so the password is not shown to be strong.": "已擷取雜湊；密碼還原輪次在試完所有候選密碼前即因時間預算用盡而停止，因此無法證明該密碼強度足夠。",
    "For {n} account, a password recovery pass stopped at its time budget before trying every candidate, so that password is not shown to be strong.": {
        "other": "有 {n} 個帳戶的密碼還原輪次在試完所有候選密碼前即因時間預算用盡而停止，因此無法證明其密碼強度足夠。"
    },
    "Separately, for {n} account a password recovery pass stopped at its time budget before trying every candidate, so that password is not shown to be strong.": {
        "other": "此外，有 {n} 個帳戶的密碼還原輪次在試完所有候選密碼前即因時間預算用盡而停止，因此無法證明其密碼強度足夠。"
    },
    "The password of the account listed here was recovered offline, from {passes}.": "此處所列帳戶的密碼已以離線方式還原，來自{passes}。",
    "The password of the account listed here was recovered offline.": "此處所列帳戶的密碼已以離線方式還原。",
    "The account listed here held against every pass that ran ({passes}).": "此處所列帳戶未被任何已執行的輪次破解 ({passes})。",
    "The account listed here held against every pass that ran.": "此處所列帳戶未被任何已執行的輪次破解。",
    "The account listed here was tested only in part, because the time budget ended a pass first.": "此處所列帳戶僅接受部分測試，因為某一輪次先因時間預算用盡而結束。",
    "The account listed here was not tested offline in this assessment.": "此處所列帳戶在本次評估中未接受離線測試。",
    "The password of the account listed here was guessed by password spraying ({categories}).": "此處所列帳戶的密碼經由密碼噴灑猜中 ({categories})。",
    "This {n} recovered credential covers {parts}.": {
        "other": "這 {n} 組已還原的認證涵蓋{parts}。"
    },
    "the krbtgt account key": "krbtgt 帳戶金鑰",
    "{held} of the {total} enabled account": {
        "other": "{total} 個已啟用帳戶中的 {held} 個"
    },
    "{n} account outside the enabled accounts (disabled or built-in)": {
        "other": "{n} 個不屬於已啟用帳戶的帳戶 (已停用或內建)"
    },
    "Hash captured; no password recovery pass ran against it in this assessment, so nothing is known about the password.": "已擷取雜湊；此次評估未對其執行任何密碼還原輪次，因此對該密碼仍一無所知。",
    "Hash captured; no password recovery engine could run on the assessment host, so the password was not tested. This is a limit of the assessment host, not a finding about the environment.": "已擷取雜湊；評估主機上沒有任何密碼還原引擎能夠執行，因此未測試該密碼。這是評估主機的限制，並非對環境的發現。",
    "Hash captured; the operator chose not to run password recovery against it in this assessment, so the password was not tested.": "已擷取雜湊；操作人員選擇在此次評估中不對其執行密碼還原，因此未測試該密碼。",
    # How a held password was obtained (adscan_core.reporting.recovered_passwords).
    "cracked offline from a Kerberos service ticket": "從 Kerberos 服務票證離線破解而得",
    "cracked offline from a Kerberos sign-in response without pre-authentication": "從未經預先驗證的 Kerberos 登入回應離線破解而得",
    "cracked offline from a captured NTLM network sign-in": "從擷取到的 NTLM 網路登入離線破解而得",
    "cracked offline from a password hash": "從密碼雜湊離線破解而得",
    "guessed by reusing a password found for another account": "重複使用為另一個帳戶找到的密碼而猜中",
    "guessed because the password matches the account name": "因密碼與帳戶名稱相同而猜中",
    "guessed because the password is empty": "因密碼為空白而猜中",
    "guessed from the default pre-Windows 2000 computer account password": "以 Windows 2000 之前版本電腦帳戶的預設密碼猜中",
    "guessed by password spraying": "透過密碼噴灑猜中",
    "found in the account's description attribute in the directory": "在目錄中該帳戶的描述屬性裡找到",
    "found in a file on a network share": "在網路共用資料夾的檔案中找到",
    "found in a file": "在檔案中找到",
    "found in a Group Policy preference file in SYSVOL": "在 SYSVOL 的群組原則喜好設定檔案中找到",
    "found in a host's automatic sign-in (autologon) setting": "在主機的自動登入 (autologon) 設定中找到",
    "found in a password manager file": "在密碼管理員檔案中找到",
    "found in passwords saved by a web browser": "在網頁瀏覽器儲存的密碼中找到",
    "found in LSA secrets stored on a host": "在主機上儲存的 LSA 機密中找到",
    "read from the memory of a host": "從主機的記憶體中讀取",
    "found in DPAPI-protected Windows credentials saved on a host": "在主機上儲存、受 DPAPI 保護的 Windows 認證中找到",
    "read from a managed password stored in the directory": "從目錄中儲存的受管理密碼讀取",
    "found stored in the environment": "在環境中找到其儲存內容",
    "obtained during the assessment by another method": "於評估期間以其他方式取得",
}
