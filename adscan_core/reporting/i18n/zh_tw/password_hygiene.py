"""Traditional Chinese (zh-TW) messages: the password-hygiene statements (recovered passwords, disabled accounts, expiry).

Keys are the English source text (``adscan_core.reporting.i18n.runtime``). Written
against ``glossary_zh_tw`` and the zh-TW style rules; pending native review until
``adscan_core.reporting.i18n.review`` records the sign-off. Chinese has one plural
form, so a plural entry carries ``other`` only.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "whose password hashes were extracted and tested": "密碼雜湊經擷取並測試的",
    "Password recovery resolved the password of {recovered} of the {extracted} account {population}, enabled and disabled alike.": {"other": "在 {extracted} 個{population}帳戶 (不分已啟用或已停用) 中，密碼還原已解出其中 {recovered} 個的密碼。"},
    "Of those, {n} is an administrative account with direct control of the domain{named}, which is where to act first.": {"other": "其中 {n} 個是可直接控制網域的管理用帳戶{named}，應優先處理。"},
    "Of those, {accounts} are administrative accounts, and {direct} of them has direct control of the domain{named}, which is where to act first.": {"other": "其中 {accounts} 個是管理用帳戶，當中 {direct} 個可直接控制網域{named}，應優先處理。"},
    "Of those, {n} is an administrative account one step from control of the domain{named}, which is where to act first.": {"other": "其中 {n} 個是距離控制網域僅一步的管理用帳戶{named}，應優先處理。"},
    "This finding counts enabled accounts only: {recovered} of the {total} enabled accounts.": "此發現事項僅計算已啟用的帳戶：{total} 個已啟用帳戶中的 {recovered} 個。",
    "{note} One further recovered password belongs to a disabled account{named}, which this finding does not count.": {"other": "{note}另有 {n} 組已還原的密碼屬於已停用的帳戶{named}，此發現事項不予計算。"},
    "{n} password was found stored in the environment (a description, a share, a policy file or a system secret). That shows it was exposed, not that it was weak, so it is reported in the finding for where it was stored and not counted here.": {"other": "有 {n} 組密碼是在環境中找到的已儲存密碼 (描述欄位、共用資料夾、原則檔案或系統機密)。這表示密碼遭到暴露，而非密碼強度不足，因此列於其儲存位置的發現事項中，不計入此處。"},
    "{n} password was set by the assessment during a step, so it is not counted here.": {"other": "有 {n} 組密碼是評估過程在某個步驟中設定的，因此不計入此處。"},
    "{n} further password is held by a route that shows nothing about its strength, so it is not counted here.": {"other": "另有 {n} 組密碼是經由無法說明其強度的方式取得，因此不計入此處。"},
    "Password recovery resolved the password of {recovered} of the {extracted} enabled account {population}.": {"other": "在 {extracted} 個{population}已啟用帳戶中，密碼還原已解出其中 {recovered} 個的密碼。"},
    "{n} further account outside the enabled accounts (krbtgt, disabled or built-in) was extracted and is not counted in these figures.": {"other": "另有 {n} 個不屬於已啟用帳戶的帳戶 (krbtgt、已停用或內建帳戶) 遭擷取，未計入這些數值。"},
    "{lead} Recovery resolved its password.": "{lead}密碼還原已解出其密碼。",
    "{lead} Recovery resolved the password of {n} of them.": {"other": "{lead}密碼還原已解出其中 {n} 個的密碼。"},
    "{enabled} with {disabled}": "{enabled} 與 {disabled}",
    "{n} of them shares its password with a disabled account{named}.": {"other": "其中 {n} 個與已停用的帳戶使用相同的密碼{named}。"},
    "{n} disabled account was extracted with the rest, and recovery did not resolve its password.": {"other": "另有 {n} 個已停用的帳戶與其餘帳戶一併遭擷取，密碼還原未解出其密碼。"},
    "Recovery resolved the password of the one disabled account that was extracted.": "密碼還原已解出唯一遭擷取之已停用帳戶的密碼。",
    "Recovery resolved the passwords of all {n} disabled accounts that were extracted.": "密碼還原已解出全部 {n} 個遭擷取之已停用帳戶的密碼。",
    "Recovery resolved the password of {recovered} of the {extracted} disabled accounts that were extracted.": {"other": "在 {extracted} 個遭擷取的已停用帳戶中，密碼還原已解出其中 {recovered} 個的密碼。"},
    "A disabled account cannot sign in, but once enabled again it signs in with the password recovered here.": "已停用的帳戶無法登入，但一旦重新啟用，即會以此處還原的密碼登入。",
    "It has had no sign-in for more than a year, which makes it a candidate to delete.": {"other": "這 {n} 個帳戶已超過一年沒有登入，可考慮刪除。"},
    "{n} of them has had no sign-in for more than a year, which makes it a candidate to delete.": {"other": "其中 {n} 個已超過一年沒有登入，可考慮刪除。"},
    "{names} is a disabled account at Tier 0 or Tier 1 whose password was recovered. Enabled again, it returns with a password that is already known, so delete it, or reset its password before enabling it.": {"other": "{names} 是 Tier 0 或 Tier 1 的已停用帳戶，其密碼已遭還原。一旦重新啟用，這些帳戶即會帶著已為人所知的密碼回復運作，因此請予以刪除，或在啟用前重設其密碼。"},
    "the disabled account {names}": {"other": "已停用的帳戶 {names}"},
    "{enabled} shares its password with {disabled}. That password was recovered, so it opens this enabled account as well.": {"other": "{enabled} 與{disabled} 使用相同的密碼。該密碼已遭還原，因此同樣可用於開啟這些已啟用的帳戶。"},
    "{n} more password is shared between a disabled account and an enabled one. Recovery did not resolve it, and the accounts that share it fall together if it is ever found.": {"other": "另有 {n} 組密碼由已停用的帳戶與已啟用的帳戶共用。密碼還原未解出這些密碼，但一旦遭人取得，共用同一組密碼的帳戶將一併遭入侵。"},
    "Never expires (no maximum age set)": "永不到期 (未設定最長使用期限)",
    "Meets the baseline": "符合基準",
    "Not determined": "未判定",
    "Below the baseline": "未達基準",
    "Never expires (set to {days} days)": "永不到期 (設定為 {days} 天)",
    "Not collected": "未收集",
}
