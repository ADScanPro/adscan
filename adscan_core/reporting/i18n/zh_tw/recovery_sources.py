"""Traditional Chinese (zh-TW) messages: which published password list a recovered password came from.

Keys are the English source text (``adscan_core.reporting.i18n.runtime``). Written
against ``glossary_zh_tw`` and the zh-TW style rules; pending native review until
``adscan_core.reporting.i18n.review`` records the sign-off. Chinese has one plural
form, so a plural entry carries ``other`` only.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "another password recovered in this assessment": "本次評估中還原的另一組密碼",
    "the organisation's or the account's own context": "組織或帳戶本身的脈絡",
    "a list supplied for this assessment": "為本次評估提供的清單",
    "common passwords and words of the environment's language": "常見密碼與環境所用語言的字詞",
    "a change of letter case": "變更字母大小寫",
    "characters added at the end": "在結尾加上字元",
    "characters added at the start": "在開頭加上字元",
    "letters swapped for look-alike characters": "以外觀相似的字元取代字母",
    "characters inserted or removed": "插入或移除字元",
    "characters reordered": "調換字元順序",
    "the word repeated": "重複該字詞",
    "another small change": "其他細微變更",
    "in {lists}, as written": "見於「{lists}」，與所列字詞相同",
    "a variant of a word in {lists} ({changes})": "「{lists}」中某字詞的變體 ({changes})",
    "a variant of a word in {lists}": "「{lists}」中某字詞的變體",
    "from {lists}": "來自「{lists}」",
    "a published password list ({lists})": {"other": "公開的密碼清單 ({lists})"},
    "The password recovered offline appears in {where}, as written or as a close variant.": "以離線方式還原的密碼見於{where}，與所列字詞相同或為其近似變體。",
    "All {total} passwords recovered offline appear in {where}, as written or as a close variant.": "以離線方式還原的 {total} 組密碼全數見於{where}，與所列字詞相同或為其近似變體。",
    "{n} of the {total} passwords recovered offline appears in {where}, as written or as a close variant.": {
        "other": "以離線方式還原的 {total} 組密碼中，有 {n} 組見於{where}，與所列字詞相同或為其近似變體。"
    },
    "The password recovered offline in this scan appears in {where}, as written or as a close variant.": (
        "此次掃描以離線方式還原的密碼見於{where}，與所列字詞相同或為其近似變體。"
    ),
    "All {total} passwords recovered offline in this scan appear in {where}, as written or as a close variant.": (
        "此次掃描以離線方式還原的 {total} 組密碼全數見於{where}，與所列字詞相同或為其近似變體。"
    ),
    "{n} of the {total} passwords recovered offline in this scan appears in {where}, as written or as a close variant.": {
        "other": "此次掃描以離線方式還原的 {total} 組密碼中，有 {n} 組見於{where}，與所列字詞相同或為其近似變體。"
    },
    "{n} of them appears exactly as written and {variant} as a variant.": {
        "other": "其中 {n} 組與所列字詞完全相同，{variant} 組為變體。"
    },
    "Attackers try these lists first. Add their passwords to a banned-password list that is checked at every password change, so these passwords and their close variants cannot be set again, and change the passwords of the accounts listed.": "攻擊者會優先嘗試這些清單。請將清單中的密碼加入禁用密碼清單，並於每次變更密碼時檢查，使這些密碼及其近似變體無法再次設定；同時請變更所列帳戶的密碼。",
}
