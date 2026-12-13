"""Traditional Chinese (zh-TW) messages: which cracking pass recovered a password.

Written for ``adscan_core.reporting.recovery_passes`` against ``glossary_zh_tw``
and the zh-TW style rules; pending native review until
``adscan_core.reporting.i18n.review`` records the sign-off.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "Recovered passwords, by how they were found: {breakdown}.": "已還原的密碼，依取得方式區分：{breakdown}。",
    "recovery pass\u0004{count} from {label}": "{count} 組來自{label}",
    "the environment itself (a description, a share or a policy file)": "環境本身（描述欄位、共用資料夾或原則檔案）",
    "The password was found in the environment, in plain sight, and signing in with it succeeded.":
        "此密碼直接在環境中找到，且以它登入成功。",
    "reuse or a variant of another compromised password": "重複使用或另一組已遭入侵密碼的變體",
    "the account's own context (name, service, year)": "帳戶本身的脈絡（名稱、服務、年份）",
    "the organisation's context (name, sites, domain)": "組織的脈絡（名稱、地點、網域）",
    "words and patterns of the environment's language": "環境所用語言的字詞與模式",
    "a general list of common passwords": "常見密碼的通用清單",
    "the Kaonashi supplementary password list": "Kaonashi 補充密碼清單",
    "The password was recovered offline because it was a reuse or a variant of another "
    "password already compromised in this assessment.":
        "此密碼以離線方式破解，因為它重複使用了本次評估中另一組已遭入侵的密碼，或是其變體。",
    "The password was recovered offline from the account's own context: its name, the "
    "service it runs or its own dates.":
        "此密碼以離線方式從帳戶本身的脈絡破解：其名稱、所執行的服務或其本身的日期。",
    "The password was recovered offline from the organisation's own context: its name, "
    "its sites or its domain.":
        "此密碼以離線方式從組織本身的脈絡破解：其名稱、地點或網域。",
    "The password was recovered offline from the words and patterns of the environment's "
    "own language.":
        "此密碼以離線方式從環境本身語言的字詞與模式破解。",
    "The password was recovered offline because it appears on a general list of common "
    "passwords.":
        "此密碼以離線方式破解，因為它出現在常見密碼的通用清單中。",
    "The password was recovered offline from a supplementary password list.":
        "此密碼以離線方式從補充密碼清單破解。",
    "not run": "未執行",
    "not attributed to one pass": "未歸屬於特定階段",
    "The recovered password analysed does not follow a predictable pattern of a word with a "
    "year or a trailing symbol.":
        "所分析的已還原密碼並未採用「字詞加年份或結尾符號」的可預測模式。",
    "None of the {total} recovered passwords analysed follows a predictable pattern of a word "
    "with a year or a trailing symbol.":
        "所分析的 {total} 組已還原密碼中，沒有任何一組採用「字詞加年份或結尾符號」的可預測模式。",
    "The recovered password analysed follows a predictable pattern, a word with a year or a "
    "trailing symbol.":
        "所分析的已還原密碼採用可預測模式，即字詞加上年份或結尾符號。",
    "{n} of the {total} recovered passwords analysed follows a predictable pattern, a word with "
    "a year or a trailing symbol.": {
        "other": "所分析的 {total} 組已還原密碼中，有 {n} 組採用可預測模式，即字詞加上年份或結尾符號。",
    },
    "A password built this way is guessed again after a reset unless the pattern itself changes.":
        "以此方式設定的密碼，若模式本身不變，重設後仍會再次被猜中。",
}
