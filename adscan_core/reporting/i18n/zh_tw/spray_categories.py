"""Traditional Chinese (zh-TW) messages: why a sprayed password was guessed (the spray categories).

Keys are the English source text (``adscan_core.reporting.i18n.runtime``). Written
against ``glossary_zh_tw`` and the zh-TW style rules; pending native review until
``adscan_core.reporting.i18n.review`` records the sign-off. Chinese has one plural
form, so a plural entry carries ``other`` only.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "spray_category\u0004The account kept a default or previously leaked password.": "此帳戶沿用預設密碼或先前已外洩的密碼。",
    "spray_category\u0004The password reused a pattern already recovered from another account.": "此密碼重複使用了已從另一個帳戶還原的模式。",
    "spray_category\u0004The password followed the season-and-year pattern of its last change ({Season}{Year}).": "此密碼採用上次變更時的「季節加年份」模式 ({Season}{Year})。",
    "spray_category\u0004The password followed the month-and-year pattern of its last change ({Month}{Year}).": "此密碼採用上次變更時的「月份加年份」模式 ({Month}{Year})。",
    "spray_category\u0004The password combined a word tied to the account or the organisation with a year.": "此密碼由與帳戶或組織相關的字詞加上年份組成。",
    "spray_category\u0004The password was the service's own name followed by a year.": "此密碼為服務本身的名稱加上年份。",
    "spray_category\u0004The password appeared on a known list of common passwords.": "此密碼出現在已知的常見密碼清單中。",
    "spray_category\u0004The account used its own username as the password.": "此帳戶以自己的使用者名稱作為密碼。",
    "spray_category\u0004The account had no password set.": "此帳戶未設定密碼。",
    "spray_category\u0004The computer account still used its pre-Windows-2000 default password (its name).": "此電腦帳戶仍使用 Windows 2000 之前版本的預設密碼 (即其名稱)。",
    "spray_category\u0004The password reused a credential already recovered in this engagement.": "此密碼重複使用了本次評估中已還原的認證。",
    "spray_category\u0004The account used a commonly guessed password.": "此帳戶使用常被猜中的密碼。",
}
