"""Traditional Chinese (zh-TW) messages: broadcast-poisoning coverage and its LITE lines.

Keys are the English source text (``adscan_core.reporting.i18n.runtime``). Written
against ``glossary_zh_tw`` and the zh-TW style rules; pending native review until
``adscan_core.reporting.i18n.review`` records the sign-off. Chinese has one plural
form, so a plural entry carries ``other`` only.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    # ── adscan_core/reporting/poisoning_coverage.py ───────────────────────────
    (
        "At least one host was looking up wpad, the name Windows uses to find a web proxy automatically. "
        "Turn off automatic proxy detection by Group Policy where no proxy is discovered this way, or publish "
        "a wpad name in DNS that your organization controls, so no other device on the segment can answer it."
    ): (
        "至少有一台主機在查詢 wpad，這是 Windows 用來自動尋找 Web Proxy 的名稱。若未以此方式探索 Proxy，"
        "請以群組原則關閉自動偵測 Proxy；或在 DNS 中發布由貴組織控管的 wpad 名稱，讓網路區段上的其他裝置無法回應此名稱。"
    ),
    "Captured by broadcast poisoning on the local network segment.": "已在本機網路區段上透過廣播毒化擷取驗證。",
    "Captured on {segment} from {host}, which was resolving {name}.": (
        "在 {segment} 上擷取自 {host}，該主機當時正在解析 {name}。"
    ),
    "Captured on {segment} from {host}.": "在 {segment} 上擷取自 {host}。",
    "First and last seen are given in the {clock}.": "首次與最後一次出現時間的依據為{clock}。",
    (
        "On {segment}, ADscan listened for {duration} and answered name lookups broadcast by {hosts}. "
        "No authentication followed."
    ): "在 {segment} 上，ADscan 監聽了 {duration}，並回應了 {hosts}廣播的名稱查詢。之後沒有任何驗證。",
    (
        "On {segment}, ADscan listened for {duration}, answered name lookups broadcast by {hosts} and "
        "captured {captures}."
    ): "在 {segment} 上，ADscan 監聽了 {duration}，回應了 {hosts}廣播的名稱查詢，並擷取了 {captures}。",
    "On {segment}, no capture was observed in {duration} of listening.": (
        "在 {segment} 上監聽 {duration}期間，未觀察到任何擷取。"
    ),
    (
        "On {segment}, {n} Active Directory asset is reached through this interface, but broadcast poisoning "
        "did not run on it, so this segment was not tested."
    ): {
        "other": (
            "在 {segment} 上，有 {n} 個 Active Directory 資產需透過此介面連線，但廣播毒化並未在此介面執行，"
            "因此未測試此網路區段。"
        ),
    },
    (
        "On {segment}, no known Active Directory asset was behind this interface when broadcast poisoning "
        "started; {n} Active Directory asset is reached through it now, discovered later in the scan, so "
        "this segment was not tested."
    ): {
        "other": (
            "在 {segment} 上，廣播毒化開始時此介面後方沒有已知的 Active Directory 資產；目前有 {n} 個 "
            "Active Directory 資產需透過此介面連線，是在掃描後段才發現的，因此未測試此網路區段。"
        ),
    },
    "Broadcast poisoning ran only on the interface chosen for this scan. Segments found later were not added.": (
        "廣播毒化僅在本次掃描所選的介面上執行。之後發現的網路區段未加入。"
    ),
    "The register is bounded. {n} further record was observed and not kept.": {
        "other": "此清單設有上限。另有 {n} 筆紀錄已觀察到但未保留。",
    },
    "less than a minute": "不到 1 分鐘",
    "{accounts} captured from {hosts} on {interfaces}, {recovered}.": (
        "在 {interfaces}上，從 {hosts}擷取了 {accounts}的驗證，{recovered}。"
    ),
    "{n} account": {"other": "{n} 個帳戶"},
    "{n} authentication": {"other": "{n} 次驗證"},
    (
        "{n} capture on the shared listener had no poisoned answer from ADscan behind it, so it is not "
        "attributed to a segment."
    ): {
        "other": "共用監聽器上有 {n} 次擷取並非由 ADscan 的毒化回應引發，因此不歸屬於任何網路區段。",
    },
    "poisoning\x04{n} host": {"other": "{n} 台主機"},
    "{n} minute": {"other": "{n} 分鐘"},
    "{n} of {total} network interface": {"other": "{total} 個網路介面中的 {n} 個"},
    "{n} password recovered": {"other": "已還原 {n} 組密碼"},
    # ── adscan_core/reporting/clock_frame.py (frame labels the register prints) ──
    "target domain controller clock": "目標網域控制站的時鐘",
    "assessment host clock, agreement with the target unconfirmed": "評估主機的時鐘 (尚未確認與目標一致)",
    "two clocks, so treat the day rather than the second as the boundary": (
        "兩個不同的時鐘，因此請以日期而非秒數作為界線"
    ),
    # ── adscan_core/reporting/affected_asset_roles.py ─────────────────────────
    "asset role\x04Broadcasting host": "發出廣播查詢的主機",
    # ── adscan_internal/services/lite_html_report.py (template) ───────────────
    (
        'The <a href="%(url)s">ADscan PRO</a> report lists each broadcasting host, the names it was looking '
        "for and the interfaces tested."
    ): '<a href="%(url)s">ADscan PRO</a> 報告會列出每台發出廣播查詢的主機、其查詢的名稱及受測的介面。',
}
