"""Traditional Chinese (zh-TW) messages: the Executive Progress Report copy built in adscan_core/reporting/progress_report.py.

Keys are the English source text (``adscan_core.reporting.i18n.runtime``). Written
against ``glossary_zh_tw`` and the zh-TW style rules; pending native review until
``adscan_core.reporting.i18n.review`` records the sign-off. Chinese has one plural
form, so a plural entry carries ``other`` only.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    # ── adscan_core/reporting/progress_report.py ──────────────────────────────
    "A regression is a route to Tier 0 executed end to end that the previous assessment did not have, or tried without getting through. A route that was only mapped never counts as one.": "迴歸是指前一次評估沒有、或曾嘗試但未能成功，而本次已完整執行的 Tier 0 路徑。僅經對應的路徑絕不計為迴歸。",
    "Down {amount}": "減少 {amount}",
    "Every figure comes from the assessments ADscan ran in this period. An item counts as closed only when an assessment observed it closed. Items your team accepted or dismissed are counted apart, and an item the last assessment could not re-check keeps its last known status. Severity is ADscan's own rating, derived from what each route reaches in this directory. The share of ordinary accounts counts the non-administrative (Tier 2) accounts that hold a route to full domain compromise, so a lower share is better. An account counts as validated only when ADscan executed its route end to end.": "所有數值皆來自 ADscan 在本期間執行的評估。項目必須經評估觀察到已關閉，才會計為已關閉。貴單位接受或排除的項目另行計算；最近一次評估無法重新檢查的項目，維持其最後已知狀態。嚴重性為 ADscan 本身的評等，依每條路徑在此目錄中所能到達的範圍推導。一般帳戶比例計算的是持有完整網域入侵路徑的非管理用 (Tier 2) 帳戶，比例越低越好。帳戶唯有在 ADscan 已完整執行其路徑時，才計為已驗證。",
    "Executive Progress Report": "主管進度報告",
    "Findings {days} ({closures}).": "發現事項：{days} ({closures})。",
    "Mean time to remediate, from detection to the assessment that verified the fix. {measurements} Accepted and dismissed items are not counted.": "平均修補時間，自偵測至經評估驗證修補為止。{measurements}經接受或排除的項目不列入計算。",
    "No assessment completed in this period.": "本期間未完成任何評估。",
    "No assessment completed {period}.": "{period}未完成任何評估。",
    "No assessment in this period recorded the ordinary accounts with a path to full domain compromise.": "本期間沒有任何評估記錄具備完整網域入侵路徑的一般帳戶。",
    "No change": "無變化",
    "No fix was verified by an assessment in this period, so there is no remediation time to report.": "本期間沒有任何修補經評估驗證，因此無修補時間可報告。",
    "Not recorded": "未記錄",
    "Of those, executed end to end": "其中已完整執行",
    "Of those, validated end to end": "其中已完整驗證",
    "Progress on Active Directory exposure {period}.": "Active Directory 暴露風險進度，{period}。",
    "Q{quarter} {year}": "{year} 年第 {quarter} 季",
    "Routes onto a Tier 0 asset, control not yet proven": "通往 Tier 0 資產但尚未證實取得控制的路徑",
    "Routes to Tier 0 {days} ({closures}).": "通往 Tier 0 的路徑：{days} ({closures})。",
    "Routes to full domain compromise held at {count} {period}.": "通往完整網域入侵的路徑{period}維持在 {count}。",
    "Routes to full domain compromise went from {start} to {end} {period}.": "通往完整網域入侵的路徑{period}從 {start} 變為 {end}。",
    "Since onboarding on {date}, {routes} to Tier 0 and {closed_findings} closed and verified by an assessment.": "自 {date}上線以來，通往 Tier 0 的 {routes}與 {closed_findings}已關閉並經評估驗證。",
    "Since onboarding, {range}": "自上線以來，{range}",
    "The first assessment in this period is the starting point.": "本期間的第一次評估即為起點。",
    "The most recent verification was on {date}, {days} before the end of the period.": "最近一次驗證於 {date}，距期末 {days}。",
    "The next scheduled assessment is on {date}.": "下一次排定的評估於 {date}。",
    "The share of ordinary accounts with a path to full domain compromise went from {start} to {end}. Lower is better.": "具備完整網域入侵路徑的一般帳戶比例從 {start} 變為 {end}。數值越低越好。",
    "These routes keep their last known status. The checks that observe them did not run in the last assessment, so ADscan does not report them as closed.": "這些路徑維持其最後已知狀態。觀察這些路徑的檢查並未在最近一次評估中執行，因此 ADscan 不會將其報告為已關閉。",
    "This report states only when the environment was last verified. Figures from an earlier assessment are not presented as this period's state.": "本報告只說明環境最近一次經驗證的時間。不會將較早評估的數值呈現為本期間的狀態。",
    "This workspace has not been assessed yet.": "此工作區尚未進行評估。",
    "Up {amount}": "增加 {amount}",
    "between {start} and {end}": "於 {start}至 {end}之間",
    "in {period}": "於 {period}",
    "month abbreviation\x04Apr": "4 月",
    "month abbreviation\x04Aug": "8 月",
    "month abbreviation\x04Dec": "12 月",
    "month abbreviation\x04Feb": "2 月",
    "month abbreviation\x04Jan": "1 月",
    "month abbreviation\x04Jul": "7 月",
    "month abbreviation\x04Jun": "6 月",
    "month abbreviation\x04Mar": "3 月",
    "month abbreviation\x04May": "5 月",
    "month abbreviation\x04Nov": "11 月",
    "month abbreviation\x04Oct": "10 月",
    "month abbreviation\x04Sep": "9 月",
    "since onboarding on {date}": "自 {date}上線以來",
    "{day} {month}": "{month} {day} 日",
    "{day} {month} {year}": "{year} 年 {month} {day} 日",
    "{month} {year}": "{year} 年 {month}",
    "{n} assessment completed in this period.": {"other": "本期間完成 {n} 次評估。"},
    "{n} day": {"other": "{n} 天"},
    "{n} finding": {"other": "{n} 項發現事項"},
    "{n} new route to Tier 0 executed end to end, reported as a regression.": {"other": "{n} 條新出現且已完整執行的 Tier 0 路徑，列為迴歸。"},
    "{n} point": {"other": "{n} 分"},
    "{n} route": {"other": "{n} 條路徑"},
    "{n} route not re-checked in the last assessment, kept open.": {"other": "{n} 條路徑在最近一次評估中未重新檢查，維持開啟。"},
    "{n} route to Tier 0 closed and verified by an assessment.": {"other": "{n} 條 Tier 0 路徑已關閉並經評估驗證。"},
    "{n} verified closure": {"other": "{n} 次經驗證的關閉"},
    "{part} of {total}": "{part} / {total}",
    "{share} of ordinary accounts had a path to full domain compromise.": "{share} 的一般帳戶具備完整網域入侵路徑。",
    "{start} to {end}": "{start}至 {end}",
}
