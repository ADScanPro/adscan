"""Traditional Chinese (zh-TW) messages: the labels, legends and captions drawn inside the attack-path diagrams.

Keys are the English source text (``adscan_core.reporting.i18n.runtime``). Written
against ``glossary_zh_tw`` and the zh-TW style rules; pending native review until
``adscan_core.reporting.i18n.review`` records the sign-off. Chinese has one plural
form, so a plural entry carries ``other`` only.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "User account": "使用者帳戶",
    "Group: privilege held by membership": "群組：權限來自成員資格",
    "Computer or machine account": "電腦或電腦帳戶",
    "Privileged (Tier 0) principal": "具特殊權限 (Tier 0) 的主體",
    "Certificate services object": "憑證服務物件",
    "Directory container or policy object": "目錄容器或原則物件",
    "Outcome: full domain compromise": "結果：完整網域入侵",
    "Outcome: Tier 0 reached, control not proven": "結果：已到達 Tier 0，控制權未證實",
    "Outcome: advances toward Tier 0, does not reach it": "結果：朝 Tier 0 推進，但未抵達",
    "Outcome: closed by configuration already in place": "結果：已由現有設定關閉",
    "Other directory object": "其他目錄物件",
    "Ringed: where the route starts": "帶環：路徑的起點",
    "Executed end to end": "已完整執行",
    "Entry step proven": "進入步驟已證實",
    "Confirmed and not executed": "已確認，未執行",
    "Attempted: execution did not complete": "已嘗試：執行未完成",
    "Mapped from configuration": "由設定對應而來",
    "Closed by configuration already in place": "已由現有設定關閉",
    "{stage}, control not proven": "{stage}，控制權未證實",
    "Property: {label}": "屬性：{label}",
    "Tier 0": "Tier 0",
    "Tier 0 · Account": "Tier 0 · 帳戶",
    "Tier 0 · Group": "Tier 0 · 群組",
    "Tier 0 · Computer": "Tier 0 · 電腦",
    "Tier 0 · Domain": "Tier 0 · 網域",
    "Tier 0 · Certificate services": "Tier 0 · 憑證服務",
    "Tier 0 · Directory object": "Tier 0 · 目錄物件",
    "Reached in {n} step": {"other": "於 {n} 個步驟內到達"},
    "Reached at step {n}": "於步驟 {n} 到達",
    "Mapped at step {n}": "於步驟 {n} 對應",
    "{outcome} in {n} step": {"other": "{outcome}，共 {n} 個步驟"},
    "{k} of {n} step executed by ADscan.": {"other": "ADscan 已執行 {n} 個步驟中的 {k} 個。"},
    "Tier 0 object: the target mark, grouped in the Tier 0 area": "Tier 0 物件：靶心標記，歸入 Tier 0 區域",
    "Red border: an executed step reached this object": "紅色邊框：已執行的步驟到達此物件",
    "Numbered capsule: the technique of that step in the list below": "編號膠囊：下方清單中該步驟所用的技術",
    "{n} route through {target}": {"other": "{n} 條路徑經過 {target}"},
    "{n} route through {target}, starting from {start}": {"other": "{n} 條路徑經過 {target}，起點為 {start}"},
    "{n} route through {target}, one from each other start": {"other": "{n} 條路徑經過 {target}，其他起點各一條"},
    "{caption} (map {k} of {m})": "{caption} (第 {k} 張圖，共 {m} 張)",
    "+{n} more equivalent pivot": {"other": "另有 {n} 個同等的跳板"},
    "The account provisioned for this assessment ({name})": "為本次評估提供的帳戶 ({name})",
    "Members of {name}, such as {member}": "{name} 的成員，例如 {member}",
    "Members of {name}": "{name} 的成員",
    "The computer {name}": "電腦 {name}",
    "The account {name}": "帳戶 {name}",
    "{n} more starting point": {"other": "另有 {n} 個起點"},
    "{n} more target": {"other": "另有 {n} 個目標"},
    "{p} of {n} attack path was executed end to end during the assessment.": {"other": "{n} 條攻擊路徑中有 {p} 條已在評估期間完整執行。"},
    "{n} attack path already closed by the existing configuration is not counted.": {"other": "另有 {n} 條已由現有設定關閉的攻擊路徑未計入。"},
    "{n} attack path ADscan proved not vulnerable is not counted.": {"other": "另有 {n} 條經 ADscan 證實不存在弱點的攻擊路徑未計入。"},
    "{n} attack path ADscan could not evaluate is not counted.": {"other": "另有 {n} 條 ADscan 無法評估的攻擊路徑未計入。"},
    "Number on a line: how many attack paths pass along it; the line is red when at least one of them was executed end to end": "線上的數字：經過該線的攻擊路徑數量；其中至少一條已完整執行時，該線為紅色",
}
