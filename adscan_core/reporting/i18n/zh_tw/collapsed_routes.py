"""Traditional Chinese (zh-TW) messages: the collapsed-route member sentence.

The sentence the SAR, the LITE report and the web print under a route that
several accounts or computers open (``collapsed_route_members``). Pending
native review like every zh-TW table (``adscan_core.reporting.i18n.review``).
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "ADscan executed it end to end to full domain compromise.": "ADscan 已完整執行這條路徑，直到完整網域入侵。",
    "ADscan did not execute it end to end.": "ADscan 未完整執行這條路徑。",
    "ADscan consolidated {n} equivalent candidate route into this one attack path; {proof}": {
        "other": "ADscan 將 {n} 條等效的候選路徑合併為這一條攻擊路徑。{proof}",
    },
    "ADscan did not walk it end to end.": "ADscan 未完整走完這條路徑。",
    "walked end to end": "已完整走完",
    "password recovered, route not walked end to end": "已取得密碼，路徑未完整走完",
    "password not recovered": "未取得密碼",
    "password recovered another way, not by this step": "已透過其他方式取得密碼，而非此步驟",
    "recovery not attempted": "未嘗試取得密碼",
    "partly proven": "部分證實",
    "attempted, not completed": "已嘗試，未完成",
    "not walked end to end": "未完整走完",
    'later steps proven on another route': "後續步驟已在另一條路徑上證實",
    'ADscan recovered the password of {names}. The later steps of this route were proven on another route and not run again here.': {
        "other": "ADscan 已取得 {names} 的密碼。這條路徑的後續步驟已在另一條路徑上證實，未在此再次執行。",
    },
    'Through {names}, the later steps of this route were proven on another route and not run again here.': {
        "other": "經由 {names}，這條路徑的後續步驟已在另一條路徑上證實，未在此再次執行。",
    },
    "{lead}: {names}.": "{lead}：{names}。",
    "{n} more": "另有 {n} 個",
    "{n} account can open this route once its password is recovered.": {
        "other": "只要取得密碼，{n} 個帳戶中的任一個都能開啟這條路徑。",
    },
    "ADscan recovered the password of {names} and walked the route end to end with it.": {
        "other": "ADscan 已取得 {names} 的密碼，並以此完整走完這條路徑。",
    },
    "ADscan recovered the password of {names}, but did not walk the rest of the route with it.": {
        "other": "ADscan 已取得 {names} 的密碼，但未以此走完路徑的其餘部分。",
    },
    "This route's step did not recover the password of {names} in this run, but ADscan recovered it another way.": {
        "other": "此路徑的步驟在本次執行中未能取得 {names} 的密碼，但 ADscan 已透過其他方式取得。",
    },
    "The password of {names} was not recovered.": {"other": "未能取得 {names} 的密碼。"},
    "Recovery was not attempted for {names}.": {"other": "未嘗試取得 {names} 的密碼。"},
    "This route opens through any of {n} computer": {"other": "{n} 部電腦中的任一部都能開啟這條路徑"},
    "This route opens through any of {n} group": {"other": "{n} 個群組中的任一個都能開啟這條路徑"},
    "This route opens through any of {n} account": {"other": "{n} 個帳戶中的任一個都能開啟這條路徑"},
    "{lead}; ADscan walked it end to end through {names}.": {
        "other": "{lead}；ADscan 已經由 {names} 完整走完這條路徑。",
    },
    "The route was not walked end to end through {names}, which opens it the same way.": {
        "other": "這條路徑未經由 {names} 完整走完，它們開啟路徑的方式相同。",
    },
    "It holds the right through membership of {group}, directly or through a nested group.": {
        "other": "這項權限來自 {group} 的群組成員資格，可能是直接成員，也可能經由巢狀群組。",
    },
    "Reachable from {n} foothold: {names}.": {
        "other": "可由 {n} 個立足點抵達：{names}。",
    },
    "Reachable from {n} foothold: {names}, and {remaining} more.": {
        "other": "可由 {n} 個立足點抵達：{names}，以及另外 {remaining} 個。",
    },
    "Path {path}, step {step}": "路徑 {path}，步驟 {step}",
    "Appendix R.{num}": "附錄 R.{num}",
}
