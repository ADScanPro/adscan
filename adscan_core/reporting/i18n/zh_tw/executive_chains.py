"""Traditional Chinese (zh-TW) messages: the executive summary's proven-route chain nodes.

Keys are the English source text (the KIND phrases in
``adscan_core.reporting.executive_chains.CHAIN_NODE_PHRASES``). ``{name}`` is
filled from the humanised principal label, so it is kept verbatim. Written
against ``glossary_zh_tw`` and the zh-TW style rules; pending native review until
``adscan_core.reporting.i18n.review`` records the sign-off.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "Answered a broadcast name lookup": "回應了廣播名稱查詢",
    "Captured a network sign-in": "擷取了網路登入",
    "Cracked password for {name}": "破解了 {name} 的密碼",
    "Recovered a privileged credential": "還原了特殊權限認證",
    "Impersonated a privileged identity with a certificate": "以憑證模擬了特殊權限身分",
    "Took control of {name}": "接管了 {name}",
    "Acted as {name}": "以 {name} 的身分行動",
    "Replicated directory secrets": "複寫了目錄機密",
    "Escalated to domain control": "提升至網域控制權",
    "The {name} account": "{name} 帳戶",
    "Full domain control": "完整網域控制權",
}
