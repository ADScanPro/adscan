"""Traditional Chinese (zh-TW) messages: the scope block, the integrity record and the history by measure.

Keys are the English source text (``adscan_core.reporting.assessment_scope_block``,
``kit_integrity``, ``assessment_progress``, ``progress_report``). The prose was
translated by hand from the judged English (the writer does not draft zh-TW); pending native review; the short labels and fact phrases are interface labels.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "scope block\x04Domains and forests": '網域與樹系',
    "scope block\x04Assessment window": '評估時段',
    "scope block\x04ADscan version": 'ADscan 版本',
    "scope block\x04Run by": '執行者',
    "scope block\x04Authorization": '授權',
    "scope block\x04Scan policy": '掃描原則',
    "scope block\x04Limitations and coverage gaps": '限制與涵蓋範圍缺口',
    "scope block\x04Measures not assessed": '未評估的措施',
    "scope block\x04Methodology": '方法論',
    "scope block\x04Integrity": '完整性',
    "scope block\x04Scope of this assessment": '本次評估的範圍',
    "scope block\x04{domain} (forest {forest})": '{domain}（樹系 {forest}）',
    "scope block\x04{domain} (forest not recorded)": '{domain}（未記錄樹系）',
    "scope block\x04ADscan {version}": 'ADscan {version}',
    "scope block\x04ADscan {version}; this document was generated with ADscan {rendered}": 'ADscan {version}；本文件以 ADscan {rendered} 產生',
    "scope block\x04Licence {licence}": '授權 {licence}',
    "scope block\x04Licence {licence} ({edition})": '授權 {licence}（{edition}）',
    "scope block\x04Scan account {account}": '掃描帳戶 {account}',
    "scope block\x04Policy fingerprint {digest}": '原則指紋 {digest}',
    "scope block\x04{framework}: {count} of the {related} measures related to the checks": "{framework}：與檢查相關的 {related} 項措施中有 {count} 項",
    "scope block\x04{framework}: {count} of the {related} measures related to the checks, out of {universe}": "{framework}：與檢查相關的 {related} 項措施中有 {count} 項（總計{universe}）",
    "scope block\x04{framework}: {count} out of {universe}": "{framework}：{count} 項（總計{universe}）",
    "scope block\x04{n} measures in Anexo II": "附件二的 {n} 項措施",
    "scope block\x04{n} DORA requirements an identity and directory assessment can evidence": "身分與目錄評估可提供證據的 {n} 項 DORA 要求",
    "scope block\x04{n} points of Article 21(2)": "第 21 條第 2 項的 {n} 款",
    "scope block\x04{framework}: {count}": '{framework}：{count}',
    "scope block\x04Not recorded": '未記錄',
    'This block records what was assessed, when it ran, the ADscan version, and the rules applied. Every document in the kit prints this same block from the scan record. Fields that ADscan cannot know are left for the client to complete.': '本區塊記錄評估了哪些項目、執行時間、ADscan 版本與所套用的規則。工具包中的每份文件都依掃描紀錄列出相同的區塊。ADscan 無從得知的欄位留待貴單位填寫。',
    'To be completed by the client': '待貴單位填寫',
    'ADscan saved the licence and scan account. The client fills in the person or firm who ran the scan. The client also adds the written authorization reference. The policy fingerprint lets the auditor match the scan policy against the written authorization.': 'ADscan 已記錄授權與掃描帳戶。執行掃描的人員或公司由貴單位填寫，書面授權的參考編號亦由貴單位補上。稽核人員可透過原則指紋，將掃描原則與書面授權比對。',
    'No limitations or coverage gaps were recorded for this assessment.': '本次評估未記錄任何限制或涵蓋範圍缺口。',
    "Each count is taken over the measures of that framework that this scan's checks relate to, so every line uses the same basis. Where the framework's full list is transcribed, its size follows. A measure counts as not assessed when no check in this scan tested it. The counts are never added across frameworks.": '每項計數皆以該架構中與本次掃描檢查相關的措施為基礎，因此每一行的基準相同。若已轉錄該架構的完整清單，其總數列於其後。若本次掃描沒有任何檢查測試某項措施，該措施即計為未評估。各項計數絕不跨架構加總。',
    'See the methodology section of the Security Assessment Report in this kit. It sets out how each check works. It also shows how each severity is set.': '請參閱本工具包中安全評估報告的方法論章節。該章節說明每項檢查的運作方式，以及每項嚴重性的判定方式。',
    'The file kit-integrity.json lists the SHA-256 digest of this document and every other file in the kit. The file SHA256SUMS.txt holds the same digests to check with sha256sum -c. Any change to a file once sent changes its digest.': 'kit-integrity.json 檔案列出本文件及工具包中其他每個檔案的 SHA-256 摘要。SHA256SUMS.txt 檔案以相同摘要供 sha256sum -c 檢查。檔案在交付後若有任何變更，其摘要即會改變。',
    'This report lists the SHA-256 digests of the assessment data files it was built from. Its own SHA-256 digest is logged only when sent in a kit.': '本報告列出用以產生本報告之評估資料檔案的 SHA-256 摘要。本報告自身的 SHA-256 摘要僅在以工具包交付時記錄。',
    'This table lists the assessment data files used to build this document and their SHA-256 digests.': '下表列出用以產生本文件的評估資料檔案及其 SHA-256 摘要。',
    'Each row is a framework measure, and each column an assessment. A drop to zero on a repeat assessment is evidence that findings were closed and verified. Each closure shows the date and method. These figures count open findings. They never show a degree of compliance.': '每一列為一項架構措施，每一欄為一次評估。重新評估後降為零，即為發現事項已關閉並經驗證的證據。每項關閉皆列出日期與方式。這些數值計算的是未解決的發現事項，絕不代表合規程度。',
    'Findings closed and verified on {date} by {method}.': '發現事項已於 {date} 經由{method}關閉並驗證。',
    'Cells marked as not assessed indicate that the assessment did not evaluate the measure. These cells are not counted as zero.': '標示為未評估的儲存格，表示該次評估未評估此措施。這些儲存格不以零計算。',
    'The counts in this history belong to domain {domain}, the domain the compliance view follows.': '本歷程中的計數屬於網域 {domain}，即合規檢視所追蹤的網域。',
    'verification method\x04full repeat domain assessment': '完整重新評估網域',
    'verification method\x04targeted finding re-check via adscan recheck': '以 adscan recheck 針對發現事項重新檢查',
}
