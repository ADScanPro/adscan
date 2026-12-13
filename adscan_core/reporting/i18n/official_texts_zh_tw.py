"""Requirement-text editions for a Traditional Chinese (zh-TW) report.

No publisher of the six frameworks issues the mapped text in Traditional
Chinese that this module holds, so no entry here is ``official``:

* **NIS2, DORA, ISO/IEC 27001, PCI DSS, CIS**: ``unofficial_translation``. The
  requirement titles are ADscan's translation (message tables), every
  identifier is unchanged, and the ``language_note`` says on the page that the
  titles are not the publisher's text and which language version prevails. The
  facts of each edition are those of the English version the engine's catalog
  transcribes (``framework_provenance.FRAMEWORK_PROVENANCE``), restated in
  Chinese, because that is the text the translation was made from.
* **ENS**: ``original``. The engine's catalog is the Spanish wording of Real
  Decreto 311/2022, printed as it stands in every report language (an English
  report prints it in Spanish too). A Chinese report keeps it in Spanish and
  says so: the scheme has no version in another language, and a translation of
  a measure a Spanish auditor grades would be a third text nobody is bound by.

The title of an instrument is quoted in the language it was published in,
inside 「」, which is how a Taiwanese reader would look it up.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.official_texts import (
    TITLES_ORIGINAL,
    TITLES_UNOFFICIAL_TRANSLATION,
    RequirementTextEdition,
)

_CELLAR_LABEL = "Cellar (歐盟出版局的文件存放庫)"
_EU_TITLES_NOTE = (
    "各項要求的標題為 ADscan 的翻譯，並非官方文字；條文編號維持不變。歐盟並未發布此法規的中文版本，"
    "如有出入，以歐盟官方公報的英文版本為準。"
)

EDITIONS: dict[str, RequirementTextEdition] = {
    "ens": RequirementTextEdition(
        framework="ens",
        titles=TITLES_ORIGINAL,
        authority="西班牙國家官方公報 (Boletín Oficial del Estado)",
        instrument_scheme="BOE 識別碼",
        instrument_id="BOE-A-2022-7191",
        instrument_title=(
            "「Real Decreto 311/2022, de 3 de mayo, por el que se regula el Esquema Nacional de Seguridad」"
        ),
        edition="原始文字，2022 年 5 月 4 日 BOE 第 106 號",
        verified_on="2026-10-09",
        text_state=(
            "附件 I、II 與 III 維持其原始文字。記錄在案的唯一後續修正為 Real Decreto 1125/2024 "
            "(BOE-A-2024-22935)，僅變更第二附加條款，未更動措施集合及其適用性表。"
        ),
        source_url="https://www.boe.es/buscar/act.php?id=BOE-A-2022-7191",
        change_channel_url=(
            "https://www.boe.es/datosabiertos/api/legislacion-consolidada/id/BOE-A-2022-7191/analisis"
        ),
        change_channel_label="西班牙國家官方公報，針對此皇家法令之合併法規修正分析",
        language_note=(
            "各項措施的名稱與說明以西班牙文原文引用，即 Real Decreto 311/2022 的官方文字。"
            "此方案沒有其他語言的版本，因此本報告不另行翻譯，措施代碼維持不變。"
        ),
    ),
    "nis2": RequirementTextEdition(
        framework="nis2",
        titles=TITLES_UNOFFICIAL_TRANSLATION,
        authority="歐盟出版局",
        instrument_scheme="CELEX",
        instrument_id="32022L2555",
        instrument_title=(
            "「Directive (EU) 2022/2555 of the European Parliament and of the Council of 14 December 2022 "
            "on measures for a high common level of cybersecurity across the Union」"
        ),
        edition="歐盟官方公報原始文字的英文版本，2022 年 12 月 27 日 OJ L 333",
        verified_on="2026-10-13",
        text_state=(
            "沒有修正，也沒有合併版本。唯一具有英文版本的更正 32022L2555R(04) 更正的是第 19 條第 1 項，"
            "未涉及第 21 條。"
        ),
        source_url="https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32022L2555",
        change_channel_url="http://publications.europa.eu/resource/celex/32022L2555",
        change_channel_label=_CELLAR_LABEL,
        language_note=_EU_TITLES_NOTE,
    ),
    "dora": RequirementTextEdition(
        framework="dora",
        titles=TITLES_UNOFFICIAL_TRANSLATION,
        authority="歐盟出版局",
        instrument_scheme="CELEX",
        instrument_id="32022R2554",
        instrument_title=(
            "「Regulation (EU) 2022/2554 of the European Parliament and of the Council of 14 December 2022 "
            "on digital operational resilience for the financial sector」"
        ),
        edition="歐盟官方公報原始文字的英文版本，2022 年 12 月 27 日 OJ L 333",
        verified_on="2026-10-13",
        text_state=(
            "沒有修正，也沒有合併版本。記錄在案的九項更正均無英文版本，因此此處所依據的英文文字為未經更正的原始文字。"
        ),
        source_url="https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32022R2554",
        change_channel_url="http://publications.europa.eu/resource/celex/32022R2554",
        change_channel_label=_CELLAR_LABEL,
        language_note=_EU_TITLES_NOTE,
    ),
    "iso27001": RequirementTextEdition(
        framework="iso27001",
        titles=TITLES_UNOFFICIAL_TRANSLATION,
        authority="ISO/IEC",
        instrument_scheme="ISO/IEC 標準",
        instrument_id="27001:2022",
        instrument_title=(
            "「Information security, cybersecurity and privacy protection. "
            "Information security management systems. Requirements」"
        ),
        edition="2022 年 10 月的第三版",
        verified_on="2026-10-13",
        text_state=(
            "附錄 A 的控制措施編號與標題讀取自 ISO/IEC 27002:2022 (2022-02 第三版，2022-03 更正版) "
            "的官方免費預覽，其第 5 至第 8 節的編號與標題相同。標準本身的文字受著作權保護，未予轉錄。"
        ),
        source_url="",
        requirement_text_note=(
            "因此本報告以編號與標題引用每一項控制措施，與驗證稽核人員的引用方式相同，並以自己的文字說明該控制措施的主題。"
            "具有效力的文字載於貴單位自有的標準文本，實作指引則載於 ISO/IEC 27002:2022。"
        ),
        language_note=(
            "控制措施的標題為 ADscan 的翻譯，並非官方文字，其編號維持不變。如有出入，以標準本身的文字為準。"
        ),
    ),
    "pci_dss": RequirementTextEdition(
        framework="pci_dss",
        titles=TITLES_UNOFFICIAL_TRANSLATION,
        authority="PCI Security Standards Council",
        instrument_scheme="PCI DSS 版本",
        instrument_id="4.0.1",
        instrument_title="「Payment Card Industry Data Security Standard: Requirements and Testing Procedures」",
        edition="4.0.1 版，2024 年 6 月 11 日發布",
        verified_on="2026-04-21",
        text_state="此為 v4.0 的有限修訂，沒有新增或刪除的要求。v4.x 中訂有未來生效日的要求已於 2025 年 3 月 31 日生效。",
        source_url="https://www.pcisecuritystandards.org/document_library/",
        change_channel_url="https://www.pcisecuritystandards.org/document_library/",
        change_channel_label="PCI Security Standards Council 文件庫",
        language_note=(
            "各項要求的標題為 ADscan 的翻譯，並非官方文字。參考文字為 PCI Security Standards Council 發布的英文版本。"
        ),
    ),
    "cis": RequirementTextEdition(
        framework="cis",
        titles=TITLES_UNOFFICIAL_TRANSLATION,
        authority="Center for Internet Security",
        instrument_scheme="CIS Benchmark 版本",
        instrument_id="4.0.0",
        instrument_title="「CIS Microsoft Windows Server 2022 Benchmark」",
        edition="4.0.0 版，日期為 2025 年 5 月 23 日",
        verified_on="2026-09-10",
        text_state=(
            "這是經共識制定的強化基準，而非法規。ADscan 依其可觀察到的建議事項列報，"
            "而 CIS 會在不同版本的基準之間重新編號，因此控制措施代碼係對照觀察到該項目之主機的基準引用。"
        ),
        source_url="https://www.cisecurity.org/cis-benchmarks",
        change_channel_url="https://www.cisecurity.org/cis-benchmarks",
        change_channel_label="Center for Internet Security 基準文件庫",
        language_note=(
            "各項建議事項為 ADscan 的翻譯，並非官方文字。原則名稱及其值維持英文，與主控台顯示的內容相同；"
            "參考文字為 CIS 發布的英文基準。"
        ),
    ),
}

#: No official Traditional Chinese text is held for any requirement.
REQUIREMENTS: dict[str, dict] = {}
