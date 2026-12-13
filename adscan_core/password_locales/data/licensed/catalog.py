"""The licensed password lists the packs carry, with their provenance. Data only.

Each entry names an upstream project, its licence and who the licence credits;
the passwords are in the sibling module of the same name. The licence texts are
reproduced in ``THIRD_PARTY_NOTICES.md`` at the repository root. A list is
tried only when its pack's language is active for the estate.
"""

from __future__ import annotations

from adscan_core.password_locales.model import LicensedPasswordList

_RICHELIEU_URL = "https://github.com/tarraschk/richelieu"
_PWDB_URL = "https://github.com/ignis-sec/Pwdb-Public"
_JEANPHORN_URL = "https://github.com/jeanphorn/wordlist"

_RICHELIEU_HOLDER = "Maxime Alay-Eddine and Paul Barbaste"
_PWDB_HOLDER = "Ata Hakçıl"
_JEANPHORN_HOLDER = "jeanphorn"

#: Richelieu's 1,000 and 5,000 lists are the first lines of the 20,000 list, so
#: one list serves the crack tier and its head serves the spray shortlist.
RICHELIEU_FR = LicensedPasswordList(
    source="richelieu",
    title="Richelieu",
    description="most common French passwords",
    url=_RICHELIEU_URL,
    licence="CC BY 4.0",
    holder=_RICHELIEU_HOLDER,
    module="richelieu_fr",
    spray_top=20,
)


def _pwdb(module: str, language: str) -> LicensedPasswordList:
    return LicensedPasswordList(
        source="pwdb-public",
        title="Pwdb-Public",
        description=f"top 150 {language} passwords",
        url=_PWDB_URL,
        licence="MIT",
        holder=_PWDB_HOLDER,
        module=module,
        spray_top=10,
    )


PWDB_FI = _pwdb("pwdb_fi", "Finnish")
PWDB_FR = _pwdb("pwdb_fr", "French")
PWDB_DE = _pwdb("pwdb_de", "German")
PWDB_IT = _pwdb("pwdb_it", "Italian")
PWDB_PL = _pwdb("pwdb_pl", "Polish")
PWDB_PT = _pwdb("pwdb_pt", "Portuguese")
PWDB_ES = _pwdb("pwdb_es", "Spanish")
PWDB_SV = _pwdb("pwdb_sv", "Swedish")
PWDB_ZH_MANDARIN = _pwdb("pwdb_zh_mandarin", "Mandarin")
PWDB_ZH_CANTONESE = _pwdb("pwdb_zh_cantonese", "Cantonese")

JEANPHORN_CHINESE_WEAK = LicensedPasswordList(
    source="jeanphorn-wordlist",
    title="jeanphorn/wordlist",
    description="Chinese-context weak passwords",
    url=_JEANPHORN_URL,
    licence="MIT",
    holder=_JEANPHORN_HOLDER,
    module="jeanphorn_chinese_weak",
    spray_top=0,
)

#: Every list, for the notices and the contract tests.
ALL_LISTS: tuple[LicensedPasswordList, ...] = (
    RICHELIEU_FR,
    PWDB_FI,
    PWDB_FR,
    PWDB_DE,
    PWDB_IT,
    PWDB_PL,
    PWDB_PT,
    PWDB_ES,
    PWDB_SV,
    PWDB_ZH_MANDARIN,
    PWDB_ZH_CANTONESE,
    JEANPHORN_CHINESE_WEAK,
)
