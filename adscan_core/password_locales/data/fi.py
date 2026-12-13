"""Finnish password habits. Data only.

Months and seasons as a password writes them, capitalised, most common spelling first;
an accent-free form of the first spelling is derived by the engine when it is not
listed. Source: Finnish months and seasons: Kotimaisten kielten keskus, Kielitoimiston
sanakirja.
"""

from __future__ import annotations

from adscan_core.password_locales.data.licensed.catalog import (
    PWDB_FI,
)
from adscan_core.password_locales.model import LocalePack

PACK = LocalePack(
    code="fi",
    label="Finnish",
    summary="Finnish month and season names.",
    months=(
        ("Tammikuu",),
        ("Helmikuu",),
        ("Maaliskuu",),
        ("Huhtikuu",),
        ("Toukokuu",),
        ("Kesakuu", "Kesäkuu"),
        ("Heinakuu", "Heinäkuu"),
        ("Elokuu",),
        ("Syyskuu",),
        ("Lokakuu",),
        ("Marraskuu",),
        ("Joulukuu",),
    ),
    seasons=(
        ("Talvi",),
        ("Kevat", "Kevät"),
        ("Kesa", "Kesä"),
        ("Syksy",),
    ),
    licensed_lists=(PWDB_FI,),
)
