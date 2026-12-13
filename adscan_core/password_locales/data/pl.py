"""Polish password habits. Data only.

Months and seasons as a password writes them, capitalised, most common spelling first;
an accent-free form of the first spelling is derived by the engine when it is not
listed. Source: Polish months and seasons: Rada Jezyka Polskiego, Wielki slownik jezyka
polskiego.
"""

from __future__ import annotations

from adscan_core.password_locales.data.licensed.catalog import (
    PWDB_PL,
)
from adscan_core.password_locales.model import LocalePack

PACK = LocalePack(
    code="pl",
    label="Polish",
    summary="Polish month and season names, diacritics kept and dropped.",
    months=(
        ("Styczen", "Styczeń"),
        ("Luty",),
        ("Marzec",),
        ("Kwiecien", "Kwiecień"),
        ("Maj",),
        ("Czerwiec",),
        ("Lipiec",),
        ("Sierpien", "Sierpień"),
        ("Wrzesien", "Wrzesień"),
        ("Pazdziernik", "Październik"),
        ("Listopad",),
        ("Grudzien", "Grudzień"),
    ),
    seasons=(
        ("Zima",),
        ("Wiosna",),
        ("Lato",),
        ("Jesien", "Jesień"),
    ),
    licensed_lists=(PWDB_PL,),
)
