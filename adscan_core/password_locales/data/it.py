"""Italian password habits. Data only.

Months and seasons as a password writes them, capitalised, most common spelling first;
an accent-free form of the first spelling is derived by the engine when it is not
listed. Source: Italian months and seasons: Accademia della Crusca, Treccani
vocabolario.
"""

from __future__ import annotations

from adscan_core.password_locales.data.licensed.catalog import (
    PWDB_IT,
)
from adscan_core.password_locales.model import LocalePack

PACK = LocalePack(
    code="it",
    label="Italian",
    summary="Italian month and season names.",
    months=(
        ("Gennaio",),
        ("Febbraio",),
        ("Marzo",),
        ("Aprile",),
        ("Maggio",),
        ("Giugno",),
        ("Luglio",),
        ("Agosto",),
        ("Settembre",),
        ("Ottobre",),
        ("Novembre",),
        ("Dicembre",),
    ),
    seasons=(
        ("Inverno",),
        ("Primavera",),
        ("Estate",),
        ("Autunno",),
    ),
    licensed_lists=(PWDB_IT,),
)
