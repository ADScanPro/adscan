"""German password habits. Data only.

Months and seasons as a password writes them, capitalised, most common spelling first;
an accent-free form of the first spelling is derived by the engine when it is not
listed. Source: German months and seasons: Duden. An umlaut is written out (Maerz) or
dropped (Marz) when a keyboard or system refused it.
"""

from __future__ import annotations

from adscan_core.password_locales.data.licensed.catalog import (
    PWDB_DE,
)
from adscan_core.password_locales.model import LocalePack

PACK = LocalePack(
    code="de",
    label="German",
    summary="German month and season names, umlauts written out and dropped.",
    months=(
        ("Januar",),
        ("Februar",),
        ("Maerz", "März"),
        ("April",),
        ("Mai",),
        ("Juni",),
        ("Juli",),
        ("August",),
        ("September",),
        ("Oktober",),
        ("November",),
        ("Dezember",),
    ),
    seasons=(
        ("Winter",),
        ("Fruehling", "Frühling", "Fruehjahr"),
        ("Sommer",),
        ("Herbst",),
    ),
    licensed_lists=(PWDB_DE,),
)
