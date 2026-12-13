"""Swedish password habits. Data only.

Months and seasons as a password writes them, capitalised, most common spelling first;
an accent-free form of the first spelling is derived by the engine when it is not
listed. Source: Swedish months and seasons: Svenska Akademiens ordlista.
"""

from __future__ import annotations

from adscan_core.password_locales.data.licensed.catalog import (
    PWDB_SV,
)
from adscan_core.password_locales.model import LocalePack

PACK = LocalePack(
    code="sv",
    label="Swedish",
    summary="Swedish month and season names.",
    months=(
        ("Januari",),
        ("Februari",),
        ("Mars",),
        ("April",),
        ("Maj",),
        ("Juni",),
        ("Juli",),
        ("Augusti",),
        ("September",),
        ("Oktober",),
        ("November",),
        ("December",),
    ),
    seasons=(
        ("Vinter",),
        ("Var", "Vår"),
        ("Sommar",),
        ("Host", "Höst"),
    ),
    licensed_lists=(PWDB_SV,),
)
