"""French password habits. Data only.

Months and seasons as a password writes them, capitalised, most common spelling first;
an accent-free form of the first spelling is derived by the engine when it is not
listed. Source: French months and seasons: Academie francaise, Dictionnaire (accents
dropped as well as kept: Fevrier/Février).
"""

from __future__ import annotations

from adscan_core.password_locales.data.licensed.catalog import (
    RICHELIEU_FR,
    PWDB_FR,
)
from adscan_core.password_locales.model import LocalePack

PACK = LocalePack(
    code="fr",
    label="French",
    summary="French month and season names.",
    months=(
        ("Janvier",),
        ("Fevrier", "Février"),
        ("Mars",),
        ("Avril",),
        ("Mai",),
        ("Juin",),
        ("Juillet",),
        ("Aout", "Août"),
        ("Septembre",),
        ("Octobre",),
        ("Novembre",),
        ("Decembre", "Décembre"),
    ),
    seasons=(
        ("Hiver",),
        ("Printemps",),
        ("Ete", "Été"),
        ("Automne",),
    ),
    licensed_lists=(RICHELIEU_FR, PWDB_FR),
)
