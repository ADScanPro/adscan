"""Portuguese password habits. Data only.

Months and seasons as a password writes them, capitalised, most common spelling first;
an accent-free form of the first spelling is derived by the engine when it is not
listed. Source: Portuguese months and seasons: Academia Brasileira de Letras and the
Acordo Ortografico de 1990 (lower case in prose; capitalised as a password token).
"""

from __future__ import annotations

from adscan_core.password_locales.data.licensed.catalog import (
    PWDB_PT,
)
from adscan_core.password_locales.model import LocalePack

PACK = LocalePack(
    code="pt",
    label="Portuguese",
    summary="Portuguese month and season names (Portugal and Brazil).",
    months=(
        ("Janeiro",),
        ("Fevereiro",),
        ("Marco", "Março"),
        ("Abril",),
        ("Maio",),
        ("Junho",),
        ("Julho",),
        ("Agosto",),
        ("Setembro",),
        ("Outubro",),
        ("Novembro",),
        ("Dezembro",),
    ),
    seasons=(
        ("Inverno",),
        ("Primavera",),
        ("Verao", "Verão"),
        ("Outono",),
    ),
    licensed_lists=(PWDB_PT,),
)
