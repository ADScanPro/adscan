"""Catalan password habits. Data only.

Months and seasons as a password writes them, capitalised, most common spelling first;
an accent-free form of the first spelling is derived by the engine when it is not
listed. Source: Catalan months and seasons: Institut d'Estudis Catalans, Diccionari de
la llengua catalana.
"""

from __future__ import annotations

from adscan_core.password_locales.model import LocalePack

PACK = LocalePack(
    code="ca",
    label="Catalan",
    summary="Catalan month and season names.",
    months=(
        ("Gener",),
        ("Febrer",),
        ("Marc", "Març"),
        ("Abril",),
        ("Maig",),
        ("Juny",),
        ("Juliol",),
        ("Agost",),
        ("Setembre",),
        ("Octubre",),
        ("Novembre",),
        ("Desembre",),
    ),
    seasons=(
        ("Hivern",),
        ("Primavera",),
        ("Estiu",),
        ("Tardor",),
    ),
)
