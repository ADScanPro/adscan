"""Spanish password habits. Data only.

Months and seasons as a password writes them: capitalised (``Marzo2026``), the
season of autumn with and without the tilde (``Otono`` first: many systems and
keyboards outside Spain refused the character for years). Source: Real Academia
Espanola, Diccionario panhispanico de dudas, "meses" and "estaciones".
"""

from __future__ import annotations

from adscan_core.password_locales.data.licensed.catalog import (
    PWDB_ES,
)
from adscan_core.password_locales.model import DetectionSignals, LocalePack

PACK = LocalePack(
    code="es",
    label="Spanish",
    summary="Spanish season names and common Spanish base words.",
    seed_words=(
        "tequiero",
        "hola",
        "madrid",
        "barcelona",
        "espana",
        "futbol",
        "realmadrid",
        "barca",
    ),
    season_words=("primavera", "verano", "otono", "invierno"),
    months=(
        ("Enero",),
        ("Febrero",),
        ("Marzo",),
        ("Abril",),
        ("Mayo",),
        ("Junio",),
        ("Julio",),
        ("Agosto",),
        ("Septiembre", "Setiembre"),
        ("Octubre",),
        ("Noviembre",),
        ("Diciembre",),
    ),
    seasons=(("Invierno",), ("Primavera",), ("Verano",), ("Otono", "Otoño")),
    # The localized built-in account names (Administrador, Usuarios del
    # dominio) are what the RID-based inference reads.
    detection=DetectionSignals(environment_languages=("es",)),
    licensed_lists=(PWDB_ES,),
)
