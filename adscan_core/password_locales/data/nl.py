"""Dutch password habits. Data only.

Months and seasons as a password writes them, capitalised, most common spelling first;
an accent-free form of the first spelling is derived by the engine when it is not
listed. Source: Dutch months and seasons: Taalunie, Woordenlijst Nederlandse Taal.
"""

from __future__ import annotations

from adscan_core.password_locales.model import LocalePack

PACK = LocalePack(
    code="nl",
    label="Dutch",
    summary="Dutch month and season names.",
    months=(
        ("Januari",),
        ("Februari",),
        ("Maart",),
        ("April",),
        ("Mei",),
        ("Juni",),
        ("Juli",),
        ("Augustus",),
        ("September",),
        ("Oktober",),
        ("November",),
        ("December",),
    ),
    seasons=(
        ("Winter",),
        ("Lente", "Voorjaar"),
        ("Zomer",),
        ("Herfst", "Najaar"),
    ),
)
