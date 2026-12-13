"""Basque password habits. Data only.

Months and seasons as a password writes them, capitalised, most common spelling first;
an accent-free form of the first spelling is derived by the engine when it is not
listed. Source: Basque months and seasons: Euskaltzaindia, Euskaltzaindiaren Hiztegia.
"""

from __future__ import annotations

from adscan_core.password_locales.model import LocalePack

PACK = LocalePack(
    code="eu",
    label="Basque",
    summary="Basque month and season names.",
    months=(
        ("Urtarrila",),
        ("Otsaila",),
        ("Martxoa",),
        ("Apirila",),
        ("Maiatza",),
        ("Ekaina",),
        ("Uztaila",),
        ("Abuztua",),
        ("Iraila",),
        ("Urria",),
        ("Azaroa",),
        ("Abendua",),
    ),
    seasons=(
        ("Negua",),
        ("Udaberria",),
        ("Uda",),
        ("Udazkena",),
    ),
)
