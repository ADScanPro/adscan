"""English: the base pack every estate gets. Data only.

English is not a directory locale (no localised vocabulary to register), so this
pack is not reached through the directory-locale registry and is not a policy
choice: it is always active, whatever the language profile says. Its months and
seasons are the words the month/season spray and the targeted crack list start
from. ``Autumn`` and the American ``Fall`` are both common in passwords.
"""

from __future__ import annotations

from adscan_core.password_locales.model import LocalePack

PACK = LocalePack(
    code="en",
    label="English",
    summary="English month and season names, always included.",
    months=(
        ("January",),
        ("February",),
        ("March",),
        ("April",),
        ("May",),
        ("June",),
        ("July",),
        ("August",),
        ("September",),
        ("October",),
        ("November",),
        ("December",),
    ),
    seasons=(("Winter",), ("Spring",), ("Summer",), ("Autumn", "Fall")),
)
