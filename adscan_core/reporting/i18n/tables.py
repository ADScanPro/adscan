"""Static index of the shipped message tables, per language.

Imported with ordinary ``import`` statements (never ``importlib``), so
PyInstaller, PyArmor, the LITE image and the Windows bundle all carry the tables
as modules with nothing to declare. A new language adds one import and one
entry here. The PRO tables register themselves from
``adscan_internal.pro.reporting``, because ``adscan_core`` never imports ``pro``.
"""

from __future__ import annotations

from typing import Mapping, Sequence

from adscan_core.reporting.i18n import es, zh_tw
from adscan_core.reporting.i18n.runtime import Message

CORE_TABLES: dict[str, Sequence[Mapping[str, Message]]] = {
    "es": es.TABLES,
    "zh-TW": zh_tw.TABLES,
}
