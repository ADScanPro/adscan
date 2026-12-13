"""Report language: render client documents in any registered language.

The language is a property of the shared report layer (spec
``docs/superpowers/specs/2026-11-17-report-language-es.md``): one runtime, one
Jinja installer, one option, consumed by every PRO deliverable and the LITE
report. It changes ADscan's own prose, numbers and dates, never an Active
Directory object name, a command or a value read from the client's directory.

* :mod:`.languages` is the registry: everything a language needs is data there.
* :mod:`.runtime` holds the active language and the gettext-style lookups.
* :mod:`.formatting` writes numbers and dates from the registry's data.
* :mod:`.jinja` installs all of it into a template environment.
* :mod:`.extract` and :mod:`.style` are what the guards under
  ``tests/unit/i18n/`` are built on.

Importing this package costs only the standard library: the host launcher and
the web backend reach it through ``adscan_core.report_options`` and ship no
Jinja. The template installer therefore lives in its own module, imported by
the renderers only: ``from adscan_core.reporting.i18n.jinja import
install_report_i18n``.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.formatting import (
    format_date,
    format_datetime,
    format_decimal,
    format_int,
    format_iso_date,
    format_list,
    join_sentences,
    format_percent,
    format_percent_auto,
)
from adscan_core.reporting.i18n.languages import LANGUAGES, SOURCE_LANGUAGE, get_language, resolve_language_code
from adscan_core.reporting.i18n.runtime import (
    _,
    active_report_language,
    gettext,
    gettext_noop,
    is_translation,
    ngettext,
    npgettext,
    pgettext,
    persists_in_source_language,
    pgettext_noop,
    register_messages,
    report_language_scope,
    tr,
    translation_gaps,
    trn,
)

__all__ = [
    "LANGUAGES",
    "SOURCE_LANGUAGE",
    "_",
    "active_report_language",
    "format_date",
    "format_datetime",
    "format_decimal",
    "format_int",
    "format_iso_date",
    "format_list",
    "format_percent",
    "format_percent_auto",
    "get_language",
    "join_sentences",
    "gettext",
    "gettext_noop",
    "is_translation",
    "ngettext",
    "npgettext",
    "pgettext",
    "persists_in_source_language",
    "pgettext_noop",
    "register_messages",
    "report_language_scope",
    "resolve_language_code",
    "tr",
    "translation_gaps",
    "trn",
]
