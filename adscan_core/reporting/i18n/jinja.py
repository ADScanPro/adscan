"""Install the report-language runtime into a Jinja environment.

Every environment that renders a client document goes through
:func:`install_report_i18n` (guard 8 fails on one that does not), the same way
it goes through ``install_terminal``. After it a template can use:

* ``{% trans %}…{% endtrans %}`` (trimmed by default), with
  ``{% pluralize %}`` and named variables; Jinja's new-style gettext, so the
  message is a ``%``-format string (``%(n)s route``, a literal ``%%``) and its
  variables are autoescaped;
* ``_()``, ``gettext``, ``ngettext``, ``pgettext``, ``npgettext`` in
  expressions;
* ``{{ report_lang }}`` for ``<html lang="…">`` (follows the active scope at
  render time, so a cached environment never goes stale);
* ``{{ sentence_gap }}`` between a bold lead-in sentence and the sentence
  after it: a space, or nothing in a language whose full stop takes none;
* ``{{ full_stop }}`` where the template itself closes a sentence after a value
  (``.``, or ``。``), ``{{ list_separator }}`` between the items of a list
  the template prints inline (``, ``, or ``、``), ``{{ comma }}`` and
  ``{{ colon }}`` between two parts of a sentence and after a label, the
  ``end_sentence(text)`` function and the ``join_with_connector(word)`` filter;
* ``format_int``, ``format_decimal``, ``format_percent``, ``format_date``,
  ``format_datetime`` as globals and filters.
"""

from __future__ import annotations

from typing import Any

import jinja2
from jinja2 import pass_context
from jinja2.runtime import Context
from markupsafe import Markup, escape

from adscan_core.reporting.i18n import formatting, runtime
from adscan_core.reporting.i18n.languages import LANGUAGES
from adscan_core.reporting.i18n.slots import PERCENT_SLOT, fit_document_spacing, fit_slot_spacing


class _ActiveSentenceGap:
    """Renders as the active language's gap between two sentences (a space, or nothing)."""

    def __str__(self) -> str:
        return LANGUAGES[runtime.active_report_language()].lists.sentence_separator

    def __html__(self) -> str:
        return str(self)


class _ActiveListField:
    """Renders as one field of the active language's list format (full stop, list separator)."""

    def __init__(self, field: str, *, mark_only: bool = False) -> None:
        self._field = field
        self._mark_only = mark_only

    def __str__(self) -> str:
        value = getattr(LANGUAGES[runtime.active_report_language()].lists, self._field)
        return value.rstrip(" ") if self._mark_only else value

    def __html__(self) -> str:
        return str(self)


class _ActiveLanguageCode:
    """Renders as the active language code wherever a template prints it."""

    def __str__(self) -> str:
        return runtime.active_report_language()

    def __html__(self) -> str:
        return runtime.active_report_language()


def _fill(context: Context, message: str, variables: dict[str, Any]) -> str:
    """Fill a translated ``%``-format message the way Jinja's new-style gettext does."""
    language = LANGUAGES[runtime.active_report_language()]
    autoescape = context.eval_ctx.autoescape
    if language.lists.unspaced_script:
        shown = {name: (escape(value) if autoescape else value) for name, value in variables.items()}
        message = fit_slot_spacing(message, PERCENT_SLOT, shown, language)
    rv: Any = Markup(message) if autoescape else message
    return rv % variables


@pass_context
def _fitting_gettext(__context: Context, __string: str, **variables: Any) -> str:
    return _fill(__context, runtime.gettext(__string), variables)


@pass_context
def _fitting_ngettext(__context: Context, __singular: str, __plural: str, __num: int, **variables: Any) -> str:
    variables.setdefault("num", __num)
    return _fill(__context, runtime.ngettext(__singular, __plural, __num), variables)


@pass_context
def _fitting_pgettext(__context: Context, __string_ctx: str, __string: str, **variables: Any) -> str:
    variables.setdefault("context", __string_ctx)
    return _fill(__context, runtime.pgettext(__string_ctx, __string), variables)


@pass_context
def _fitting_npgettext(
    __context: Context, __string_ctx: str, __singular: str, __plural: str, __num: int, **variables: Any
) -> str:
    variables.setdefault("context", __string_ctx)
    variables.setdefault("num", __num)
    return _fill(__context, runtime.npgettext(__string_ctx, __singular, __plural, __num), variables)


_FORMATTERS = {
    "format_int": formatting.format_int,
    "format_decimal": formatting.format_decimal,
    "format_percent": formatting.format_percent,
    "format_date": formatting.format_date,
    "format_datetime": formatting.format_datetime,
    "format_list": formatting.format_list,
}


class _FittedTemplate(jinja2.Template):
    """A template whose rendered document has its spacing fitted to the active language."""

    def render(self, *args: Any, **kwargs: Any) -> str:
        rendered = super().render(*args, **kwargs)
        language = LANGUAGES[runtime.active_report_language()]
        if not language.lists.spacing_punctuation:
            return rendered
        return fit_document_spacing(rendered, language)


def install_report_i18n(env: jinja2.Environment) -> jinja2.Environment:
    """Add the i18n extension, the lookups and the format helpers; return ``env``."""
    # Every document rendered through this environment has the whitespace beside
    # full-width punctuation dropped (a no-op in a language that has none).
    env.template_class = _FittedTemplate
    env.add_extension("jinja2.ext.i18n")
    env.install_gettext_callables(  # type: ignore[attr-defined]
        runtime.gettext,
        runtime.ngettext,
        newstyle=True,
        pgettext=runtime.pgettext,
        npgettext=runtime.npgettext,
    )
    env.policies["ext.i18n.trimmed"] = True
    # Jinja's own new-style callables fill a message with ``%``; these do the
    # same after fitting the spacing around each slot to its value, which is
    # the language's rule and a no-op in English and Spanish.
    env.globals.update(
        gettext=_fitting_gettext,
        ngettext=_fitting_ngettext,
        pgettext=_fitting_pgettext,
        npgettext=_fitting_npgettext,
        _=_fitting_gettext,
    )
    env.globals["report_lang"] = _ActiveLanguageCode()
    env.globals["sentence_gap"] = _ActiveSentenceGap()
    env.globals["full_stop"] = _ActiveListField("full_stop")
    env.globals["list_separator"] = _ActiveListField("separator")
    env.globals["comma"] = _ActiveListField("comma")
    env.globals["colon"] = _ActiveListField("colon")
    # The colon alone, for a label whose closing tag sits between it and the gap.
    env.globals["colon_mark"] = _ActiveListField("colon", mark_only=True)
    env.globals["end_sentence"] = formatting.end_sentence
    env.filters["join_with_connector"] = formatting.join_with_connector
    env.globals.update(_FORMATTERS)
    env.filters.update(_FORMATTERS)
    return env
