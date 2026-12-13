"""The fixed scope block, rendered once for every PDF deliverable.

One renderer for the Security Assessment Report, the AD Control Coverage Report
and the executive progress report, so the block reads the same in all three
(the data and words come from ``adscan_core.reporting.assessment_scope_block``;
this module only lays them out). Same pattern as the shared command block
(``terminal.py``): a Jinja global ``assessment_scope_block(view)`` that returns
markup, and ``assessment_scope_css()`` for the template's ``<style>``.

A template includes it with::

    <style>{{ assessment_scope_css() }}</style>
    {{ assessment_scope_block(assessment_scope) }}

and the block prints nothing when the view is absent (``present`` False).
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any, Mapping

from markupsafe import Markup

_TEMPLATE = """
{%- if view and view.present -%}
<section class="ascope" id="assessment-scope">
  <div class="ascope-head">{{ view.heading }}</div>
  <p class="ascope-lead">{{ view.lead }}</p>
  <table class="ascope-table">
    <tbody>
    {%- for row in view.rows %}
      <tr class="ascope-row ascope-{{ row.key }}">
        <th scope="row">{{ row.label }}</th>
        <td>
          {%- if row.value %}<div class="ascope-value">{% if row.link %}<a href="{{ row.link }}">{{ row.value }}</a>{% else %}{{ row.value }}{% endif %}</div>{% endif -%}
          {%- if row['items'] %}<ul class="ascope-items">{% for item in row['items'] %}<li>{{ item }}</li>{% endfor %}</ul>{% endif -%}
          {%- for field in row.client_fields %}<div class="ascope-client"><span class="ascope-client-label">{{ field }}</span><span class="ascope-client-line"></span></div>{% endfor -%}
          {%- if row.note %}<div class="ascope-note">{{ row.note }}</div>{% endif -%}
          {%- if row.table %}
          <table class="ascope-digests"><tbody>
            {%- for entry in row.table %}<tr><td class="ascope-path">{{ entry.path }}</td><td class="ascope-hash">{{ entry.sha256 }}</td></tr>{% endfor %}
          </tbody></table>
          {%- endif %}
        </td>
      </tr>
    {%- endfor %}
    </tbody>
  </table>
</section>
{%- endif -%}
"""

_CSS = """
/* ADscan fixed scope block (report_design/scope_block.py). */
.ascope{margin:4mm 0 3mm;padding:3mm 3.5mm;border:1px solid var(--line,rgba(15,20,30,.18));
  border-radius:1.4mm;break-inside:auto;page-break-inside:auto}
.ascope-head{font-weight:700;font-size:10pt;line-height:1.3;margin:0 0 1mm;color:var(--text,var(--ink,inherit))}
.ascope-lead{font-size:8pt;line-height:1.45;margin:0 0 2mm;color:var(--text-2,var(--ink-2,inherit))}
.ascope-table{width:100%;border-collapse:collapse;font-size:8pt;line-height:1.45}
.ascope-row{break-inside:avoid;page-break-inside:avoid}
.ascope-row th{width:31%;text-align:left;vertical-align:top;font-weight:600;padding:1.1mm 2.5mm 1.1mm 0;
  color:var(--text,var(--ink,inherit));border-top:1px solid var(--line,rgba(15,20,30,.12))}
.ascope-row td{vertical-align:top;padding:1.1mm 0;color:var(--text-2,var(--ink-2,inherit));
  border-top:1px solid var(--line,rgba(15,20,30,.12));overflow-wrap:anywhere}
.ascope-row:first-child th,.ascope-row:first-child td{border-top:0}
.ascope-items{margin:0;padding:0 0 0 3.5mm}
.ascope-items li{margin:0 0 .5mm}
.ascope-client{display:flex;align-items:flex-end;gap:2mm;margin:.8mm 0 0}
.ascope-client-label{font-style:italic;white-space:nowrap;color:var(--text-3,var(--ink-3,inherit))}
.ascope-client-line{flex:1;border-bottom:1px solid var(--text-3,var(--ink-3,rgba(15,20,30,.5)));min-height:3.2mm}
.ascope-note{margin:.8mm 0 0;font-size:7.4pt;color:var(--text-3,var(--ink-3,inherit))}
.ascope-digests{width:100%;border-collapse:collapse;margin:1mm 0 0}
.ascope-digests td{padding:.4mm 2mm .4mm 0;font-family:'JetBrains Mono',monospace;font-size:6.4pt;
  vertical-align:top;overflow-wrap:anywhere;border:0}
.ascope-path{width:34%}
"""


@lru_cache(maxsize=1)
def _compiled() -> Any:
    from jinja2 import Environment  # noqa: PLC0415

    from adscan_core.reporting.i18n.jinja import install_report_i18n  # noqa: PLC0415

    # The block's words arrive already translated in the view; i18n is installed
    # so the environment follows the rule every report environment does.
    env = install_report_i18n(Environment(autoescape=True, trim_blocks=True, lstrip_blocks=True))
    return env.from_string(_TEMPLATE)


def render_assessment_scope_block(view: Mapping[str, Any] | None) -> Markup:
    """The block's HTML for one view (empty markup when the view is absent)."""
    if not isinstance(view, Mapping) or not view.get("present"):
        return Markup("")
    return Markup(_compiled().render(view=view))


def assessment_scope_css() -> Markup:
    """The block's stylesheet, for ``{{ assessment_scope_css() }}`` inside ``<style>``."""
    return Markup(_CSS)


def install_scope_block(env: Any) -> Any:
    """Register ``assessment_scope_block`` and ``assessment_scope_css`` on a Jinja environment."""
    env.globals["assessment_scope_block"] = render_assessment_scope_block
    env.globals["assessment_scope_css"] = assessment_scope_css
    return env


__all__ = ["assessment_scope_css", "install_scope_block", "render_assessment_scope_block"]
