"""Cytoscape.js-based attack-path renderer (via headless Playwright).

Produces modern, web-quality SVG diagrams that match the visual style of
the ADscan web dashboard (React Flow / Cytoscape aesthetic). Each diagram
is rendered off-screen in a headless Chromium instance, exported as SVG,
and embedded inline into the report template.

Requires Playwright:

    pip install playwright
    playwright install chromium
"""

from __future__ import annotations

import dataclasses
import importlib
import json
import os
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any

from adscan_internal.services.report_diagrams.base import (
    AttackPathRenderer,
    register_renderer,
)
from adscan_internal.services.report_diagrams.palette import (
    EDGE_STYLES,
    ACCESS_MAPPED_STAGE_CLASS,
    ACCESS_STAGE_CLASS,
    ENTRY_MARKER_CLASS,
    ENTRY_RING_OFFSET,
    ENTRY_RING_WIDTH,
    HELD_MAPPED_STAGE_CLASS,
    HELD_STAGE_CLASS,
    IN_PLACE_MARKER_CLASS,
    IN_PLACE_STEP_EDGE_CLASS,
    OBJECT_PROPERTY_CLASS,
    STATE_TRACK_CLASS,
    NODE_STYLES,
    PRESENCE_EDGE_CLASS,
    ROUTE_END_EDGE_CLASS,
    ROUTE_END_OPACITY,
    ROUTE_SPLIT_NODE_CLASS,
    SLATE_PALE,
    LegendEntry,
    build_legend,
    classify_node_kind,
    collect_declared_node_kinds,
    collect_group_nodes,
    edge_status_for_step,
    edge_style,
    legend_for_elements,
    node_style,
    iter_node_styles,
    entry_ring_color,
    normalize_edge_status,
    resolve_document_node_kinds,
    strongest_edge_status,
    surface_edge_classes,
    surface_node_notes,
    surface_overlay,
)
from adscan_internal.services.node_label_display import format_graph_node_label as format_node_label
from adscan_core.reporting.object_state_track import is_held_stage
from adscan_internal.services.report_diagrams.state_track import (
    DrawnTrack,
    path_step_source_proven,
    property_note,
    stage_element_id,
    stage_text,
    tracks_for_path,
    tracks_for_surface,
)
from adscan_internal.services.attack_relation_labels import (
    business_relation_phrase,
    business_relation_phrase_for_target,
)
from adscan_internal.services.relay_status_constants import (
    CONFIGURATION_CLOSE_STATUS,
)
from adscan_internal.services.report_diagrams.route_style import (
    COMPACT_GEOMETRY,
    GEOMETRY,
    ICONS,
    SMALLEST_TEXT,
    WALKED_EDGE_STATUSES,
    Capsule,
    ReachedAt,
    is_tier0,
    layout_font_css,
    narrowed_text_roles,
    numbered_steps,
    object_card,
    order_legend,
    outcome_card,
    reached_at_step,
    route_colors,
    route_legend_rows,
    route_node_tiers,
    route_title,
    stage_card,
    step_targets_domain_controller,
    text_roles_for_page,
    with_swatches,
)
from adscan_core.offline import offline_mode_enabled
from adscan_internal.services.report_diagrams.elk_layout import ELK_LAYOUT_JS
from adscan_internal.services.report_diagrams.svg_export import SVG_EXPORT_JS
from adscan_core.reporting.i18n.runtime import tr, trn
from adscan_core.rich_output import print_exception, print_info_debug

#: Why the renderer is unavailable, for the operator's debug line (never in a report).
_PLAYWRIGHT_MISSING = "playwright not importable ({exc}). Install with: pip install playwright && playwright install chromium"


# CDN URLs — used only when local vendor files are absent (dev/online fallback).
_CYTOSCAPE_JS_URL = "https://unpkg.com/cytoscape@3.30.4/dist/cytoscape.min.js"
_DAGRE_URL = "https://unpkg.com/dagre@0.8.5/dist/dagre.min.js"
_CYTOSCAPE_DAGRE_URL = "https://unpkg.com/cytoscape-dagre@2.5.0/cytoscape-dagre.js"
_ELK_URL = "https://unpkg.com/elkjs@0.12.2/lib/elk.bundled.js"

# In a PyInstaller onefile bundle __file__ is inside a temp _MEIPASS dir; resolve accordingly.
_VENDOR_DIR = (
    Path(sys._MEIPASS) / "adscan_internal/services/report_diagrams/vendor_js"
    if getattr(sys, "frozen", False)
    else Path(__file__).parent / "vendor_js"
)
_VENDOR_FILES = {
    "cy":      ("cytoscape-3.30.4.min.js",   _CYTOSCAPE_JS_URL),
    "dagre":   ("dagre-0.8.5.min.js",        _DAGRE_URL),
    "cydagre": ("cytoscape-dagre-2.5.0.js",  _CYTOSCAPE_DAGRE_URL),
    # elkjs, under its EPL-2.0 option, unmodified (vendor_js/THIRD_PARTY_LICENSES.txt).
    "elk":     ("elk-0.12.2.bundled.js",     _ELK_URL),
}


def _load_vendor_js() -> dict[str, str]:
    """Return JS content for each library, preferring local vendor files over CDN URLs.

    Returns a dict with keys 'cy', 'dagre', 'cydagre'. Values are either
    the raw JS source (for inline injection) or a CDN URL string prefixed with
    'URL:' (for <script src> fallback). Callers must inspect the prefix.
    """
    result: dict[str, str] = {}
    for key, (filename, cdn_url) in _VENDOR_FILES.items():
        vendor_path = _VENDOR_DIR / filename
        if vendor_path.is_file():
            result[key] = "INLINE:" + vendor_path.read_text(encoding="utf-8")
        else:
            result[key] = "URL:" + cdn_url
    return result


def _build_script_tags(vendor: dict[str, str]) -> str:
    """Build <script> tags from vendor dict — inline JS or <script src> CDN."""
    tags: list[str] = []
    for js in vendor.values():
        if js.startswith("INLINE:"):
            tags.append(f"<script>{js[7:]}</script>")
        elif not offline_mode_enabled():
            # The CDN fallback is a network fetch; offline mode never emits it.
            tags.append(f'<script src="{js[4:]}"></script>')
    return "\n".join(tags)


_HTML_SHELL = """<!DOCTYPE html>
<html><head>
<meta charset="utf-8"/>
<style>
  __FONTS__
  html, body { margin: 0; padding: 0; background: transparent; }
  #cy { width: __W__px; height: __H__px; }
  body { font-family: Inter, -apple-system, 'Segoe UI', Arial, sans-serif; }
</style>
__SCRIPTS__
</head>
<body>
<div id="cy"></div>
<script>
window.__adscanReportReady = false;
const ELEMENTS = __ELEMENTS__;
const STYLE = __STYLE__;
const LAYOUT = __LAYOUT__;
const PAD = __PAD__;
const cy = cytoscape({
  container: document.getElementById('cy'),
  elements: ELEMENTS,
  style: STYLE,
  layout: {name: 'preset'},
  userZoomingEnabled: false,
  userPanningEnabled: false,
  boxSelectionEnabled: false,
  autoungrabify: true
});

// ── The route style: measure every card and capsule with the shipped faces ──
const ROLES = LAYOUT.adscanRoles || {};
const G = LAYOUT.adscanGeom || {};
const measureCtx = document.createElement('canvas').getContext('2d');
function fontOf(role) {
  return role.weight + ' ' + role.size + 'px ' + (role.mono ? "'JetBrains Mono', monospace" : "Inter, sans-serif");
}
function isWide(cp) {
  return (cp >= 0x1100 && cp <= 0x115F) || (cp >= 0x2E80 && cp <= 0xA4CF) ||
    (cp >= 0xAC00 && cp <= 0xD7A3) || (cp >= 0xF900 && cp <= 0xFAFF) ||
    (cp >= 0xFE30 && cp <= 0xFE4F) || (cp >= 0xFF00 && cp <= 0xFF60) ||
    (cp >= 0xFFE0 && cp <= 0xFFE6) || cp >= 0x20000;
}
// A full-width glyph advances one em whatever face the host falls back to,
// so it is counted, not measured.
function measure(text, role) {
  measureCtx.font = fontOf(role);
  let narrow = '', wide = 0;
  for (const ch of text) { if (isWide(ch.codePointAt(0))) { wide += 1; } else { narrow += ch; } }
  return (measureCtx.measureText(narrow).width + wide * role.size) * (G.sizing_slack || 1.05);
}
function wrapLine(text, role) {
  const maxW = role.maxW || 150;
  const out = [];
  let cur = '';
  const pushWord = (word) => {
    const cand = cur ? cur + ' ' + word : word;
    if (!cur || measure(cand, role) <= maxW) { cur = cand; return; }
    out.push(cur); cur = word;
  };
  // A name the card can hold by growing stays whole: a domain or an account
  // reads as one name. Only a name wider than that breaks, and then only
  // after a separator it already carries (never inside a DNS label).
  const growW = role.growW || maxW;
  String(text).split(/\\s+/).filter(Boolean).forEach(word => {
    if (measure(word, role) <= maxW) { pushWord(word); return; }
    if (measure(word, role) <= growW) {
      if (cur) { out.push(cur); }
      cur = word;
      return;
    }
    // A word wider than the card: break it after a separator a name already
    // carries (the dots of a domain, a backslash, an @), and only a name with
    // none (a CJK name has no spaces) by glyph.
    const tokens = word.match(/[^.\\\\@_\\/-]+[.\\\\@_\\/-]*|[.\\\\@_\\/-]+/g) || [word];
    // The first piece may follow the words before it on their line; every
    // later piece of the same name starts a line of its own (no space added).
    let piece = '';
    let first = true;
    const flush = () => {
      if (!piece) { return; }
      if (first) { pushWord(piece); first = false; }
      else { out.push(cur); cur = piece; }
      piece = '';
    };
    tokens.forEach(tok => {
      if (measure(piece + tok, role) <= maxW) { piece += tok; return; }
      flush();
      if (measure(tok, role) <= maxW) { piece = tok; return; }
      for (const ch of tok) {
        if (piece && measure(piece + ch, role) > maxW) { flush(); }
        piece += ch;
      }
    });
    flush();
  });
  if (cur) { out.push(cur); }
  return out.length ? out : [''];
}
function lineHeight(role) { return role.size * 1.24; }
function setLines(lines) {
  // -> [{text, role, w, y}] with y the baseline offset from the top of the block.
  const out = [];
  let y = 0, w = 0;
  lines.forEach((line, i) => {
    const role = ROLES[line.role] || ROLES.detail;
    if (i > 0) { y += G.line_gap || 2.5; }
    const text = role.upper ? String(line.text).toUpperCase() : String(line.text);
    wrapLine(text, role).forEach(part => {
      const lw = measure(part, role);
      w = Math.max(w, lw);
      y += lineHeight(role);
      out.push({text: part, role: line.role, w: lw, y: y - role.size * 0.27});
    });
  });
  return {lines: out, w: w, h: y};
}
function sizeCard(n) {
  const card = n.data('card');
  if (!card) { return; }
  const block = setLines(card.lines || []);
  const hasMark = !!(card.icon || card.target);
  const left = hasMark ? G.card_pad_x + G.icon_box + G.icon_gap : G.card_pad_x;
  let w = left + block.w + G.card_pad_x;
  let h = Math.max(hasMark ? G.icon_box : 0, block.h) + 2 * G.card_pad_y;
  if (card.centered) { w = Math.max(w, 56); }
  n.scratch('_adscan', {block: block, left: left});
  n.style({width: Math.ceil(w), height: Math.ceil(h)});
}
function sizeCapsule(e) {
  const cap = e.data('capsule');
  if (!cap) { return 0; }
  const block = setLines([{text: cap.text, role: 'capsule'}]);
  const num = (cap.number !== null && cap.number !== undefined) ? 2 * G.step_radius + G.step_gap : 0;
  const w = 2 * G.capsule_pad_x + num + block.w;
  const h = Math.max(num ? 2 * G.step_radius : 0, block.h) + 2 * G.capsule_pad_y;
  e.scratch('_adscan', {block: block, w: w, h: h, num: num});
  return w;
}

async function layOut() {
  if (document.fonts) {
    const loads = [];
    Object.values(ROLES).forEach(role => { loads.push(document.fonts.load(fontOf(role), 'Ag')); });
    try { await Promise.all(loads); } catch (e) { /* measure with the fallback */ }
  }
  cy.nodes().forEach(sizeCard);
  let widestCapsule = 0, tallestCap = 0;
  cy.edges().forEach(e => {
    widestCapsule = Math.max(widestCapsule, sizeCapsule(e));
    const sc = e.scratch('_adscan');
    if (sc) { tallestCap = Math.max(tallestCap, sc.h); }
  });

  // ELK lays the graph out and reserves each capsule's room; dagre is the
  // fallback when ELK is not loaded or cannot lay this graph out, and the
  // page says so (``__adscanElkError``) rather than drawing nothing.
  let zones = null;
  let engine = 'dagre';
  if (LAYOUT.adscanEngine === 'elk') {
    if (!window.ELK) {
      window.__adscanElkError = 'the ELK script is not loaded';
    } else {
      try { zones = await elkLayOut(); engine = 'elk'; }
      catch (err) { window.__adscanElkError = String((err && err.message) || err); }
    }
  }
  if (engine === 'dagre') { zones = dagreLayOut(widestCapsule, tallestCap); }
  window.__adscanEngine = engine;
  finish(zones, engine);
}

function headerFor(width) {
  const T = LAYOUT.adscanTitle || {};
  if (!T.title) { return null; }
  const tRole = Object.assign({}, ROLES.title, {maxW: Math.max(width, 320)});
  const sRole = Object.assign({}, ROLES.subtitle, {maxW: Math.max(width, 320)});
  const saved = [ROLES.title, ROLES.subtitle];
  ROLES.title = tRole; ROLES.subtitle = sRole;
  const lines = [{text: T.title, role: 'title'}];
  if (T.subtitle) { lines.push({text: T.subtitle, role: 'subtitle'}); }
  const block = setLines(lines);
  ROLES.title = saved[0]; ROLES.subtitle = saved[1];
  block.gapAfter = G.title_gap || 14;
  return block;
}

// How large the smallest text prints for a laid-out box: the diagram is drawn
// at the narrower of its natural size (0.75pt per unit), the column width and
// the height it may take on a page.
function printScale(box) {
  const hdr = headerFor(box.w);
  const W = Math.max(box.w, hdr ? hdr.w : 0) + PAD * 2;
  const H = box.h + (hdr ? hdr.h + hdr.gapAfter : 0) + PAD * 2;
  const col = LAYOUT.adscanColumnPt || 493.2;
  const maxH = LAYOUT.adscanMaxHeightPt || 1e9;
  return Math.min(0.75, col / W, maxH / H);
}

async function elkLayOut() {
  const candidates = LAYOUT.adscanElkCandidates || [{direction: 'RIGHT'}, {direction: 'DOWN'}];
  let best = null, lastError = null;
  for (const candidate of candidates) {
    let result;
    try { result = await window.__adscanElkRun(cy, LAYOUT, candidate); }
    catch (err) {
      lastError = err;
      (window.__adscanElkScores = window.__adscanElkScores || []).push(
        {candidate: candidate, error: String((err && err.message) || err)});
      continue;
    }
    const scale = printScale(result.box);
    (window.__adscanElkScores = window.__adscanElkScores || []).push(
      {candidate: candidate, scale: scale, w: result.box.w, h: result.box.h});
    // Keep the layout that prints larger; the first listed wins a tie.
    if (!best || scale > best.scale + 1e-4) { best = {scale: scale, result: result}; }
  }
  // A chain may also be folded onto rows (each row laid out by ELK).
  const units = (LAYOUT.adscanElkFold && window.__adscanElkRowsAvailable) ? window.__adscanElkRowsAvailable(cy) : 0;
  for (let rows = 2; units >= 3 && rows <= units; rows++) {
    let result;
    try { result = await window.__adscanElkRows(cy, LAYOUT, rows); }
    catch (err) { lastError = err; continue; }
    const scale = printScale(result.box);
    (window.__adscanElkScores = window.__adscanElkScores || []).push(
      {candidate: result.candidate, scale: scale, w: result.box.w, h: result.box.h});
    if (!best || scale > best.scale + 1e-4) { best = {scale: scale, result: result}; }
  }
  if (!best) { throw (lastError || new Error('ELK laid out no candidate')); }
  window.__adscanElkChoice = best.result.candidate;
  return window.__adscanElkApply(cy, best.result);
}

function dagreLayOut(widestCapsule, tallestCap) {
  // The gap between two ranks holds the capsule on the move between them: its
  // width when the ranks run across the page, its height when they run down.
  const across = (LAYOUT.rankDir || 'TB') === 'LR';
  const capExtent = across ? widestCapsule : tallestCap;
  if (capExtent) {
    LAYOUT.rankSep = Math.max(LAYOUT.rankSep || 90, Math.ceil(capExtent + 2 * (G.clearance || 22)));
  }
  cy.layout(Object.assign({}, LAYOUT, {name: 'dagre'})).run();

  // Fold a long chain onto several rows when one row would print its labels
  // too small (see the legible-type contract). Every row reads LEFT TO RIGHT,
  // like a line of text, and the step that carries the chain to the next row
  // returns to the left margin under the row it leaves.
  const wrapRows = LAYOUT.adscanWrapRows || 1;
  const rowOf = {};
  if (wrapRows > 1) {
    // The members of the chain are the drawn cards: a state-track frame is not
    // one (it wraps its stages), and its stages travel together, so an
    // object's track is never split across two rows.
    const chain = cy.nodes().filter(el => !el.isParent())
      .sort((a, b) => a.position('x') - b.position('x'));
    const n = chain.length;
    const perRow = Math.ceil(n / wrapRows);
    const units = [];
    chain.forEach(el => {
      const parent = el.parent();
      const pid = parent.nonempty() ? parent.id() : null;
      const last = units[units.length - 1];
      if (pid && last && last.pid === pid) { last.els.push(el); }
      else { units.push({pid: pid, els: [el]}); }
    });
    const slots = [];
    let slotRow = 0, used = 0;
    units.forEach(u => {
      if (used > 0 && used + u.els.length > perRow) { slotRow += 1; used = 0; }
      u.els.forEach(el => { slots.push({el: el, row: slotRow, col: used}); used += 1; });
    });
    // Pack each row left to right with the cards' own widths: the gap after a
    // card holds the capsule of the move to the next one (and the frame of a
    // state track when the move enters or leaves one), not the widest capsule
    // of the whole route, so one long technique does not widen every gap.
    let rowH = 0;
    chain.forEach(el => {
      const parent = el.parent();
      rowH = Math.max(rowH, parent.nonempty() ? parent.outerHeight() + 24 : el.outerHeight());
    });
    const clear = G.clearance || 22;
    const minGap = Math.max(LAYOUT.nodeSep || 40, 2 * clear + 16);
    const gapBetween = (a, b) => {
      let cap = 0;
      a.edgesWith(b).forEach(e => { const sc = e.scratch('_adscan'); if (sc) { cap = Math.max(cap, sc.w); } });
      let gap = cap ? cap + 2 * clear : minGap;
      const pa = a.parent(), pb = b.parent();
      const sameFrame = pa.nonempty() && pb.nonempty() && pa.id() === pb.id();
      if (!sameFrame && (pa.nonempty() || pb.nonempty())) { gap += 16; }
      return Math.max(gap, minGap);
    };
    // Rows sit closer together than ranks do along the chain; the gap between
    // two rows holds the capsule of the fold.
    let tallestCapsule = 0;
    cy.edges().forEach(e => { const sc = e.scratch('_adscan'); if (sc) { tallestCapsule = Math.max(tallestCapsule, sc.h); } });
    const rowPitch = rowH + Math.max(Math.round((LAYOUT.rankSep || 90) * 0.3), tallestCapsule + 2 * clear);
    const byRow = {};
    slots.forEach(slot => { (byRow[slot.row] = byRow[slot.row] || []).push(slot); });
    Object.keys(byRow).forEach(row => {
      const items = byRow[row].sort((a, b) => a.col - b.col);
      let cursor = 0;
      items.forEach((slot, k) => {
        const w = slot.el.outerWidth();
        if (k > 0) { cursor += gapBetween(items[k - 1].el, slot.el); }
        rowOf[slot.el.id()] = slot.row;
        slot.el.position({x: cursor + w / 2, y: slot.row * rowPitch});
        cursor += w;
      });
    });
    cy.edges().forEach(e => {
      const sr = rowOf[e.source().id()], tr = rowOf[e.target().id()];
      if (sr !== undefined && tr !== undefined && sr !== tr) { e.addClass('fold'); }
    });
  }

  // The tinted Tier 0 area: one per run of Tier 0 objects that sit together on
  // a row with nothing else between them. A run whose area would cover any
  // other object is not drawn (the cards still carry the target mark).
  const zones = [];
  const tops = cy.nodes().filter(nd => !nd.isChild());
  const boxOf = nd => nd.boundingBox({includeLabels: true, includeOverlays: false});
  const t0 = tops.filter(nd => nd.data('tier0Zone')).sort((a, b) => a.position('x') - b.position('x'));
  const others = tops.filter(nd => !nd.data('tier0Zone'));
  const runs = [];
  t0.forEach(nd => {
    const b = boxOf(nd);
    const hitsOther = (box) => others.some(o => {
      const ob = boxOf(o);
      return ob.x1 < box.x2 && ob.x2 > box.x1 && ob.y1 < box.y2 && ob.y2 > box.y1;
    });
    const run = runs.find(r => b.y1 < r.y2 && b.y2 > r.y1 && !hitsOther({
      x1: Math.min(r.x1, b.x1), x2: Math.max(r.x2, b.x2), y1: Math.min(r.y1, b.y1), y2: Math.max(r.y2, b.y2),
    }));
    if (run) {
      run.x1 = Math.min(run.x1, b.x1); run.x2 = Math.max(run.x2, b.x2);
      run.y1 = Math.min(run.y1, b.y1); run.y2 = Math.max(run.y2, b.y2);
    } else { runs.push({x1: b.x1, x2: b.x2, y1: b.y1, y2: b.y2}); }
  });
  runs.forEach(r => {
    const z = {x1: r.x1 - G.zone_pad, x2: r.x2 + G.zone_pad, y1: r.y1 - G.zone_pad, y2: r.y2 + G.zone_pad};
    const covers = others.some(o => { const ob = boxOf(o); return ob.x1 < z.x2 && ob.x2 > z.x1 && ob.y1 < z.y2 && ob.y2 > z.y1; });
    if (!covers) { zones.push(z); }
  });
  return zones;
}

function finish(zones, engine) {
  // Size the CANVAS to the laid-out graph (zones and title included) instead
  // of squeezing the graph into a fixed canvas, so zoom stays at 1 and a
  // label prints at exactly the size it was declared.
  // Laid out by ELK, a frame is drawn where ELK put it (``_elkFrame``), so the
  // canvas is grown from the cards and the frames, not from Cytoscape's own
  // compound box, which sizes the frame around its name differently.
  const bb0 = engine === 'elk'
    ? cy.nodes().filter(n => !n.isParent()).boundingBox()
    : cy.elements().boundingBox();
  const bb = {x1: bb0.x1, y1: bb0.y1, x2: bb0.x2, y2: bb0.y2};
  const growBox = (x1, y1, x2, y2) => { bb.x1 = Math.min(bb.x1, x1); bb.y1 = Math.min(bb.y1, y1); bb.x2 = Math.max(bb.x2, x2); bb.y2 = Math.max(bb.y2, y2); };
  if (engine === 'elk') {
    cy.nodes().forEach(n => {
      const f = n.scratch('_elkFrame');
      if (f) { growBox(f.x1, f.y1, f.x2, f.y2); }
    });
    cy.edges().forEach(e => {
      const r = e.scratch('_elk'), sc = e.scratch('_adscan');
      if (!r) { return; }
      r.points.forEach(p => growBox(p.x, p.y, p.x, p.y));
      if (r.label && sc) { growBox(r.label.x - sc.w / 2, r.label.y - sc.h / 2, r.label.x + sc.w / 2, r.label.y + sc.h / 2); }
    });
  }
  zones.forEach(z => { bb.x1 = Math.min(bb.x1, z.x1); bb.y1 = Math.min(bb.y1, z.y1); bb.x2 = Math.max(bb.x2, z.x2); bb.y2 = Math.max(bb.y2, z.y2); });
  bb.w = bb.x2 - bb.x1; bb.h = bb.y2 - bb.y1;
  const header = headerFor(bb.w);
  const headerH = header ? header.h + header.gapAfter : 0;
  const w = Math.max(1, Math.ceil(Math.max(bb.w, header ? header.w : 0) + PAD * 2));
  const h = Math.max(1, Math.ceil(bb.h + headerH + PAD * 2));
  const el = document.getElementById('cy');
  el.style.width = w + 'px';
  el.style.height = h + 'px';
  cy.resize();
  cy.zoom(1);
  cy.pan({x: PAD - bb.x1, y: PAD + headerH - bb.y1});

  // ADscan's own export (svg_export.py): it reads the geometry Cytoscape
  // computed and the cards and capsules sized above, and writes the SVG at
  // twice the canvas size, every label as real text so the PDF text layer
  // carries it.
  window.__adscanSvg = window.__adscanExportSvg(cy, w, h, 2, {
    zones: zones, header: header, pad: PAD, layout: LAYOUT,
  });
  window.__adscanCyBox = {w: w, h: h, zoom: cy.zoom(), engine: engine};
  window.__adscanReportReady = true;
}
cy.ready(() => {
  layOut().catch(err => { window.__adscanError = String(err && err.stack || err); window.__adscanReportReady = true; });
});
</script>
</body></html>
"""


#: Label face for every diagram this renderer emits. Both display faces the
#: report themes load, then the system stack. Kept here rather than read from a
#: theme because the SVG is generated in a headless page that carries no theme
#: CSS; the faces themselves resolve when the SVG is embedded in the document.
_DIAGRAM_FONT_STACK = "Inter, Archivo, 'Liberation Sans', system-ui, sans-serif"


# ── Legible-type contract ────────────────────────────────────────────────────
#
# A diagram label prints at ``declared_pt × display_width / svg_width``: the SVG
# is drawn into a report column of fixed width, so the wider the diagram is in
# its own units, the smaller every label on it comes out. That ratio was left to
# chance — the graph was squeezed into a fixed canvas whose zoom shrank the type
# further as the chain grew — and the labels landed at 2.6pt on a seven-step
# route and 2.4pt on the overview map, against 7.4pt body text. Below about 6pt
# nothing survives print or a screen at 100%.
#
# Note what does NOT fix it: scaling the type up. Node boxes are sized to their
# label, so scaling the type scales the diagram's width by the same factor and
# the printed size is exactly unchanged. The ONLY lever is the diagram's ASPECT
# RATIO — how many nodes stand side by side. So a chain too long to be legible
# in one row is WRAPPED onto several, which is also how the same fix buys back
# vertical space instead of spending it.

#: Smallest size, in points, any label may print at in the finished PDF.
MIN_LABEL_PT = 6.5

#: Printable width of the diagram column, in points. The premium template's A4
#: page is 210mm wide with 14mm side margins, and ``.ap-diagram-wrap`` adds 4mm
#: of padding on each side: 210 − 28 − 8 = 174mm. Asserted against the template
#: by the layout test, so the two cannot drift apart silently.
DIAGRAM_COLUMN_PT = 174.0 * 72.0 / 25.4  # ≈ 493.2pt

#: Design sizes, before the column reduction is taken into account.
_NODE_LABEL_PT = 11.0
_EDGE_LABEL_PT = 9.0
_TERMINUS_LABEL_PT = 10.0

#: How wide one character of a relation label runs, in graph units, and how much
#: clearance to leave around it. A relation label sits in the gap BETWEEN two
#: node boxes, so the gap has to be sized from the label rather than fixed —
#: a fixed gap clips whichever label outgrows it, which is what printed
#: ``Ntlmv1RelayShadowCreds`` as ``lmv1RelayShadowCre`` across the node beside
#: it. Both the unwrapped layout (``_build_elements_for_path``) and the wrapped
#: one (the column pitch in the browser script) size their gap from these, so
#: the two cannot disagree about how much room a label needs. Deliberately a
#: generous per-character estimate: measuring the text properly needs the
#: browser, and the cost of over-estimating is a wider diagram that is then
#: scaled to the column, where the cost of under-estimating is a clipped word.
_EDGE_LABEL_CHAR_PX = 6.0
_EDGE_LABEL_CLEARANCE_PX = 16.0

#: Widest an edge label may run, in characters, before it wraps to a new line —
#: and the cap on the label length that sizes the inter-node gap. Edge labels are
#: now business PHRASES ("Full Control of the Target Object", "Backup Operators
#: Escalation to Domain Secrets"), several times longer than the raw BloodHound
#: slugs they replaced, so left on one line they blew the diagram past the
#: legible-type floor on a long chain. They wrap exactly as node labels do; the
#: gap between two boxes is then sized from the WRAPPED width (the longest line,
#: bounded by this cap) rather than the full label length, so a long phrase costs
#: a taller label — height the diagram has — instead of unbounded width, which it
#: does not. Chosen so the longest word in every business phrase still fits one
#: line (cytoscape only breaks on whitespace).
_EDGE_LABEL_WRAP_CHARS = 16
_EDGE_LABEL_MAX_WIDTH = _EDGE_LABEL_WRAP_CHARS * _EDGE_LABEL_CHAR_PX

#: Points per graph unit at the diagram's natural size. Cytoscape lays out in
#: CSS pixels, and CSS defines 96px to the inch, so one unit is 0.75pt. At that
#: size the 9pt edge label prints at 6.75pt and the 11pt node label at 8.25pt —
#: both clear the floor and sit near the report's own 7.4pt body text, which is
#: what makes natural size the right ceiling for a narrow diagram.
_NATURAL_PT_PER_UNIT = 0.75

#: Widest a node label may run, in graph units, before it wraps to a new line.
#: Roughly fourteen characters at the node size — enough for a principal's name
#: with its domain on a second line, and narrow enough that several boxes fit
#: side by side without forcing the diagram past the legible width.
_NODE_LABEL_MAX_WIDTH = 110

#: Padding, in graph units, left around the laid-out graph inside the canvas.
_CANVAS_PADDING = 24

#: Fewest cards a wrapped row is planned to hold. Two keeps a row reading as a
#: step from one thing to another; folding to one card per row would turn the
#: chain into a vertical list and spend a page on each route. Only the LAST row
#: of an odd chain may hold one card (usually the outcome it closes on): the
#: route style's cards and capsules are wider than the old shapes, and capping
#: the rows at ``n // 2`` left a five-card route printing at 4pt.
_MIN_NODES_PER_ROW = 2


def printed_label_pt(declared_pt: float, svg_px_width: float,
                     *, column_pt: float = DIAGRAM_COLUMN_PT,
                     svg_px_height: float | None = None,
                     max_height_pt: float | None = None) -> float:
    """Return the size, in points, ``declared_pt`` prints at in the report.

    The one formula the whole contract rests on. A diagram is drawn at the
    narrower of its natural size, the column and, when a page height is given,
    the width at which its height fits that page; so its text is scaled by
    ``display_width / svg_px_width``, which is ``0.75`` (natural size) for
    anything that fits and less once the column or the page is the binding
    constraint. This is the predictor the tests assert the real PDF against.
    """
    if svg_px_width <= 0 or column_pt <= 0:
        return declared_pt
    display_pt = _display_width_pt(
        svg_px_width, svg_px_height, column_pt=column_pt, max_height_pt=max_height_pt
    )
    return declared_pt * (display_pt / float(svg_px_width))


def _display_width_pt(
    px_w: float,
    px_h: float | None,
    *,
    column_pt: float = DIAGRAM_COLUMN_PT,
    max_height_pt: float | None = None,
) -> float:
    """Width, in points, a diagram is drawn at in the report."""
    display = min(column_pt, px_w * _NATURAL_PT_PER_UNIT)
    if max_height_pt and px_h and px_h > 0:
        display = min(display, max_height_pt * px_w / px_h)
    return display


def max_wrap_rows(node_count: int) -> int:
    """Return the most rows a chain of ``node_count`` nodes may be folded onto.

    Bounded so the page plans at least ``_MIN_NODES_PER_ROW`` cards per row
    (``ceil(n / rows)``); only the last row of an odd chain holds fewer.
    """
    return max(1, -(-node_count // _MIN_NODES_PER_ROW))


def _finalize_svg(
    svg: str, px_w: float, px_h: float, *, max_height_pt: float | None = None
) -> str:
    """Scale the exported SVG to its legible size inside the report column.

    The in-page export (``svg_export``) emits fixed ``width``/``height``
    attributes and no ``viewBox``, which pins the drawing at its export size instead of letting it
    fit the column. The attributes are replaced with a ``viewBox`` covering the
    exact exported extent — the export runs at 2×, so the box is twice the
    canvas — plus an explicit width.

    That width is capped rather than always ``100%``. A diagram narrower than
    the column is legible already, and stretching it across the full measure
    would blow its labels up past the headings around it: a two-step route came
    out at 16pt against 7.4pt body text, which reads as badly as 2pt does. So a
    narrow diagram keeps its natural size — the label size the stylesheet asked
    for — and only a diagram wide enough to need the whole column takes it.
    """
    box_w = max(1, int(round(px_w * 2)))
    box_h = max(1, int(round(px_h * 2)))
    # Width, in points, at which the labels print exactly at their design size.
    # The same width the legibility contract predicts (``printed_label_pt``):
    # natural size, capped by the column and by the height a page can give it.
    display_w = _display_width_pt(px_w, px_h, max_height_pt=max_height_pt)
    pct = max(1.0, min(100.0, display_w / DIAGRAM_COLUMN_PT * 100.0))
    replacement = (
        f'viewBox="0 0 {box_w} {box_h}" '
        f'preserveAspectRatio="xMidYMid meet" '
        f'width="{pct:.2f}%" height="auto" '
        f'style="max-width:100%;height:auto;display:block;margin:0 auto;"'
    )
    if "viewBox" in svg[:400]:
        return svg
    # Match whatever width/height the exporter actually wrote, rather than
    # assuming the canvas we asked for: the canvas is resized in-page to the
    # laid-out graph, so the two differ on every diagram.
    patched, count = re.subn(
        r'width="\d+(?:\.\d+)?(?:px)?"\s+height="\d+(?:\.\d+)?(?:px)?"',
        replacement,
        svg,
        count=1,
    )
    if count:
        return patched
    # No recognisable size attributes — insert the box on the opening tag so the
    # drawing still fits its column instead of overflowing at its native size.
    return svg.replace("<svg", f"<svg {replacement}", 1)


#: Static PDF is readability-bound (no zoom), so a fold's distinct alternative
#: pivots are capped at K per figure with a "+N more" annotation. Env override
#: ``ADSCAN_FOLD_ALT_PIVOT_CAP``. The interactive web draws all distinct pivots.
_FOLD_ALT_PIVOT_CAP_DEFAULT = 6
#: Proven-status-first ordering so a static cap keeps the highest-evidence pivots.
_FOLD_ALT_STATUS_RANK = {"exploited": 0, "partial": 1, "attempted": 2}


def _fold_alt_pivot_cap() -> int:
    """The per-fold distinct-pivot cap for the static PDF diagrams (default 6)."""
    raw = os.environ.get("ADSCAN_FOLD_ALT_PIVOT_CAP")
    if raw is None:
        return _FOLD_ALT_PIVOT_CAP_DEFAULT
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return _FOLD_ALT_PIVOT_CAP_DEFAULT
    return val if val >= 0 else _FOLD_ALT_PIVOT_CAP_DEFAULT


def _select_fold_branch_pivots(
    path: dict[str, Any], *, cap: int
) -> tuple[list[dict[str, Any]], int]:
    """Distinct NEW (non-representative) alternative pivots to draw as branches.

    Reads the structured ``via_alternatives`` stamped by the collapse SSOT
    (``attack_graph_core.collapse_equivalent_authenticated_routes``). Only pivots
    NOT already on the representative chain are returned — the mainline is drawn
    once (decision: draw the representative once, add only the new pivots). Ordered
    proven-status-first (then stable node order) so a static cap keeps the
    highest-evidence pivots. Returns ``(drawn, overflow_count)``.
    """
    via = path.get("via_alternatives")
    if not isinstance(via, list) or not via:
        return [], 0
    seen: set[str] = set()
    distinct: list[dict[str, Any]] = []
    for alt in via:
        if not isinstance(alt, dict) or alt.get("in_representative"):
            continue
        node = str(alt.get("node") or "")
        if not node or node in seen:
            continue
        seen.add(node)
        distinct.append(alt)
    distinct.sort(
        key=lambda a: (
            _FOLD_ALT_STATUS_RANK.get(normalize_edge_status(a.get("status")), 3),
            str(a.get("node") or ""),
        )
    )
    if cap and len(distinct) > cap:
        return distinct[:cap], len(distinct) - cap
    return distinct, 0


def _attach(tracks: dict[str, DrawnTrack], node_id: str, stage: str | None) -> str:
    """The element a move attaches to: the stage of a boxed track, else the node."""
    track = tracks.get(node_id)
    if track is None:
        return node_id
    return track.element_for(node_id, stage)


#: Border of a held stage no executed step reached (dashed). Slate, the ink the
#: report uses for "identified, not executed".
SLATE_DARK_FOR_MAPPED = "#475569"

#: The class a Tier 0 object carries, read by the stylesheet and the key.
TIER0_CLASS = "tier0"

#: The invisible edge that carries the word "or" between two alternatives.
_ALTERNATIVE_OR_CLASS = "alternative-or"

#: A track box holding two or more ways between the same two stages. The
#: alternatives fan apart, so the box is padded wider to keep their labels in it.
_ALTERNATIVES_CLASS = "has-alternatives"


def _has_alternatives(track: DrawnTrack) -> bool:
    pairs = [(t.from_stage, t.to_stage) for t in track.transitions if t.from_stage != t.to_stage]
    return len(pairs) != len(set(pairs))


def _object_elements(
    node_id: str,
    *,
    display: str,
    kind: str,
    track: DrawnTrack | None,
    route_start: bool,
    notes: list[str] | None = None,
    tier0: bool = False,
    hot: bool = False,
    reached: ReachedAt | None = None,
    step_numbers: dict[int, int] | None = None,
    show_capsules: bool = True,
) -> list[dict[str, Any]]:
    """Elements drawing one object: a card, an outlined access card, or a
    compound frame holding its state track (stages plus the in-place steps).

    The object keeps ONE identity whichever it is: the compound frame carries
    the object's own id and name, and its stages are children of it. Each card
    carries its look (``route_style``) as ``data.card``; the layout page sizes
    it from its text and the export draws it.
    """
    extra = list(notes or []) + property_note(track)
    base_classes = [kind]
    if route_start:
        base_classes.append(ENTRY_MARKER_CLASS)
    if track is not None and track.properties:
        base_classes.append(OBJECT_PROPERTY_CLASS)
    if tier0:
        base_classes.append(TIER0_CLASS)

    if track is None or not (track.is_capsule or track.access_only_stage):
        card = object_card(
            name=display, details=extra, kind=kind, tier0=tier0, hot=hot, reached=reached
        )
        return [
            {
                "data": {
                    "id": node_id,
                    "label": "\n".join([display, *extra]),
                    "nodeType": kind,
                    "inPlace": False,
                    "routeStart": route_start,
                    "tier0Zone": tier0,
                    "card": card.as_data(),
                },
                "classes": " ".join(base_classes),
            }
        ]

    access_stage = track.access_only_stage
    if access_stage is not None:
        label, caption = stage_text(track, access_stage)
        stage_line = f"{label}, {caption}" if caption else label
        proven = track.is_proven(access_stage)
        card = object_card(
            name=display,
            details=[stage_line, *extra],
            kind=kind,
            tier0=tier0,
            hot=False,
            reached=reached,
        )
        # Reached by access only: the route stands on the object without
        # control, so the card is outlined in the access ink (dashed when no
        # executed step reached it), never the red of a takeover.
        card = dataclasses.replace(
            card,
            stroke=route_colors()["amber"],
            stroke_width=2.0,
            dash="" if proven else "5 3",
        )
        return [
            {
                "data": {
                    "id": node_id,
                    "label": "\n".join([display, stage_line, *extra]),
                    "nodeType": kind,
                    "inPlace": False,
                    "routeStart": route_start,
                    "tier0Zone": tier0,
                    "card": card.as_data(),
                },
                "classes": " ".join([*base_classes, _stage_class(track, access_stage)]),
            }
        ]

    elements: list[dict[str, Any]] = [
        {
            "data": {
                "id": node_id,
                "label": "\n".join([display, *extra]),
                "nodeType": kind,
                "inPlace": True,
                "routeStart": route_start,
                "stateTrack": True,
                "tier0Zone": tier0,
            },
            "classes": " ".join(
                [
                    *base_classes,
                    STATE_TRACK_CLASS,
                    IN_PLACE_MARKER_CLASS,
                    *([_ALTERNATIVES_CLASS] if _has_alternatives(track) else []),
                ]
            ),
        }
    ]
    for stage in track.stages:
        label, caption = stage_text(track, stage)
        elements.append(
            {
                "data": {
                    "id": stage_element_id(node_id, stage),
                    "parent": node_id,
                    "label": "\n".join([label, caption]) if caption else label,
                    "nodeType": kind,
                    "stage": stage,
                    "proven": track.is_proven(stage),
                    "card": stage_card(
                        lines=[label, caption] if caption else [label],
                        held=is_held_stage(stage),
                        proven=track.is_proven(stage),
                    ).as_data(),
                },
                "classes": " ".join([kind, _stage_class(track, stage)]),
            }
        )
    # Two ways between the same two stages are ALTERNATIVES. Cytoscape fans
    # parallel edges in the order they are listed, so an unlabelled "or" edge
    # listed between two alternatives lands exactly between them: the word sits
    # between the steps it separates, never on one of them.
    by_pair: dict[tuple[str, str], list[tuple[int, Any]]] = {}
    for t_idx, transition in enumerate(track.transitions):
        if transition.from_stage == transition.to_stage:
            continue
        by_pair.setdefault((transition.from_stage, transition.to_stage), []).append(
            (t_idx, transition)
        )
    numbers = step_numbers or {}
    for (from_stage, to_stage), steps in by_pair.items():
        for position, (t_idx, transition) in enumerate(steps):
            if position:
                elements.append(
                    {
                        "data": {
                            "id": f"{node_id}::or::{t_idx}",
                            "source": stage_element_id(node_id, from_stage),
                            "target": stage_element_id(node_id, to_stage),
                            "label": "or",
                        },
                        "classes": _ALTERNATIVE_OR_CLASS,
                    }
                )
            number = (
                numbers.get(transition.step_index)
                if transition.step_index is not None
                else None
            )
            elements.append(
                {
                    "data": {
                        "id": f"{node_id}::step::{t_idx}",
                        "source": stage_element_id(node_id, transition.from_stage),
                        "target": stage_element_id(node_id, transition.to_stage),
                        "label": transition.label,
                        "edgeStatus": transition.status,
                        "inPlaceStep": True,
                        **(
                            {"capsule": _capsule(transition.label, transition.status, number)}
                            if transition.label and show_capsules
                            else {}
                        ),
                    },
                    "classes": " ".join([transition.status, IN_PLACE_STEP_EDGE_CLASS]),
                }
            )
    return elements


def _capsule(text: str, status: str, number: int | None) -> dict[str, Any]:
    """The capsule a move's technique sits in, in the move's own evidence ink."""
    walked = status in WALKED_EDGE_STATUSES
    return Capsule(
        text=text,
        walked=walked,
        number=number,
        line_color=(
            edge_style(status).color
            if status == "partial" or (not walked and status != "theoretical")
            else ""
        ),
    ).as_data()


def _stage_class(track: DrawnTrack, stage: str) -> str:
    """The class a stage draws with: filled/solid when an executed step reached
    it, dashed and unfilled when it is only mapped."""
    proven = track.is_proven(stage)
    if is_held_stage(stage):
        return HELD_STAGE_CLASS if proven else HELD_MAPPED_STAGE_CLASS
    return ACCESS_STAGE_CLASS if proven else ACCESS_MAPPED_STAGE_CLASS


def _build_elements_for_path(
    path: dict[str, Any],
    *,
    status: str,
    domain: str | None = None,
    terminus_label: str | None = None,
    document_kinds: dict[str, str] | None = None,
    terminus_kind: str = "terminus",
    number_context_steps: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Convert an attack path dict into Cytoscape elements + layout.

    When ``terminus_label`` is supplied the chain gains one extra node carrying
    it, so the diagram closes on the route's OUTCOME rather than on whatever
    graph object happened to be last — which was how a chain came to end on a
    red ``DOMAIN ADMINS`` node under a banner reading ``DOMAIN COMPROMISED``,
    and on an ``ESC13`` node the client could do nothing with.

    ``document_kinds`` is the class every node was resolved to across the WHOLE
    document (:func:`resolve_document_node_kinds`). It matters because the
    declared class is sparse PER ROUTE: resolving it here from this route's
    steps alone gave the same object an observation on one page and a guess on
    the next, which is how one principal printed as three different shapes
    across three consecutive route pages.

    ``terminus_kind`` selects which outcome style closes the chain — the red
    compromise one, or the green ``terminus_positive`` for a route the client's
    configuration already closes.
    """
    nodes = path.get("nodes") or []
    relations = path.get("relations") or []
    steps = path.get("steps") or []
    route_status = str(status or "")
    # Fold onto a key the stylesheet actually declares. An unrecognised token
    # otherwise names a CSS class with no rule behind it, so the route silently
    # drew in the default edge style instead of its own.
    status = normalize_edge_status(status)

    display_labels: dict[str, str] = {}
    for i, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        details = step.get("details") or {}
        from_label = str(details.get("from") or "")
        to_label = str(details.get("display_to") or details.get("to") or "")
        if i < len(nodes) and from_label:
            display_labels[str(nodes[i])] = from_label
        if i + 1 < len(nodes) and to_label:
            display_labels[str(nodes[i + 1])] = to_label

    group_node_ids = collect_group_nodes(nodes, relations)
    # What the COLLECTOR said each node is, which outranks every heuristic. The
    # document-wide answer wins where it has one, because a class observed on
    # ANY route is a fact about the object rather than about this route; this
    # route's own steps are the fallback for a standalone render.
    declared_kinds = dict(collect_declared_node_kinds(nodes, steps))
    for node_id, category in (document_kinds or {}).items():
        declared_kinds.setdefault(str(node_id), category)

    # A step whose source and target are the SAME object (``DumpLSA``, the
    # session take-overs, the SQL Server ladder) is not a hop between two
    # things: it turns ACCESS to the object into CONTROL of it, in place. It is
    # drawn as the object's STATE TRACK (``renderers.state_track``, from the
    # catalog's ``resulting_state``): one box holding an outlined stage for each
    # state short of control and a filled stage for control, with the step as a
    # labelled arrow between them, left to right, under its own evidence status.
    # A self-loop that is only a property of the object becomes a line in its
    # box, never a stage. An object the route reaches only by access is drawn
    # outlined, on its own, and says so.
    path_tracks = tracks_for_path(path, status=status)
    tracks = path_tracks.tracks

    # Each relation's drawn status, in route order: the status the hop draws in
    # (``edge_status_for_step``, the same per-step SSOT the badges read). The
    # route style reads it to number the steps, mark what an executed step
    # reached, and say how far into the route each Tier 0 object was reached.
    edge_statuses: list[str] = []
    for i in range(len(relations)):
        step_for_edge = steps[i] if i < len(steps) else None
        edge_statuses.append(
            edge_status_for_step(
                step_for_edge,
                path_status=status,
                source_proven=path_tracks.source_proven.get(i, True),
            )
        )
    step_numbers = numbered_steps(path, include_context=number_context_steps)
    reached = reached_at_step(path, edge_statuses, include_context=number_context_steps)

    # Classify every object once, from the RAW identity: the compaction strips
    # the ``@domain`` the domain-vs-user test depends on.
    node_kinds: dict[str, str] = {}
    for nid in nodes:
        nid_str = str(nid)
        if nid_str in node_kinds:
            continue
        identity = display_labels.get(nid_str, nid_str)
        node_kinds[nid_str] = classify_node_kind(
            identity,
            is_group=nid_str in group_node_ids,
            declared=declared_kinds.get(nid_str),
        )
    tiers = route_node_tiers(path, kinds=node_kinds)
    # An object an EXECUTED hop landed on: its card takes the red border.
    hot_nodes: set[str] = set()
    for i in range(len(relations)):
        if i + 1 < len(nodes) and str(nodes[i]) != str(nodes[i + 1]):
            if edge_statuses[i] in WALKED_EDGE_STATUSES:
                hot_nodes.add(str(nodes[i + 1]))

    elements: list[dict[str, Any]] = []
    seen_nodes: set[str] = set()

    for i, nid in enumerate(nodes):
        nid_str = str(nid)
        if nid_str in seen_nodes:
            continue
        seen_nodes.add(nid_str)
        # Render from the compacted, humanized label (the node-label SSOT). Pass
        # the path domain as the well-known context so a forest-wide principal
        # renders "Authenticated Users" instead of the internal "@WELLKNOWN"
        # sentinel. No hard truncation: the card wraps a long name.
        identity = display_labels.get(nid_str, nid_str)
        display = format_node_label(identity, domain, context_domain=domain)
        # The class comes from WHAT THE OBJECT IS, never from where this route
        # put it; where the route STARTS is the ring drawn on top.
        kind = node_kinds[nid_str]
        tier0 = is_tier0(tiers.get(nid_str))
        object_elements = _object_elements(
            nid_str,
            display=display,
            kind=kind,
            track=tracks.get(nid_str),
            route_start=i == 0,
            tier0=tier0,
            hot=nid_str in hot_nodes,
            reached=reached.get(nid_str) if tier0 else None,
            step_numbers=step_numbers,
        )
        # Its place on the route, so the layout page can fold the chain onto
        # rows in reading order (the first element is the object itself).
        object_elements[0]["data"]["chainIndex"] = len(seen_nodes)
        elements.extend(object_elements)

    # The status of the last hop actually DRAWN — carried onto the terminus edge
    # below, so the arrow into the outcome reads as proven only when the final
    # step was. Falls back to the path status for an edge-less / status-less
    # route.
    last_edge_status = status
    for i, rel in enumerate(relations):
        if i + 1 >= len(nodes):
            break
        src = str(nodes[i])
        tgt = str(nodes[i + 1])
        if src == tgt:
            continue  # drawn inside the object's box, as its state track
        source_stage, target_stage = path_tracks.attachments.get(i, (None, None))
        # Each hop draws under its OWN evidence status, not the single path-level
        # verdict — otherwise a route with a proven entry and a theoretical
        # remainder painted every hop in the solid red the key reserves for an
        # end-to-end validation, contradicting the per-step badges printed
        # beneath it. The badge reads the SAME ``step["status"]``, so the drawing
        # and the badge cannot disagree about which hop was proven.
        edge_status = edge_statuses[i]
        last_edge_status = edge_status
        step_for_edge = steps[i] if i < len(steps) else None
        # Business phrase, never a raw CamelCase slug, and never hard-truncated.
        # Worded for what the step lands on: local administrator on a domain
        # controller is membership of the domain's built-in Administrators.
        label = (
            business_relation_phrase_for_target(
                str(rel),
                target_is_domain_controller=step_targets_domain_controller(
                    step_for_edge,
                    target_kind=node_kinds.get(tgt, ""),
                    target_tier=tiers.get(tgt),
                ),
            )
            if rel
            else ""
        )
        elements.append(
            {
                "data": {
                    "id": f"e_{i}",
                    "source": _attach(tracks, src, source_stage),
                    "target": _attach(tracks, tgt, target_stage),
                    "label": label,
                    "edgeStatus": edge_status,
                    **(
                        {"capsule": _capsule(label, edge_status, step_numbers.get(i))}
                        if label
                        else {}
                    ),
                },
                "classes": edge_status,
            }
        )

    # Close the chain on the route's outcome.
    terminus = str(terminus_label or "").strip()
    if terminus and nodes:
        terminus_id = "__terminus__"
        # Which outcome style: the red compromise one, or the green positive one
        # for a route the client's own configuration ends. Both are outcomes, so
        # both keep the plain box; only the ink differs, and it differs the way
        # the rest of the document already distinguishes the two.
        terminus_style = (
            terminus_kind if terminus_kind in NODE_STYLES else "terminus"
        )
        elements.append(
            {
                "data": {
                    "id": terminus_id,
                    "label": terminus,
                    "nodeType": terminus_style,
                    "chainIndex": len(seen_nodes) + 1,
                    "card": outcome_card(
                        label=terminus, fill=node_style(terminus_style).fill
                    ).as_data(),
                },
                "classes": terminus_style,
            }
        )
        # The arrow into the OUTCOME draws under the final hop's status, not the
        # path-level verdict: a route whose last real step is theoretical did not
        # reach the compromise, so the closing arrow into "DOMAIN COMPROMISED"
        # stays dotted grey rather than asserting a validated arrival.
        elements.append(
            {
                "data": {
                    "id": "e_terminus",
                    "source": _attach(tracks, str(nodes[-1]), path_tracks.final_stage),
                    "target": terminus_id,
                    "label": "",
                    "edgeStatus": last_edge_status,
                },
                "classes": last_edge_status,
            }
        )

    # Folded alternative pivots — the interchangeable routes that collapsed into
    # this representative finding. Draw each DISTINCT NEW pivot (one not already
    # on the mainline) as a branch node whose in/out edges carry the ALTERNATIVE's
    # OWN status, so the reader sees every compromisable pivot (Admin2 as well as
    # Admin1), each colored by whether that specific route was proven. Static PDF
    # caps at K with an honest "+N more equivalent pivots" annotation.
    branch_pivots, overflow_more = _select_fold_branch_pivots(path, cap=_fold_alt_pivot_cap())
    for a_idx, alt in enumerate(branch_pivots):
        node = str(alt.get("node") or "")
        if not node or node in seen_nodes:
            continue
        seen_nodes.add(node)
        alt_status = normalize_edge_status(alt.get("status"))
        relation_in = str(alt.get("relation_in") or "")
        relation_out = str(alt.get("relation_out") or "")
        prev_node = alt.get("prev_node")
        next_node = alt.get("next_node")
        identity = display_labels.get(node, node)
        display = format_node_label(identity, domain, context_domain=domain)
        # Reached through a membership hop -> the pivot is a group.
        is_group = "memberof" in {relation_in.lower(), relation_out.lower()}
        kind = classify_node_kind(identity, is_group=is_group, declared=declared_kinds.get(node))
        elements.append(
            {
                "data": {
                    "id": node,
                    "label": display,
                    "nodeType": kind,
                    "inPlace": False,
                    "routeStart": False,
                    "foldAlternative": True,
                    "card": object_card(
                        name=display,
                        details=[],
                        kind=kind,
                        tier0=False,
                        hot=alt_status in WALKED_EDGE_STATUSES,
                    ).as_data(),
                },
                "classes": kind,
            }
        )
        if prev_node is not None:
            elements.append(
                {
                    "data": {
                        "id": f"alt_in_{a_idx}",
                        "source": _attach(tracks, str(prev_node), None),
                        "target": node,
                        "label": business_relation_phrase(relation_in) if relation_in else "",
                        "edgeStatus": alt_status,
                        **(
                            {"capsule": _capsule(business_relation_phrase(relation_in), alt_status, None)}
                            if relation_in
                            else {}
                        ),
                    },
                    "classes": alt_status,
                }
            )
        if next_node is not None:
            elements.append(
                {
                    "data": {
                        "id": f"alt_out_{a_idx}",
                        "source": node,
                        "target": _attach(tracks, str(next_node), None),
                        "label": business_relation_phrase(relation_out) if relation_out else "",
                        "edgeStatus": alt_status,
                        **(
                            {"capsule": _capsule(business_relation_phrase(relation_out), alt_status, None)}
                            if relation_out
                            else {}
                        ),
                    },
                    "classes": alt_status,
                }
            )
    if overflow_more > 0 and nodes:
        more_id = "__fold_more__"
        elements.append(
            {
                "data": {
                    "id": more_id,
                    "label": trn(
                        "+{n} more equivalent pivot", "+{n} more equivalent pivots", overflow_more
                    ),
                    "nodeType": "other",
                    "foldAlternative": True,
                    "card": object_card(
                        name=trn(
                            "+{n} more equivalent pivot",
                            "+{n} more equivalent pivots",
                            overflow_more,
                        ),
                        details=[],
                        kind="other",
                        tier0=False,
                        hot=False,
                    ).as_data(),
                },
                "classes": "other",
            }
        )
        elements.append(
            {
                "data": {
                    "id": "alt_more_edge",
                    "source": _attach(tracks, str(nodes[0]), None),
                    "target": more_id,
                    "label": "",
                    "edgeStatus": "theoretical",
                },
                "classes": "theoretical",
            }
        )

    # The chain runs along RANKS (``rankDir: LR``), so ``rankSep`` is the gap a
    # relation label sits in — and a fixed gap cannot hold a label wider than
    # itself. At 90 it held every label the reference workspace happened to
    # draw except one: ``Ntlmv1RelayShadowCreds`` printed as ``lmv1RelayShadowCre``
    # on a two-step route, overrunning the node to its left and cut before the
    # one to its right. On the same page ``Ntlmv1RelayRBCD`` fitted with zero
    # clearance, and the identical long label rendered cleanly three pages
    # earlier — because THAT route had three steps, so the layout was wider and
    # the gap had room it did not have to ask for.
    #
    # A label that fits by luck of the route's length is a defect waiting for
    # the next long relation name, so the gap is sized from the widest label it
    # actually has to hold. This is the same rule the WRAPPED path already
    # applies when it recomputes its column pitch (``t * 6 + 16``); applying it
    # here means an unwrapped route gets it too, rather than only the routes long
    # enough to be folded. Sizing up costs nothing a reader sees: the diagram is
    # scaled to the report column afterwards, and the legible-type floor is
    # measured on the result.
    # Size the inter-node gap from the WRAPPED edge-label width — the longest line
    # a label breaks into, bounded by the wrap cap — not the full phrase length.
    # An edge label is now a business phrase that wraps onto several lines, so its
    # width is the wrap cap, and spending the full length here would reserve a gap
    # several times wider than the label actually occupies and push a long chain
    # past the legible-type floor.
    label_px = 0
    for element in elements:
        data = element.get("data") or {}
        if "source" not in data:
            continue
        effective_len = min(len(str(data.get("label") or "")), _EDGE_LABEL_WRAP_CHARS)
        label_px = max(label_px, effective_len * _EDGE_LABEL_CHAR_PX)
    layout = {
        "name": "dagre",
        "rankDir": "LR",
        "nodeSep": 40,
        "rankSep": max(90, label_px + _EDGE_LABEL_CLEARANCE_PX),
        "edgeSep": 15,
        "padding": 20,
        # Carried into the browser so the WRAPPED path sizes its column pitch
        # from the same numbers rather than repeating them as literals — including
        # the wrap cap, so its per-label width matches this unwrapped estimate.
        "adscanLabelCharPx": _EDGE_LABEL_CHAR_PX,
        "adscanLabelClearancePx": _EDGE_LABEL_CLEARANCE_PX,
        "adscanLabelWrapChars": _EDGE_LABEL_WRAP_CHARS,
    }
    # The route style: the conclusion the title states, and the label of the
    # tinted area around the route's Tier 0 objects.
    configuration_closed = str(path.get("status") or "").strip().lower() == (
        CONFIGURATION_CLOSE_STATUS
    )
    title, subtitle = route_title(
        path,
        terminus_label=terminus,
        edge_statuses=edge_statuses,
        route_status=route_status,
        configuration_closed=configuration_closed,
        include_context=number_context_steps,
    )
    layout.update(_route_style_layout(title=title, subtitle=subtitle))
    return elements, layout


#: Tallest a route diagram may print, in points, so it fits an A4 page with the
#: route's header above it (the header is kept with its diagram).
ROUTE_DIAGRAM_MAX_HEIGHT_PT = 620.0

#: Tallest the overview map may print, so its key fits on the same page.
SURFACE_MAP_MAX_HEIGHT_PT = 520.0

#: Tallest one part of a split overview map is tried at first: two parts and
#: their captions then share an A4 page. A part that would print under the
#: legibility floor at this height takes the full height instead.
SURFACE_PART_SHARED_HEIGHT_PT = 320.0

#: The layouts ELK tries for one route, besides folding the chain onto two or
#: more rows; the page keeps the one that prints larger (``printScale``).
ROUTE_ELK_CANDIDATES: tuple[dict[str, Any], ...] = (
    {"direction": "RIGHT"},
    {"direction": "DOWN"},
)

#: The layouts ELK tries for the overview map.
SURFACE_ELK_CANDIDATES: tuple[dict[str, Any], ...] = (
    {"direction": "DOWN"},
    {"direction": "RIGHT"},
)


def diagram_layout_engine() -> str:
    """``elk`` (default) or ``dagre``, from ``ADSCAN_REPORT_DIAGRAM_LAYOUT``.

    dagre stays available as an operator switch and is the fallback the page
    takes on its own when ELK cannot lay a graph out.
    """
    value = os.environ.get("ADSCAN_REPORT_DIAGRAM_LAYOUT", "").strip().lower()
    return "dagre" if value == "dagre" else "elk"


def _route_style_layout(
    *,
    title: str = "",
    subtitle: str = "",
    compact: bool = False,
    candidates: tuple[dict[str, Any], ...] = ROUTE_ELK_CANDIDATES,
    max_height_pt: float = ROUTE_DIAGRAM_MAX_HEIGHT_PT,
) -> dict[str, Any]:
    """What the layout page needs to size and draw the route style.

    ``compact`` is the overview map's set: every route in one frame, so its
    cards carry a smaller icon well and wrap their names sooner.
    """
    roles = text_roles_for_page()
    geometry = dict(GEOMETRY)
    if compact:
        roles = narrowed_text_roles(roles)
        geometry.update(COMPACT_GEOMETRY)
    return {
        "adscanEngine": diagram_layout_engine(),
        "adscanElkCandidates": [dict(c) for c in candidates],
        # A route may also be folded onto rows; the overview map is not a chain.
        "adscanElkFold": not compact,
        "adscanColumnPt": DIAGRAM_COLUMN_PT,
        "adscanMaxHeightPt": max_height_pt,
        "adscanRoles": roles,
        "adscanGeom": geometry,
        "adscanIcons": dict(ICONS),
        "adscanColors": route_colors(),
        "adscanTitle": {"title": title, "subtitle": subtitle},
    }


def _build_stylesheet(
    edge_status: str,
    *,
    font_scale: float = 1.0,
    show_edge_labels: bool = True,
) -> list[dict[str, Any]]:
    """Cytoscape stylesheet for the route style.

    Cytoscape lays the graph out and draws nothing a reader sees: every object
    is a card (``data.card``, from ``route_style``) and every technique a
    capsule (``data.capsule``), which the layout page sizes from their text
    and the export (``svg_export``) draws. So the node rules here only carry
    what the layout and the export read back: the entry ring (an outline held
    off the card), the frame of a state track, and the line each evidence
    status is drawn in, all from the palette, which the key is built from too.

    Args:
        edge_status: Normalised path status, the default line of an edge.
        font_scale: Multiplier for the few labels Cytoscape still sets (the
            frame of a state track, the "or" between two alternatives).
        show_edge_labels: Kept for the overview map, which draws no capsules.
    """
    del show_edge_labels  # capsules are carried by the elements themselves
    colors = route_colors()
    default_edge = edge_style(edge_status)
    s = max(1.0, float(font_scale))
    sheet: list[dict[str, Any]] = [
        {
            "selector": "node",
            "style": {
                "label": "data(label)",
                "color": colors["ink"],
                "font-family": _DIAGRAM_FONT_STACK,
                "font-size": _NODE_LABEL_PT * s,
                "font-weight": 600,
                "text-valign": "center",
                "text-halign": "center",
                # NO text halo (``text-outline-*``), on any rule: a halo is a
                # second, STROKED copy of the label in an SVG export, and
                # Chromium prints every stroked glyph as a Type 3 font. Locked
                # by tests/unit/services/test_report_fonts_local.py.
                "text-outline-width": 0,
                "background-color": colors["surface"],
                "border-width": 0,
                "text-wrap": "wrap",
                "text-max-width": f"{_NODE_LABEL_MAX_WIDTH * s}px",
                "width": "label",
                "height": "label",
                "padding": f"{10 * s}px",
                "shape": "round-rectangle",
            },
        },
    ]

    # One rule per node kind, straight off the palette table. Kept for a node
    # that reaches the page without a card; every node the engine builds has
    # one, and the card rule below wins.
    for kind, style in iter_node_styles():
        sheet.append({
            "selector": f"node.{kind}",
            "style": {"background-color": style.fill, "shape": style.shape, "color": style.ink},
        })

    # An object's STATE TRACK: one frame (a compound element carrying the
    # object's id and name) holding its stages left to right, its name above.
    sheet.append({
        "selector": f"node.{STATE_TRACK_CLASS}",
        "style": {
            "shape": "round-rectangle",
            "background-color": colors["surface"],
            "background-opacity": 1,
            "border-width": 1.25 * s,
            "border-color": colors["line"],
            "color": colors["ink"],
            "text-outline-width": 0,
            "text-valign": "top",
            "text-halign": "center",
            "text-margin-y": -4 * s,
            # Equal to the frame padding the ELK layout reserves (elk_layout.py).
            "padding": f"{10 * s}px",
            "compound-sizing-wrt-labels": "include",
        },
    })
    # A Tier 0 object's frame is tinted like its card.
    sheet.append({
        "selector": f"node.{STATE_TRACK_CLASS}.{TIER0_CLASS}",
        "style": {
            "background-color": colors["teal_wash"],
            "border-color": colors["teal"],
        },
    })
    sheet.append({
        "selector": f"node.{_ALTERNATIVES_CLASS}",
        "style": {"padding": f"{48 * s}px"},
    })

    # Where the route STARTS: a ring held off the card, never a card of its
    # own, so a group that starts a route reads as "a group, and this is where
    # it begins". The export traces it around the card. See ENTRY_RING.
    sheet.append({
        "selector": f"node.{ENTRY_MARKER_CLASS}",
        "style": {
            "outline-width": ENTRY_RING_WIDTH * s,
            "outline-color": entry_ring_color(),
            "outline-offset": ENTRY_RING_OFFSET * s,
            "outline-opacity": 1,
        },
    })

    # Every node the engine builds carries a card: Cytoscape sets no text on
    # it and draws no body; the page gives it the card's size.
    sheet.append({
        "selector": "node[card]",
        "style": {
            "label": "",
            "background-opacity": 0,
            "border-width": 0,
            "shape": "round-rectangle",
            "padding": 0,
        },
    })

    sheet.append({
        "selector": "edge",
        "style": {
            "curve-style": "bezier",
            "font-family": _DIAGRAM_FONT_STACK,
            "target-arrow-shape": "triangle",
            "target-arrow-color": default_edge.color,
            "line-color": default_edge.color,
            "width": default_edge.width * s,
            "line-style": default_edge.line,
            "line-dash-pattern": [6, 4],
            # The technique is the capsule the export draws on the line.
            "label": "",
            "arrow-scale": 0.8,
            "text-rotation": "none",
        },
    })

    # One rule per evidence status, from the palette (neutral-aware).
    for name, _style in EDGE_STYLES.items():
        style = edge_style(name)
        sheet.append({
            "selector": f"edge.{name}",
            "style": {
                "line-color": style.color,
                "target-arrow-color": style.color,
                "width": style.width * s,
                "line-style": style.line,
            },
        })

    # The in-place step inside an object's frame. Alternatives between the same
    # two stages fan apart.
    sheet.append({
        "selector": f"edge.{IN_PLACE_STEP_EDGE_CLASS}",
        "style": {"control-point-step-size": 180 * s},
    })

    # The word "or" between two alternative in-place steps: an invisible edge
    # listed between them, so the fan puts it in the middle.
    sheet.append({
        "selector": f"edge.{_ALTERNATIVE_OR_CLASS}",
        "style": {
            "line-opacity": 0,
            "target-arrow-shape": "none",
            "label": "data(label)",
            "font-style": "italic",
            "font-size": SMALLEST_TEXT * s,
            "color": colors["ink_muted"],
            "text-background-opacity": 0,
            "text-rotation": "none",
        },
    })

    # Marks a MERGED map adds (route_overlay). After the status rules, so they
    # modify an evidence line rather than replace it.
    sheet.append({
        "selector": f"edge.{PRESENCE_EDGE_CLASS}",
        "style": {"target-arrow-shape": "tee", "arrow-scale": 1.4},
    })
    sheet.append({
        "selector": f"edge.{ROUTE_END_EDGE_CLASS}",
        "style": {"opacity": ROUTE_END_OPACITY},
    })
    sheet.append({
        "selector": f"node.{ROUTE_SPLIT_NODE_CLASS}",
        "style": {"border-width": 1.5 * s, "border-color": SLATE_PALE},
    })

    # The fold: the one edge that carries the chain from the end of a row back
    # to the start of the next. Right-angled (down, back along the gap between
    # the rows, down again) so it cannot bow into a diagonal across the row.
    # The class is added in-page, after layout, once each card's row is known.
    sheet.append({
        "selector": "edge.fold",
        "style": {
            "curve-style": "taxi",
            "taxi-direction": "downward",
            "taxi-turn": "50%",
            "taxi-turn-min-distance": 6,
        },
    })

    return sheet


#: Average advance of a narrow (Latin, digit, punctuation) glyph, as a fraction of
#: the font size. Deliberately a little above the real semibold average so the
#: box is never tighter than the text.
_NARROW_ADVANCE_EM = 0.62

#: A full-width glyph (East Asian Width ``W`` or ``F``) advances one em.
_WIDE_ADVANCE_EM = 1.0

#: Extra width, in graph units, a hexagon needs beyond its text: its slanted
#: sides cut into the box at the height the text sits at.
_HEXAGON_TEXT_INSET = 24.0


def is_wide_char(ch: str) -> bool:
    """True for a full-width glyph: East Asian Width ``W`` or ``F`` (Han, kana, Hangul, full-width forms)."""
    return unicodedata.east_asian_width(ch) in ("W", "F")


def has_wide_chars(text: str) -> bool:
    return any(is_wide_char(ch) for ch in text)


def text_width_px(text: str, font_px: float) -> float:
    """Width a line of ``text`` prints at, counting full-width glyphs as one em.

    Latin metrics (a fixed fraction of the size per character) under-measure
    Han, kana and Hangul by almost half, which is how a CJK name overran the
    box drawn for it.
    """
    return sum((_WIDE_ADVANCE_EM if is_wide_char(ch) else _NARROW_ADVANCE_EM) * font_px for ch in text)


def wrap_wide_text(text: str, font_px: float, max_px: float) -> str:
    """Break each line of ``text`` that holds full-width glyphs so it fits ``max_px``.

    Cytoscape wraps only at whitespace, and a CJK name has none, so it would run
    on one line however long it is. A line with no full-width glyph is left
    exactly as it is, so Latin labels render as before.
    """
    lines_out: list[str] = []
    for line in text.split("\n"):
        if not has_wide_chars(line) or text_width_px(line, font_px) <= max_px:
            lines_out.append(line)
            continue
        current = ""
        for ch in line:
            if current and text_width_px(current + ch, font_px) > max_px and not ch.isspace():
                lines_out.append(current.rstrip())
                current = ch
            else:
                current += ch
        if current:
            lines_out.append(current.rstrip())
    return "\n".join(lines_out)


def fit_wide_labels(
    elements: list[dict[str, Any]],
    layout: dict[str, Any],
    *,
    font_scale: float = 1.0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Wrap and size every label that holds full-width glyphs; Latin-only graphs are returned unchanged.

    A node gets an explicit width (``data.labelW``, read by a stylesheet rule)
    from the widest wrapped line, plus its padding and, for a hexagon, the room
    its slanted sides take. An edge label is wrapped to the same cap a Latin
    one is, and the gap between ranks is raised to hold the widest of them.
    """
    s = max(1.0, float(font_scale))
    shapes = {kind: style.shape for kind, style in iter_node_styles()}
    edge_cap = _EDGE_LABEL_MAX_WIDTH * s
    widest_edge = 0.0
    touched = False
    out: list[dict[str, Any]] = []
    for element in elements:
        data = element.get("data") or {}
        label = str(data.get("label") or "")
        if not has_wide_chars(label):
            out.append(element)
            continue
        touched = True
        data = dict(data)
        if "source" in data:
            font_px = _EDGE_LABEL_PT * s
            wrapped = wrap_wide_text(label, font_px, edge_cap)
            data["label"] = wrapped
            widest_edge = max(
                widest_edge, max(text_width_px(line, font_px) for line in wrapped.split("\n"))
            )
        elif not data.get("stateTrack"):
            classes = str(element.get("classes") or "").split()
            kind = next((c for c in classes if c in shapes), "")
            font_px = (_TERMINUS_LABEL_PT if kind.startswith("terminus") else _NODE_LABEL_PT) * s
            wrapped = wrap_wide_text(label, font_px, _NODE_LABEL_MAX_WIDTH * s)
            data["label"] = wrapped
            text_px = max(text_width_px(line, font_px) for line in wrapped.split("\n"))
            padding = (12 if kind.startswith("terminus") else 10) * s
            inset = _HEXAGON_TEXT_INSET * s if shapes.get(kind) == "hexagon" else 0.0
            data["labelW"] = round(text_px + 2 * padding + inset, 1)
        else:
            data["label"] = wrap_wide_text(label, _NODE_LABEL_PT * s, _NODE_LABEL_MAX_WIDTH * s)
        out.append({**element, "data": data})
    if not touched:
        return elements, layout
    fitted = dict(layout)
    if widest_edge:
        fitted["rankSep"] = max(fitted.get("rankSep", 90), widest_edge + _EDGE_LABEL_CLEARANCE_PX)
    return out, fitted


@dataclasses.dataclass(frozen=True)
class SurfacePart:
    """One drawn part of the overview map, and which routes it holds."""

    caption: str
    svg: str
    route_count: int


def _surface_group_key(path: dict[str, Any]) -> str:
    """The first Tier 0 object a route reaches, else its last object."""
    nodes = [str(n) for n in (path.get("nodes") or [])]
    tiers = route_node_tiers(path)
    for node in nodes[1:]:
        if is_tier0(tiers.get(node)):
            return node
    return nodes[-1] if nodes else ""


@register_renderer
class CytoscapeAttackPathRenderer(AttackPathRenderer):
    """Cytoscape.js attack-path renderer driven via headless Playwright."""

    name = "cytoscape"

    def __init__(self) -> None:
        self._browser = None
        self._playwright = None
        self.last_surface_legend: list[LegendEntry] = []
        self.last_path_legend: list[LegendEntry] = []
        #: The size the smallest text of the last diagram prints at, in points.
        self.last_printed_pt: float = 0.0

    def is_available(self) -> tuple[bool, str]:
        try:
            importlib.import_module("playwright.sync_api")
        except ImportError as exc:
            return False, _PLAYWRIGHT_MISSING.format(exc=exc)
        return True, ""

    def _ensure_browser(self):
        if self._browser is not None:
            return self._browser
        sync_playwright = importlib.import_module("playwright.sync_api").sync_playwright

        from adscan_internal.services.report_engines.chromium_engine import (
            OFFLINE_CHROMIUM_ARGS,
        )

        self._playwright = sync_playwright().start()
        # The layout page only runs the bundled vendor scripts; like the PDF
        # engine, it is kept off the network altogether.
        launch_kwargs: dict[str, Any] = {
            "headless": True,
            "args": ["--no-sandbox", "--disable-dev-shm-usage", *OFFLINE_CHROMIUM_ARGS],
        }
        import os as _os
        exe = _os.environ.get("ADSCAN_CHROMIUM_EXECUTABLE")
        if exe:
            launch_kwargs["executable_path"] = exe
        self._browser = self._playwright.chromium.launch(**launch_kwargs)
        return self._browser

    def close(self) -> None:
        try:
            if self._browser is not None:
                self._browser.close()
        finally:
            self._browser = None
            if self._playwright is not None:
                try:
                    self._playwright.stop()
                except Exception:
                    pass
                self._playwright = None

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    # ── Core rendering ────────────────────────────────────────────────────

    def _render_once(
        self,
        elements: list[dict[str, Any]],
        stylesheet: list[dict[str, Any]],
        layout: dict[str, Any],
        *,
        width: int,
        height: int,
    ) -> tuple[str, float, float, str] | None:
        """Lay the graph out and export it. Returns ``(svg, px_w, px_h, engine)``.

        ``engine`` is ``elk`` or ``dagre``; a fall back to dagre leaves an
        operator debug line saying why ELK did not lay the graph out.

        The canvas is resized in-page to the laid-out graph, so ``px_w``/``px_h``
        describe the graph's true extent rather than the box it was asked to
        start in.
        """
        vendor = _load_vendor_js()
        html = (
            _HTML_SHELL
            .replace("__FONTS__", layout_font_css())
            .replace(
                "__SCRIPTS__",
                _build_script_tags(vendor)
                + "\n<script>" + SVG_EXPORT_JS + "</script>"
                + "\n<script>" + ELK_LAYOUT_JS + "</script>",
            )
            .replace("__ELEMENTS__", json.dumps(elements))
            .replace("__STYLE__", json.dumps(stylesheet))
            .replace("__LAYOUT__", json.dumps(layout))
            .replace("__PAD__", str(_CANVAS_PADDING))
            .replace("__W__", str(width))
            .replace("__H__", str(height))
        )

        browser = self._ensure_browser()
        context = browser.new_context(viewport={"width": width, "height": height})
        try:
            page = context.new_page()
            page.set_content(html, wait_until="load", timeout=30_000)
            page.wait_for_function(
                "window.__adscanReportReady === true",
                timeout=15_000,
            )
            error = page.evaluate("window.__adscanError || ''")
            if error:
                raise RuntimeError(f"route diagram layout failed in the page: {error[:400]}")
            svg = page.evaluate("window.__adscanSvg")
            box = page.evaluate("window.__adscanCyBox") or {}
            if not isinstance(svg, str) or not svg.strip().startswith("<svg"):
                return None
            px_w = float(box.get("w") or width)
            px_h = float(box.get("h") or height)
            engine = str(box.get("engine") or "dagre")
            self.last_layout_choices = page.evaluate("window.__adscanElkScores || []")
            if layout.get("adscanEngine") == "elk" and engine != "elk":
                reason = page.evaluate("window.__adscanElkError || ''")
                print_info_debug(
                    f"diagram laid out with dagre: ELK did not lay it out ({str(reason)[:200]})"
                )
            return svg, px_w, px_h, engine
        finally:
            context.close()

    def _render_svg(
        self,
        elements: list[dict[str, Any]],
        stylesheet: list[dict[str, Any]],
        layout: dict[str, Any],
        *,
        width: int = 880,
        height: int = 320,
        wrappable: bool = False,
        smallest_label_pt: float = SMALLEST_TEXT,
    ) -> str | None:
        """Render a diagram whose labels clear ``MIN_LABEL_PT`` in the PDF.

        The graph is laid out once to measure: only then is the SVG's true width
        known, and with it the reduction CSS applies to fit the report column.
        If the labels would print below the floor and ``wrappable`` is set, the
        chain is folded onto as many rows as it takes to clear it and laid out
        again — folding is the only thing that helps, because node boxes are
        sized to their labels, so scaling the type would widen the diagram by
        the same factor and print at exactly the same size.
        """
        try:
            elements, layout = fit_wide_labels(elements, layout)
            if any("labelW" in (e.get("data") or {}) for e in elements):
                # Last rule, so the measured width wins over ``width: label``.
                stylesheet = [
                    *stylesheet,
                    {"selector": "node[labelW]", "style": {"width": "data(labelW)"}},
                ]
            max_h = layout.get("adscanMaxHeightPt")

            def printed(w: float, h: float) -> float:
                return printed_label_pt(
                    smallest_label_pt, w, svg_px_height=h, max_height_pt=max_h
                )

            first = self._render_once(
                elements, stylesheet, layout, width=width, height=height
            )
            if first is None:
                return None
            svg, px_w, px_h, engine = first

            if wrappable and engine != "elk":
                # The dagre fallback folds a long chain onto rows: one row at a
                # time, MEASURED, because cards differ in width and the widest
                # row governs the diagram. ELK already chose, in the page, the
                # direction (and wrapping) that prints larger.
                node_count = sum(
                    1
                    for e in elements
                    if "source" not in (e.get("data") or {})
                    and not (e.get("data") or {}).get("stateTrack")
                )
                max_rows = max_wrap_rows(node_count)
                rows = 1
                while rows < max_rows and printed(px_w, px_h) < MIN_LABEL_PT:
                    rows += 1
                    folded = dict(layout)
                    folded["adscanWrapRows"] = rows
                    nxt = self._render_once(
                        elements, stylesheet, folded, width=width, height=height
                    )
                    if nxt is None:
                        break
                    svg, px_w, px_h, engine = nxt
                layout = dict(layout, adscanWrapRows=rows)
            # Still under the floor: set the technique capsules and the names
            # narrower (more lines, the same words) before accepting a smaller
            # print. Nothing is left out of the diagram to make it fit.
            if printed(px_w, px_h) < MIN_LABEL_PT and layout.get("adscanRoles"):
                narrow = dict(layout)
                narrow["adscanRoles"] = narrowed_text_roles(layout["adscanRoles"])
                nxt = self._render_once(
                    elements, stylesheet, narrow, width=width, height=height
                )
                if nxt is not None and printed(nxt[1], nxt[2]) > printed(px_w, px_h):
                    svg, px_w, px_h, engine = nxt
            self.last_printed_pt = printed(px_w, px_h)
            if self.last_printed_pt < MIN_LABEL_PT:
                print_info_debug(
                    f"diagram prints at {self.last_printed_pt:.1f}pt, under the "
                    f"{MIN_LABEL_PT}pt floor ({engine})"
                )

            return _finalize_svg(svg, px_w, px_h, max_height_pt=max_h)
        except Exception as exc:  # noqa: BLE001 — diagram render is best-effort
            # ``is_available()`` only proves Playwright IMPORTS, not that
            # chromium actually launches/renders. A failure here is exactly how
            # the premium Cytoscape diagrams silently degraded to graphviz with
            # no trace. Surface it once per renderer instance (the same browser
            # failure repeats for every path; logging 15× would be noise).
            if not getattr(self, "_render_failure_logged", False):
                self._render_failure_logged = True
                try:
                    from adscan_core import telemetry

                    telemetry.capture_exception(exc)
                    print_exception(exception=exc)
                    print_info_debug(
                        f"[cytoscape] attack-path render failed "
                        f"({type(exc).__name__}: {exc}); the report falls back "
                        f"to graphviz diagrams. Run with --debug for detail."
                    )
                except Exception:  # noqa: BLE001 — never let logging break render
                    pass
            return None

    def render_path(
        self,
        path: dict[str, Any],
        *,
        path_index: int,
        status: str,
        domain: str | None = None,
        terminus_label: str | None = None,
        document_kinds: dict[str, str] | None = None,
        terminus_kind: str = "terminus",
        number_context_steps: bool = False,
    ) -> str | None:
        ok, _ = self.is_available()
        if not ok:
            return None
        elements, layout = _build_elements_for_path(
            path,
            status=status,
            domain=domain,
            terminus_label=terminus_label,
            document_kinds=document_kinds,
            terminus_kind=terminus_kind,
            number_context_steps=number_context_steps,
        )
        if not elements:
            return None
        # The key for THIS route, so a reader who starts at a route — which a
        # technical reader does — can decode its shapes without turning back to
        # the map's legend, three to seventy pages earlier.
        self.last_path_legend = with_swatches(
            [*legend_for_elements(elements), *route_legend_rows(elements)]
        )
        stylesheet = _build_stylesheet(normalize_edge_status(status))
        # A route keeps its per-step relation labels: they are the substance of
        # the diagram at this zoom. A long chain is folded onto several rows
        # instead of being squeezed into one, so the labels stay above the floor.
        return self._render_svg(
            elements, stylesheet, layout, width=880, height=190, wrappable=True
        )

    def render_surface(
        self,
        paths: list[dict[str, Any]],
        *,
        domain: str,
        max_nodes: int = 50,
        max_height_pt: float | None = None,
    ) -> str | None:
        ok, _ = self.is_available()
        if not ok:
            return None
        if not isinstance(paths, list) or not paths:
            return None

        node_data: dict[str, dict[str, Any]] = {}
        edge_set: dict[tuple[str, str, str], dict[str, Any]] = {}
        display_labels: dict[str, str] = {}
        # Groups, accumulated across EVERY route: a principal is a group if any
        # route on the map steps onto it through a ``MemberOf`` hop, and the
        # map aggregates all of them into one frame.
        group_node_ids: set[str] = set()
        # Every node's class, resolved once over every route in the document —
        # the SAME answer the per-route diagrams get, which is what stops one
        # object drawing as two shapes across the pages of one report.
        declared_kinds: dict[str, str] = dict(resolve_document_node_kinds(paths))
        # What each merged edge and node MEANS across the routes on the map
        # (where a route ends, presence versus control), from the one SSOT the
        # web graph reads too. See ``adscan_core.reporting.route_overlay``.
        overlay = surface_overlay(paths)

        for path in paths:
            if not isinstance(path, dict):
                continue
            # Shared with the per-route diagrams and with the fallback engine,
            # so a status cannot mean one thing on the map and another beside
            # it. The private fold this replaced sent every configuration close
            # to grey and every partial to amber.
            status = normalize_edge_status(path.get("status"))

            nodes = path.get("nodes") or []
            relations = path.get("relations") or []
            steps = path.get("steps") or []
            if not isinstance(nodes, list) or len(nodes) < 2:
                continue

            group_node_ids |= collect_group_nodes(nodes, relations)
            for node_id, category in collect_declared_node_kinds(nodes, steps).items():
                declared_kinds.setdefault(node_id, category)
            # Which stage each step leaves is proven, so a directory fact out of
            # an object nothing executed reached draws mapped (the shared rule).
            source_proven = path_step_source_proven(path)

            for i, step in enumerate(steps):
                if not isinstance(step, dict):
                    continue
                details = step.get("details") or {}
                from_label = str(details.get("from") or "")
                to_label = str(details.get("display_to") or details.get("to") or "")
                if i < len(nodes) and from_label:
                    display_labels[str(nodes[i])] = from_label
                if i + 1 < len(nodes) and to_label:
                    display_labels[str(nodes[i + 1])] = to_label

            for i, nid in enumerate(nodes):
                nid_str = str(nid)
                # Only where a route STARTS is tracked. Where it ENDS used to be
                # tracked too, and fed the node classifier — which is how the
                # domain object and a computer that happened to end a route were
                # redrawn as "privileged principal". Ending a route is not a
                # property of the object and nothing on the map says it, so it
                # is not carried at all rather than carried unused.
                is_entry = i == 0
                entry = node_data.setdefault(nid_str, {"is_entry": is_entry})
                if is_entry:
                    entry["is_entry"] = True

            for i, rel in enumerate(relations):
                if i + 1 >= len(nodes):
                    break
                src = str(nodes[i])
                tgt = str(nodes[i + 1])
                if src == tgt:
                    # An in-place step is drawn inside the object's box as its
                    # state track (built from the shared overlay below), exactly
                    # as the per-route diagrams draw it.
                    continue
                # Per-STEP status, exactly as the per-route diagrams
                # (``render_path``) key each hop: a route's PROVEN entry hop
                # draws solid, its THEORETICAL onward hops draw dotted. Keying
                # every hop to the whole route's status (what this map used to
                # do) drew a partial route's unwalked hops as "executed end to
                # end" — an overclaim on the document's most-glanceable figure,
                # contradicting the per-route diagrams beside it. The shared
                # ``edge_status_for_step`` folds the step status through the same
                # ``normalize_edge_status`` the per-route path uses, so a hop
                # cannot mean one thing on the map and another on its own page.
                step_for_edge = steps[i] if i < len(steps) else None
                edge_status = edge_status_for_step(
                    step_for_edge,
                    path_status=status,
                    source_proven=source_proven.get(i, True),
                )
                key = (src, tgt, str(rel))
                existing = edge_set.get(key)
                if existing is None:
                    edge_set[key] = {"status": edge_status, "rel": str(rel)}
                else:
                    # A hop several routes share is drawn as the STRONGEST
                    # evidence any of them produced, not as whichever route the
                    # loop happened to reach first.
                    existing["status"] = strongest_edge_status(
                        existing["status"], edge_status
                    )

            # Folded alternative pivots: union each fold's distinct NEW pivots
            # (interchangeable routes that collapsed into this representative
            # finding) so the combined map shows every compromisable pivot —
            # Admin2 as well as Admin1 — each hop keyed to the ALTERNATIVE's own
            # status via the same strongest-evidence merge. Bounded by
            # construction (via_alternatives is a de-duplicated pivot SET), so the
            # interactive-web "draw all" applies here too; the existing max_nodes
            # guard drops a genuine explosion rather than a per-fold cap.
            via = path.get("via_alternatives")
            if isinstance(via, list):
                for alt in via:
                    if not isinstance(alt, dict) or alt.get("in_representative"):
                        continue
                    anode = str(alt.get("node") or "")
                    if not anode:
                        continue
                    alt_status = normalize_edge_status(alt.get("status"))
                    node_data.setdefault(anode, {"is_entry": False})
                    rel_in = str(alt.get("relation_in") or "")
                    rel_out = str(alt.get("relation_out") or "")
                    if rel_in.lower() == "memberof":
                        group_node_ids.add(anode)
                    for s_node, t_node, rel in (
                        (alt.get("prev_node"), anode, rel_in),
                        (anode, alt.get("next_node"), rel_out),
                    ):
                        if s_node is None or t_node is None or str(s_node) == str(t_node):
                            continue
                        akey = (str(s_node), str(t_node), str(rel))
                        aexisting = edge_set.get(akey)
                        if aexisting is None:
                            edge_set[akey] = {"status": alt_status, "rel": str(rel)}
                        else:
                            aexisting["status"] = strongest_edge_status(
                                aexisting["status"], alt_status
                            )

        if not node_data or len(node_data) > max_nodes:
            return None

        # Each object's state track across the routes on the map, from the same
        # overlay the web graph is served, with each in-place step's strongest
        # evidence status.
        tracks = tracks_for_surface(paths, overlay)
        # Which objects are Tier 0 (from each route's stamped tiers) and which
        # an executed hop landed on, across every route on the map.
        surface_tiers: dict[str, str] = {}
        for path in paths:
            if isinstance(path, dict):
                for node_id, tier in route_node_tiers(path, kinds=declared_kinds).items():
                    surface_tiers.setdefault(node_id, tier)
        surface_hot = {
            tgt
            for (_src, tgt, _rel), meta in edge_set.items()
            if meta["status"] in WALKED_EDGE_STATUSES
        }

        elements: list[dict[str, Any]] = []
        # What the map actually draws, so its key can list exactly that and no
        # more. A key covering every shape the renderer CAN draw would ask the
        # reader to discount rows that are not on the page in front of them.
        drawn_kinds: set[str] = set()
        drawn_statuses: set[str] = set()
        drew_route_start = False
        drew_presence = False
        drew_route_end = False
        for nid, d in node_data.items():
            # Raw identity classifies, compacted label renders — see
            # ``classify_node_kind``.
            identity = display_labels.get(nid, nid)
            # No hard truncation: the card wraps a long name (the map is split
            # into parts when it would print too small to read).
            display = format_node_label(identity, domain)
            kind = classify_node_kind(
                identity,
                is_group=nid in group_node_ids,
                declared=declared_kinds.get(nid),
            )
            drawn_kinds.add(kind)
            # A node that starts at least one of the routes on this map gets the
            # ring, exactly as it does on its own route diagram — the whole
            # point of making it a decoration is that it composes with any shape
            # and therefore means the same thing on both figures.
            if d.get("is_entry"):
                drew_route_start = True
            # Where routes end on a node others pass through: on a line of its
            # own under the name.
            notes = surface_node_notes(overlay, nid, [])
            object_elements = _object_elements(
                nid,
                display=display,
                kind=kind,
                track=tracks.get(nid),
                route_start=bool(d.get("is_entry")),
                notes=notes,
                tier0=is_tier0(surface_tiers.get(nid)),
                hot=nid in surface_hot,
            )
            node_entry = overlay.node(nid)
            if node_entry is not None and node_entry.is_split():
                object_elements[0]["classes"] += f" {ROUTE_SPLIT_NODE_CLASS}"
            elements.extend(object_elements)

        for i, ((src, tgt, rel), meta) in enumerate(edge_set.items()):
            drawn_statuses.add(meta["status"])
            # Presence (a session, nothing continues from it) and route end
            # (no drawn route goes on past it) from the shared overlay.
            marks = surface_edge_classes(overlay, src, tgt, rel)
            drew_presence |= PRESENCE_EDGE_CLASS in marks
            drew_route_end |= ROUTE_END_EDGE_CLASS in marks
            # One line per pair of stages the routes on it leave from and land
            # on (almost always one), so a route that only holds a session on
            # its source never reads as leaving that object's controlled box.
            overlay_edge = overlay.edge(src, tgt, rel)
            pairs = (
                sorted(overlay_edge.stage_pairs())
                if overlay_edge is not None
                else [(None, None)]
            )
            for p_idx, (source_stage, target_stage) in enumerate(pairs or [(None, None)]):
                elements.append(
                    {
                        "data": {
                            "id": f"se_{i}_{p_idx}",
                            "source": _attach(tracks, src, source_stage),
                            "target": _attach(tracks, tgt, target_stage),
                            "label": "",
                        },
                        "classes": " ".join([meta["status"], *marks]),
                    }
                )
        legend_reading = legend_for_elements(elements)
        surface_legend = build_legend(
            drawn_kinds,
            drawn_statuses,
            has_route_start=drew_route_start,
            has_in_place=any(getattr(e, "in_place", False) for e in legend_reading)
            or any(t.transitions for t in tracks.values()),
            has_presence=drew_presence,
            has_route_end=drew_route_end,
            has_access_state=any(e.state == "access" for e in legend_reading),
            has_compromised_state=any(e.state == "compromised" for e in legend_reading),
            has_property=any(e.state == "property" for e in legend_reading),
            has_access_mapped=any(e.state == "access_mapped" for e in legend_reading),
            has_compromised_mapped=any(
                e.state == "compromised_mapped" for e in legend_reading
            ),
        )
        self.last_surface_legend = with_swatches(
            [*surface_legend, *route_legend_rows(elements)]
        )
        # The per-route key (printed once, under the first route diagram) must
        # decode every state the document's tracks draw, mapped ones included.

        # This map's job is the SHAPE of the exposure — which principals feed
        # which targets, and where the routes converge. Two things make it
        # readable at the size a page allows.
        #
        # It ranks TOP TO BOTTOM, not left to right. A map holding every route
        # in one frame is the longest graph in the document, and laid out across
        # the page its long axis ran along the page's SHORT one: the same
        # fourteen-node map measures about 4180 units wide ranked left to right
        # against about 780 ranked downwards, so the labels printed at 1.3pt
        # instead of 6.9pt. A portrait page has height to spend and no width, so
        # the graph's long axis belongs on the vertical.
        #
        # And it carries no relation labels. Each is stated in full on its own
        # route diagram and again in that route's numbered steps, so repeating
        # them here bought nothing and cost the node labels the room they need.
        layout = {
            "name": "dagre",
            "rankDir": "TB",
            "nodeSep": 30,
            "rankSep": 55,
            "edgeSep": 15,
            "padding": 30,
            **_route_style_layout(
                compact=True,
                candidates=SURFACE_ELK_CANDIDATES,
                max_height_pt=max_height_pt or SURFACE_MAP_MAX_HEIGHT_PT,
            ),
        }
        stylesheet = _build_stylesheet("exploited", show_edge_labels=False)
        return self._render_svg(
            elements,
            stylesheet,
            layout,
            width=1100,
            height=520,
            wrappable=False,
            smallest_label_pt=SMALLEST_TEXT,
        )

    def render_surface_parts(
        self,
        paths: list[dict[str, Any]],
        *,
        domain: str,
        max_nodes: int = 50,
    ) -> list[SurfacePart]:
        """The overview map, split until every part prints legibly.

        One map holding every route is tried first. When its smallest text
        would print under :data:`MIN_LABEL_PT`, the routes are grouped by the
        FIRST Tier 0 object each one reaches (or its last object when it reaches
        none) and each group is drawn as its own map, sized to share a page
        with the next part. A group too large for that is split by where its
        routes start (each start its own map, half or full page); only a group
        with a single start is halved, in route order, as the last resort. Each
        part says which routes it holds. A group of one route is not redrawn: that route has its own
        diagram, which the part's caption points to. The key of the last call
        (``last_surface_legend``) covers every part.
        """
        routes = [
            p for p in paths
            if isinstance(p, dict) and isinstance(p.get("nodes"), list) and len(p["nodes"]) >= 2
        ]
        whole = self.render_surface(routes, domain=domain, max_nodes=max_nodes)
        if whole and self.last_printed_pt >= MIN_LABEL_PT:
            return [SurfacePart(caption="", svg=whole, route_count=len(routes))]
        legends: list[LegendEntry] = []
        groups: dict[str, list[dict[str, Any]]] = {}
        for path in routes:
            groups.setdefault(_surface_group_key(path), []).append(path)
        parts: list[SurfacePart] = []
        ordered = sorted(groups.items(), key=lambda item: (-len(item[1]), item[0]))

        def draw(chunk: list[dict[str, Any]], heights: tuple[float, ...]) -> str | None:
            """The chunk's map at the first height it prints legibly at."""
            for height in heights:
                svg = self.render_surface(
                    chunk, domain=domain, max_nodes=max_nodes, max_height_pt=height
                )
                if svg and self.last_printed_pt >= MIN_LABEL_PT:
                    legends.extend(self.last_surface_legend)
                    return svg
            return None

        half_then_full = (SURFACE_PART_SHARED_HEIGHT_PT, SURFACE_MAP_MAX_HEIGHT_PT)
        for key, members in ordered:
            label = format_node_label(key, domain, context_domain=domain)
            group_start = len(parts)
            if len(members) < 2:
                continue
            # The whole group, sized to share a page with the next part.
            svg = draw(members, (SURFACE_PART_SHARED_HEIGHT_PT,))
            if svg:
                parts.append(SurfacePart(
                    caption=trn("{n} route through {target}", "{n} routes through {target}",
                                len(members), n=len(members), target=label),
                    svg=svg, route_count=len(members)))
                continue
            # Too large for half a page: split by where the routes start (a
            # reader asks "which of OUR populations reach this"), never by
            # halving first; each part says which start it holds.
            by_entry: dict[str, list[dict[str, Any]]] = {}
            for path in members:
                by_entry.setdefault(str(path.get("source") or ""), []).append(path)
            if len(by_entry) > 1:
                # A start with a single route joins the other single-route
                # starts in one map, so no route of the group is left out.
                singles = [c[0] for c in by_entry.values() if len(c) == 1]
                plural = [(e, c) for e, c in by_entry.items() if len(c) > 1]
                for entry, chunk in sorted(plural, key=lambda item: (-len(item[1]), item[0])):
                    entry_label = format_node_label(entry, domain, context_domain=domain)
                    svg = draw(chunk, half_then_full)
                    if svg:
                        parts.append(SurfacePart(
                            caption=trn(
                                "{n} route through {target}, starting from {start}",
                                "{n} routes through {target}, starting from {start}",
                                len(chunk), n=len(chunk), target=label, start=entry_label),
                            svg=svg, route_count=len(chunk)))
                if len(singles) >= 2:
                    svg = draw(singles, half_then_full)
                    if svg:
                        parts.append(SurfacePart(
                            caption=trn(
                                "{n} route through {target}, one from each other start",
                                "{n} routes through {target}, one from each other start",
                                len(singles), n=len(singles), target=label),
                            svg=svg, route_count=len(singles)))
                continue
            # One start only: the full page, and halving as the last resort.
            chunks = [members]
            while chunks:
                chunk = chunks.pop(0)
                if len(chunk) < 2:
                    continue
                svg = draw(chunk, (SURFACE_MAP_MAX_HEIGHT_PT,))
                if svg:
                    parts.append(SurfacePart(
                        caption=trn("{n} route through {target}", "{n} routes through {target}",
                                    len(chunk), n=len(chunk), target=label),
                        svg=svg, route_count=len(chunk)))
                    continue
                half = len(chunk) // 2
                chunks[0:0] = [chunk[:half], chunk[half:]]
            group_parts = parts[group_start:]
            if len(group_parts) > 1:
                for index, part in enumerate(group_parts, start=1):
                    parts[group_start + index - 1] = dataclasses.replace(
                        part,
                        caption=tr(
                            "{caption} (map {k} of {m})",
                            caption=part.caption,
                            k=index,
                            m=len(group_parts),
                        ),
                    )
        seen: set[LegendEntry] = set()
        merged: list[LegendEntry] = []
        for entry in legends:
            if entry not in seen:
                seen.add(entry)
                merged.append(entry)
        self.last_surface_legend = order_legend(merged)
        return parts

    def render_overview(self, block: dict[str, Any] | None) -> tuple[str | None, list[Any]]:
        """``(svg, legend)`` of an ``attack_path_overview`` block (see below)."""
        return render_overview_svg(self, block)



# ── The attack-path overview (where routes start, converge, and end) ─────────

#: Tallest the overview may print: it opens the section on a page of its own.
OVERVIEW_MAX_HEIGHT_PT = 640.0

#: The column caps tried in turn until the overview prints legibly.
OVERVIEW_CAPS: tuple[tuple[int, int], ...] = ((8, 6), (6, 4), (5, 3), (4, 3))

_ENTRY_ICON_KIND = {"group": "group", "user": "user", "computer": "computer"}


def _routes_line(routes: int) -> str:
    return trn("{n} route", "{n} routes", routes, n=routes)


def _overview_elements(block: dict[str, Any]) -> list[dict[str, Any]]:
    """Cytoscape elements for an overview block (``attack_path_overview``)."""
    elements: list[dict[str, Any]] = []
    for node in block.get("entries") or []:
        kind = _ENTRY_ICON_KIND.get(str(node.get("kind") or ""), "other")
        card = object_card(
            name=str(node.get("label") or ""),
            details=[_routes_line(int(node.get("routes") or 0))],
            kind=kind,
            tier0=False,
            hot=False,
        )
        elements.append({
            "data": {"id": node["id"], "label": node.get("label"), "nodeType": kind, "card": card.as_data()},
            "classes": kind,
        })
    for node in block.get("targets") or []:
        details = [str(node.get("detail") or ""), _routes_line(int(node.get("routes") or 0))]
        target_kind = str(node.get("kind") or "domain")
        card = object_card(
            name=str(node.get("label") or ""),
            details=[d for d in details if d],
            kind=target_kind,
            tier0=not node.get("more"),
            hot=int(node.get("proven") or 0) > 0,
        )
        elements.append({
            "data": {
                "id": node["id"], "label": node.get("label"), "nodeType": target_kind,
                "card": card.as_data(), "tier0Zone": False,
            },
            "classes": f"{target_kind} {TIER0_CLASS}" if not node.get("more") else "other",
        })
    top = max((int(e.get("routes") or 0) for e in block.get("edges") or []), default=1) or 1
    for index, edge in enumerate(block.get("edges") or []):
        routes = int(edge.get("routes") or 0)
        proven = int(edge.get("proven") or 0)
        status = "exploited" if proven > 0 else "theoretical"
        elements.append({
            "data": {
                "id": f"ov_{index}",
                "source": edge["source"],
                "target": edge["target"],
                "label": str(routes),
                "routeCount": routes,
                "edgeStatus": status,
                # Line weight follows how many routes pass along the edge.
                "w": round(1.5 + 5.0 * routes / top, 2),
                # The number of routes only (the key says so); whether any of
                # them was executed end to end is the line's ink (red). A short
                # pill keeps the columns within the page at >= 6.5 pt.
                "capsule": Capsule(
                    text=str(routes), walked=proven > 0, number=None
                ).as_data(),
            },
            "classes": status,
        })
    return elements


def _overview_layout(block: dict[str, Any]) -> dict[str, Any]:
    layout = {"name": "dagre", "rankDir": "LR", "nodeSep": 30, "rankSep": 120, "edgeSep": 15, "padding": 20}
    layout.update(
        _route_style_layout(
            title=str(block.get("title") or ""),
            subtitle=str(block.get("subtitle") or ""),
            candidates=({"direction": "RIGHT"},),
            max_height_pt=OVERVIEW_MAX_HEIGHT_PT,
        )
    )
    layout["adscanElkFold"] = False
    layout["adscanElkForceOrder"] = True
    layout["adscanElkLayerSpacing"] = 14
    layout["adscanElkNodeSpacing"] = 18
    layout["adscanElkEdgeNodeSpacing"] = 8
    layout["adscanElkEdgeEdgeSpacing"] = 7
    # Columns side by side: names wrap sooner than on a route.
    roles = narrowed_text_roles(layout["adscanRoles"])
    for name in ("name", "detail"):
        if name in roles:
            roles[name]["maxW"] = min(float(roles[name].get("maxW") or 104.0), 104.0)
    layout["adscanRoles"] = roles
    return layout


def render_overview_svg(renderer: Any, block: dict[str, Any] | None) -> tuple[str | None, list[Any]]:
    """``(svg, legend)`` of the overview, folded until it prints legibly."""
    from adscan_core.reporting.attack_path_overview import with_caps  # noqa: PLC0415

    if not block or not block.get("entries"):
        return None, []
    svg: str | None = None
    elements: list[dict[str, Any]] = []
    for caps in OVERVIEW_CAPS:
        current = with_caps(block, caps)
        elements = _overview_elements(current)
        stylesheet = [
            *_build_stylesheet("exploited"),
            {"selector": "edge[w]", "style": {"width": "data(w)"}},
        ]
        svg = renderer._render_svg(
            elements, stylesheet, _overview_layout(current), width=1100, height=600
        )
        if svg and renderer.last_printed_pt >= MIN_LABEL_PT:
            break
    legend = with_swatches([*legend_for_elements(elements), *route_legend_rows(elements)])
    return svg, legend
