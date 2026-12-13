"""ADscan's own SVG export of a laid-out Cytoscape graph.

The route diagrams are laid out by Cytoscape (MIT) with the dagre layout (MIT)
in a headless page. This module is the step after the layout: a script that
runs in that same page, reads what Cytoscape computed (node positions, sizes,
shapes and resolved styles, edge endpoints, control and segment points, label
text as Cytoscape wrapped it) and writes the SVG itself. Nothing here is taken
from a third-party SVG exporter; it is written against Cytoscape's element API.

What it guarantees, because the report depends on it:

* Every label is a real SVG ``<text>`` element with no stroke, so the PDF text
  layer carries it (a reader can search for an account name) and Chromium never
  prints a label face as a Type 3 font.
* The drawing is the geometry Cytoscape laid out, at zoom 1, exported at twice
  the canvas size with fixed ``width``/``height`` attributes, which is the shape
  ``cytoscape_renderer._finalize_svg`` turns into a ``viewBox``.
* The shapes and line styles are the ones the stylesheet asked for, so the key
  printed beside a diagram (``palette.build_legend``) still decodes it.

The script defines ``window.__adscanExportSvg(cy, pad, scale)`` and returns the
SVG markup as a string.
"""

from __future__ import annotations

#: Injected into the layout page after the vendored libraries. Plain ES2017, no
#: dependency beyond Cytoscape's element API and the page's canvas (which
#: Cytoscape itself uses to measure label text).
SVG_EXPORT_JS = r"""
(function () {
  const NS = 'http://www.w3.org/2000/svg';

  function esc(s) {
    return String(s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function num(v) { return (Math.round(v * 100) / 100).toString(); }
  function sv(ele, name) {
    const p = ele.pstyle(name);
    return p ? p.strValue : undefined;
  }
  function nv(ele, name, dflt) {
    const p = ele.pstyle(name);
    if (!p) { return dflt; }
    const v = (p.pfValue !== undefined) ? p.pfValue : p.value;
    return (typeof v === 'number' && isFinite(v)) ? v : dflt;
  }
  function dash(style, kind, ele) {
    if (style === 'dotted') { return '1 1'; }
    if (style === 'dashed') {
      if (kind === 'line') {
        const p = ele.pstyle('line-dash-pattern');
        const v = p && Array.isArray(p.pfValue) ? p.pfValue : [6, 3];
        return v.join(' ');
      }
      return '4 2';
    }
    return '';
  }

  // ── Node outlines ──────────────────────────────────────────────────────
  function unitPolygon(cy, shape) {
    try {
      const r = cy.renderer();
      const def = r && r.nodeShapes ? r.nodeShapes[shape] : null;
      if (def && Array.isArray(def.points) && def.points.length >= 6) {
        return def.points;
      }
    } catch (e) { /* fall through to the fixed table */ }
    const fixed = {
      diamond: [0, -1, 1, 0, 0, 1, -1, 0],
      tag: [-1, -1, 0.25, -1, 1, 0, 0.25, 1, -1, 1],
      hexagon: [-0.5, -1, 0.5, -1, 1, 0, 0.5, 1, -0.5, 1, -1, 0],
    };
    return fixed[shape] || null;
  }

  function shapePath(cy, shape, x, y, w, h) {
    const x1 = x - w / 2, x2 = x + w / 2, y1 = y - h / 2, y2 = y + h / 2;
    if (shape === 'ellipse') {
      return {tag: 'ellipse', attrs: {cx: x, cy: y, rx: w / 2, ry: h / 2}};
    }
    if (shape === 'round-rectangle' || shape === 'roundrectangle') {
      const r = Math.min(w / 4, h / 4, 8);
      return {tag: 'rect', attrs: {x: x1, y: y1, width: w, height: h, rx: r, ry: r}};
    }
    if (shape === 'cut-rectangle' || shape === 'cutrectangle') {
      const c = Math.min(8, w / 4, h / 4);
      const pts = [x1 + c, y1, x2 - c, y1, x2, y1 + c, x2, y2 - c,
                   x2 - c, y2, x1 + c, y2, x1, y2 - c, x1, y1 + c];
      return {tag: 'polygon', attrs: {points: pairs(pts)}};
    }
    if (shape === 'barrel') {
      const ho = Math.min(15, 0.05 * h), wo = Math.min(100, 0.25 * w);
      const d = 'M' + num(x1) + ',' + num(y1 + ho) +
        ' Q' + num(x1) + ',' + num(y1) + ' ' + num(x1 + wo) + ',' + num(y1) +
        ' L' + num(x2 - wo) + ',' + num(y1) +
        ' Q' + num(x2) + ',' + num(y1) + ' ' + num(x2) + ',' + num(y1 + ho) +
        ' L' + num(x2) + ',' + num(y2 - ho) +
        ' Q' + num(x2) + ',' + num(y2) + ' ' + num(x2 - wo) + ',' + num(y2) +
        ' L' + num(x1 + wo) + ',' + num(y2) +
        ' Q' + num(x1) + ',' + num(y2) + ' ' + num(x1) + ',' + num(y2 - ho) + ' Z';
      return {tag: 'path', attrs: {d: d}};
    }
    const unit = unitPolygon(cy, shape);
    if (unit) {
      const pts = [];
      for (let i = 0; i < unit.length; i += 2) {
        pts.push(x + unit[i] * w / 2, y + unit[i + 1] * h / 2);
      }
      return {tag: 'polygon', attrs: {points: pairs(pts)}};
    }
    return {tag: 'rect', attrs: {x: x1, y: y1, width: w, height: h}};
  }

  function pairs(pts) {
    const out = [];
    for (let i = 0; i < pts.length; i += 2) { out.push(num(pts[i]) + ',' + num(pts[i + 1])); }
    return out.join(' ');
  }

  function el(tag, attrs, inner) {
    let s = '<' + tag;
    Object.keys(attrs).forEach(k => {
      const v = attrs[k];
      if (v === undefined || v === null || v === '') { return; }
      s += ' ' + k + '="' + (typeof v === 'number' ? num(v) : esc(v)) + '"';
    });
    return inner === undefined ? s + '/>' : s + '>' + inner + '</' + tag + '>';
  }

  // ── Labels ─────────────────────────────────────────────────────────────
  function labelLines(cy, ele) {
    let text = '';
    try {
      const r = cy.renderer();
      if (r && typeof r.getLabelText === 'function') { text = r.getLabelText(ele); }
    } catch (e) { text = ''; }
    if (!text) {
      text = sv(ele, 'label') || '';
      if (sv(ele, 'text-transform') === 'uppercase') { text = text.toUpperCase(); }
    }
    return String(text).split('\n').filter((l, i, a) => l.length || a.length === 1);
  }

  function textBlock(ele, lines, cx, cyy, opts) {
    const size = nv(ele, 'font-size', 12);
    const lineH = size * nv(ele, 'line-height', 1);
    const first = cyy - (lines.length - 1) * lineH / 2;
    const attrs = {
      x: cx, y: first,
      'font-family': sv(ele, 'font-family'),
      'font-size': size,
      'font-weight': sv(ele, 'font-weight'),
      'font-style': sv(ele, 'font-style') === 'italic' ? 'italic' : '',
      fill: sv(ele, 'color'),
      'text-anchor': 'middle',
      'dominant-baseline': 'central',
      transform: opts && opts.rotate ? 'rotate(' + num(opts.rotate) + ' ' + num(cx) + ' ' + num(cyy) + ')' : '',
    };
    // One line is the text itself; several are one tspan each, so a reader
    // copying a label out of the PDF gets its words in order.
    if (lines.length === 1) { return el('text', attrs, esc(lines[0])); }
    const tspans = lines.map((line, i) =>
      el('tspan', {x: cx, y: first + i * lineH}, esc(line))).join('');
    return el('text', attrs, tspans);
  }

  function blockSize(cy, ele, lines) {
    const size = nv(ele, 'font-size', 12);
    const lineH = size * nv(ele, 'line-height', 1);
    let w = 0;
    try {
      const r = cy.renderer();
      lines.forEach(l => { w = Math.max(w, r.calculateLabelDimensions(ele, l).width); });
    } catch (e) {
      lines.forEach(l => { w = Math.max(w, l.length * size * 0.6); });
    }
    return {w: w, h: lines.length * lineH};
  }

  // ── Nodes ──────────────────────────────────────────────────────────────
  function nodeOutline(cy, n) {
    const frame = n.scratch('_elkFrame');
    if (frame) {
      return el('rect', {
        x: frame.x1, y: frame.y1, width: frame.x2 - frame.x1, height: frame.y2 - frame.y1,
        rx: 8, ry: 8, fill: sv(n, 'background-color'), 'fill-opacity': nv(n, 'background-opacity', 1),
        stroke: sv(n, 'border-color'), 'stroke-width': nv(n, 'border-width', 1),
      });
    }
    const pos = n.position();
    const bw = nv(n, 'border-width', 0);
    const w = n.outerWidth() - bw, h = n.outerHeight() - bw;
    const shape = sv(n, 'shape');
    const parts = [];
    const ow = nv(n, 'outline-width', 0);
    if (ow > 0) {
      const off = bw / 2 + nv(n, 'outline-offset', 0) + ow / 2;
      const ring = shapePath(cy, shape, pos.x, pos.y, w + 2 * off, h + 2 * off);
      parts.push(el(ring.tag, Object.assign({}, ring.attrs, {
        fill: 'none', stroke: sv(n, 'outline-color'), 'stroke-width': ow,
        'stroke-opacity': nv(n, 'outline-opacity', 1),
      })));
    }
    const body = shapePath(cy, shape, pos.x, pos.y, w, h);
    const attrs = Object.assign({}, body.attrs, {
      fill: sv(n, 'background-color'),
      'fill-opacity': nv(n, 'background-opacity', 1),
    });
    if (bw > 0) {
      attrs.stroke = sv(n, 'border-color');
      attrs['stroke-width'] = bw;
      attrs['stroke-opacity'] = nv(n, 'border-opacity', 1);
      const d = dash(sv(n, 'border-style'), 'border', n);
      if (d) { attrs['stroke-dasharray'] = d; }
    }
    parts.push(el(body.tag, attrs));
    return parts.join('');
  }

  function nodeLabel(cy, n) {
    const lines = labelLines(cy, n);
    if (!lines.length || !lines.join('').length) { return ''; }
    const pos = n.position();
    const size = blockSize(cy, n, lines);
    // Laid out by ELK, a state track's name sits at the frame's top-left, in
    // the band ELK reserved above the stages, so the edge that enters the
    // frame from above does not run through it.
    const frame = n.scratch('_elkFrame');
    if (frame) {
      // Inside the frame, in the band ELK reserved for the name, on the side
      // no line enters the frame from, over a paper ground.
      const lh = frame.line;
      const top = frame.y1 + frame.pad + lh / 2;
      const crossings = [];
      n.descendants().connectedEdges().forEach(e => {
        const r = e.scratch('_elk');
        if (!r) { return; }
        for (let i = 1; i < r.points.length; i++) {
          const a = r.points[i - 1], b = r.points[i];
          if ((a.y - frame.y1) * (b.y - frame.y1) <= 0 && Math.abs(a.x - b.x) < 0.5) { crossings.push(a.x); }
        }
      });
      const leftHits = crossings.filter(x => x < frame.x1 + size.w + 2 * frame.pad).length;
      const rightHits = crossings.filter(x => x > frame.x2 - size.w - 2 * frame.pad).length;
      const atRight = leftHits > 0 && rightHits < leftHits;
      const x = atRight ? frame.x2 - frame.pad : frame.x1 + frame.pad;
      const anchor = atRight ? 'end' : 'start';
      const gx = atRight ? x - size.w - 3 : x - 3;
      const ground = el('rect', {
        x: gx, y: top - lh / 2 - 1, width: size.w + 6, height: lines.length * lh + 2, rx: 3, ry: 3,
        fill: sv(n, 'background-color'),
      });
      return ground + el('text', {
        x: x, y: top,
        'font-family': sv(n, 'font-family'), 'font-size': nv(n, 'font-size', 12),
        'font-weight': sv(n, 'font-weight'), fill: sv(n, 'color'),
        'text-anchor': anchor, 'dominant-baseline': 'central',
      }, lines.length === 1 ? esc(lines[0]) : lines.map((line, i) =>
        el('tspan', {x: x, y: top + i * lh}, esc(line))).join(''));
    }
    if (n.isParent() && window.__adscanEngine === 'elk') {
      const x0 = pos.x - n.outerWidth() / 2 + 2;
      const y0 = pos.y - n.outerHeight() / 2 - size.h / 2 - 2;
      const attrs = {
        x: x0, y: y0 - (lines.length - 1) * size.h / lines.length / 2,
        'font-family': sv(n, 'font-family'), 'font-size': nv(n, 'font-size', 12),
        'font-weight': sv(n, 'font-weight'), fill: sv(n, 'color'),
        'text-anchor': 'start', 'dominant-baseline': 'central',
      };
      const lh = size.h / lines.length;
      // A paper ground under the name, so a line that enters the frame from
      // above passes beneath it instead of through it.
      const ground = el('rect', {
        x: x0 - 3, y: attrs.y - lh / 2 - 1, width: size.w + 6, height: size.h + 2, rx: 3, ry: 3,
        fill: (window.__adscanColors && window.__adscanColors.surface) || '#FFFDF9',
      });
      if (lines.length === 1) { return ground + el('text', attrs, esc(lines[0])); }
      return ground + el('text', attrs, lines.map((line, i) => el('tspan', {x: x0, y: attrs.y + i * lh}, esc(line))).join(''));
    }
    let y = pos.y;
    const valign = sv(n, 'text-valign');
    if (valign === 'top') { y = pos.y - n.outerHeight() / 2 - size.h / 2; }
    else if (valign === 'bottom') { y = pos.y + n.outerHeight() / 2 + size.h / 2; }
    y += nv(n, 'text-margin-y', 0);
    const x = pos.x + nv(n, 'text-margin-x', 0);
    return textBlock(n, lines, x, y);
  }

  // ── Edges ──────────────────────────────────────────────────────────────
  function arrowSize(e) {
    const w = nv(e, 'width', 1);
    return Math.max(Math.pow(13.37 * w, 0.9), 29) * nv(e, 'arrow-scale', 1);
  }

  function edgeGeometry(e) {
    const src = e.sourceEndpoint(), tgt = e.targetEndpoint();
    const curve = sv(e, 'curve-style');
    let d = 'M' + num(src.x) + ',' + num(src.y);
    let prev = src;
    const segs = (curve === 'taxi' || curve === 'segments') ? (e.segmentPoints() || []) : [];
    const cps = segs.length ? [] : (e.controlPoints() || []);
    return {src: src, tgt: tgt, segs: segs, cps: cps, d: d, prev: prev};
  }

  function edgePath(g, end) {
    let d = g.d;
    if (g.segs.length) {
      g.segs.forEach(p => { d += ' L' + num(p.x) + ',' + num(p.y); });
      d += ' L' + num(end.x) + ',' + num(end.y);
    } else if (g.cps.length) {
      for (let i = 0; i < g.cps.length; i++) {
        const c = g.cps[i];
        const to = (i < g.cps.length - 1)
          ? {x: (c.x + g.cps[i + 1].x) / 2, y: (c.y + g.cps[i + 1].y) / 2}
          : end;
        d += ' Q' + num(c.x) + ',' + num(c.y) + ' ' + num(to.x) + ',' + num(to.y);
      }
    } else {
      d += ' L' + num(end.x) + ',' + num(end.y);
    }
    return d;
  }

  // An edge ELK routed: the orthogonal route it computed, drawn with rounded
  // corners, ending in the arrowhead on the target's border.
  function elkEdgeShapes(e, route) {
    const pts = route.points;
    if (!pts || pts.length < 2) { return ''; }
    const color = sv(e, 'line-color');
    const width = nv(e, 'width', 1);
    const lineOpacity = nv(e, 'line-opacity', 1);
    if (lineOpacity <= 0 || width <= 0) { return ''; }
    const last = pts[pts.length - 1], prev = pts[pts.length - 2];
    let dx = last.x - prev.x, dy = last.y - prev.y;
    const len = Math.sqrt(dx * dx + dy * dy) || 1;
    dx /= len; dy /= len;
    const shape = sv(e, 'target-arrow-shape');
    const size = arrowSize(e);
    let arrow = '';
    const end = {x: last.x, y: last.y};
    const arrowColor = sv(e, 'target-arrow-color') || color;
    if (shape === 'triangle') {
      const back = 0.3 * size, half = 0.15 * size;
      const bx = last.x - dx * back, by = last.y - dy * back;
      arrow = el('polygon', {points: pairs([last.x, last.y, bx - dy * half, by + dx * half, bx + dy * half, by - dx * half]), fill: arrowColor});
      end.x = bx + dx * 0.5; end.y = by + dy * 0.5;
    } else if (shape === 'tee') {
      const half = 0.15 * size, thick = 0.1 * size;
      const ix = last.x - dx * thick, iy = last.y - dy * thick;
      arrow = el('polygon', {points: pairs([last.x - dy * half, last.y + dx * half, last.x + dy * half, last.y - dx * half,
        ix + dy * half, iy - dx * half, ix - dy * half, iy + dx * half]), fill: arrowColor});
      end.x = ix; end.y = iy;
    }
    const path = pts.slice(0, -1).concat([end]);
    const R = 10;
    let d = 'M' + num(path[0].x) + ',' + num(path[0].y);
    for (let i = 1; i < path.length - 1; i++) {
      const a = path[i - 1], b = path[i], c = path[i + 1];
      const l1 = Math.hypot(b.x - a.x, b.y - a.y), l2 = Math.hypot(c.x - b.x, c.y - b.y);
      const r = Math.min(R, l1 / 2, l2 / 2);
      const p1 = {x: b.x - (b.x - a.x) / (l1 || 1) * r, y: b.y - (b.y - a.y) / (l1 || 1) * r};
      const p2 = {x: b.x + (c.x - b.x) / (l2 || 1) * r, y: b.y + (c.y - b.y) / (l2 || 1) * r};
      d += ' L' + num(p1.x) + ',' + num(p1.y) + ' Q' + num(b.x) + ',' + num(b.y) + ' ' + num(p2.x) + ',' + num(p2.y);
    }
    d += ' L' + num(path[path.length - 1].x) + ',' + num(path[path.length - 1].y);
    const attrs = {d: d, fill: 'none', stroke: color, 'stroke-width': width, 'stroke-opacity': lineOpacity, 'stroke-linejoin': 'round'};
    const da = dash(sv(e, 'line-style'), 'line', e);
    if (da) { attrs['stroke-dasharray'] = da; }
    return el('path', attrs) + arrow;
  }

  // Where an edge's label or capsule sits: where ELK reserved it, else the
  // midpoint Cytoscape computed.
  function labelPoint(e) {
    const route = e.scratch('_elk');
    if (route && route.label) { return route.label; }
    return e.midpoint();
  }

  function edgeShapes(cy, e) {
    const route = e.scratch('_elk');
    if (route) { return elkEdgeShapes(e, route); }
    const g = edgeGeometry(e);
    const color = sv(e, 'line-color');
    const width = nv(e, 'width', 1);
    const shape = sv(e, 'target-arrow-shape');
    const before = g.segs.length ? g.segs[g.segs.length - 1]
      : (g.cps.length ? g.cps[g.cps.length - 1] : g.src);
    let dx = g.tgt.x - before.x, dy = g.tgt.y - before.y;
    const len = Math.sqrt(dx * dx + dy * dy) || 1;
    dx /= len; dy /= len;
    const size = arrowSize(e);
    let end = g.tgt;
    let arrow = '';
    const arrowColor = sv(e, 'target-arrow-color') || color;
    if (shape === 'triangle') {
      const tip = g.tgt;
      const back = 0.3 * size, half = 0.15 * size;
      const bx = tip.x - dx * back, by = tip.y - dy * back;
      const pts = [tip.x, tip.y, bx - dy * half, by + dx * half, bx + dy * half, by - dx * half];
      arrow = el('polygon', {points: pairs(pts), fill: arrowColor});
      end = {x: bx + dx * 0.5, y: by + dy * 0.5};
    } else if (shape === 'tee') {
      const half = 0.15 * size, thick = 0.1 * size;
      const tip = g.tgt;
      const ix = tip.x - dx * thick, iy = tip.y - dy * thick;
      const pts = [tip.x - dy * half, tip.y + dx * half, tip.x + dy * half, tip.y - dx * half,
                   ix + dy * half, iy - dx * half, ix - dy * half, iy + dx * half];
      arrow = el('polygon', {points: pairs(pts), fill: arrowColor});
      end = {x: ix, y: iy};
    }
    const lineOpacity = nv(e, 'line-opacity', 1);
    let line = '';
    if (lineOpacity > 0 && width > 0) {
      const attrs = {
        d: edgePath(g, end), fill: 'none', stroke: color, 'stroke-width': width,
        'stroke-opacity': lineOpacity, 'stroke-linejoin': 'round',
      };
      const da = dash(sv(e, 'line-style'), 'line', e);
      if (da) { attrs['stroke-dasharray'] = da; }
      line = el('path', attrs);
    }
    if (lineOpacity <= 0) { arrow = ''; }
    return line + arrow;
  }

  function edgeLabel(cy, e) {
    if (!sv(e, 'label')) { return ''; }
    const lines = labelLines(cy, e);
    if (!lines.length || !lines.join('').length) { return ''; }
    const mid = labelPoint(e);
    const x = mid.x + nv(e, 'text-margin-x', 0);
    const y = mid.y + nv(e, 'text-margin-y', 0);
    let rotate = 0;
    if (sv(e, 'text-rotation') === 'autorotate' && !e.scratch('_elk')) {
      const s = e.sourceEndpoint(), t = e.targetEndpoint();
      rotate = Math.atan2(t.y - s.y, t.x - s.x) * 180 / Math.PI;
      if (rotate > 90) { rotate -= 180; }
      if (rotate < -90) { rotate += 180; }
      if (Math.abs(rotate) < 0.01) { rotate = 0; }
    }
    const size = blockSize(cy, e, lines);
    let bg = '';
    const bgOpacity = nv(e, 'text-background-opacity', 0);
    if (bgOpacity > 0) {
      const pad = nv(e, 'text-background-padding', 0);
      bg = el('rect', {
        x: x - size.w / 2 - pad, y: y - size.h / 2 - pad,
        width: size.w + 2 * pad, height: size.h + 2 * pad,
        fill: sv(e, 'text-background-color'), 'fill-opacity': bgOpacity,
        transform: rotate ? 'rotate(' + num(rotate) + ' ' + num(x) + ' ' + num(y) + ')' : '',
      });
    }
    return bg + textBlock(e, lines, x, y, {rotate: rotate});
  }

  // ── The route style: cards, capsules, the Tier 0 area, the title ────────
  // Sized in the layout page (cytoscape_renderer) from the shipped faces and
  // drawn here from the element's own data, so what is measured is what is
  // drawn. Every piece of text is a <text> with no stroke.
  function roleOf(layout, name) {
    const roles = (layout && layout.adscanRoles) || {};
    return roles[name] || roles.detail || {size: 10, weight: 400, fill: '#1C1815', stack: 'sans-serif'};
  }
  function textLine(layout, line, x, y, anchor) {
    const role = roleOf(layout, line.role);
    return el('text', {
      x: x, y: y,
      class: role.mono ? 'ag-mono' : '',
      'font-family': role.stack,
      'font-size': role.size,
      'font-weight': role.weight,
      fill: role.fill,
      'text-anchor': anchor || 'start',
    }, esc(line.text));
  }
  function iconMarkup(layout, name, x, y, size, color) {
    const icons = (layout && layout.adscanIcons) || {};
    const inner = icons[name] || icons['circle-dashed'] || '';
    return '<g transform="translate(' + num(x) + ',' + num(y) + ') scale(' + num(size / 24) + ')" fill="none" stroke="' +
      esc(color) + '" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' + inner + '</g>';
  }
  function drawCard(cy, n, layout) {
    const card = n.data('card');
    const sc = n.scratch('_adscan');
    if (!card || !sc) { return ''; }
    const G = layout.adscanGeom || {};
    const pos = n.position();
    const w = n.width(), h = n.height();
    const x1 = pos.x - w / 2, y1 = pos.y - h / 2;
    const r = Math.min(G.card_radius || 8, h / 2);
    const parts = [];
    const ow = nv(n, 'outline-width', 0);
    if (ow > 0) {
      const off = nv(n, 'outline-offset', 0) + ow / 2;
      parts.push(el('rect', {
        x: x1 - off, y: y1 - off, width: w + 2 * off, height: h + 2 * off, rx: r + off, ry: r + off,
        fill: 'none', stroke: sv(n, 'outline-color'), 'stroke-width': ow,
      }));
    }
    const body = {x: x1, y: y1, width: w, height: h, rx: r, ry: r, fill: card.fill};
    if (card.strokeWidth > 0) {
      body.stroke = card.stroke; body['stroke-width'] = card.strokeWidth;
      if (card.dash) { body['stroke-dasharray'] = card.dash; }
    }
    parts.push(el('rect', body));
    const markCy = pos.y;
    const markCx = x1 + (G.card_pad_x || 10) + (G.icon_box || 26) / 2;
    if (card.target) {
      const colors = layout.adscanColors || {};
      const ink = card.stroke && card.stroke === colors.red ? colors.red : (colors.teal || card.stroke);
      parts.push(el('circle', {cx: markCx, cy: markCy, r: G.target_ring, fill: 'none', stroke: ink, 'stroke-width': G.target_ring_stroke}));
      parts.push(el('circle', {cx: markCx, cy: markCy, r: G.target_core, fill: ink}));
    } else if (card.icon) {
      const box = G.icon_box || 26;
      parts.push(el('rect', {
        x: markCx - box / 2, y: markCy - box / 2, width: box, height: box, rx: 6, ry: 6, fill: card.wellFill,
      }));
      const isz = G.icon_size || 15;
      parts.push(iconMarkup(layout, card.icon, markCx - isz / 2, markCy - isz / 2, isz, card.iconColor));
    }
    const block = sc.block;
    const top = pos.y - block.h / 2;
    block.lines.forEach(line => {
      if (card.centered) {
        parts.push(textLine(layout, line, pos.x, top + line.y, 'middle'));
      } else {
        parts.push(textLine(layout, line, x1 + sc.left, top + line.y, 'start'));
      }
    });
    return parts.join('');
  }
  function drawCapsule(cy, e, layout) {
    const cap = e.data('capsule');
    const sc = e.scratch('_adscan');
    if (!cap || !sc) { return ''; }
    const G = layout.adscanGeom || {};
    const mid = labelPoint(e);
    const x1 = mid.x - sc.w / 2, y1 = mid.y - sc.h / 2;
    const parts = [el('rect', {
      x: x1, y: y1, width: sc.w, height: sc.h, rx: sc.h / 2, ry: sc.h / 2,
      fill: cap.fill, stroke: cap.stroke, 'stroke-width': G.capsule_stroke || 1.25,
    })];
    let tx = x1 + (G.capsule_pad_x || 8);
    if (sc.num) {
      const cx = tx + G.step_radius;
      parts.push(el('circle', {cx: cx, cy: mid.y, r: G.step_radius, fill: cap.numFill}));
      const nrole = roleOf(layout, 'capsule');
      parts.push(el('text', {
        x: cx, y: mid.y + nrole.size * 0.36,
        'font-family': (roleOf(layout, 'name').stack), 'font-size': nrole.size, 'font-weight': 800,
        fill: cap.numInk, 'text-anchor': 'middle',
      }, esc(String(cap.number))));
      tx += sc.num;
    }
    const top = mid.y - sc.block.h / 2;
    sc.block.lines.forEach(line => {
      const role = roleOf(layout, 'capsule');
      parts.push(el('text', {
        x: tx, y: top + line.y, class: 'ag-mono', 'font-family': role.stack,
        'font-size': role.size, 'font-weight': role.weight, fill: cap.ink, 'text-anchor': 'start',
      }, esc(line.text)));
    });
    return parts.join('');
  }
  // The tinted area around a run of Tier 0 cards. It carries no label of its
  // own: every card in it already says Tier 0, and the key decodes the area.
  function drawZones(extra) {
    const layout = extra.layout || {};
    const colors = layout.adscanColors || {};
    const G = layout.adscanGeom || {};
    return (extra.zones || []).map(z => el('rect', {
      x: z.x1, y: z.y1, width: z.x2 - z.x1, height: z.y2 - z.y1,
      rx: G.zone_radius || 12, ry: G.zone_radius || 12,
      fill: colors.teal_wash, stroke: colors.teal_border, 'stroke-width': 1.25,
    })).join('');
  }
  function drawHeader(extra) {
    if (!extra.header) { return ''; }
    const layout = extra.layout || {};
    return extra.header.lines.map(line => textLine(layout, line, extra.pad, extra.pad + line.y, 'start')).join('');
  }

  function wrapOpacity(ele, inner) {
    const o = nv(ele, 'opacity', 1);
    return (o < 1 && inner) ? el('g', {opacity: o}, inner) : inner;
  }

  window.__adscanExportSvg = function (cy, w, h, scale, extra) {
    extra = extra || {};
    const layout = extra.layout || {};
    window.__adscanColors = layout.adscanColors || null;
    const pan = cy.pan();
    const visible = cy.elements().filter(x => x.visible());
    const parents = visible.nodes().filter(n => n.isParent())
      .sort((a, b) => a.ancestors().length - b.ancestors().length);
    const leaves = visible.nodes().filter(n => !n.isParent());
    const edges = visible.edges();
    const body = [drawZones(extra)];
    parents.forEach(n => body.push(wrapOpacity(n, nodeOutline(cy, n))));
    edges.forEach(e => body.push(wrapOpacity(e, edgeShapes(cy, e))));
    leaves.forEach(n => body.push(wrapOpacity(n, n.data('card') ? drawCard(cy, n, layout) : nodeOutline(cy, n))));
    parents.forEach(n => body.push(wrapOpacity(n, nodeLabel(cy, n))));
    leaves.forEach(n => { if (!n.data('card')) { body.push(wrapOpacity(n, nodeLabel(cy, n))); } });
    edges.forEach(e => body.push(wrapOpacity(e, e.data('capsule') ? drawCapsule(cy, e, layout) : edgeLabel(cy, e))));
    return '<svg xmlns="' + NS + '" width="' + num(w * scale) + '" height="' + num(h * scale) + '">' +
      '<g transform="scale(' + num(scale) + ')">' + drawHeader(extra) + '</g>' +
      '<g transform="scale(' + num(scale) + ') translate(' + num(pan.x) + ' ' + num(pan.y) + ')">' +
      body.join('') + '</g></svg>';
  };
})();
"""
