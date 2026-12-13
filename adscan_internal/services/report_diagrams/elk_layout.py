"""ELK (Eclipse Layout Kernel) layout of a route diagram, in the layout page.

The route diagrams used dagre, which places nodes and leaves the edge labels to
whatever room happens to be between them. ELK's ``layered`` algorithm takes the
technique capsules as edge LABELS with their measured size, so it reserves the
room each one needs; it routes the edges orthogonally around the cards; and the
Tier 0 area is a compound node it lays out like any other, so the area never
covers an object outside it.

This module is the script that drives ELK inside the headless page
(``cytoscape_renderer._HTML_SHELL``). It is ADscan's own code calling the public
API of the vendored, unmodified ``vendor_js/elk-0.12.2.bundled.js`` (EPL-2.0).
The cytoscape-elk adapter is not used: it hands ELK edges without labels, so it
cannot reserve the capsules' room, which is the reason to use ELK at all.

The script defines ``window.__adscanElkRun(cy, layout, candidate)``, which lays
the graph out for one candidate (a direction, with or without wrapping) and
returns the result without touching the graph, and
``window.__adscanElkApply(cy, result)``, which moves the cards to it and keeps
the edge routes and capsule positions for the export. The page tries every
candidate and keeps the one that prints larger.
"""

from __future__ import annotations

#: Injected into the layout page after the vendored libraries. Plain ES2017.
ELK_LAYOUT_JS = r"""
(function () {
  const ZONE_ID = '__adscan_tier0_zone__';
  const RING = 6;

  // A state track's name is laid out INSIDE its frame, in a band ELK reserves
  // at the top (``elk.padding``), so the layout itself keeps the name clear of
  // the line and the capsule that arrive at the frame. The frame is also never
  // narrower than its name.
  const FRAME_LINE = 13, FRAME_PAD = 10, FRAME_GAP = 6;

  function frameLines(n) {
    return String(n.data('label') || '').split('\n').filter(Boolean);
  }

  function frameHeader(n) {
    return (frameLines(n).length || 1) * FRAME_LINE + FRAME_GAP;
  }

  function frameMinWidth(n) {
    const widest = Math.max(0, ...frameLines(n).map(line => line.length));
    return Math.ceil(widest * 6.9) + 2 * FRAME_PAD;
  }

  function leafSize(n) {
    const ring = n.data('routeStart') ? RING : 0;
    return {w: n.width() + 2 * ring, h: n.height() + 2 * ring};
  }

  function buildNode(n) {
    if (n.isParent()) {
      return {
        id: n.id(),
        layoutOptions: {
          'elk.padding': '[top=' + (FRAME_PAD + frameHeader(n)) + ',left=' + FRAME_PAD +
            ',bottom=' + FRAME_PAD + ',right=' + FRAME_PAD + ']',
          'elk.nodeSize.constraints': 'MINIMUM_SIZE',
          'elk.nodeSize.minimum': '(' + frameMinWidth(n) + ',' + (frameHeader(n) + 2 * FRAME_PAD) + ')',
        },
        children: n.children().map(buildNode),
      };
    }
    const size = leafSize(n);
    return {id: n.id(), width: size.w, height: size.h};
  }

  // A capsule is an edge label ELK reserves room for, centred ON the line.
  const LABEL_OPTIONS = {'elk.edgeLabels.placement': 'CENTER', 'elk.edgeLabels.inline': 'true'};

  function labelOf(e) {
    const sc = e.scratch('_adscan');
    if (sc) { return [{id: e.id() + '::label', width: sc.w, height: sc.h, text: 'capsule', layoutOptions: LABEL_OPTIONS}]; }
    const text = e.data('label');
    if (text && e.hasClass('alternative-or')) {
      return [{id: e.id() + '::label', width: 14, height: 12, text: 'or', layoutOptions: LABEL_OPTIONS}];
    }
    return [];
  }

  // ``partOfLarger``: these nodes are one row of a folded chain, so a row made
  // only of Tier 0 objects still gets its area (the chain has others).
  function buildGraphFrom(nodes, edgesIn, layout, candidate, partOfLarger) {
    const tops = nodes.filter(n => !n.isChild());
    const t0 = tops.filter(n => n.data('tier0Zone'));
    const useZone = layout.adscanZone !== false && t0.length > 0 &&
      (partOfLarger || t0.length < tops.length);
    const children = [];
    if (useZone) {
      children.push({
        id: ZONE_ID,
        layoutOptions: {'elk.padding': '[top=10,left=10,bottom=10,right=10]'},
        children: t0.map(buildNode),
      });
    }
    tops.forEach(n => { if (!useZone || !n.data('tier0Zone')) { children.push(buildNode(n)); } });
    const edges = edgesIn.map(e => ({
      id: e.id(),
      sources: [e.source().id()],
      targets: [e.target().id()],
      labels: labelOf(e),
    }));
    const options = {
      'elk.algorithm': 'layered',
      'elk.direction': candidate.direction,
      'elk.edgeRouting': 'ORTHOGONAL',
      'elk.hierarchyHandling': 'INCLUDE_CHILDREN',
      'elk.spacing.nodeNode': String(layout.adscanElkNodeSpacing || 26),
      'elk.layered.spacing.nodeNodeBetweenLayers': String(layout.adscanElkLayerSpacing || 30),
      'elk.spacing.edgeNode': String(layout.adscanElkEdgeNodeSpacing || 14),
      'elk.spacing.edgeEdge': String(layout.adscanElkEdgeEdgeSpacing || 10),
      'elk.layered.spacing.edgeNodeBetweenLayers': String(layout.adscanElkEdgeNodeSpacing || 14),
      'elk.layered.spacing.edgeEdgeBetweenLayers': String(layout.adscanElkEdgeEdgeSpacing || 10),
      'elk.spacing.edgeLabel': '4',
      'elk.layered.considerModelOrder.strategy': 'NODES_AND_EDGES',
      'elk.layered.nodePlacement.strategy': 'NETWORK_SIMPLEX',
      'elk.layered.mergeEdges': 'false',
      'elk.padding': '[top=0,left=0,bottom=0,right=0]',
    };
    if (layout.adscanElkForceOrder) {
      // Keep each column in the order the caller listed it (the overview's
      // fixes in Start Here order, its starts by route count).
      options['elk.layered.crossingMinimization.forceNodeModelOrder'] = 'true';
    }
    return {id: 'root', layoutOptions: options, children: children, edges: edges};
  }

  function buildGraph(cy, layout, candidate) {
    return buildGraphFrom(cy.nodes(), cy.edges(), layout, candidate);
  }

  function origins(graph) {
    const out = {root: {x: 0, y: 0}};
    (function walk(container, ox, oy) {
      (container.children || []).forEach(child => {
        const x = ox + (child.x || 0), y = oy + (child.y || 0);
        out[child.id] = {x: x, y: y};
        walk(child, x, y);
      });
    })(graph, 0, 0);
    return out;
  }

  function allEdges(graph) {
    const out = [];
    (function walk(node) {
      (node.edges || []).forEach(e => out.push(e));
      (node.children || []).forEach(walk);
    })(graph);
    return out;
  }

  function nodeBoxes(graph, org) {
    const boxes = {};
    (function walk(container) {
      (container.children || []).forEach(child => {
        const o = org[child.id];
        boxes[child.id] = {x1: o.x, y1: o.y, x2: o.x + (child.width || 0), y2: o.y + (child.height || 0)};
        walk(child);
      });
    })(graph);
    return boxes;
  }

  function readResult(graph, cyEdges) {
    const org = origins(graph);
    const boxes = nodeBoxes(graph, org);
    const routes = {};
    allEdges(graph).forEach(edge => {
      const sec = edge.sections && edge.sections[0];
      if (!sec) { return; }
      const base = org[edge.container || 'root'] || org.root;
      const raw = [sec.startPoint].concat(sec.bendPoints || [], [sec.endPoint]);
      const points = [];
      raw.forEach(p => {
        const q = {x: p.x + base.x, y: p.y + base.y};
        const last = points[points.length - 1];
        if (!last || Math.abs(last.x - q.x) > 0.01 || Math.abs(last.y - q.y) > 0.01) { points.push(q); }
      });
      let label = null;
      const lab = (edge.labels || [])[0];
      if (lab && lab.x !== undefined) {
        label = {x: base.x + lab.x + lab.width / 2, y: base.y + lab.y + lab.height / 2};
      }
      routes[edge.id] = {points: points, label: label};
    });
    const zone = boxes[ZONE_ID] || null;
    delete boxes[ZONE_ID];
    const result = {boxes: boxes, routes: routes, zone: zone, zones: zone ? [zone] : []};
    const box = {x1: Infinity, y1: Infinity, x2: -Infinity, y2: -Infinity};
    const grow = (x1, y1, x2, y2) => {
      box.x1 = Math.min(box.x1, x1); box.y1 = Math.min(box.y1, y1);
      box.x2 = Math.max(box.x2, x2); box.y2 = Math.max(box.y2, y2);
    };
    Object.values(boxes).forEach(b => grow(b.x1, b.y1, b.x2, b.y2));
    if (zone) { grow(zone.x1, zone.y1, zone.x2, zone.y2); }
    Object.values(routes).forEach(r => r.points.forEach(p => grow(p.x, p.y, p.x, p.y)));
    cyEdges.forEach(e => {
      const r = routes[e.id()], sc = e.scratch('_adscan');
      if (r && r.label && sc) { grow(r.label.x - sc.w / 2, r.label.y - sc.h / 2, r.label.x + sc.w / 2, r.label.y + sc.h / 2); }
    });
    result.box = {x1: box.x1, y1: box.y1, x2: box.x2, y2: box.y2, w: box.x2 - box.x1, h: box.y2 - box.y1};
    return result;
  }

  window.__adscanElkRun = async function (cy, layout, candidate) {
    if (!window.ELK) { throw new Error('ELK is not loaded'); }
    const elk = new window.ELK();
    const graph = await elk.layout(buildGraph(cy, layout, candidate));
    const result = readResult(graph, cy.edges());
    result.candidate = candidate;
    return result;
  };

  // ── A chain folded onto rows ───────────────────────────────────────────
  // ELK's own graph wrapping does nothing on these graphs (measured: the same
  // single row with either strategy), so a long route is folded here: the
  // chain is cut into rows that read left to right, ELK lays each row out
  // (capsules reserved, Tier 0 area as a compound), the rows are stacked, and
  // the move that carries the chain to the next row runs down, back along the
  // gap and down again, with its capsule in the gap.
  function topOf(n) { let p = n; while (p.parent().nonempty()) { p = p.parent(); } return p; }

  function chainUnits(cy) {
    const tops = cy.nodes().filter(n => !n.isChild());
    if (tops.some(n => n.data('chainIndex') === undefined)) { return null; }
    return tops.sort((a, b) => a.data('chainIndex') - b.data('chainIndex'));
  }

  window.__adscanElkRowsAvailable = function (cy) {
    const units = chainUnits(cy);
    return units ? units.length : 0;
  };

  window.__adscanElkRows = async function (cy, layout, rowCount) {
    if (!window.ELK) { throw new Error('ELK is not loaded'); }
    const units = chainUnits(cy);
    if (!units || rowCount < 2 || units.length < rowCount) { throw new Error('not a chain to fold'); }
    const weight = u => (u.isParent() ? u.children().length : 1);
    const total = units.reduce((acc, u) => acc + weight(u), 0);
    const perRow = Math.ceil(total / rowCount);
    const rows = [[]];
    let used = 0;
    units.forEach(u => {
      if (used > 0 && used + weight(u) > perRow) { rows.push([]); used = 0; }
      rows[rows.length - 1].push(u); used += weight(u);
    });
    if (rows.length < 2) { throw new Error('the chain fits one row'); }
    const rowOfTop = {};
    rows.forEach((row, r) => row.forEach(u => { rowOfTop[u.id()] = r; }));
    const elk = new window.ELK();
    const G = layout.adscanGeom || {};
    const clear = G.clearance || 18;
    const laid = [];
    for (let r = 0; r < rows.length; r++) {
      const ids = new Set(rows[r].map(u => u.id()));
      const sub = cy.collection(rows[r]).union(cy.collection(rows[r]).descendants());
      const rowEdges = cy.edges().filter(e => ids.has(topOf(e.source()).id()) && ids.has(topOf(e.target()).id()));
      const graph = buildGraphFrom(sub, rowEdges, layout, {direction: 'RIGHT'}, true);
      const out = await elk.layout(graph);
      laid.push(readResult(out, rowEdges));
    }
    // Stack the rows, left-aligned; each gap holds the capsule of its fold.
    const foldEdges = cy.edges().filter(e => rowOfTop[topOf(e.source()).id()] !== rowOfTop[topOf(e.target()).id()]);
    let tallestFold = 0;
    foldEdges.forEach(e => { const sc = e.scratch('_adscan'); if (sc) { tallestFold = Math.max(tallestFold, sc.h); } });
    const gap = Math.max(40, tallestFold + 20);
    const result = {candidate: {direction: 'RIGHT', rows: rows.length}, boxes: {}, routes: {}, zones: []};
    let y = 0;
    laid.forEach(row => {
      const dy = y - row.box.y1, dx = -row.box.x1;
      Object.keys(row.boxes).forEach(id => {
        const b = row.boxes[id];
        result.boxes[id] = {x1: b.x1 + dx, y1: b.y1 + dy, x2: b.x2 + dx, y2: b.y2 + dy};
      });
      Object.keys(row.routes).forEach(id => {
        const r0 = row.routes[id];
        result.routes[id] = {
          points: r0.points.map(p => ({x: p.x + dx, y: p.y + dy})),
          label: r0.label ? {x: r0.label.x + dx, y: r0.label.y + dy} : null,
        };
      });
      if (row.zone) { result.zones.push({x1: row.zone.x1 + dx, y1: row.zone.y1 + dy, x2: row.zone.x2 + dx, y2: row.zone.y2 + dy}); }
      row.offsetY = dy; row.top = y; row.bottom = y + row.box.h;
      y += row.box.h + gap;
    });
    foldEdges.forEach(e => {
      const s = result.boxes[e.source().id()], t = result.boxes[e.target().id()];
      if (!s || !t) { return; }
      const sr = rowOfTop[topOf(e.source()).id()];
      const midY = laid[sr].bottom + gap / 2;
      const sx = (s.x1 + s.x2) / 2, tx = (t.x1 + t.x2) / 2;
      result.routes[e.id()] = {
        points: [{x: sx, y: s.y2}, {x: sx, y: midY}, {x: tx, y: midY}, {x: tx, y: t.y1}],
        label: {x: (sx + tx) / 2, y: midY},
      };
    });
    result.box = boxOfResult(cy, result);
    return result;
  };

  function boxOfResult(cy, result) {
    const box = {x1: Infinity, y1: Infinity, x2: -Infinity, y2: -Infinity};
    const grow = (x1, y1, x2, y2) => {
      box.x1 = Math.min(box.x1, x1); box.y1 = Math.min(box.y1, y1);
      box.x2 = Math.max(box.x2, x2); box.y2 = Math.max(box.y2, y2);
    };
    Object.values(result.boxes).forEach(b => grow(b.x1, b.y1, b.x2, b.y2));
    (result.zones || []).forEach(z => grow(z.x1, z.y1, z.x2, z.y2));
    Object.values(result.routes).forEach(r => r.points.forEach(p => grow(p.x, p.y, p.x, p.y)));
    cy.edges().forEach(e => {
      const r = result.routes[e.id()], sc = e.scratch('_adscan');
      if (r && r.label && sc) { grow(r.label.x - sc.w / 2, r.label.y - sc.h / 2, r.label.x + sc.w / 2, r.label.y + sc.h / 2); }
    });
    return {x1: box.x1, y1: box.y1, x2: box.x2, y2: box.y2, w: box.x2 - box.x1, h: box.y2 - box.y1};
  }

  window.__adscanElkApply = function (cy, result) {
    cy.nodes().filter(n => !n.isParent()).forEach(n => {
      const b = result.boxes[n.id()];
      if (b) { n.position({x: (b.x1 + b.x2) / 2, y: (b.y1 + b.y2) / 2}); }
    });
    // A frame is drawn where ELK laid it out, its name in the band reserved
    // for it (the export reads ``_elkFrame``).
    cy.nodes().filter(n => n.isParent()).forEach(n => {
      const b = result.boxes[n.id()];
      if (b) { n.scratch('_elkFrame', {x1: b.x1, y1: b.y1, x2: b.x2, y2: b.y2, pad: FRAME_PAD, line: FRAME_LINE}); }
    });
    cy.edges().forEach(e => {
      const r = result.routes[e.id()];
      if (r) { e.scratch('_elk', r); }
    });
    return (result.zones || []).map(z => ({x1: z.x1, y1: z.y1, x2: z.x2, y2: z.y2}));
  };
})();
"""
