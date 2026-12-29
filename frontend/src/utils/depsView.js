// PAGE-016 Dependencies: pure logic for the graph, its relationship table and their shared filters.
//
// How the server builds the graph (backend/src/services/evidenceProcessor.js, addEdge):
// every edge is "confirmed" or "inferred"; there is no numeric score. It is inferred only when
//  - an asset is linked to an application because it was found in the application's subnet
//    (candidate_subnet_host),
//  - a service's software comes from a banner that was not verified (runs_software), or
//  - a certificate's public key has no SPKI fingerprint (embeds_public_key).
// Each edge carries the evidence text that produced it. Anything not marked "confirmed" is shown
// as not confirmed here, so a missing or unknown value can never look confirmed.

// Columns left to right; types sharing a column are stacked by type, then by label.
export const COLUMNS = [
  ['application'], ['environment'], ['asset'], ['service'], ['protocol', 'certificate'],
  ['public_key', 'pki_ca', 'library', 'software'], ['algorithm'],
];
export const TYPE_LABELS = {
  application: 'Application', environment: 'Environment', asset: 'Asset', service: 'Service', protocol: 'Protocol',
  certificate: 'Certificate', public_key: 'Public key', pki_ca: 'Issuing CA', library: 'Library', software: 'Software', algorithm: 'Algorithm',
};
export const NODE_COLORS = {
  application: '#2563eb', environment: '#0891b2', asset: '#4f46e5', service: '#0d9488', protocol: '#6366f1', certificate: '#d97706',
  public_key: '#9333ea', pki_ca: '#be185d', library: '#475569', software: '#475569', algorithm: '#dc2626',
};
export const typeLabel = (t) => TYPE_LABELS[t] || (t ? String(t).replace(/_/g, ' ') : 'Other');
export const relLabel = (r) => String(r || 'related').replace(/_/g, ' ');
export const evidenceState = (e) => (e?.confidence_type === 'confirmed' ? 'confirmed' : 'inferred');

export function inferredReason(e) {
  if (evidenceState(e) === 'confirmed') return `Confirmed: ${e.evidence || 'direct scan evidence'}.`;
  switch (e?.relationship) {
    case 'candidate_subnet_host': return `Inferred: the asset was found in a subnet the application's scope covers; ownership is not confirmed (${e.evidence || 'subnet discovery'}).`;
    case 'runs_software': return 'Inferred: the software name comes from a service banner that was not verified.';
    case 'embeds_public_key': return 'Inferred: the certificate has no SPKI fingerprint; the key comes from certificate metadata.';
    default: return `Not confirmed by the evidence${e?.evidence ? ` (${e.evidence})` : ''}.`;
  }
}

export function graphSummary(graph) {
  const nodes = graph?.nodes || [];
  const edges = graph?.edges || [];
  const by = (arr, f) => arr.reduce((m, x) => { const k = f(x); m[k] = (m[k] || 0) + 1; return m; }, {});
  const linked = new Set(edges.flatMap((e) => [e.source, e.target]));
  const inferred = edges.filter((e) => evidenceState(e) === 'inferred');
  return {
    nodes: nodes.length,
    edges: edges.length,
    confirmed: edges.length - inferred.length,
    inferred: inferred.length,
    inferredBy: by(inferred, (e) => e.relationship),
    types: by(nodes, (n) => n.type),
    isolated: nodes.filter((n) => !linked.has(n.id)).length,
  };
}

// One filter for both the graph and the table. An edge matches when its relationship and evidence
// state match and (with a search) either end matches. Nodes shown are the ends of matching edges,
// plus, when only searching, matching nodes that have no relationship at all.
export function filterGraph(graph, { q = '', rel = 'ALL', ev = 'ALL', focus = '' } = {}) {
  const nodes = graph?.nodes || [];
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const needle = q.trim().toLowerCase();
  const hit = (n) => !!n && (`${n.label} ${n.type} ${typeLabel(n.type)}`.toLowerCase().includes(needle));
  const edges = (graph?.edges || []).filter((e) => {
    if (!byId.has(e.source) || !byId.has(e.target)) return false;
    if (rel !== 'ALL' && e.relationship !== rel) return false;
    if (ev !== 'ALL' && evidenceState(e) !== ev) return false;
    if (focus && e.source !== focus && e.target !== focus) return false;
    if (needle && !hit(byId.get(e.source)) && !hit(byId.get(e.target))) return false;
    return true;
  });
  const ids = new Set(edges.flatMap((e) => [e.source, e.target]));
  if (focus && byId.has(focus)) ids.add(focus);
  if (!focus && rel === 'ALL' && ev === 'ALL') {
    const linked = new Set((graph?.edges || []).flatMap((e) => [e.source, e.target]));
    for (const n of nodes) if (!linked.has(n.id) && (!needle || hit(n))) ids.add(n.id);
  }
  return { nodes: nodes.filter((n) => ids.has(n.id)), edges };
}

// Deterministic layered layout: the same nodes give the same positions whatever order the API
// sends them in. Every node is placed (no cap); the view is fitted to the whole drawing.
export const LAYOUT = { colGap: 190, rowGap: 30, padX: 60, padY: 30, labelRoom: 170 };
export function layoutGraph(nodes) {
  const colOf = (t) => { const i = COLUMNS.findIndex((c) => c.includes(t)); return i < 0 ? COLUMNS.length : i; };
  const cols = new Map();
  for (const n of nodes || []) {
    const c = colOf(n.type);
    if (!cols.has(c)) cols.set(c, []);
    cols.get(c).push(n);
  }
  const used = [...cols.keys()].sort((a, b) => a - b);
  const pos = new Map();
  const columns = [];
  const rows = Math.max(1, ...[...cols.values()].map((c) => c.length));
  const width = LAYOUT.padX + Math.max(0, used.length - 1) * LAYOUT.colGap + LAYOUT.labelRoom;
  // A short drawing gets more room between rows (up to 70) so it is not a thin strip once fitted.
  const rowGap = rows > 1 ? Math.max(LAYOUT.rowGap, Math.min(70, (0.45 * width - 2 * LAYOUT.padY) / (rows - 1))) : LAYOUT.rowGap;
  used.forEach((c, ci) => {
    const list = cols.get(c).slice().sort((a, b) => {
      const ta = (COLUMNS[c] || []).indexOf(a.type); const tb = (COLUMNS[c] || []).indexOf(b.type);
      return ta - tb || String(a.label).localeCompare(String(b.label)) || String(a.id).localeCompare(String(b.id));
    });
    const x = LAYOUT.padX + ci * LAYOUT.colGap;
    columns.push(list.map((n) => n.id));
    list.forEach((n, ri) => pos.set(n.id, { x, y: LAYOUT.padY + ri * rowGap, col: ci, row: ri }));
  });
  return { pos, columns, width, height: LAYOUT.padY * 2 + (rows - 1) * rowGap };
}

// Keyboard movement between nodes: up/down in a column, left/right to the nearest row next door.
export function nextNode(layout, id, key) {
  const p = layout.pos.get(id);
  if (!p) return layout.columns[0]?.[0] || null;
  const col = layout.columns[p.col];
  if (key === 'ArrowDown') return col[Math.min(col.length - 1, p.row + 1)];
  if (key === 'ArrowUp') return col[Math.max(0, p.row - 1)];
  if (key === 'Home') return col[0];
  if (key === 'End') return col[col.length - 1];
  if (key === 'ArrowRight' || key === 'ArrowLeft') {
    const c = layout.columns[p.col + (key === 'ArrowRight' ? 1 : -1)];
    if (!c || !c.length) return id;
    return c[Math.min(c.length - 1, Math.round((p.row / Math.max(1, col.length - 1)) * (c.length - 1)))];
  }
  return id;
}

// Scope filter: the applications in the graph, and the part of the graph that belongs to the chosen ones.
export const scopeOptions = (graph) => (graph?.nodes || []).filter((n) => n.type === 'application')
  .map((n) => ({ id: n.id, label: n.label })).sort((a, b) => String(a.label).localeCompare(String(b.label)));

// Everything reachable from the chosen applications along the edge direction (application → asset →
// service → …), plus the CAs that issued the certificates found. No choice means the whole graph.
export function scopeGraph(graph, appIds = []) {
  const nodes = graph?.nodes || [];
  const edges = graph?.edges || [];
  if (!appIds.length) return { nodes, edges };
  const out = new Map();
  for (const e of edges) { if (!out.has(e.source)) out.set(e.source, []); out.get(e.source).push(e.target); }
  const keep = new Set(appIds);
  const queue = [...keep];
  while (queue.length) for (const t of out.get(queue.pop()) || []) if (!keep.has(t)) { keep.add(t); queue.push(t); }
  for (const e of edges) if (e.relationship === 'issued_certificate' && keep.has(e.target)) keep.add(e.source);
  return { nodes: nodes.filter((n) => keep.has(n.id)), edges: edges.filter((e) => keep.has(e.source) && keep.has(e.target)) };
}

// Zoomed and panned view box. `free` (mouse use) lets the centre go anywhere inside the drawing;
// without it the box itself stays inside the fitted drawing.
export function viewBoxFor(layout, view, { free = false } = {}) {
  const w = layout.width / view.scale;
  const h = layout.height / view.scale;
  const mx = free ? 0 : w / 2;
  const my = free ? 0 : h / 2;
  const cx = Math.min(Math.max(view.cx, mx), layout.width - mx);
  const cy = Math.min(Math.max(view.cy, my), layout.height - my);
  return { x: cx - w / 2, y: cy - h / 2, w, h };
}

// Zoom by a factor while the drawing point under the pointer stays where it is.
export function zoomAt(layout, view, factor, point, max) {
  const scale = Math.min(max, Math.max(1, view.scale * factor));
  const k = view.scale / scale;
  const box = viewBoxFor(layout, view, { free: true });
  const cx = box.x + box.w / 2;
  const cy = box.y + box.h / 2;
  return { scale, cx: point.x + (cx - point.x) * k, cy: point.y + (cy - point.y) * k };
}

export function edgeRows(edges, nodes) {
  const byId = new Map((nodes || []).map((n) => [n.id, n]));
  return (edges || []).map((e) => {
    const s = byId.get(e.source); const t = byId.get(e.target);
    const st = evidenceState(e);
    return {
      id: e.id, source: e.source, target: e.target,
      from_label: s?.label || e.source, from_type: typeLabel(s?.type), relationship: relLabel(e.relationship), relationship_key: e.relationship,
      to_label: t?.label || e.target, to_type: typeLabel(t?.type),
      evidence_state: st === 'confirmed' ? 'Confirmed' : 'Inferred (not confirmed)', confidence_type: e.confidence_type ?? null,
      evidence: e.evidence || '', reason: inferredReason(e),
    };
  });
}

const HIDDEN_META = new Set(['id', 'type', 'label']);
export function nodeAttributes(n) {
  return Object.entries(n || {}).filter(([k, v]) => !HIDDEN_META.has(k) && v !== null && v !== undefined && v !== '')
    .map(([k, v]) => ({ key: k, label: k.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase()), value: typeof v === 'boolean' ? (v ? 'Yes' : 'No') : String(v) }));
}
