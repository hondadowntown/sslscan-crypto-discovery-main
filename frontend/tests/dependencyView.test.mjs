import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  evidenceState, inferredReason, graphSummary, filterGraph, layoutGraph, nextNode, viewBoxFor, edgeRows, nodeAttributes,
} from '../src/utils/depsView.js';

const g = {
  nodes: [
    { id: 'app:1', type: 'application', label: 'Payments' },
    { id: 'asset:a', type: 'asset', label: 'host-a' },
    { id: 'asset:b', type: 'asset', label: 'host-b' },
    { id: 'svc:1', type: 'service', label: 'host-a:443' },
    { id: 'cert:1', type: 'certificate', label: 'CN=example.test' },
    { id: 'pk:1', type: 'public_key', label: 'RSA 2048' },
    { id: 'alg:1', type: 'algorithm', label: 'RSA' },
    { id: 'lonely', type: 'asset', label: 'orphan-host' },
  ],
  edges: [
    { id: 'edge:1', source: 'app:1', target: 'asset:a', relationship: 'owns_asset', confidence_type: 'confirmed', evidence: 'Declared in scope' },
    { id: 'edge:2', source: 'app:1', target: 'asset:b', relationship: 'candidate_subnet_host', confidence_type: 'inferred', evidence: 'Inferred from subnet 10.0.0.0/24 discovery' },
    { id: 'edge:3', source: 'asset:a', target: 'svc:1', relationship: 'exposes_service', confidence_type: 'confirmed', evidence: 'TCP port 443 observed' },
    { id: 'edge:4', source: 'svc:1', target: 'cert:1', relationship: 'presents_certificate', confidence_type: 'confirmed', evidence: 'TLS handshake' },
    { id: 'edge:5', source: 'cert:1', target: 'pk:1', relationship: 'embeds_public_key', confidence_type: 'inferred', evidence: 'No SPKI' },
    { id: 'edge:6', source: 'pk:1', target: 'alg:1', relationship: 'uses_algorithm', evidence: 'missing confidence' },
    { id: 'edge:7', source: 'pk:1', target: 'ghost', relationship: 'uses_algorithm', confidence_type: 'confirmed' },
  ],
};

test('only an explicit "confirmed" is confirmed; missing or unknown confidence is shown as inferred', () => {
  assert.equal(evidenceState(g.edges[0]), 'confirmed');
  assert.equal(evidenceState(g.edges[1]), 'inferred');
  assert.equal(evidenceState(g.edges[5]), 'inferred');
  assert.equal(evidenceState({ confidence_type: 'CONFIRMED ' }), 'inferred');
  assert.match(inferredReason(g.edges[1]), /^Inferred: .*subnet/);
  assert.match(inferredReason(g.edges[4]), /SPKI/);
  assert.match(inferredReason({ relationship: 'runs_software', confidence_type: 'inferred' }), /banner/);
  assert.match(inferredReason(g.edges[0]), /^Confirmed: Declared in scope/);
});

test('summary counts confirmed, inferred by relationship and isolated nodes', () => {
  const s = graphSummary(g);
  assert.equal(s.nodes, 8);
  assert.equal(s.edges, 7);
  assert.equal(s.confirmed, 4);
  assert.equal(s.inferred, 3);
  assert.deepEqual(s.inferredBy, { candidate_subnet_host: 1, embeds_public_key: 1, uses_algorithm: 1 });
  assert.equal(s.isolated, 1);
});

test('one filter: graph nodes are exactly the ends of table rows (plus isolated nodes when unfiltered)', () => {
  const all = filterGraph(g);
  assert.equal(all.edges.length, 6, 'edge to a missing node is dropped from both views');
  assert.ok(all.nodes.some((n) => n.id === 'lonely'));
  for (const opts of [{ ev: 'inferred' }, { ev: 'confirmed' }, { rel: 'owns_asset' }, { q: 'host-a' }, { focus: 'cert:1' }, { q: 'rsa', ev: 'confirmed' }]) {
    const f = filterGraph(g, opts);
    const ends = new Set(f.edges.flatMap((e) => [e.source, e.target]));
    if (opts.focus) ends.add(opts.focus);
    const rows = edgeRows(f.edges, g.nodes);
    assert.deepEqual(rows.map((r) => r.id), f.edges.map((e) => e.id), JSON.stringify(opts));
    for (const n of f.nodes) assert.ok(ends.has(n.id) || (!opts.rel && !opts.ev && !opts.focus), `${n.id} drawn without a row ${JSON.stringify(opts)}`);
    for (const id of ends) assert.ok(f.nodes.some((n) => n.id === id), `${id} has a row but is not drawn`);
  }
  assert.deepEqual(filterGraph(g, { ev: 'inferred' }).edges.map((e) => e.id), ['edge:2', 'edge:5', 'edge:6']);
  assert.deepEqual(filterGraph(g, { ev: 'confirmed' }).edges.map((e) => e.id), ['edge:1', 'edge:3', 'edge:4']);
  assert.deepEqual(filterGraph(g, { q: 'orphan' }).nodes.map((n) => n.id), ['lonely']);
});

test('layout is deterministic, places every node and fits the drawing', () => {
  const a = layoutGraph(g.nodes);
  const b = layoutGraph(g.nodes.slice().reverse());
  assert.equal(a.pos.size, g.nodes.length);
  for (const [id, p] of a.pos) assert.deepEqual(b.pos.get(id), p);
  for (const p of a.pos.values()) { assert.ok(p.x >= 0 && p.x <= a.width); assert.ok(p.y >= 0 && p.y <= a.height); }
  assert.deepEqual(a.columns[1], ['asset:a', 'asset:b', 'lonely'], 'sorted by label within a column');
  const many = Array.from({ length: 120 }, (_, i) => ({ id: `s${i}`, type: 'service', label: `svc ${String(i).padStart(3, '0')}` }));
  const big = layoutGraph(many);
  assert.equal(big.pos.size, 120, 'no per-column cap');
  assert.ok(Math.max(...[...big.pos.values()].map((p) => p.y)) <= big.height);
});

test('keyboard movement and zoomed view box stay inside the drawing', () => {
  const l = layoutGraph(g.nodes);
  assert.equal(nextNode(l, 'asset:a', 'ArrowDown'), 'asset:b');
  assert.equal(nextNode(l, 'asset:a', 'ArrowUp'), 'asset:a');
  assert.equal(nextNode(l, 'asset:a', 'End'), 'lonely');
  assert.equal(nextNode(l, 'app:1', 'ArrowRight'), 'asset:a');
  assert.equal(nextNode(l, 'app:1', 'ArrowLeft'), 'app:1');
  assert.equal(nextNode(l, 'nope', 'ArrowDown'), 'app:1');
  const fit = viewBoxFor(l, { scale: 1, cx: 0, cy: 0 });
  assert.deepEqual(fit, { x: 0, y: 0, w: l.width, h: l.height });
  const z = viewBoxFor(l, { scale: 4, cx: 1e9, cy: -1e9 });
  assert.ok(z.x + z.w <= l.width + 1e-9 && z.y >= 0 && Math.abs(z.w - l.width / 4) < 1e-9);
});

test('table rows carry evidence and node attributes hide internal keys', () => {
  const [r] = edgeRows([g.edges[1]], g.nodes);
  assert.equal(r.evidence_state, 'Inferred (not confirmed)');
  assert.equal(r.from_label, 'Payments');
  assert.equal(r.relationship, 'candidate subnet host');
  assert.equal(edgeRows([g.edges[5]], g.nodes)[0].confidence_type, null);
  assert.deepEqual(nodeAttributes({ id: 'x', type: 't', label: 'l', self_signed: false, port: 443, host: '' }).map((a) => `${a.label}=${a.value}`), ['Self signed=No', 'Port=443']);
});

test('view wiring: legend, labelled controls, keyboard nodes, shared rows, App props', () => {
  const src = readFileSync(new URL('../src/pages/CryptographicInventoryViews.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const view = src.slice(src.indexOf('export function DependencyGraphView'), src.indexOf('// SECTION 15:'));
  assert.ok(view.length > 1000);
  assert.match(view, /aria-label="Legend"/);
  assert.doesNotMatch(view, /aria-label="(Zoom|Pan) /, 'zoom and pan are by mouse, not buttons');
  assert.match(view, /addEventListener\('wheel', onWheel, \{ passive: false \}\)/);
  assert.match(view, /onPointerMove=\{onPointerMove\}/);
  assert.match(view, /<ScopeMulti options=\{scopes\}/);
  assert.match(view, /Fit to view/);
  assert.match(view, /tabIndex=\{n\.id === focusable \? 0 : -1\}/);
  assert.match(view, /onKeyDown=\{\(e\) => onNodeKey\(e, n\.id\)\}/);
  assert.match(view, /st === 'confirmed' \? 'dgx-edge-confirmed' : 'dgx-edge-inferred'/);
  assert.match(view, /edgeRows\(filtered\.edges/);
  assert.doesNotMatch(view, /slice\(0, 28\)/);
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(app, /<DependencyGraphView enterpriseData=\{enterpriseDashboard\} loading=\{[^}]+\} loadError=\{[^}]+\} \/>/);
});

test('scope filter: one or more applications keep only what hangs from them (plus issuing CAs)', async () => {
  const { scopeGraph, scopeOptions, zoomAt, layoutGraph: lay, viewBoxFor: box } = await import('../src/utils/depsView.js');
  const n = (id, type) => ({ id, type, label: id });
  const e = (source, target, relationship = 'x') => ({ id: `${source}>${target}`, source, target, relationship });
  const graph = {
    nodes: [n('app:1', 'application'), n('app:2', 'application'), n('asset:a', 'asset'), n('asset:b', 'asset'), n('cert:a', 'certificate'), n('ca:x', 'pki_ca'), n('alg', 'algorithm')],
    edges: [e('app:1', 'asset:a'), e('app:2', 'asset:b'), e('asset:a', 'cert:a'), e('ca:x', 'cert:a', 'issued_certificate'), e('cert:a', 'alg'), e('asset:b', 'alg')],
  };
  const ids = (g) => g.nodes.map((x) => x.id).sort();
  assert.deepEqual(scopeOptions(graph).map((o) => o.id), ['app:1', 'app:2']);
  assert.deepEqual(ids(scopeGraph(graph, ['app:1'])), ['alg', 'app:1', 'asset:a', 'ca:x', 'cert:a']);
  assert.deepEqual(ids(scopeGraph(graph, ['app:2'])), ['alg', 'app:2', 'asset:b']);
  assert.equal(scopeGraph(graph, ['app:1', 'app:2']).edges.length, 6);
  assert.equal(scopeGraph(graph, []).nodes.length, graph.nodes.length);

  // Zoom keeps the point under the pointer in the same relative place of the view box.
  const l = lay(graph.nodes);
  const before = box(l, { scale: 1, cx: l.width / 2, cy: l.height / 2 }, { free: true });
  const p = { x: l.width / 4, y: l.height / 4 };
  const z = zoomAt(l, { scale: 1, cx: l.width / 2, cy: l.height / 2 }, 2, p, 20);
  const after = box(l, z, { free: true });
  assert.equal(z.scale, 2);
  assert.ok(Math.abs((p.x - before.x) / before.w - (p.x - after.x) / after.w) < 1e-9);
  assert.equal(zoomAt(l, z, 1e6, p, 20).scale, 20);
  assert.equal(zoomAt(l, z, 1e-6, p, 20).scale, 1);
});
