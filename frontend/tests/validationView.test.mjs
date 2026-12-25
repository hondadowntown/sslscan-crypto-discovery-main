// PAGE-022 Validation Plan. Synthetic data only (TEST-NET addresses). Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  STATUS, evaluateGates, gateSummary, hostEvidence, filterGates, gateFacets, signOffSteps, GATE_EXPORT_COLUMNS, FILTER_DEFAULTS,
} from '../src/utils/validationView.js';
import { rowsToCsv } from '../src/utils/tableExport.js';

const cs = (o = {}) => ({ tls_version: 'N/A', ssl_version: 'N/A', weak_algorithms_detected: 'N/A', certificate_key_length: 'N/A', certificate_signature_algorithm: 'N/A', certificate_expiry_date: 'N/A', ...o });
const cert = (alg, bits, sig, end) => ({ type: 'leaf', public_key_algorithm: alg, public_key_bits: bits, signature_algorithm: sig, not_valid_after: end, expired: false });
const A = (id, at, latest) => ({ id, last_observed: at, latest_scan_id: latest ? `S-${id}` : null, latest });
const assets = () => [
  A('192.0.2.10', '2026-12-20T08:00:00.000Z', { crypto_summary: cs({ tls_version: 'TLS 1.2, TLS 1.3', ssl_version: 'Disabled', weak_algorithms_detected: 'None' }), certificates: [cert('RSA', 2048, 'sha256WithRSAEncryption', '2030-01-01T00:00:00Z')], groups: [{ name: 'X25519MLKEM768' }], hybrid_groups: [{ name: 'X25519MLKEM768' }] }),
  A('192.0.2.11', '2026-12-21T09:30:00.000Z', { crypto_summary: cs({ tls_version: 'TLS 1.0, TLS 1.2', weak_algorithms_detected: 'TLS 1.0' }), certificates: [cert('RSA', 1024, 'sha256WithRSAEncryption', '2025-01-01T00:00:00Z')], groups: [], hybrid_groups: [] }),
  A('192.0.2.12', '2026-12-22T10:00:00.000Z', { crypto_summary: cs({ tls_version: 'TLS 1.2' }), certificates: [], groups: [], hybrid_groups: [] }),
  A('198.51.100.20', '2026-12-23T11:00:00.000Z', { crypto_summary: cs({ tls_version: 'TLS 1.2', weak_algorithms_detected: 'None' }), certificates: [cert('EC', 256, 'ecdsa-with-SHA256', '2028-06-01T00:00:00Z')], groups: [], hybrid_groups: [] }),
  A('198.51.100.21', '2026-12-19T07:00:00.000Z', null),
  A('203.0.113.30', '2026-12-18T06:00:00.000Z', { crypto_summary: cs({ ssh_version: 'SSH-2.0' }), certificates: [], groups: [], hybrid_groups: [] }),
];
const snaps = [
  { scope_level: 'scan', scope_ref: 'S-a', schema_valid: 1, semantic_valid: 1, schema_errors: [], semantic_errors: [], created_at: '2026-12-20T08:01:00.000Z' },
  { scope_level: 'scan', scope_ref: 'S-b', schema_valid: 1, semantic_valid: 1, schema_errors: [], semantic_errors: [], created_at: '2026-12-19T08:01:00.000Z' },
  { scope_level: 'scan', scope_ref: 'S-b', schema_valid: 0, semantic_valid: 1, schema_errors: ['bom-ref not unique'], semantic_errors: [], created_at: '2026-12-21T09:31:00.000Z' },
];
const workers = [{ hostname: 'zz-a', connected: true, status: 'online', last_seen: '2026-12-25T05:59:00Z' }, { hostname: 'zz-b', connected: false, status: 'offline', last_seen: '2026-12-20T05:00:00Z' }];
const byId = (gs) => Object.fromEntries(gs.map((g) => [g.id, g]));

test('host evidence: only scanned hosts; TLS scope from protocols or certificates', () => {
  const h = hostEvidence(assets());
  assert.equal(h.length, 5, 'the never-scanned asset is not a host under test');
  assert.deepEqual(h.filter((x) => x.tls).map((x) => x.host), ['192.0.2.10', '192.0.2.11', '192.0.2.12', '198.51.100.20']);
  assert.deepEqual(h.find((x) => x.host === '192.0.2.10').protos, ['TLS 1.2', 'TLS 1.3'], 'Disabled and N/A are not protocols');
});

test('a gate is Passed only with full evidence and no failure; missing evidence is never a pass', () => {
  const g = byId(evaluateGates({ assets: assets(), snapshots: snaps, workers }));
  assert.equal(g['VAL-01'].status, 'failed'); assert.deepEqual(g['VAL-01'].failing_hosts, ['192.0.2.11']);
  assert.equal(g['VAL-02'].status, 'partial', '192.0.2.12 has no cipher result');
  assert.deepEqual(g['VAL-02'].untested_hosts, ['192.0.2.12']);
  assert.equal(g['VAL-03'].status, 'failed'); assert.deepEqual(g['VAL-03'].failing_hosts, ['192.0.2.11']);
  assert.equal(g['VAL-03'].scope_count, 3, 'only hosts that presented a certificate');
  assert.equal(g['VAL-04'].status, 'passed');
  assert.equal(g['VAL-05'].status, 'failed', 'expired before the scan');
  assert.equal(g['VAL-06'].status, 'partial', 'named groups probed on one host only');
  assert.equal(g['VAL-06'].tested_count, 1);
  assert.equal(g['VAL-07'].status, 'failed', 'the newest CBOM of S-b is invalid');
  assert.deepEqual(g['VAL-07'].failing_hosts, ['scan S-b']);
  assert.equal(g['VAL-08'].status, 'passed', 'one collector online');
  assert.equal(g['VAL-01'].result_at, '2026-12-23T11:00:00.000Z');
  for (const x of Object.values(g)) {
    assert.ok(x.role && x.sign_off && x.evidence && x.scope, x.id);
    if (x.status === 'passed') assert.equal(x.tested_count, x.scope_count, `${x.id} passed with untested hosts`);
  }
});

test('no evidence anywhere: nothing passes', () => {
  const none = [A('192.0.2.40', '2026-12-22T10:00:00.000Z', { crypto_summary: cs(), certificates: [], groups: [] }), A('192.0.2.41', null, null)];
  const g = evaluateGates({ assets: none, snapshots: [], workers: [] });
  assert.equal(g.filter((x) => x.status === 'passed').length, 0);
  assert.deepEqual(g.map((x) => x.status), ['no_scope', 'no_scope', 'no_scope', 'no_scope', 'no_scope', 'no_scope', 'no_scope', 'no_scope']);
  const tlsOnly = [A('192.0.2.42', '2026-12-22T10:00:00.000Z', { crypto_summary: cs({ tls_version: 'TLS 1.2' }), certificates: [], groups: [] })];
  const t = byId(evaluateGates({ assets: tlsOnly, snapshots: [], workers: [] }));
  assert.equal(t['VAL-01'].status, 'passed'); assert.equal(t['VAL-02'].status, 'not_tested'); assert.equal(t['VAL-06'].status, 'not_tested');
});

test('load failures show Unknown, not a result', () => {
  const g = evaluateGates({ assets: null, snapshots: null, workers: null });
  assert.ok(g.every((x) => x.status === 'unknown'));
  assert.equal(STATUS.unknown.label, 'Unknown');
});

test('summary, facets and filters agree', () => {
  const gs = evaluateGates({ assets: assets(), snapshots: snaps, workers });
  const s = gateSummary(gs, assets());
  assert.deepEqual([s.total, s.passed, s.failed, s.partial, s.untested], [8, 2, 4, 2, 0]);
  assert.deepEqual([s.hosts, s.tlsHosts, s.notScanned], [5, 4, 1]);
  const c = gateFacets(gs, FILTER_DEFAULTS, 'category');
  assert.deepEqual([c.ALL, c.Transport, c.PKI, c.PQC, c.Assurance], [8, 2, 3, 1, 2]);
  const f = { ...FILTER_DEFAULTS, status: 'failed' };
  assert.equal(gateFacets(gs, f, 'category').PKI, filterGates(gs, { ...f, category: 'PKI' }).length);
  assert.equal(filterGates(gs, { q: '192.0.2.11' }).length, 3, 'search finds failing hosts');
});

test('sign-off steps cite stored evidence and never claim a sign-off', () => {
  const st = signOffSteps({ snapshots: snaps, scans: [{ id: 'S-x', host: '192.0.2.11', status: 'completed', completed_at: '2026-12-21T09:30:00.000Z' }, { id: 'S-y', status: 'failed', completed_at: '2026-12-24T00:00:00Z' }] });
  assert.match(st[0].evidence, /^3 CBOM snapshots stored; newest at$/);
  assert.equal(st[0].at, '2026-12-21T09:31:00.000Z');
  assert.match(st[1].evidence, /1 completed scan; newest S-x \(192\.0\.2\.11\), finished$/);
  assert.match(st[2].evidence, /does not record sign-offs/);
  assert.equal(st[2].at, null);
  assert.match(signOffSteps({ snapshots: null, scans: null })[0].evidence, /could not be loaded/);
});

test('CSV keeps the old columns first and adds scope, evidence, time, role and sign-off', () => {
  const gs = evaluateGates({ assets: assets(), snapshots: snaps, workers });
  const lines = rowsToCsv(GATE_EXPORT_COLUMNS, gs).split('\n');
  assert.ok(lines[0].startsWith('"Gate ID","Category","Title","Tool","Status","Acceptance Criteria","Failing Hosts"'));
  assert.ok(lines[0].includes('"Result Time (UTC)","Responsible Role","Sign-off"'));
  assert.ok(lines[2].includes('"Partly tested"') && lines[2].includes('"192.0.2.12"'));
});

test('page wiring: reads only, CTA navigates, tabs, no hero, App passes load states', () => {
  const src = readFileSync(new URL('../src/pages/ValidationPlanPage.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.ok(!/eng-hero/.test(src));
  assert.ok(!/method:\s*'(POST|PUT|DELETE)'/i.test(src), 'no state-changing request');
  assert.match(src, /apiFetch\('\/api\/cbom\/snapshots'\)/);
  assert.match(src, /onClick=\{\(\) => navigate\('start'\)\}>Open Run Scan to re-verify/);
  assert.match(src, /Nothing is queued from this page/);
  assert.match(src, /role="tabpanel" id="vpx-panel" aria-labelledby=\{catTabId\(f\.category\)\}/);
  assert.match(src, /exportFilename="zeno-validation-plan\.csv"/);
  assert.match(src, /No sign-off is recorded/);
  assert.match(src, /raw=\{null\}/, 'gates are computed: no API record to show');
  const drawer = readFileSync(new URL('../src/components/RecordDrawer.jsx', import.meta.url), 'utf8');
  assert.match(drawer, /\{raw !== null && \(/, 'raw section hidden only when raw is null');
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(app, /<ValidationPlanPage\n\s+assets=\{assets\}\n\s+assetsLoad=\{assetsLoad\}\n\s+scans=\{scans\}\n\s+scansLoad=\{scansLoad\}\n\s+workers=\{workers\}\n\s+workersLoad=\{workersLoad\}\n\s+navigate=\{navigate\}\n\s+inspectScan=\{inspectScan\}/);
});
