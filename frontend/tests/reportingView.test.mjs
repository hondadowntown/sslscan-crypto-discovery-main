// PAGE-025 Progress & Reporting. Synthetic data only (TEST-NET addresses). Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  hostCounts, scanCounts, bundleRows, riskCounts, closureOf, stageFacts, EXPORTS, summaryText, BUNDLE_EXPORT_COLUMNS,
} from '../src/utils/reportingView.js';
import { buildRuns } from '../src/utils/historyView.js';
import { rowsToCsv } from '../src/utils/tableExport.js';

const L = (enc) => ({ crypto_summary: { encryption_enabled: enc ? 'Yes' : 'No' }, discovered_hosts: [] });
const assets = [
  { id: '192.0.2.10', latest: L(true) },
  { id: '192.0.2.11', latest: L(false) },
  { id: '198.51.100.0/30', latest: { crypto_summary: {}, discovered_hosts: [{ host: '198.51.100.1', crypto_summary: { encryption_enabled: 'Yes' } }, { host: '198.51.100.2' }] } },
  { id: '203.0.113.30', latest: null },
];
const sc = (id, status, run, t) => ({ id, host: '192.0.2.10', port: 443, status, created_at: t, completed_at: t, run_group: run ? { id: run, kind: 'scope' } : undefined });
const scans = [
  sc('S1', 'Completed', 'R1', '2026-12-20T10:00:00Z'), sc('S2', 'Completed with Warnings', 'R1', '2026-12-20T10:00:01Z'), sc('S3', 'Completed', 'R1', '2026-12-20T10:00:02Z'),
  sc('S4', 'Completed', 'R2', '2026-12-21T10:00:00Z'), sc('S5', 'Failed', 'R3', '2026-12-22T10:00:00Z'), sc('S6', 'Running', 'R4', '2026-12-23T10:00:00Z'),
  sc('S7', 'Cancelled', null, '2026-12-24T10:00:00Z'),
];
const R = (id, state, sev, observed) => ({ id, asset_id: id.slice(0, 2), rule_id: 'PQC-KEX-1', state, effective_severity: sev, observed });
const risks = [R('A1', 'Open', 'Critical', 1), R('A2', 'Resolved', 'High', 0), R('B1', 'Resolved', 'High', 1), R('B2', 'In Progress', 'Medium', 1), R('C1', 'Mitigated', 'Low', 1)];

test('hosts: only stored results count; a never-scanned asset is not a host', () => {
  assert.deepEqual(hostCounts(assets), { hosts: 4, tls: 2, nonTls: 2, assets: 4, withResult: 3, never: 1 });
  assert.deepEqual(hostCounts([]), { hosts: 0, tls: 0, nonTls: 0, assets: 0, withResult: 0, never: 0 });
});

test('scans and runs reconcile with Scan History', () => {
  const c = scanCounts(scans);
  assert.equal(c.scans, 7); assert.equal(c.COMPLETED, 4); assert.equal(c.warnings, 1);
  assert.equal(c.FAILED, 1); assert.equal(c.ACTIVE, 1); assert.equal(c.STOPPED, 1);
  assert.equal(c.runs, buildRuns(scans).length, 'the same runs Scan History lists');
  assert.equal(c.runsWithCompleted, 2, '4 completed scans sit in 2 runs');
  assert.equal(c.COMPLETED + c.FAILED + c.ACTIVE + c.STOPPED + c.OTHER, c.scans);
  const b = bundleRows(scans);
  assert.deepEqual(b.map((x) => x.id), ['S4', 'S3', 'S2', 'S1'], 'completed only, newest first');
  assert.equal(b[1].run_label, '3 scans · R1');
});

test('closure: only "Resolved" is resolved; verified needs the latest scan to miss it', () => {
  const r = riskCounts(risks);
  assert.deepEqual([r.total, r.resolved, r.verified, r.progress, r.open, r.other, r.critical, r.high], [5, 2, 1, 1, 1, 1, 1, 2]);
  const c = closureOf(risks);
  assert.equal(c.treatedText, '2 of 5 (40%)'); assert.equal(c.verifiedText, '1 of 5 (20%)');
  assert.equal(closureOf([]).treatedText, 'No risk findings');
  assert.equal(closureOf([]).treatedPct, null, 'no 0% when there is nothing to close');
});

test('stages: counts with rules, no percentages, Design not scored', () => {
  const st = stageFacts({ assets, scans, scopes: [{ status: 'Started' }, { status: 'Ready' }, { status: 'Draft' }], risks, workers: [] });
  assert.deepEqual(st.map((s) => s.status), ['started', 'started', 'started', 'external', 'started']);
  for (const s of st) { assert.ok(s.rule.length > 20); for (const f of s.facts) assert.doesNotMatch(f, /%/); }
  assert.deepEqual(st[3].facts, ['Not measured on this page']);
  assert.match(st[1].facts[0], /^4 completed scans in 2 runs$/);
  assert.match(st[1].facts[2], /^3 of 4 assets have a result · 1 never scanned$/);
  assert.match(st[4].facts[0], /^2 resolved \(1 verified by a later scan\)$/);
  const empty = stageFacts({});
  assert.deepEqual(empty.map((s) => s.status), ['none', 'none', 'none', 'external', 'none']);
});

test('exports describe format, selection and when they are made; summary text has its timestamps', () => {
  assert.deepEqual(EXPORTS.map((e) => e.path), ['/api/cbom?version=1.7&download=1', '/api/cbom?version=1.6&download=1', '/api/reports/export', null]);
  assert.deepEqual(EXPORTS.map((e) => e.file).slice(0, 3), ['zeno-cbom-1.7.json', 'zeno-cbom-1.6.json', 'sslscan-risk-report.json'], 'existing file names kept');
  for (const e of EXPORTS) { assert.ok(e.format && e.made); assert.ok(e.selection({ withResult: 3, assets: 4, risks: 5 }).length > 10); }
  assert.ok(!EXPORTS.some((e) => /validated/i.test(e.made) && !/not schema-checked/i.test(e.made)), 'no unsupported validation claim');
  const t = summaryText(stageFacts({ assets, scans, risks }), closureOf(risks), { generatedAt: '2026-12-25T00:00:00Z', loadedAt: '2026-12-24T23:59:00Z' });
  assert.match(t, /Generated \(UTC\)\s+: 2026-12-25T00:00:00Z/); assert.match(t, /Data loaded \(UTC\)\s+: 2026-12-24T23:59:00Z/);
  assert.match(t, /Risks resolved\s+: 2 of 5 \(40%\)/); assert.match(t, /No overall score is calculated/);
  assert.doesNotMatch(t, /Program Score|NIST FIPS/);
  assert.ok(rowsToCsv(BUNDLE_EXPORT_COLUMNS, bundleRows(scans)).startsWith('"Scan ID","Run","Target"'));
});

test('page wiring: no composite score, no fabricated claims, loading and errors, App props', () => {
  const src = readFileSync(new URL('../src/pages/ProgressReportingPage.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  for (const bad of ['overallPct', 'Program Progress', 'NIST FIPS', 'Schema Validated', 'eng-hero', 'verifiable']) assert.ok(!src.includes(bad), bad);
  assert.match(src, /Zeno does not calculate an overall progress score/);
  assert.match(src, /role="alert">Could not load \{failed\.join/);
  assert.match(src, /apiDownload\(`\/api\/scans\/\$\{s\.id\}\/cbom\?version=1\.7&download=1`, `cbom-\$\{s\.id\}-1\.7\.json`\)/);
  assert.doesNotMatch(src, /method: '(POST|PUT|DELETE)'/);
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(app, /<ProgressReportingPage\n\s+assets=\{assets\}\n\s+assetsLoad=\{assetsLoad\}\n\s+savedScopes=\{savedScopes\}\n\s+scopesLoad=\{scopesLoad\}\n\s+scans=\{scans\}\n\s+scansLoad=\{scansLoad\}\n\s+risks=\{risks\}\n\s+risksLoad=\{risksLoad\}/);
});
