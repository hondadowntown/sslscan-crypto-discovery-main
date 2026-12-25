// PAGE-024 Inventory Refresh. Synthetic data only (TEST-NET addresses). Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  THRESHOLD_DAYS, FRESHNESS, freshnessOf, ageLabel, assetRows, filterAssets, freshnessCounts, sortAssets,
  scopeRows, scopeState, refreshSummary, ASSET_EXPORT_COLUMNS,
} from '../src/utils/refreshView.js';
import { rowsToCsv } from '../src/utils/tableExport.js';

const NOW = Date.parse('2026-12-25T12:00:00.000Z');
const ago = (d) => new Date(NOW - d * 86400000).toISOString();
const L = { crypto_summary: {}, discovered_hosts: [] };
const assets = () => [
  { id: '192.0.2.10', host: '192.0.2.10', port: 443, last_observed: ago(7), latest_scan_id: 'S1', latest: L, context: { application_name: 'ZZ Mail' } },
  { id: '192.0.2.11', host: '192.0.2.11', port: 443, last_observed: ago(7.01), latest_scan_id: 'S2', latest: L },
  { id: '198.51.100.20', host: '198.51.100.20', port: 443, last_observed: ago(30.5), latest_scan_id: 'S3', latest: L },
  { id: '198.51.100.21', host: '198.51.100.21', port: 0, last_observed: ago(0.01), latest_scan_id: null, latest: null },
  { id: '203.0.113.30', host: '203.0.113.30', port: 443, last_observed: 'not a date', latest_scan_id: 'S4', latest: L },
];
const scans = [
  { id: 'S9', host: '192.0.2.11', port: 443, status: 'Running', created_at: ago(0.01), run_group: { id: 'R2' } },
  { id: 'S8', host: '198.51.100.20', port: 443, status: 'Failed', message: 'timeout', created_at: ago(2), run_group: { id: 'R3', scope_id: 'b' } },
  { id: 'S7', host: '198.51.100.20', port: 443, status: 'Failed', created_at: ago(40), run_group: { id: 'R4' } },
  { id: 'S1', host: '192.0.2.10', port: 443, status: 'Completed', created_at: ago(7.1), completed_at: ago(7), run_group: { id: 'R1', scope_id: 'b' } },
];

test('freshness: thresholds at the boundaries; never and unknown are not stale', () => {
  const k = Object.fromEntries(assetRows(assets(), [], NOW).map((r) => [r.id, r.freshness]));
  assert.deepEqual(k, { '192.0.2.10': 'fresh', '192.0.2.11': 'aging', '198.51.100.20': 'stale', '198.51.100.21': 'never', '203.0.113.30': 'unknown' });
  assert.deepEqual(THRESHOLD_DAYS, { fresh: 7, aging: 30 });
  assert.equal(freshnessOf({ latest: null, last_observed: ago(0) }, NOW).key, 'never', 'a recent last_observed without a result is still never scanned');
  assert.equal(freshnessOf({ latest: L, last_observed: ago(30) }, NOW).key, 'aging');
  assert.equal(freshnessOf({ latest: L, last_observed: new Date(NOW + 3600000).toISOString() }, NOW).ageMs, 0, 'clock skew is not a negative age');
  assert.equal(ageLabel(90 * 60000), '1 h ago'); assert.equal(ageLabel(3 * 86400000), '3 days ago'); assert.equal(ageLabel(null), '—');
  for (const v of Object.values(FRESHNESS)) assert.ok(v.rule.length > 10);
});

test('latest attempt: pending and failed-after-success shown; older failures ignored', () => {
  const r = Object.fromEntries(assetRows(assets(), scans, NOW).map((x) => [x.id, x]));
  assert.equal(r['192.0.2.11'].pending_count, 1); assert.equal(r['192.0.2.11'].attempt, 'Scan running');
  assert.equal(r['198.51.100.20'].failed_scan_id, 'S8', 'the failure after the last success, not the older one');
  assert.equal(r['192.0.2.10'].attempt, '');
  assert.equal(r['198.51.100.21'].latest_scan_id, null);
  assert.equal(r['203.0.113.30'].application, 'Not recorded', 'no invented application, environment or hosting');
  assert.equal(r['203.0.113.30'].hosting, 'Not recorded');
});

test('counts, filters and sort agree', () => {
  const rows = sortAssets(assetRows(assets(), scans, NOW));
  assert.deepEqual(rows.map((x) => x.freshness), ['never', 'stale', 'aging', 'fresh', 'unknown']);
  const c = freshnessCounts(rows);
  assert.deepEqual([c.ALL, c.fresh, c.aging, c.stale, c.never, c.unknown], [5, 1, 1, 1, 1, 1]);
  assert.equal(filterAssets(rows, { freshness: 'stale' }).length, 1);
  assert.equal(freshnessCounts(rows, { q: 'zz mail' }).fresh, 1);
  const s = refreshSummary(rows, []);
  assert.deepEqual([s.fresh, s.aging, s.stale, s.never, s.unknown, s.pending, s.failed], [1, 1, 1, 1, 1, 1, 1]);
});

test('scopes: only Ready can start; Started and unauthorized are told why; latest run from run_group', () => {
  assert.equal(scopeState({ status: 'Ready' }), 'ready');
  assert.equal(scopeState({ status: 'Started' }), 'started');
  assert.equal(scopeState({ status: 'Draft', last_started_at: ago(1) }), 'started');
  assert.equal(scopeState({ status: 'Draft' }), 'other');
  const rows = scopeRows([
    { id: 'a', application_name: 'ZZ A', status: 'Ready', items: [{ ip_address: '192.0.2.10' }, { hostname: 'zz.example.test' }] },
    { id: 'b', application_name: 'ZZ B', status: 'Started', target_count: 1, last_started_at: ago(2), items: [{ hostname: '198.51.100.20' }] },
  ], scans);
  assert.deepEqual(rows[0].targets, ['192.0.2.10', 'zz.example.test']);
  assert.equal(rows[0].target_count, 2);
  assert.equal(rows[1].last_scan_id, 'S8'); assert.equal(rows[1].failed, 1);
});

test('CSV of the watchlist states freshness, last success and the latest attempt', () => {
  const lines = rowsToCsv(ASSET_EXPORT_COLUMNS, sortAssets(assetRows(assets(), scans, NOW))).split('\n');
  assert.ok(lines[0].startsWith('"Asset","Name","Application","Environment","Hosting","Freshness","Last Successful Scan (UTC)"'));
  assert.ok(lines[1].includes('"Never scanned"'));
});

test('page wiring: reload is read-only, scope start asks first, tabs, no hero', () => {
  const src = readFileSync(new URL('../src/pages/InventoryRefreshPage.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  for (const bad of ['eng-hero', 'Sync Telemetry', 'Refresh Now', "|| 'On-premises'", "|| 'Production'"]) assert.ok(!src.includes(bad), bad);
  assert.match(src, /Reload data only reads from the server; it starts no scan/);
  assert.match(src, /s\.state === 'ready'\n?\s*\? <button[^>]*aria-haspopup="dialog"/);
  assert.match(src, /<ConfirmDialog title=/);
  assert.match(src, /const startScope = \(\) => \{\n\s+const \{ row \} = confirmScope;\n\s+setConfirmScope\(null\);\n\s+handleStartSavedScopes\?\.\(\[row\.id\]\);/);
  assert.equal((src.match(/handleStartSavedScopes\?\.\(/g) || []).length, 1, 'scans are queued only from the confirmation');
  assert.match(src, /role="tabpanel" id="irx-panel" aria-labelledby=\{freshTabId\(f\.freshness\)\}/);
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(app, /<InventoryRefreshPage\n\s+assets=\{assets\}\n\s+assetsLoad=\{assetsLoad\}\n\s+savedScopes=\{savedScopes\}\n\s+scopesLoad=\{scopesLoad\}\n\s+scans=\{scans\}\n\s+scansLoad=\{scansLoad\}/);
  const dlg = readFileSync(new URL('../src/components/ConfirmDialog.jsx', import.meta.url), 'utf8');
  assert.match(dlg, /useModalFocus\(ref, busyRef, cancelRef\)/);
  assert.match(readFileSync(new URL('../src/components/TreatmentDialog.jsx', import.meta.url), 'utf8'), /useModalFocus\(ref, busyRef, cancelRef\);/);
});
