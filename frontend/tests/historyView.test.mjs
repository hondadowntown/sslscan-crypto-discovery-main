import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildRuns, filterRuns, paginate, pageOfScan, hasWarnings, runKind, FILTER_ORDER } from '../src/utils/historyView.js';

const rg = (id, kind = 'scope', scope_id = 'zz01', extra = {}) => ({ id, kind, label: id, scope_id, ...extra });
const sc = (id, app, status, created, run_group, extra = {}) => ({
  id, host: `198.51.100.${id.length}`, port: 0, status, created_at: created, started_at: created,
  completed_at: /Running|Queued/.test(status) ? null : created.replace('08:00', '08:10'),
  asset_metadata: { application_name: app }, run_group, message: '', ...extra,
});
const T = (d) => `2026-12-${String(d).padStart(2, '0')}T08:00:00.000Z`;
const A = rg('RG-a'); const B = rg('RG-b', 'scope', 'zz02');
const scans = [
  sc('A1', 'Core', 'Completed', T(20), A), sc('A2', 'Core', 'Completed with Warnings', T(20), A, { warnings: [{ code: 'X' }] }),
  sc('B1', 'Branch', 'Completed', T(21), B), sc('B2', 'Branch', 'Failed', T(21), B),
  sc('C1', 'Web', 'Completed', T(15), rg('RG-c', 'scope', 'zz03')),
  sc('C2', 'Web', 'Completed', T(23), rg('RG-c2', 'rescan', 'zz03', { of_run: 'RG-c' }), { warnings_count: 2 }),
  sc('D1', 'Queue', 'Running', T(24), rg('RG-d')),
  sc('E1', 'Lab', 'Cancelled', T(12), rg('RG-e')),
  sc('F1', 'Old', 'Failed', T(11), rg('RG-f')),
];

test('result state separates completed, completed-with-warnings and partly completed', () => {
  const by = Object.fromEntries(buildRuns(scans).map((r) => [r.key, r]));
  assert.equal(by['RG-a'].group, 'WARNINGS');
  assert.equal(by['RG-a'].withWarnings, 1);
  assert.equal(by['RG-b'].group, 'PARTIAL');
  assert.equal(by['RG-b'].status, '1 of 2 completed');
  assert.equal(by['RG-c'].group, 'COMPLETED');
  assert.equal(by['RG-c2'].group, 'WARNINGS', 'a Completed scan that carries warnings counts as with warnings');
  assert.equal(by['RG-d'].group, 'ACTIVE');
  assert.equal(by['RG-e'].group, 'STOPPED');
  assert.equal(by['RG-f'].group, 'FAILED');
  assert.ok(hasWarnings(scans[1]) && !hasWarnings(scans[0]));
});

test('run identity: kind, run id, scope id, start and end time', () => {
  const by = Object.fromEntries(buildRuns(scans).map((r) => [r.key, r]));
  assert.equal(runKind(by['RG-c2']), 'Re-scan');
  assert.equal(runKind(by['RG-a']), 'Scope start');
  assert.equal(by['RG-c2'].repeats, T(15));
  assert.equal(by['RG-a'].scopeId, 'zz01');
  assert.equal(by['RG-a'].runId, 'RG-a');
  assert.equal(by['RG-a'].endMs, Date.parse(T(20).replace('08:00', '08:10')));
  assert.equal(by['RG-d'].endMs, null, 'an unfinished run has no end time');
});

test('every chip count equals the rows that chip shows, with app and search applied', () => {
  const runs = buildRuns(scans);
  for (const app of ['', 'Core', 'Web', 'Branch']) {
    for (const search of ['', 'zz03', '198.51']) {
      const base = filterRuns(runs, { status: 'ALL', app, search });
      for (const k of FILTER_ORDER) {
        assert.equal(filterRuns(runs, { status: k, app, search }).rows.length, base.statusCounts[k], `${k}/${app}/${search}`);
      }
      for (const k of FILTER_ORDER) {
        const f = filterRuns(runs, { status: k, app: '', search });
        for (const [a, n] of f.apps) assert.equal(filterRuns(runs, { status: k, app: a, search }).rows.length, n, `${k}/${a}/${search}`);
        assert.equal(f.allApps, f.rows.length);
      }
    }
  }
  const w = filterRuns(runs, { status: 'WARNINGS' });
  assert.deepEqual(w.rows.map((r) => r.key).sort(), ['RG-a', 'RG-c2']);
  assert.equal(filterRuns(runs, { status: 'COMPLETED' }).rows.some((r) => r.withWarnings), false, 'Completed no longer hides warnings');
  assert.equal(filterRuns(runs, { search: 'rg-b' }).rows.length, 1, 'search by run id');
});

test('pagination clamps and finds the page of a scan', () => {
  const rows = Array.from({ length: 23 }, (_, i) => ({ scans: [{ id: `S${i}` }] }));
  assert.deepEqual({ ...paginate(rows, 3, 10), items: undefined }, { page: 3, pages: 3, items: undefined, from: 21, to: 23 });
  assert.equal(paginate(rows, 9, 10).page, 3);
  assert.equal(paginate([], 2, 10).page, 1);
  assert.equal(pageOfScan(rows, 'S12', 10), 2);
  assert.equal(pageOfScan(rows, 'nope', 10), null);
});

test('page wiring: accessible controls, kept context, guarded Inspect', () => {
  const src = readFileSync(new URL('../src/pages/ScanHistoryPage.jsx', import.meta.url), 'utf8');
  assert.match(src, /aria-pressed=\{status === k\}/);
  assert.match(src, /aria-expanded=\{isOpen\}/);
  assert.match(src, /<span>Search<\/span>/);
  assert.match(src, /lastScanId: id, scrollY: window\.scrollY/);
  assert.match(src, /data-inspect=\{s\.id\}/);
  assert.match(src, /setHistoryPage\(1\)/);
  assert.doesNotMatch(src, /function buildRuns/, 'run logic lives in historyView.js');
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(app, /historyUi=\{historyUi\}/);
  assert.match(app, /scansLoad=\{scansLoad\}/);
});

test('time range shows the end date only when it differs', async () => {
  const { fmtRange } = await import('../src/utils/historyView.js');
  assert.equal(fmtRange(null, null), '—');
  assert.ok(!fmtRange('2026-12-20T08:00:00Z', '2026-12-20T08:10:00Z').split('→')[1].includes('Dec'));
  assert.ok(fmtRange('2026-12-20T08:00:00Z', '2026-12-22T08:10:00Z').split('→')[1].includes('Dec'));
  assert.ok(!fmtRange('2026-12-20T08:00:00Z', null).includes('→'));
});
