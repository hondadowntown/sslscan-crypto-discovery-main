// Prompt 09: Scan History by date or grouped by scope, and changes since the previous scan.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { buildSync } from 'esbuild';
import { CHANGE_STATES, buildRuns, changeChips, changeLabel, filterRuns, sortByScope, withScopeHeads } from '../src/utils/historyView.js';

// Synthetic data only (documentation ranges).
const rg = (id, scope_id) => ({ id, kind: 'scope', label: id, scope_id });
const sc = (id, app, status, day, run_group) => {
  const at = `2026-12-${String(day).padStart(2, '0')}T08:00:00.000Z`;
  return { id, host: '198.51.100.0/24', port: 0, status, created_at: at, started_at: at, completed_at: /Running/.test(status) ? null : at.replace('08:00', '08:10'), duration_seconds: 600, asset_metadata: { application_name: app }, run_group, message: '' };
};
const scans = [
  sc('zz-w1', 'Web', 'Completed', 15, rg('RG-w1', 'zz-w')),
  sc('zz-a1', 'Alpha', 'Completed', 20, rg('RG-a1', 'zz-a')),
  sc('zz-w2', 'Web', 'Completed', 23, rg('RG-w2', 'zz-w')),
  sc('zz-a2', 'Alpha', 'Failed', 24, rg('RG-a2', 'zz-a')),
  sc('zz-q1', 'Queue', 'Running', 25, rg('RG-q1', 'zz-q')),
];

test('09: grouped by scope keeps each scope together, newest first, with a heading per scope', () => {
  const { rows } = filterRuns(buildRuns(scans), {});
  assert.deepEqual(rows.map((r) => r.app), ['Queue', 'Alpha', 'Web', 'Alpha', 'Web'], 'by date by default');
  const g = sortByScope(rows);
  assert.deepEqual(g.map((r) => r.scans[0].id), ['zz-a2', 'zz-a1', 'zz-q1', 'zz-w2', 'zz-w1']);
  // Page 1 of size 2 starts a heading for Alpha; page 2 repeats the heading of the scope it continues.
  const p1 = withScopeHeads(g.slice(0, 2), g);
  assert.deepEqual(p1.map((x) => (x.head ? `# ${x.app} ${x.runs}` : x.scans[0].id)), ['# Alpha 2', 'zz-a2', 'zz-a1']);
  const p2 = withScopeHeads(g.slice(3, 5), g);
  assert.deepEqual(p2.map((x) => (x.head ? `# ${x.app} ${x.runs}` : x.scans[0].id)), ['# Web 2', 'zz-w2', 'zz-w1']);
});

test('09: change labels never call an unanswered host removed', () => {
  assert.equal(changeLabel('not_rediscovered'), 'Not observed this time');
  assert.equal(changeLabel('changed'), 'Modified');
  assert.deepEqual(changeChips({ new: 2 }).map((c) => `${c.label}:${c.count}`), ['Newly discovered:2', 'Modified:0', 'Unchanged:0', 'Not observed this time:0']);
  assert.ok(changeChips({ not_comparable: 1 }).some((c) => c.state === 'not_comparable'));
  assert.ok(!CHANGE_STATES.some((s) => s.state === 'not_rediscovered' && /remov|fixed|resolved/i.test(s.label)));
});

test('09: page renders date first, Changes on completed scans only, and scope headings when grouped', async () => {
  const dir = new URL('../src/pages/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const out = buildSync({
    stdin: {
      contents: `import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server'; import Page from './ScanHistoryPage.jsx';
        export const render = (p) => renderToStaticMarkup(React.createElement(Page, p));`,
      resolveDir: dir, loader: 'jsx',
    },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    loader: { '.css': 'empty' }, define: { 'import.meta.env': '{}' },
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(`${dir}x.js`)});` },
  });
  const { render } = await import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
  const base = { scans, historySearch: '', setHistorySearch() {}, historyStatusFilter: 'ALL', setHistoryStatusFilter() {}, inspectScan() {}, historyPageSize: 10 };
  const html = render({ ...base, historyUi: { app: '', open: [], lastScanId: '', scrollY: 0 }, setHistoryUi() {} });
  const heads = [...html.slice(html.indexOf('<thead>'), html.indexOf('</thead>')).matchAll(/<th scope="col">([^<]*)</g)].map((m) => m[1]);
  assert.deepEqual(heads, ['Date', 'Scope · targets', 'Result', 'Findings', 'Run', '']); // last: Actions, for screen readers
  assert.equal((html.match(/>Changes<\/button>/g) || []).length, 3, 'three completed scans');
  assert.doesNotMatch(html, /aria-label="Changes in zz-a2|aria-label="Changes in zz-q1/);
  assert.match(html, /aria-pressed="false" class="hsx-filter hsx-group-btn ">Group by scope</);
  assert.doesNotMatch(html, /hsx-group-row/);
  const grouped = render({ ...base, historyUi: { app: '', open: [], lastScanId: '', scrollY: 0, byScope: true }, setHistoryUi() {} });
  assert.deepEqual([...grouped.matchAll(/<th scope="colgroup" colSpan="6">([^<]+) <span>/gi)].map((m) => m[1]), ['Alpha', 'Queue', 'Web']);
});

test('09: changes are read from the server on demand, read-only', () => {
  const page = fs.readFileSync(new URL('../src/pages/ScanHistoryPage.jsx', import.meta.url), 'utf8');
  assert.match(page, /apiFetch\(`\/api\/scans\/\$\{encodeURIComponent\(id\)\}\/changes`\)/);
  assert.doesNotMatch(page, /method: '(POST|PUT|DELETE)'/);
  assert.match(page, /does not show that the host was removed or the issue fixed/);
});
