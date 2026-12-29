import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  canStart, startReview, scanWarnings, emptyHostsText, baseScanFor, scopeStateKey, scopeMatches, scopeStateCounts, scopeHeadline,
} from '../src/utils/runScanView.js';
import { buildSync } from 'esbuild';
import { buildArchitectureView } from '../src/utils/architectureView.js';

// Synthetic data only (documentation ranges).
const item = (ip) => ({ ip_address: ip, hosting_type: 'On-premises' });
const scope = (id, name, ips, extra = {}) => ({ id, application_name: name, environment: 'UAT', deployment_model: 'On-premises', items: ips.map(item), ...extra });
const scan = (id, host, app, status, created_at, extra = {}) => ({ id, host, port: 0, status, created_at, asset_metadata: { application_name: app }, ...extra });
const online = (w) => w.connected === true;

test('Start counts scopes, and only scopes before their first scan', () => {
  const fresh = buildArchitectureView(scope('a', 'Alpha', ['203.0.113.5'], { status: 'Ready' }), [], []);
  const started = buildArchitectureView(scope('b', 'Beta', ['203.0.113.6'], { status: 'Started', last_started_at: '2026-12-01T00:00:00Z' }), [], []);
  const scanned = buildArchitectureView(scope('c', 'Gamma', ['203.0.113.7'], { status: 'Ready' }), [scan('Gamma-1', '203.0.113.7', 'Gamma', 'Completed', '2026-12-02T00:00:00Z')], []);
  assert.equal(canStart(fresh), true);
  assert.equal(canStart(started), false); // the server refuses Started scopes too
  assert.equal(canStart(scanned), false);
  assert.equal(canStart(null), false);

  const pending = buildArchitectureView(scope('d', 'Delta', ['203.0.113.8', '203.0.113.9'], { status: 'Saved' }), [], []);
  const r = startReview([fresh, started, pending], ['a', 'b', 'd'], [{ id: 'zz-1', connected: true }, { id: 'zz-2', connected: false }], online);
  assert.deepEqual(r.scopes.map((s) => s.id), ['a', 'd']);
  assert.deepEqual(r.skipped, ['b']);
  assert.equal(r.targets, 3);
  assert.deepEqual(r.pending.map((s) => s.id), ['d']);
  assert.equal(r.scopes[0].auth.key, 'confirmed');
  assert.match(r.scannerText, /Runs on zz-1, the only connected scanner/);
  assert.match(startReview([fresh], ['a'], [], online).scannerText, /No scanner is connected\. The scans wait in the queue/);
  assert.match(startReview([fresh], ['a'], [{ id: 'x', connected: true }, { id: 'y', connected: true }], online).scannerText, /2 scanners are connected; you choose one/);
});

test('warnings come from the scan record, de-duplicated and capped', () => {
  assert.deepEqual(scanWarnings(null), { count: 0, items: [], more: 0 });
  const w = scanWarnings({ warnings_count: 9, warnings: [
    { code: 'A', target: '203.0.113.5', message: 'one' }, { code: 'A', message: 'one' },
    ...[2, 3, 4, 5, 6, 7].map((n) => ({ code: 'B', message: `m${n}` })),
  ] });
  assert.equal(w.count, 9);
  assert.equal(w.items.length, 5);
  assert.equal(w.items[0].target, '203.0.113.5');
  assert.equal(w.more, 2);
  assert.equal(scanWarnings({ warnings_count: 0, warnings: [{ code: 'X' }] }).count, 1);
});

test('zero hosts always has a reason from the scope state', () => {
  const S = scope('s', 'Gamma', ['203.0.113.5']);
  const at = '2026-12-20T00:00:00Z';
  const v = (status, extra) => buildArchitectureView(S, [scan('Gamma-1', '203.0.113.5', 'Gamma', status, at, extra)], []);
  assert.match(emptyHostsText(v('Running')), /still running/);
  assert.match(emptyHostsText(v('Failed', { message: 'timed out (test)' })), /failed: timed out \(test\)/);
  assert.match(emptyHostsText(v('Cancelled')), /stopped before it finished/);
  assert.match(emptyHostsText(v('Completed')), /found no host with an open port/);
  assert.match(emptyHostsText(buildArchitectureView({ ...S, last_started_at: at }, [], [], { scansTruncated: true })), /older than the scans loaded/);
});

test('a login re-scan is based on this scope\'s scan, never on another scope\'s', () => {
  const A = scope('a', 'Alpha Net', ['198.51.100.0/24']);
  const scans = [
    scan('BetaNet-2', '198.51.100.0/24', 'Beta Net', 'Completed', '2026-12-22T08:00:00Z'),
    scan('AlphaNet-2', '198.51.100.0/24', 'Alpha Net', 'Running', '2026-12-23T08:00:00Z'),
    scan('AlphaNet-1', '198.51.100.0/24', 'Alpha Net', 'Completed', '2026-12-20T08:00:00Z'),
  ];
  const assets = [{ host: '198.51.100.10', port: 443, latest_scan_id: 'BetaNet-2', last_observed: '2026-12-22T08:10:00Z', latest: { tls_ports: [443], protocols: [], hybrid_groups: [] } }];
  const v = buildArchitectureView(A, scans, assets);
  assert.equal(v.hosts[0].scanId, 'BetaNet-2');
  assert.equal(baseScanFor(v, v.hosts[0]), 'AlphaNet-1'); // latest finished scan of this scope
  assert.equal(baseScanFor(v, { scanId: 'AlphaNet-2' }), 'AlphaNet-2');
});

test('page wiring: start needs a review, rail and workspace, login help folded', () => {
  const page = fs.readFileSync(new URL('../src/pages/StartScansPage.jsx', import.meta.url), 'utf8');
  const app = fs.readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(page, /buildArchitectureView\(s, scans, assets, \{ scansTruncated: hasOlderScans \}\)/);
  // The bar button only opens the review; onStartScopes is called from the confirm step alone.
  assert.equal((page.match(/onStartScopes\(/g) || []).length, 1);
  assert.match(page, /const confirmStart = async \(\) => \{\n\s+if \(!canConfirm\) return;\n(\s+\/\/.*\n)?\s+await onStartScopes\(review\.scopes\.map\(\(s\) => s\.id\), \{ authorized: review\.pending\.length > 0 && ack \}\);/);
  // The server refuses a scope that is not Ready unless the start request says authorized: true.
  assert.match(app, /async function handleStartSavedScopes\(scopeIds, \{ authorized = false \} = \{\}\)/);
  assert.match(app, /scope_ids: scopeIds,[^\n]*\.\.\.\(authorized \? \{ authorized: true \} : \{\}\)/);
  assert.match(page, /review\.pending\.length === 0 \|\| ack/);
  assert.match(page, /<nav className="esx-card rsx-rail"/);
  assert.match(page, /<details className="esx-details rsx-help">/);
  assert.doesNotMatch(page, /role="button"\s+tabIndex=\{0\}/);
  assert.match(page, /scanId: baseScanFor\(view, h\)/);
  assert.match(app, /<StartScansPage[\s\S]{0,400}scans=\{historyScans\}\s+hasOlderScans=\{hasOlderScans\}\s+scopesLoad=\{scopesLoad\}/);
});

// Prompt 07: one scope scanned whose host comes from another scope's scan, one never scanned.
const p07 = () => {
  const A = scope('a', 'Alpha Net', ['198.51.100.0/24'], { status: 'Started', last_started_at: '2026-12-20T08:00:00Z' });
  const G = scope('g', 'Gamma Web', ['203.0.113.7'], { status: 'Ready', environment: 'Production' });
  const scans = [
    scan('BetaNet-2', '198.51.100.0/24', 'Beta Net', 'Completed', '2026-12-22T08:00:00Z'),
    scan('AlphaNet-1', '198.51.100.0/24', 'Alpha Net', 'Completed', '2026-12-20T08:00:00Z'),
  ];
  const assets = [{ host: '198.51.100.10', port: 443, latest_scan_id: 'BetaNet-2', last_observed: '2026-12-22T08:10:00Z', latest: { tls_ports: [443], protocols: [], hybrid_groups: [] } }];
  return { A, G, scans, assets };
};

test('07: scope list search and status filter; the selected scope keeps own and inherited evidence apart', () => {
  const { A, G, scans, assets } = p07();
  const a = buildArchitectureView(A, scans, assets);
  const g = buildArchitectureView(G, scans, assets);
  assert.equal(scopeStateKey(g), 'none');
  assert.equal(scopeStateKey(a), a.state);
  assert.ok(scopeMatches(a, 'alpha') && scopeMatches(a, '198.51.100') && scopeMatches(g, 'production'));
  assert.ok(!scopeMatches(a, 'gamma'));
  assert.ok(scopeMatches(g, '', 'none') && !scopeMatches(a, '', 'none'));
  assert.deepEqual(scopeStateCounts([a, g]).map((c) => c.key).sort(), [scopeStateKey(a), 'none'].sort());
  const h = scopeHeadline(a);
  assert.deepEqual(h.latestScan, { id: 'AlphaNet-1', at: '2026-12-20T08:00:00Z' });
  assert.equal(h.hosts, 1);
  // The only host was found by another scope's scan: it is reported as that, not as this scope's.
  assert.deepEqual(h.evidence, [{ kind: 'other', count: 1 }]);
  assert.equal(scopeHeadline(g).latestScan, null);
  assert.equal(scopeHeadline(null), null);
});

test('07: page renders a compact searchable list, scope at a glance, folded targets and host details', async () => {
  const { A, G, scans, assets } = p07();
  const dir = new URL('../src/pages/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const out = buildSync({
    stdin: {
      contents: `import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server'; import Page from './StartScansPage.jsx';
        export const render = (p) => renderToStaticMarkup(React.createElement(Page, p));`,
      resolveDir: dir, loader: 'jsx',
    },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    loader: { '.css': 'empty' }, define: { 'import.meta.env': '{}' },
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(dir + 'x.js')});` },
  });
  const { render } = await import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
  const noop = () => {};
  const html = render({ savedScopes: [A, G], scans, assets, workers: [], savedLogins: [], inspectScan: noop, navigate: noop, onSetHostType: noop });
  assert.match(html, /<input id="rsx-scope-search"[^>]*type="search"/);
  assert.match(html, /<select id="rsx-scope-state"/);
  assert.equal((html.match(/class="rsx-rail-item"/g) || []).length, 2);
  assert.doesNotMatch(html, /arx-scope-nums|not from latest scan/);
  // Selected scope (first): status next to the name, and the at-a-glance strip.
  assert.match(html, /<h3 id="rsx-work-title">Alpha Net<\/h3><span class="arx-tag[^"]* rsx-state">/);
  assert.match(html, /<dl class="rsx-glance"/);
  assert.match(html, /1 · Other scope/);
  assert.match(html, /<details class="esx-details rsx-targets-d"><summary>Targets \(1\)<\/summary>/);
  // The note that names inherited evidence is kept.
  assert.match(html, /shown from another scope&#x27;s scan of the same addresses/);
  // Rows: essentials; ports and scan ids live in the details panel.
  const table = html.slice(html.indexOf('<table'), html.indexOf('</table>'));
  assert.doesNotMatch(table, /ports 443|BetaNet-2<\/small>/);
  assert.match(table, /aria-label="Details of 198\.51\.100\.10"/);
  assert.match(table, /class="arx-ev arx-e-other"/);
});

test('07: details and login panels do not open together; Escape closes the open one', () => {
  const page = fs.readFileSync(new URL('../src/pages/StartScansPage.jsx', import.meta.url), 'utf8');
  assert.match(page, /const openPanel = \(list\) => \{\n\s+const first = list\[0\];\n\s+setDetailHost\(''\);/);
  assert.match(page, /if \(panelOpen\) \{ setPanelOpen\(false\); setLogin\(EMPTY_LOGIN\); \}/);
  assert.match(page, /if \(panelOpen\) closePanel\(\); else if \(detail\) closeDetails\(\);/);
  assert.match(page, /\{detail && !\(panelOpen && targets\.length\) && \(/);
});
