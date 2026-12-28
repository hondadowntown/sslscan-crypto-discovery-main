// Prompt 10: Coverage & Evidence answers three questions with four measures, each with its own
// denominator, and never merges unknown, not assessed, not applicable and verified results.
// Synthetic data only (TEST-NET addresses). Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildSync } from 'esbuild';
import {
  AGE_ORDER, HOST_STATES, RESULT_CLASSES, RESULT_ORDER, STATE_ORDER, buildHosts, coverageMetrics, evidenceAge, filterHosts,
} from '../src/utils/hostCoverageView.js';
import { coverageMath } from '../src/utils/coverageView.js';
import { portPopulation } from '../src/utils/portPopulation.js';

const NOW = Date.parse('2026-12-28T12:00:00.000Z');
const ago = (days) => new Date(NOW - days * 86400000).toISOString();
const asset = (id, host, days, extra = {}) => ({ id, host, application: 'ZZ App', last_assessed: days === null ? null : ago(days), latest_scan_id: days === null ? null : `scan-${id}`, ...extra });
const svc = (asset_id, host, port, crypto_status, extra = {}) => ({ asset_id, address: host, port, endpoint: `${host}:${port}`, crypto_status, ...extra });
const data = {
  assets: [
    asset('a', '192.0.2.10', 1), // TLS + plaintext port, fresh
    asset('b', '192.0.2.11', 10), // plaintext only, aging
    asset('c', '192.0.2.12', 40), // unknown (handshake failed), stale
    asset('d', '192.0.2.13', null), // never scanned
    asset('e', '192.0.2.14', 2), // no open ports
    asset('f', '192.0.2.15', 3, { last_scan_error: 'Could not open a connection' }), // scan failed
    asset('g', '192.0.2.16', null), // a not_assessed port record, no scan yet
    asset('h', '192.0.2.17', 5, { last_assessed: 'not a date' }),
  ],
  services: [
    svc('a', '192.0.2.10', 443, 'confirmed_tls', { tls_ssh_versions: ['TLS 1.3'] }),
    svc('a', '192.0.2.10', 80, 'confirmed_plaintext'),
    svc('a', '192.0.2.10', 8080, 'open_port_only'),
    svc('b', '192.0.2.11', 80, 'confirmed_plaintext'),
    svc('c', '192.0.2.12', 8443, 'failed_handshake'),
    svc('g', '192.0.2.16', 22, 'not_assessed'),
    svc('h', '192.0.2.17', 22, 'confirmed_ssh', { tls_ssh_versions: ['SSH 2.0'] }),
  ],
};

test('10: not assessed, unknown, not applicable and verified are four separate result types', () => {
  const hosts = buildHosts(data, () => [], NOW);
  const by = Object.fromEntries(hosts.map((h) => [h.ip, h]));
  assert.equal(by['192.0.2.13'].state, 'not_assessed', 'never scanned');
  assert.equal(by['192.0.2.16'].state, 'not_assessed', 'a port record with no scan yet is still not assessed');
  assert.equal(by['192.0.2.12'].state, 'unknown', 'scanned, handshake failed');
  assert.equal(by['192.0.2.15'].state, 'unknown', 'scanned, scan failed');
  assert.equal(by['192.0.2.14'].state, 'no_ports');
  assert.equal(by['192.0.2.14'].result_label, 'Not applicable');
  assert.equal(by['192.0.2.11'].result_label, 'Verified', 'plaintext confirmed is a verified result');
  assert.equal(by['192.0.2.10'].result_label, 'Verified');
  assert.equal(by['192.0.2.13'].result_label, 'Not assessed');
  assert.equal(by['192.0.2.12'].result_label, 'Unknown');
  // Every state belongs to exactly one result type.
  for (const st of STATE_ORDER) assert.equal(RESULT_ORDER.filter((k) => RESULT_CLASSES[k].states.includes(st)).length, 1, st);
  assert.ok(!/unknown/i.test(HOST_STATES.not_assessed.label) && !/not assessed/i.test(HOST_STATES.unknown.label));
});

test('10: four measures, each with its own denominator', () => {
  const hosts = buildHosts(data, () => [], NOW);
  const m = coverageMetrics(hosts);
  assert.deepEqual(m.asset, { n: 6, d: 8, pct: 75, missing: 2 }, 'hosts with a scan result, of all known hosts');
  // Ports: a 443 TLS, 80 plain, 8080 unchecked; b 80 plain; c 8443 unchecked; g 22 not assessed (unchecked); h 22 SSH.
  assert.deepEqual(m.crypto, { n: 2, d: 5, pct: 40, plain: 2, unchecked: 3 }, 'plaintext ports left out of the denominator');
  assert.deepEqual(m.completeness, { n: 4, d: 7, pct: 57, unknown: 3 }, 'plaintext counts as a definite result');
  assert.equal(m.freshness.d, 5, 'only hosts with a readable scan time');
  assert.deepEqual([m.freshness.fresh, m.freshness.aging, m.freshness.stale, m.freshness.never, m.freshness.unknown], [3, 1, 1, 2, 1]);
  assert.equal(m.freshness.pct, 60);
  assert.deepEqual(m.results, { verified: 3, unknown: 2, not_assessed: 2, not_applicable: 1 });
  assert.equal(Object.values(m.results).reduce((a, b) => a + b, 0), hosts.length, 'result types add up to the host total');
  assert.equal(m.unchecked_hosts, 3);
  // Same rule as the Assessment Coverage dashboard.
  const pop = portPopulation(data.services);
  const cm = coverageMath(pop);
  assert.deepEqual([m.crypto.n, m.crypto.d, m.crypto.pct], [cm.verified, cm.eligible, cm.pct]);
  // Empty data: no percentage is invented.
  const e = coverageMetrics([]);
  assert.equal(e.asset.pct, null); assert.equal(e.crypto.pct, null); assert.equal(e.freshness.pct, null);
});

test('10: evidence age uses the Inventory Refresh thresholds and filters the hosts', () => {
  assert.equal(evidenceAge(ago(7), NOW), 'fresh');
  assert.equal(evidenceAge(ago(8), NOW), 'aging');
  assert.equal(evidenceAge(ago(31), NOW), 'stale');
  assert.equal(evidenceAge(null, NOW), 'never');
  assert.equal(evidenceAge('x', NOW), 'unknown');
  assert.deepEqual(AGE_ORDER, ['fresh', 'aging', 'stale', 'never', 'unknown']);
  const hosts = buildHosts(data, () => [], NOW);
  assert.deepEqual(filterHosts(hosts, { age: 'stale' }).map((h) => h.ip), ['192.0.2.12']);
  assert.deepEqual(filterHosts(hosts, { state: 'not_assessed', age: 'never' }).map((h) => h.ip), ['192.0.2.13', '192.0.2.16']);
});

test('10: page renders the three questions, denominators, result types and drill-downs', async () => {
  const dir = new URL('../src/pages/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const out = buildSync({
    stdin: {
      contents: `import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server'; import Page from './AnalyticsPage.jsx';
        export const render = (p) => renderToStaticMarkup(React.createElement(Page, p));`,
      resolveDir: dir, loader: 'jsx',
    },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    loader: { '.css': 'empty' }, define: { 'import.meta.env': '{}' },
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(`${dir}x.js`)});` },
  });
  const { render } = await import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
  const html = render({ enterpriseData: data, scans: [{ id: 'zz-s1', host: '192.0.2.10', port: 443, status: 'Completed' }], inspectScan() {} });
  for (const q of ['What has been assessed?', 'What remains unassessed?', 'How reliable is the evidence?']) assert.ok(html.includes(q), q);
  assert.match(html, /Asset coverage[\s\S]*?6 of 8 known hosts/);
  assert.match(html, /Cryptographic coverage[\s\S]*?2 of 5 ports that use or should use encryption/);
  assert.match(html, /Evidence completeness[\s\S]*?4 of 7 open ports found/);
  assert.match(html, /Evidence freshness[\s\S]*?of 5 hosts with a scan time/);
  for (const k of ['Verified', 'Unknown', 'Not assessed', 'Not applicable']) assert.ok(html.includes(`<strong>${k}</strong>`), k);
  assert.match(html, /Show the 2 not assessed/);
  assert.match(html, /<details class="esx-card cbx-card cvx-drill"><summary><span class="cvx-drill-t">Protocols and algorithms observed/);
  assert.match(html, /<details class="esx-card cbx-card cvx-drill"><summary><span class="cvx-drill-t" id="cvx-runs-title">Scan evidence runs/);
  assert.match(html, /<span>Evidence age<\/span><select>/);
  assert.match(html, /role="tab"[^>]*>Not assessed</);
  assert.doesNotMatch(html, /Not assessed \(unknown\)/, 'the merged label is gone');
  const loading = render({ enterpriseData: null, scans: [], loading: true });
  assert.match(loading, /Loading coverage/);
  assert.doesNotMatch(loading, /What has been assessed\?/, 'no measures before the data loads');
});

test('10: drill-down buttons open the host table on the matching state and move focus there', () => {
  const page = readFileSync(new URL('../src/pages/AnalyticsPage.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(page, /const show = \(t, a = 'ALL'\) => \{\n\s+setState\(t\); setAge\(a\); setQ\(''\);/);
  assert.match(page, /setTimeout\(\(\) => tabRefs\.current\[t\]\?\.focus\(\), 0\)/);
  assert.match(page, /go: \(\) => show\('not_assessed'\)/);
  assert.match(page, /go: \(\) => show\('ALL', 'stale'\)/);
  assert.match(page, /<section ref=\{tableRef\}/);
});
