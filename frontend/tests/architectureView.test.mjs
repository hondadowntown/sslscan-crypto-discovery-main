import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { buildArchitectureView, targetCovers, targetHost, scopeCovers } from '../src/utils/architectureView.js';
import { buildScopeView } from '../src/utils/scopeView.js';

// Synthetic data only (documentation ranges 198.51.100.0/24, 203.0.113.0/24).
const item = (ip, extra = {}) => ({ ip_address: ip, hosting_type: 'On-premises', location: 'DC', application_criticality: 'High', ...extra });
const scope = (id, name, ips, extra = {}) => ({ id, application_name: name, environment: 'Production', deployment_model: 'On-premises', items: ips.map((x) => (typeof x === 'string' ? item(x) : x)), ...extra });
const scan = (id, host, app, status, created_at, extra = {}) => ({ id, host, port: 0, status, created_at, asset_metadata: { application_name: app }, ...extra });
const asset = (host, port, scanId, observed, latest = {}) => ({ host, port, latest_scan_id: scanId, last_observed: observed, latest: { tls_ports: [port], protocols: [{ type: 'tls', version: '1.3', enabled: true }], hybrid_groups: [], detected_asset_type: 'Web Server', ...latest } });

const A = scope('a', 'Alpha Net', ['198.51.100.0/24']);
const B = scope('b', 'Beta Net', ['198.51.100.0/24']);
const scansAB = [
  scan('BetaNet-2', '198.51.100.0/24', 'Beta Net', 'Completed', '2026-12-22T08:00:00Z'),
  scan('AlphaNet-1', '198.51.100.0/24', 'Alpha Net', 'Completed', '2026-12-20T08:00:00Z'),
];
const assetsAB = [
  asset('198.51.100.10', 443, 'BetaNet-2', '2026-12-22T08:10:00Z', { hybrid_groups: ['X25519MLKEM768'] }),
  asset('198.51.100.11', 8443, 'BetaNet-2', '2026-12-22T08:11:00Z'),
  asset('203.0.113.7', 443, 'BetaNet-2', '2026-12-22T08:12:00Z'),
];

test('UI-001: a scope whose hosts were re-scanned by an overlapping scope still shows them, with provenance', () => {
  // The old projection loses them: the asset rows now point at the other scope's scan.
  assert.equal(buildScopeView(A, scansAB, assetsAB).hosts.length, 0);

  const v = buildArchitectureView(A, scansAB, assetsAB);
  assert.equal(v.state, 'ok');
  assert.equal(v.latestScan.id, 'AlphaNet-1');
  assert.deepEqual(v.hosts.map((h) => h.host), ['198.51.100.10', '198.51.100.11']); // 203.0.113.7 is outside the scope
  for (const h of v.hosts) {
    assert.equal(h.evidence.kind, 'other');
    assert.equal(h.evidence.scanId, 'BetaNet-2');
    assert.equal(h.evidence.app, 'Beta Net');
    assert.equal(h.scanId, 'BetaNet-2'); // Inspect opens the scan the evidence came from
  }
  assert.deepEqual(v.evidenceCounts, { latest: 0, earlier: 0, other: 2, unlisted: 0 });
  assert.deepEqual(v.counts, { pqc: 1, classical: 1, notls: 0 });
  assert.equal(v.rescannedElsewhere, 2);

  const b = buildArchitectureView(B, scansAB, assetsAB);
  assert.equal(b.evidenceCounts.latest, 3); // rows of its own scan count even outside its range, as in buildScopeView
  assert.ok(b.hosts.every((h) => h.evidence.kind === 'latest'));
});

test('exclusions and address matching decide which hosts a scope covers', () => {
  const ex = scope('x', 'Alpha Net', [item('198.51.100.0/24', { exclusions: ['198.51.100.11', '198.51.100.128/25'] })]);
  assert.equal(scopeCovers(ex.items, '198.51.100.10'), true);
  assert.equal(scopeCovers(ex.items, '198.51.100.11'), false);
  assert.equal(scopeCovers(ex.items, '198.51.100.200'), false);
  const v = buildArchitectureView(ex, scansAB, assetsAB);
  assert.deepEqual(v.hosts.map((h) => h.host), ['198.51.100.10']);

  assert.equal(targetHost('https://Web.Example.test:8443/login'), 'web.example.test');
  assert.equal(targetHost('web.example.test:443'), 'web.example.test');
  assert.equal(targetHost('[2001:db8::1]:443'), '2001:db8::1');
  assert.equal(targetHost('198.51.100.0/24'), '198.51.100.0/24');
  assert.equal(targetCovers('198.51.100.0/25', '198.51.100.127'), true);
  assert.equal(targetCovers('198.51.100.0/25', '198.51.100.128'), false);
  assert.equal(targetCovers('198.51.100.0/24', '198.51.101.1'), false);
  assert.equal(targetCovers('web.example.test', 'WEB.example.test'), true);
  assert.equal(targetCovers('example.test', 'web.example.test'), false);
  assert.equal(targetCovers('198.51.100.0/24', 'not-an-ip'), false);
  assert.equal(targetCovers('', '198.51.100.1'), false);
});

test('empty, running, failed, never-scanned and not-loaded states are distinct', () => {
  const S = scope('s', 'Gamma', ['203.0.113.5']);
  assert.equal(buildArchitectureView(S, [], []).state, 'none');
  assert.equal(buildArchitectureView(S, [scan('Gamma-1', '203.0.113.5', 'Gamma', 'Completed', '2026-12-20T00:00:00Z')], []).state, 'empty');
  assert.equal(buildArchitectureView(S, [scan('Gamma-1', '203.0.113.5', 'Gamma', 'Running', '2026-12-20T00:00:00Z')], []).state, 'running');
  assert.equal(buildArchitectureView(S, [scan('Gamma-1', '203.0.113.5', 'Gamma', 'Failed', '2026-12-20T00:00:00Z')], []).state, 'failed');
  assert.equal(buildArchitectureView(S, [scan('Gamma-1', '203.0.113.5', 'Gamma', 'Cancelled', '2026-12-20T00:00:00Z')], []).state, 'stopped');

  // Started, but its scan is older than the loaded page of 100.
  const started = { ...S, last_started_at: '2026-10-01T00:00:00Z' };
  assert.equal(buildArchitectureView(started, [], [], { scansTruncated: true }).state, 'unknown');
  assert.equal(buildArchitectureView(started, [], [], { scansTruncated: false }).state, 'none');
  const old = buildArchitectureView(S, [], [asset('203.0.113.5', 22, 'Gamma-0001', '2026-10-01T00:05:00Z')], { scansTruncated: true });
  assert.equal(old.state, 'unknown');
  assert.equal(old.hosts[0].evidence.kind, 'unlisted');
  assert.equal(old.hosts[0].scanId, 'Gamma-0001');
});

test('a newer running or failed scan marks earlier hosts as historical, not latest', () => {
  const S = scope('s', 'Gamma', ['203.0.113.5']);
  const assets = [asset('203.0.113.5', 443, 'Gamma-1', '2026-12-20T00:05:00Z')];
  for (const status of ['Running', 'Failed']) {
    const scans = [
      scan('Gamma-2', '203.0.113.5', 'Gamma', status, '2026-12-23T00:00:00Z'),
      scan('Gamma-1', '203.0.113.5', 'Gamma', 'Completed', '2026-12-20T00:00:00Z'),
    ];
    const v = buildArchitectureView(S, scans, assets);
    assert.equal(v.latestScan.id, 'Gamma-2');
    assert.equal(v.latestDone.id, 'Gamma-1');
    assert.equal(v.hosts[0].evidence.kind, 'earlier');
    assert.equal(v.hosts[0].scanId, 'Gamma-1');
  }
});

test('a host with rows from several scans keeps the most trusted one for Inspect', () => {
  const S = scope('s', 'Alpha Net', ['198.51.100.0/24']);
  const scans = [
    scan('BetaNet-2', '198.51.100.0/24', 'Beta Net', 'Completed', '2026-12-22T08:00:00Z'),
    scan('AlphaNet-1', '198.51.100.0/24', 'Alpha Net', 'Completed', '2026-12-20T08:00:00Z'),
  ];
  const assets = [
    asset('198.51.100.10', 443, 'AlphaNet-1', '2026-12-20T08:10:00Z'),
    asset('198.51.100.10', 22, 'BetaNet-2', '2026-12-22T08:10:00Z'),
  ];
  for (const rows of [assets, [...assets].reverse()]) {
    const v = buildArchitectureView(S, scans, rows);
    assert.equal(v.hosts.length, 1);
    assert.equal(v.hosts[0].evidence.kind, 'latest');
    assert.equal(v.hosts[0].scanId, 'AlphaNet-1');
    assert.deepEqual(v.hosts[0].ports, [22, 443]);
  }
});

test('buildScopeView (Run Scan page) keeps its behaviour', () => {
  const v = buildScopeView(B, scansAB, assetsAB);
  assert.deepEqual(v.hosts.map((h) => [h.host, h.scanId, h.posture]), [
    ['198.51.100.10', 'BetaNet-2', 'pqc'],
    ['198.51.100.11', 'BetaNet-2', 'classical'],
    ['203.0.113.7', 'BetaNet-2', 'classical'],
  ]);
  assert.equal(v.latestScan.id, 'BetaNet-2');
  assert.equal(v.zones[0].targets[0].scan.id, 'BetaNet-2');
});

test('page wiring: provenance view, unchanged filters and Inspect, labelled controls', () => {
  const page = fs.readFileSync(new URL('../src/pages/ArchitectureDiwsPage.jsx', import.meta.url), 'utf8');
  const app = fs.readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(page, /buildArchitectureView\(s, scans, assets, \{ scansTruncated: hasOlderScans \}\)/);
  assert.match(page, /onClick=\{\(\) => inspectScan\(h\.scanId\)\}/);
  assert.match(page, /if \(filter !== 'all' && h\.posture !== filter\) return false;/);
  assert.match(page, /<label className="arx-sr" htmlFor="arx-search">/);
  assert.match(page, /aria-pressed=\{filter === f\.id\}/);
  assert.match(page, /<th scope="col">Evidence<\/th>/);
  assert.doesNotMatch(page, /<th \/>/);
  assert.match(app, /<ArchitectureDiwsPage[\s\S]{0,200}scans=\{historyScans\}[\s\S]{0,80}hasOlderScans=\{hasOlderScans\}[\s\S]{0,60}scopesLoad=\{scopesLoad\}/);
});
