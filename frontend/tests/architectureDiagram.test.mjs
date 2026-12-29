import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { buildArchitectureView } from '../src/utils/architectureView.js';
import { buildArchitectureDiagram, hostServices, versionText } from '../src/utils/architectureDiagram.js';

// Synthetic data only (documentation ranges 198.51.100.0/24, 203.0.113.0/24).
const tls = (v) => ({ type: 'tls', version: v, enabled: true });
const cert = (alg, bits) => ({ public_key_algorithm: alg, public_key_bits: bits });
const row = (host, scanId, latest) => ({ host, port: (latest.tls_ports || [])[0] || 0, latest_scan_id: scanId, last_observed: '2026-12-26T10:00:00Z', latest });

const scope = {
  id: 'zz-s1', application_name: 'ZZ Shop', environment: 'Production', deployment_model: 'On-premises',
  items: [
    { ip_address: '198.51.100.0/24', hosting_type: 'On-premises', location: 'ZZ DC-1' },
    { ip_address: '203.0.113.5', hosting_type: 'Microsoft Azure', location: 'ZZ West', asset_name: 'zz-edge' },
    { ip_address: '203.0.113.9', hosting_type: 'Microsoft Azure', location: 'ZZ West' },
  ],
};
const scans = [{ id: 'ZZShop-1', host: '198.51.100.0/24', status: 'Completed', created_at: '2026-12-26T09:00:00Z', worker_id: 'zz-worker-01', asset_metadata: { application_name: 'ZZ Shop' } }];
const assets = [
  row('198.51.100.0/24', 'ZZShop-1', { discovered_hosts: [] }),
  row('198.51.100.10', 'ZZShop-1', {
    detected_asset_type: 'Web / App Server', actual_asset_name: 'zz-web-1',
    discovered_open_ports: [80, 443, 8443], tls_ports: [443, 8443],
    per_port: {
      443: { protocols: [tls('1.2'), tls('1.3'), { type: 'ssl', version: '3.0', enabled: false }], hybrid_groups: [], certificates: [cert('RSA', 2048)] },
      8443: { protocols: [tls('1.3')], hybrid_groups: ['X25519MLKEM768'], certificates: [cert('EC', 256)] },
    },
    http_banners: { 80: { status_code: 301, redirects_to_https: true } },
    hybrid_groups: ['X25519MLKEM768'], protocols: [tls('1.3')],
  }),
  row('198.51.100.11', 'ZZShop-1', {
    detected_asset_type: 'Web / App Server', discovered_open_ports: [80, 8009], tls_ports: [],
    http_banners: { 80: { status_code: 200, redirects_to_https: false } },
    port_probes: { 8009: { status: 'failed_handshake', error: 'reset' } },
  }),
  row('198.51.100.20', 'ZZShop-1', { detected_asset_type: 'Database', discovered_open_ports: [3306], tls_ports: [] }),
  row('203.0.113.5', 'ZZShop-1', { detected_asset_type: 'Router / Switch', discovered_open_ports: [22], tls_ports: [], ssh_banners: { 22: { banner: 'SSH-2.0-zz' } } }),
  // Outside every target of the scope, but found by its scan.
  row('192.0.2.50', 'ZZShop-1', { detected_asset_type: 'Web / App Server', discovered_open_ports: [443], tls_ports: [443], per_port: { 443: { protocols: [tls('1.2')], certificates: [] } } }),
];

const view = buildArchitectureView(scope, scans, assets);
const d = buildArchitectureDiagram(view, assets);
const flat = (z) => z.blocks.flatMap((b) => (b.kind === 'subnet' ? b.groups.flatMap((g) => g.hosts) : b.card ? [b.card] : []));

test('services per port come only from what the scan read on that port', () => {
  assert.equal(versionText([tls('1.3'), tls('1.2'), { type: 'ssl', version: '3.0', enabled: true }, tls('1.1')]), 'SSL 3.0, TLS 1.1, 1.2, 1.3');
  assert.equal(versionText([{ type: 'tls', version: '1.0', enabled: false }]), '');
  const web = hostServices(assets[1].latest, 443);
  assert.deepEqual(web.map((s) => [s.port, s.kind, s.label, s.pqc, s.cert]), [
    [80, 'http', 'HTTP 301 → HTTPS', false, ''],
    [443, 'tls', 'TLS 1.2, 1.3', false, 'RSA 2048'],
    [8443, 'tls', 'TLS 1.3', true, 'EC 256'],
  ]);
  const plain = hostServices(assets[2].latest, 0);
  assert.deepEqual(plain.map((s) => [s.port, s.kind, s.label]), [[80, 'http', 'HTTP 200'], [8009, 'failed', 'TLS handshake failed']]);
  // A port with nothing read is not given a guessed service name.
  assert.deepEqual(hostServices(assets[3].latest, 0).map((s) => [s.port, s.kind, s.label]), [[3306, 'open', 'Open, not identified']]);
  assert.deepEqual(hostServices(assets[4].latest, 0).map((s) => s.kind), ['ssh']);
});

test('zones, subnet, type groups and single targets follow the scope; every host is placed once', () => {
  assert.equal(d.empty, false);
  assert.equal(d.total, 5);
  assert.deepEqual(d.scanner, { worker: 'zz-worker-01', scanId: 'ZZShop-1', at: '2026-12-26T09:00:00Z' });
  assert.deepEqual(d.zones.map((z) => [z.hosting, z.location]), [['On-premises', 'ZZ DC-1'], ['Microsoft Azure', 'ZZ West'], ['Outside the listed targets', '']]);
  const subnet = d.zones[0].blocks[0];
  assert.equal(subnet.kind, 'subnet');
  assert.equal(subnet.address, '198.51.100.0/24');
  assert.equal(subnet.hosts, 3);
  assert.deepEqual(subnet.groups.map((g) => [g.type, g.hosts.map((h) => h.host)]), [['Web / App Server', ['198.51.100.10', '198.51.100.11']], ['Database', ['198.51.100.20']]]);
  const [edge, empty] = d.zones[1].blocks;
  assert.equal(edge.kind, 'host');
  assert.equal(edge.card.host, '203.0.113.5');
  assert.equal(empty.card, null, 'a target with no open service has no card, not an invented one');
  const all = d.zones.flatMap(flat).map((c) => c.host);
  assert.equal(new Set(all).size, all.length);
  assert.deepEqual(d.zones[2].blocks[0].groups[0].hosts.map((h) => h.host), ['192.0.2.50']);
  // 203.0.113.5 has a card from the scope's scan; only 203.0.113.9 is counted as not scanned.
  assert.ok(d.notes.includes('1 target in this scope has no scan yet.'));
  const web1 = subnet.groups[0].hosts[0];
  assert.equal(web1.name, 'zz-web-1');
  assert.equal(web1.posture, 'pqc');
  assert.equal(web1.cert, 'RSA 2048');
  assert.equal(web1.scanId, 'ZZShop-1');
});

test('open-port summary and notes are counted from the cards; no host-to-host links are claimed', () => {
  const p = Object.fromEntries(d.ports.map((x) => [x.port, x]));
  assert.equal(d.ports[0].port, 80, 'most common port first');
  assert.equal(p[80].hosts, 2);
  assert.equal(p[80].detail, 'HTTP on 2 (1 redirects to HTTPS)');
  assert.equal(p[443].detail, 'TLS on 2');
  assert.equal(p[8009].detail, 'handshake failed on 1');
  assert.equal(p[3306].detail, 'not identified on 1');
  assert.equal(p[22].detail, 'SSH on 1');
  assert.match(d.notes[0], /^5 hosts with open services: 1 offer PQC hybrid key exchange, 1 classical only, 3 no TLS found\.$/);
  assert.ok(d.notes.includes('1 host answers plain HTTP without redirecting to HTTPS.'));
  assert.ok(d.notes.includes('1 TLS handshake failed; those ports could not be read.'));
  assert.ok(d.notes.some((n) => /Traffic between hosts is not visible to a network scan, so it is not drawn\./.test(n)));
});

test('a scope with no scan yet: empty diagram, targets not scanned, nothing invented', () => {
  const v = buildArchitectureView({ ...scope, application_name: 'ZZ New' }, [], []);
  const e = buildArchitectureDiagram(v, []);
  assert.equal(e.empty, true);
  assert.equal(e.total, 0);
  assert.deepEqual(e.ports, []);
  assert.deepEqual(e.scanner, { worker: '', scanId: '', at: '' });
  assert.equal(e.zones[0].blocks[0].groups.length, 0);
  assert.ok(e.notes.includes('3 targets in this scope have no scan yet.'));
});

test('page wiring: Diagram / Map & flows switch, inspect and type filter; old map and flows kept', () => {
  const page = fs.readFileSync(new URL('../src/pages/ArchitectureDiwsPage.jsx', import.meta.url), 'utf8');
  assert.match(page, /buildArchitectureDiagram\(view, assets\)/);
  assert.match(page, /<div className="arx-viewswitch" role="group" aria-label="Architecture view">/);
  assert.match(page, /aria-pressed=\{mode === id\} onClick=\{\(\) => setMode\(id\)\}/);
  assert.match(page, /onInspect=\{inspectScan\}/);
  assert.match(page, /onType=\{\(t\) => \{ setFilter\('all'\); setQuery\(t\); setMode\('map'\); \}\}/);
  assert.match(page, /<section className="esx-card arx-map-card"/);
  assert.match(page, /<h3 id="arx-flows-title">Data-in-transit flows<\/h3>/);
  const comp = fs.readFileSync(new URL('../src/components/ArchitectureDiagram.jsx', import.meta.url), 'utf8');
  assert.match(comp, /<h4>Architecture notes<\/h4>/);
  assert.match(comp, /onClick=\{\(\) => onInspect\(c\.scanId\)\}/);
});
