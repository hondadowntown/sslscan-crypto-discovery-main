// PAGE-017 Coverage & Evidence. Synthetic data only (TEST-NET addresses). Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildHosts, stateCounts, filterHosts, protocolAdoption, shorten, causeFor, CAUSES, HOST_STATES, HOST_FIELDS, drawerRecord } from '../src/utils/hostCoverageView.js';
import { portPopulation } from '../src/utils/portPopulation.js';

const LONG = 'SSLScan error: Could not open a connection to host 192.0.2.40 (192.0.2.40) on port 443 (connect: Connection timed out). '.repeat(4);
const asset = (id, host, extra = {}) => ({ id, host, display_name: `${id}.example.test`, application: 'ZZ App', last_assessed: '2026-12-20T08:00:00.000Z', latest_scan_id: `scan-${id}`, ...extra });
const svc = (asset_id, host, port, crypto_status, extra = {}) => ({ asset_id, address: host, port, endpoint: `${host}:${port}`, crypto_status, ...extra });
const data = {
  assets: [
    asset('a', '192.0.2.10'), asset('b', '192.0.2.11'), asset('c', '192.0.2.12'), asset('d', '192.0.2.13'),
    asset('e', '192.0.2.14', { last_assessed: null, latest_scan_id: null }),
    asset('f', '192.0.2.15'),
    asset('g', '192.0.2.16', { last_scan_error: LONG }),
    asset('h', '192.0.2.17'),
    asset('sub', '192.0.2.0/24'),
    asset('a2', '192.0.2.10', { application: 'Other App', last_assessed: '2026-12-21T08:00:00.000Z', latest_scan_id: 'scan-a2' }),
  ],
  services: [
    svc('a', '192.0.2.10', 443, 'confirmed_tls', { tls_ssh_versions: ['TLS 1.2', 'TLS 1.3'] }),
    svc('a', '192.0.2.10', 80, 'confirmed_plaintext', { limitations: 'Unencrypted plaintext transport confirmed on port.' }),
    svc('a2', '192.0.2.10', 443, 'open_port_only'),
    svc('b', '192.0.2.11', 80, 'confirmed_plaintext'), svc('b', '192.0.2.11', 25, 'identified_service', { detected_protocol: 'smtp' }),
    svc('c', '192.0.2.12', 445, 'unsupported_protocol', { detected_protocol: 'smb' }), svc('c', '192.0.2.12', 8443, 'failed_handshake', { limitations: LONG }),
    svc('d', '192.0.2.13', 22, 'confirmed_ssh', { tls_ssh_versions: ['SSH 2.0'], pqc_status: 'hybrid_advertised_or_negotiated' }),
    svc('e', '192.0.2.14', 0, 'not_assessed'),
    svc('h', '192.0.2.17', 53, 'weird_new_status'),
  ],
};

test('states: checked, plaintext, unknown, not assessed and no open ports are never mixed up', () => {
  const hosts = buildHosts(data);
  const by = Object.fromEntries(hosts.map((h) => [h.ip, h]));
  assert.equal(hosts.length, 8, 'subnet record is not a host; duplicate host records merge');
  assert.equal(by['192.0.2.10'].state, 'assessed');
  assert.deepEqual(by['192.0.2.10'].plaintext_ports, [80], 'plaintext port on a checked host is stated');
  assert.match(by['192.0.2.10'].reason, /TLS read on 1 of 2 open ports; 1 plaintext \(80\)/);
  assert.equal(by['192.0.2.10'].application, 'ZZ App, Other App');
  assert.equal(by['192.0.2.10'].scan_id, 'scan-a2', 'latest assessment wins');
  assert.equal(by['192.0.2.11'].state, 'plaintext');
  assert.equal(by['192.0.2.12'].state, 'unknown');
  assert.equal(by['192.0.2.12'].cause_code, 'failed_handshake');
  assert.equal(by['192.0.2.12'].cause_label, 'Connection failed');
  assert.equal(by['192.0.2.13'].state, 'assessed');
  assert.equal(by['192.0.2.13'].pqc, true);
  assert.equal(by['192.0.2.14'].state, 'not_assessed', 'never scanned is not assessed: neither "no encryption" nor "unknown"');
  assert.equal(by['192.0.2.14'].cause_code, 'not_scanned');
  assert.equal(by['192.0.2.14'].last_assessed_text, 'Never');
  assert.equal(by['192.0.2.15'].state, 'no_ports', 'scanned with nothing open');
  assert.equal(by['192.0.2.16'].state, 'unknown');
  assert.equal(by['192.0.2.16'].cause_code, 'scan_error');
  assert.equal(by['192.0.2.16'].raw_evidence, LONG, 'raw error kept in full');
  assert.equal(by['192.0.2.17'].state, 'unknown');
  assert.match(by['192.0.2.17'].cause_label, /Unrecognised status “weird_new_status”/);
  const c = stateCounts(hosts);
  assert.deepEqual(c, { assessed: 2, plaintext: 1, unknown: 3, not_assessed: 1, no_ports: 1 });
  assert.equal(Object.values(c).reduce((a, b) => a + b, 0), hosts.length, 'states add up to the host total');
});

test('every host and port has a meaning, a cause code and a next step', () => {
  for (const h of buildHosts(data)) {
    assert.ok(HOST_STATES[h.state].meaning);
    assert.ok(h.cause_code && h.cause_label && h.next_step, h.ip);
    for (const p of h.ports) assert.ok(p.cause.next && p.code && p.reason, `${h.ip}:${p.port}`);
  }
  for (const code of Object.keys(CAUSES)) assert.ok(causeFor(code).next);
  assert.match(causeFor('failed_handshake', { limitations: 'handshake failure' }).label, /Handshake failed/);
});

test('long text is shortened at a word boundary, full text kept separately', () => {
  const s = shorten(LONG, 110);
  assert.ok(s.cut && s.text.length <= 110 && s.text.endsWith('…'));
  assert.ok(!/\S…$/.test(s.text.replace(/ \S+…$/, '')));
  assert.deepEqual(shorten('short', 110), { text: 'short', cut: false });
  const h = buildHosts(data).find((x) => x.ip === '192.0.2.16');
  assert.ok(h.reason.length > 110 && h.raw_evidence.includes('Connection timed out'));
});

test('ports reconcile with the shared port population used by the other coverage dashboards', () => {
  const hosts = buildHosts(data);
  const pop = portPopulation(data.services.filter((s) => !String(s.address).includes('/')));
  const ports = hosts.flatMap((h) => h.ports);
  assert.equal(ports.length, pop.ports.length);
  for (const b of ['checked', 'plain', 'unchecked']) assert.equal(ports.filter((p) => p.bucket === b).length, pop[b].length, b);
});

test('filter keeps state counts consistent and searches raw evidence', () => {
  const hosts = buildHosts(data);
  assert.deepEqual(filterHosts(hosts, { q: 'timed out' }).map((h) => h.ip), ['192.0.2.12', '192.0.2.16']);
  assert.deepEqual(filterHosts(hosts, { state: 'plaintext' }).map((h) => h.ip), ['192.0.2.11']);
  const r = filterHosts(hosts, { q: '192.0.2.1' });
  assert.equal(Object.values(stateCounts(r)).reduce((a, b) => a + b, 0), r.length);
  const pa = protocolAdoption(hosts);
  assert.equal(pa.denominator, 2);
  assert.deepEqual(pa.rows.map((x) => `${x.name}:${x.count}`), ['SSH 2.0:1', 'TLS 1.2:1', 'TLS 1.3:1']);
});

test('drawer record lists only known fields (no internal keys)', () => {
  const h = buildHosts(data)[0];
  const rec = drawerRecord(h);
  const known = new Set(HOST_FIELDS.map((f) => f.key));
  assert.deepEqual(Object.keys(rec).filter((k) => !known.has(k)), []);
  assert.ok(rec.state_meaning);
});

test('wiring: page uses the model, labelled search, state tabs, drawer; one menu item marked; App props', () => {
  const page = readFileSync(new URL('../src/pages/AnalyticsPage.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(page, /buildHosts\(enterpriseData, diagnoser\(byEp\)\)/);
  assert.match(page, /<span>Search hosts<\/span>/);
  assert.match(page, /role="tablist" aria-label="Coverage state"/);
  assert.match(page, /<details className="cvx-more" onClick=\{\(e\) => e\.stopPropagation\(\)\}>/, "opening full evidence must not open the row drawer");
  assert.match(page, /<RecordDrawer row=\{drawerRecord\(selected\)\}/);
  assert.doesNotMatch(page, /eng-hero|No Encryption \(/);
  const sb = readFileSync(new URL('../src/components/Sidebar.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(sb, /key: 'diag-gaps', tab: 'analytics', label: 'Coverage Gaps'/);
  assert.match(sb, /const activeKey = resolveActiveKey\(tab, clickedKey\);/);
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(app, /via=\{activeMenuKey === 'diag-gaps' \? 'gaps' : ''\}/);
  assert.match(app, /<AnalyticsPage[\s\S]*?loading=\{!enterpriseDashboard && dashboardLoad === 'loading'\}/);
});
