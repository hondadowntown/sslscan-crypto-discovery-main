// PAGE-011 Cryptographic Inventory: counts shared with the CBOM Library, tab counts equal what each
// tab shows, filters shared by the tabs, honest TLS states, and the navigation wiring.
// Synthetic data only (TEST-NET addresses, example.test names).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { buildAssetRow, fullCertificates, summarize } from '../src/utils/cbomLibraryView.js';
import {
  CSV_HEADER, buildHostsCsv, buildInventory, filterInventory, healthOf, pageSlice, scopeSummary, summarizeInventory,
} from '../src/utils/inventoryView.js';

const NOW = Date.parse('2026-12-24T00:00:00Z');
const cert = (serial, extra = {}) => ({ type: 'full', subject: `CN=${serial}.example.test`, issuer: 'CN=Test CA', serial, public_key_algorithm: 'RSA', public_key_bits: 2048, signature_algorithm: 'sha256WithRSAEncryption', not_valid_after: '2027-06-01T00:00:00Z', ...extra });
const short = (c) => ({ ...c, type: 'short', serial: undefined, subject: `${c.subject} (short)` });
const cs = (tls, extra = {}) => ({ tls_version: tls, encryption_enabled: tls ? 'Yes' : 'No', cryptographic_algorithm: tls ? 'AES-128-GCM, ECDHE' : 'N/A', hashing_algorithm: tls ? 'SHA-256' : 'N/A', ...extra });

const C1 = cert('01');
const C2 = cert('02', { public_key_bits: 1024 });
const C3 = cert('03', { public_key_algorithm: 'EC', public_key_bits: 256 });
const C4 = cert('04', { not_valid_after: '2025-01-01T00:00:00Z' });

const ASSETS = [
  // A host with its own row; sslscan reported its certificate twice (full + short).
  { id: '192.0.2.10', host: '192.0.2.10', port: 443, latest_scan_id: 'S-A', context: { application_name: 'Alpha', hosting_type: 'Cloud' },
    latest: { crypto_summary: cs('TLSv1.2, TLSv1.3', { certificate_key_length: '2048' }), certificates: [C1, short(C1)], detected_asset_type: 'Web Server' } },
  // A host queued but never scanned: Not assessed (its own row), not "No TLS".
  { id: '192.0.2.11', host: '192.0.2.11', port: 0, latest_scan_id: null, context: { application_name: 'Alpha' }, latest: null },
  // A host scanned, answering without TLS: No TLS.
  { id: '192.0.2.12', host: '192.0.2.12', port: 0, latest_scan_id: 'S-B', context: { application_name: 'Beta' },
    latest: { crypto_summary: cs(''), discovered_open_ports: [3306], detected_asset_type: 'Database' } },
  // A scanned range. 192.0.2.10 appears in it too (counted once); 192.0.2.11 has a result here.
  { id: '192.0.2.0/29', host: '192.0.2.0/29', port: 0, latest_scan_id: 'S-R', context: { application_name: 'Beta', hosting_type: 'On-premises' },
    latest: { subnet: '192.0.2.0/29', live_hosts_count: 4, certificates: [C1, C4], discovered_hosts: [
      { host: '192.0.2.10', crypto_summary: cs('TLSv1.3'), open_ports: [443], certificates: [C1] },
      { host: '192.0.2.11', crypto_summary: cs('TLSv1.0', { weak_algorithms_detected: 'RC4' }), open_ports: [443], certificates: [C2, short(C2)] },
      { host: '192.0.2.13', crypto_summary: cs('TLSv1.2'), open_ports: [8443], certificates: [C3], asset_type: 'Firewall' },
      { host: '192.0.2.14', crypto_summary: {}, open_ports: [22] },
    ] } },
];

test('short certificate copies are dropped, as the server does', () => {
  assert.deepEqual(fullCertificates([C1, short(C1)]), [C1]);
  assert.deepEqual(fullCertificates([short(C1)]), [short(C1)]); // only a short copy: keep it
  assert.deepEqual(fullCertificates(undefined), []);
});

test('inventory and CBOM Library count the same hosts and certificates', () => {
  const inv = buildInventory(ASSETS, NOW);
  const s = summarizeInventory(inv);
  const lib = summarize(ASSETS.map(buildAssetRow));
  assert.equal(s.hosts, 5); // .10 .11 .12 .13 .14, each once
  assert.equal(s.hosts, lib.hosts);
  assert.equal(s.certs, 4); // C1 C2 C3 C4: short copies and repeats not counted
  assert.equal(s.certs, lib.certificates);
  assert.equal(s.tls, lib.tls);
  assert.equal(s.noTls, lib.noTls);
  assert.equal(s.unknown, lib.notAssessed);
  assert.equal(s.weak, lib.weak);
});

test('own row wins, unless it has no result and a range scan has one', () => {
  const inv = buildInventory(ASSETS, NOW);
  const by = Object.fromEntries(inv.hosts.map((h) => [h.host, h]));
  assert.equal(by['192.0.2.10'].scanId, 'S-A');
  assert.equal(by['192.0.2.10'].application, 'Alpha');
  assert.equal(by['192.0.2.11'].scanId, 'S-R'); // own row never scanned; the range result is used
  assert.equal(by['192.0.2.11'].rangeId, '192.0.2.0/29');
  assert.equal(by['192.0.2.11'].hasWeak, true);
  assert.equal(by['192.0.2.12'].tls, 'none');
  assert.equal(healthOf(by['192.0.2.12']), 'NOTLS');
  assert.equal(by['192.0.2.14'].tls, 'unknown'); // in the range result, TLS not stated
  assert.equal(healthOf(by['192.0.2.14']), 'UNKNOWN');
  assert.equal(by['192.0.2.13'].category, 'Network');
});

test('certificate flags: RSA under 2048 is weak, EC-256 is not; expiry from the date', () => {
  const certs = Object.fromEntries(buildInventory(ASSETS, NOW).certs.map((c) => [c.serial, c]));
  assert.equal(certs['02'].weakKey, true);
  assert.equal(certs['03'].weakKey, false);
  assert.equal(certs['04'].expired, true);
  assert.equal(certs['01'].expired, false);
  assert.deepEqual(certs['01'].hostList, ['192.0.2.10']);
  assert.deepEqual(certs['04'].hostList, ['192.0.2.0/29']); // only on the range row
});

test('filters choose the hosts for every tab; each tab count is what the tab shows', () => {
  const inv = buildInventory(ASSETS, NOW);
  const all = filterInventory(inv, {});
  assert.deepEqual(all.counts, { hosts: 5, certs: 4, algos: all.protocols.length + all.algorithms.length });
  assert.equal(all.categoryCounts.ALL, 5);

  const beta = filterInventory(inv, { app: 'Beta' });
  assert.deepEqual(beta.hosts.map((h) => h.host).sort(), ['192.0.2.11', '192.0.2.12', '192.0.2.13', '192.0.2.14']);
  assert.equal(beta.counts.hosts, beta.hosts.length);
  assert.deepEqual(beta.certs.map((c) => c.serial).sort(), ['02', '03']); // presented by Beta hosts
  assert.ok(!beta.protocols.some((p) => p.name === 'TLSv1.3')); // only .10 (Alpha) offers 1.3

  const weak = filterInventory(inv, { health: 'WEAK' });
  assert.deepEqual(weak.hosts.map((h) => h.host), ['192.0.2.11']);
  assert.deepEqual(weak.protocols.map((p) => p.name), ['TLSv1.0']);

  const q = filterInventory(inv, { search: 'rc4' });
  assert.deepEqual(q.hosts.map((h) => h.host), ['192.0.2.11']);
  assert.equal(q.counts.hosts, 1);
  assert.equal(q.categoryCounts.ALL, 1); // chip counts follow search too
  const qc = filterInventory(inv, { search: '04.example' });
  assert.equal(qc.counts.certs, 1);
  assert.equal(qc.counts.hosts, 0);
  const qa = filterInventory(inv, { search: 'aes-128' });
  assert.ok(qa.counts.algos >= 1); // search applies to the algorithms tab as well

  assert.deepEqual(scopeSummary({ app: 'Beta', health: 'NOTLS', search: ' x ' }), ['Beta', 'No TLS (scanned)', '“x”']);
});

test('paging clamps, CSV keeps its columns and neutralises formulas', () => {
  assert.deepEqual(pageSlice([1, 2, 3], 9, 2), { page: 2, totalPages: 2, items: [3] });
  assert.deepEqual(pageSlice([], 3, 10), { page: 1, totalPages: 1, items: [] });
  assert.deepEqual(CSV_HEADER, ['Host / IP', 'Name', 'Application', 'Category', 'Open Ports', 'Protocols', 'Algorithms', 'Cert Key Size', 'PQC Status', 'Weak Algorithms']);
  const inv = buildInventory([{ ...ASSETS[0], context: { application_name: '=HYPERLINK("x")' } }], NOW);
  const csv = buildHostsCsv(inv.hosts);
  assert.match(csv.split('\n')[1], /"'=HYPERLINK\(""x""\)"/);
});

test('wiring: sidebar parent opens its page, the chevron only expands', () => {
  const side = fs.readFileSync(new URL('../src/components/Sidebar.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  // The parent button only navigates; no button both toggles the submenu and navigates.
  assert.doesNotMatch(side, /setOpenSubMenus\([^\n]*\);\s*onSelect\(/);
  assert.match(side, /className="nav-sub-btn"\s+aria-current=\{isCurrent \? 'page' : undefined\}\s+onClick=\{\(\) => onSelect\(item\.tab, item\.key\)\}/);
  assert.match(side, /className="nav-sub-disclosure"\s+aria-expanded=\{subOpen\}\s+aria-controls=\{`nav-children-\$\{item\.key\}`\}/);
  assert.match(side, /onClick=\{\(\) => setOpenSubMenus\(\(prev\) => \(\{ \.\.\.prev, \[item\.key\]: !prev\[item\.key\] \}\)\)\}/);
  assert.match(side, /id=\{`nav-children-\$\{item\.key\}`\} role="group"/);
});

test('wiring: tabs, context kept in App, overview/detail links, drawer focus', () => {
  const page = fs.readFileSync(new URL('../src/pages/CryptoInventoryPage.jsx', import.meta.url), 'utf8');
  const app = fs.readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const drawer = fs.readFileSync(new URL('../src/components/ScanInspectDrawer.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  for (const v of ['hosts', 'certs', 'algos']) {
    assert.match(page, new RegExp(`role="tabpanel" id="ivx-panel-${v}" aria-labelledby="ivx-tab-${v}"`));
  }
  assert.match(page, /role="tab"\s+id=\{`ivx-tab-\$\{v\.id\}`\}\s+aria-selected=\{ui\.view === v\.id\}\s+aria-controls=\{`ivx-panel-\$\{v\.id\}`\}\s+tabIndex=\{ui\.view === v\.id \? 0 : -1\}/);
  assert.match(page, /\{f\.counts\[v\.id\]\}/);
  assert.doesNotMatch(page.slice(page.indexOf('role="tablist"'), page.indexOf('ivx-csv')), /Download/); // only tabs in the tablist
  assert.match(page, /aria-label=\{`Inspect scan \$\{h\.scanId\} for \$\{h\.host\}`\} onClick=\{\(\) => inspectScan\(h\.scanId\)\}/);
  assert.match(app, /const \[inventoryUi, setInventoryUi\] = useState\(INVENTORY_DEFAULT_UI\);/);
  assert.match(app, /<CryptoInventoryPage assets=\{assets\} assetsLoad=\{assetsLoad\} inspectScan=\{inspectScan\} navigate=\{navigate\} ui=\{inventoryUi\} setUi=\{setInventoryUi\} \/>/);
  assert.match(app, /\['crypto_register', 'algorithm_inventory', 'protocol_inventory', 'certificate_inventory', 'cryptographic_keys', 'dependencies'\]\.includes\(tab\) && \(\n\s+<InventorySubnav current=\{tab\} navigate=\{navigate\} \/>/);
  assert.match(drawer, /if \(openerRef\.current === undefined\) openerRef\.current = [^\n]*document\.activeElement/);
  assert.match(drawer, /if \(node && node\.isConnected\) return;/);
  assert.match(drawer, /if \(opener && opener\.isConnected && typeof opener\.focus === 'function'\) opener\.focus\(\);/);
  assert.match(drawer, /role="dialog" aria-modal="true"/);
});
